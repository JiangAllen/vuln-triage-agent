"""弱點分級 multi-agent（LangGraph）。

每筆漏洞：supervisor agent 自己決定呼叫哪個專家（比對／情資／分級／審查）、要不要重做、何時交卷
→ 程式再套一次硬條件。程式守住邊界：交卷前必須審查通過、每筆最多 MAX_STEPS 步；
超過或叫了不存在的工具，就改走固定順序（備援，也可單獨用 --mode fixed）。

預設 20 台設備全部交給比對 agent，讓 AI 自己判斷每種題型（含干擾題）；
--prefilter 先用廠商篩掉明顯無關的（上線時省成本用，也可拿來和預設比較）。

用法：uv run python -m vuln_triage.graph [--limit N] [--mode agent|fixed] [--prefilter]
"""

import argparse
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import TypedDict

import openai
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt

from vuln_triage import llm
from vuln_triage.assets import Asset, load_assets, public_view
from vuln_triage.cpe import fields
from vuln_triage.prompts import (CLASSIFY_SCHEMA, CLASSIFY_SYSTEM, MATCH_SCHEMA, MATCH_SYSTEM, REVIEW_SCHEMA,
                                 REVIEW_SYSTEM, SUPERVISOR_SYSTEM, TOOLS)
from vuln_triage.rules import Intel, epss_threshold, grade, hard_level, load_intel

SNAP = Path("data/snapshot")
OUT = Path("data/out")
MAX_STEPS = 8
LEVELS = ("高", "中", "低")
_RANGE_OPS = (("versionStartIncluding", "≥"), ("versionStartExcluding", ">"),
              ("versionEndIncluding", "≤"), ("versionEndExcluding", "<"))
_TOOL_ERRORS = (ValueError, KeyError, TypeError)  # 模型回傳格式問題；API／金鑰錯誤不吞，直接中斷


@dataclass
class Ctx:
    assets: list[Asset]
    intel: dict[str, Intel]
    epss_high: float

    @property
    def by_id(self) -> dict[str, Asset]:
        return {a.id: a for a in self.assets}


class State(TypedDict, total=False):
    vuln: dict
    candidates: list[Asset]
    affected: list[str] | None
    ever_affected: list[str]  # 任何一次比對判過受影響的設備；重比不能直接拿掉
    human_excluded: list[str]  # 人工確認時，人排除的設備（確認不受影響）；之後比對不再看到
    match_doubt: list[str] | None  # 審查上次退回比對時的受影響設備；重做後相同又被退，就交人確認
    version_uncertain: list[str]
    match_evidence: list[str]
    intel: Intel | None
    level: str | None
    reasons: list[str]
    review: dict | None
    review_log: list[str]
    trajectory: list[dict]
    messages: list[dict]
    steps: int
    done: bool
    fallback: bool
    usage: list[llm.Usage]


# ---------- 預篩（選用）與輸入整理（程式，不用 AI） ----------

def prefilter(vuln: dict, assets: list[Asset]) -> list[Asset]:
    """--prefilter 用：只留廠商出現在漏洞受影響產品裡的設備。本批 n=156 實測不漏任何受影響設備。

    ponytail: 廠商取自設備的精確 cpe，比真實盤點表的廠商欄位理想；上線要先整理盤點表或放寬條件。"""
    vendors = {fields(m["criteria"])[1] for m in vuln["cpe_matches"]}
    return [a for a in assets if fields(a.cpe)[1] in vendors]


def describe_ranges(vuln: dict) -> list[str]:
    """把 NVD 的受影響產品轉成給 AI 讀的短句（公開資料，不含任何設備的 cpe）。

    同一產品合併成一行、不截斷：曾經只給前 40 行，排在後面的產品 AI 完全看不到。
    """
    groups: dict[str, list[str]] = {}
    for m in vuln["cpe_matches"]:
        if not m.get("vulnerable"):
            continue
        f = fields(m["criteria"])
        rng = [f"{op} {m[k]}" for k, op in _RANGE_OPS if k in m]
        ver = " ".join(x for x in f[3:5] if x not in ("*", "-"))
        spec = " ".join(rng) or (f"版本 {ver}" if ver else "所有版本")
        specs = groups.setdefault(f"{f[1]} {f[2]}", [])
        if spec not in specs:
            specs.append(spec)
    return [f"{k}：{'、'.join(v)}" for k, v in groups.items()]


def _dump(x) -> str:
    return json.dumps(x, ensure_ascii=False, indent=1)


# ---------- 工具：每個回傳（狀態更新, Usage 或 None, 給 supervisor 看的結果） ----------

def t_match(s: State, ctx: Ctx, args: dict):
    cand = [a for a in s["candidates"] if a.id not in s.get("human_excluded", [])]
    user = _dump({"漏洞": s["vuln"]["id"], "說明": s["vuln"]["description"][:1500],
                  "受影響產品與版本範圍": describe_ranges(s["vuln"]),
                  "候選設備": [public_view(a) for a in cand], "這次要特別注意": args.get("focus", "")})
    d, u = llm.chat_json(MATCH_SYSTEM, user, MATCH_SCHEMA)
    ids = {a.id for a in cand}
    unc = [i for i in d.get("version_uncertain", []) if i in ids]
    aff = [i for i in d.get("affected", []) if i in ids]
    aff += [i for i in unc if i not in aff]  # 版本不確定的一定算受影響
    evidence = [str(x) for x in d.get("evidence", [])]
    # 寧可多報：先前判過受影響、這次沒列的，保留並降為版本待確認，交人確認
    kept = [i for i in s.get("ever_affected", []) if i not in aff]
    aff += kept
    unc += [i for i in kept if i not in unc]
    evidence += [f"{i}：先前比對判為受影響，重新比對未列入；程式保留並標版本待確認，交人確認" for i in kept]
    upd = {"affected": aff, "version_uncertain": unc, "match_evidence": evidence, "ever_affected": aff,
           "level": None, "reasons": [], "review": None}  # 比對變了，之前的分級與審查作廢
    result = {"受影響設備": aff, "版本不確定": unc, "依據": evidence}
    if kept:
        result["程式保留"] = f"{'、'.join(kept)} 先前判為受影響，不能直接拿掉，已改標版本待確認"
    return upd, u, result


def t_intel(s: State, ctx: Ctx, args: dict):
    i = ctx.intel[s["vuln"]["id"]]
    return {"intel": i}, None, asdict(i) | {"本批EPSS高門檻": round(ctx.epss_high, 3)}


def t_classify(s: State, ctx: Ctx, args: dict):
    if not s.get("affected") or s.get("intel") is None:
        return {}, None, {"錯誤": "需要先有受影響設備（match_assets）與情資（lookup_intel）"}
    by_id = ctx.by_id
    user = _dump({"漏洞": s["vuln"]["id"], "說明": s["vuln"]["description"][:800],
                  "受影響設備": [public_view(by_id[i]) for i in s["affected"]],
                  "情資": asdict(s["intel"]) | {"本批EPSS高門檻": round(ctx.epss_high, 3)},
                  "這次要修正": args.get("note", "")})
    d, u = llm.chat_json(CLASSIFY_SYSTEM, user, CLASSIFY_SCHEMA)
    if d.get("level") not in LEVELS:
        raise ValueError(f"分級回傳了不合法的等級：{d.get('level')}")
    reasons = [str(x) for x in d.get("reasons", [])]
    return {"level": d["level"], "reasons": reasons, "review": None}, u, {"等級": d["level"], "理由": reasons}


def t_review(s: State, ctx: Ctx, args: dict):
    if s.get("level") is None:
        return {}, None, {"錯誤": "還沒有分級結果可以審查"}
    affected = [ctx.by_id[i] for i in s["affected"]]
    u = None
    if hard_level(s["intel"], affected) == "高" and s["level"] != "高":
        r = {"pass": False, "problem": "classify",
             "why": "硬條件：已列入 KEV 且受影響設備對外或重要度 3，必須判高"}
    else:
        user = _dump({"等級": s["level"], "理由": s["reasons"], "說明": s["vuln"]["description"][:800],
                      "情資": asdict(s["intel"]) | {"本批EPSS高門檻": round(ctx.epss_high, 3)},
                      "受影響產品與版本範圍": describe_ranges(s["vuln"]),
                      "受影響設備": [public_view(a) for a in affected], "版本待確認": s["version_uncertain"],
                      "比對依據": s["match_evidence"]})
        d, u = llm.chat_json(REVIEW_SYSTEM, user, REVIEW_SCHEMA)
        ok = d.get("pass") is True
        problem = None if ok else (d.get("problem") if d.get("problem") in ("match", "classify") else "classify")
        r = {"pass": ok, "problem": problem, "why": str(d.get("why", ""))}
    upd = {}
    if r["problem"] == "match":
        now = sorted(s["affected"])
        if s.get("match_doubt") == now:  # 比對重做過、結果一樣，審查還是退：不再打轉，交人確認
            r = {"pass": True, "problem": None,
                 "why": f"審查疑慮：{r['why']}；比對重做後結果相同，程式不再退回，記下疑慮交人確認"}
        else:
            upd["match_doubt"] = now
    log = f"{'通過' if r['pass'] else '不通過（問題在' + ('比對' if r['problem'] == 'match' else '分級') + '）'}：{r['why']}"
    return upd | {"review": r, "review_log": s["review_log"] + [log]}, u, r


def t_finish(s: State, ctx: Ctx, args: dict):
    if s.get("affected") is None:
        return {}, None, {"錯誤": "還沒比對受影響設備，不能交卷"}
    if s["affected"]:
        missing = [n for n, ok in (("情資", s.get("intel") is not None), ("分級", s.get("level") is not None),
                                   ("審查通過", bool((s.get("review") or {}).get("pass")))) if not ok]
        if missing:
            return {}, None, {"錯誤": f"有受影響設備，交卷前還缺：{'、'.join(missing)}"}
    return {"done": True}, None, {"結果": "已交卷"}


TOOL_FUNCS = {"match_assets": t_match, "lookup_intel": t_intel, "classify": t_classify,
              "review": t_review, "finish": t_finish}


def run_tool(s: State, ctx: Ctx, name: str, args: dict) -> tuple[State, dict]:
    """執行一個工具並記錄軌跡；模型格式錯誤轉成錯誤訊息回給 supervisor。"""
    s = dict(s)
    try:
        upd, u, result = TOOL_FUNCS[name](s, ctx, args)
    except _TOOL_ERRORS as e:
        upd, u, result = {}, None, {"錯誤": f"{type(e).__name__}: {e}"}
    s.update(upd)
    if u:
        s["usage"] = s["usage"] + [u]
    step = {"tool": name, "why": str(args.get("why", ""))}
    step |= {k: str(args[k]) for k in ("focus", "note") if args.get(k)}
    if "錯誤" in result:
        step["error"] = result["錯誤"]
    else:
        step["result"] = result  # 回給 supervisor 的內容，demo 網頁逐步顯示
    s["trajectory"] = s["trajectory"] + [step]
    return s, result


def _args(raw) -> dict:
    """工具參數容錯：不是合法 JSON 就當空參數；多餘參數由工具自行忽略。"""
    if isinstance(raw, dict):
        return raw
    try:
        d = json.loads(raw or "{}")
        return d if isinstance(d, dict) else {}
    except json.JSONDecodeError:
        return {}


# ---------- 節點 ----------

def build(ctx: Ctx, mode: str = "agent", use_prefilter: bool = False, human: bool = False):
    """human=True（demo 網頁用）：判高或有版本待確認時暫停，等人確認或改等級；批次評分不開。"""
    def n_prefilter(s: State) -> State:
        cand = prefilter(s["vuln"], ctx.assets) if use_prefilter else ctx.assets
        if cand:
            return {"candidates": cand}
        why = "沒有任何設備的廠商出現在受影響產品中"
        return {"candidates": [], "affected": [], "done": True,
                "trajectory": [{"tool": "prefilter", "why": why}], "reasons": [why]}

    def n_supervisor(s: State) -> State:
        msgs = s["messages"] or [
            {"role": "system", "content": SUPERVISOR_SYSTEM},
            {"role": "user", "content": _dump({
                "漏洞": s["vuln"]["id"], "說明": s["vuln"]["description"][:600],
                # 不放設備內容省 token（supervisor 每輪都會重送整段對話）；比對 agent 才看得到設備
                "設備清單": f"共 {len(s['candidates'])} 台，用 match_assets 交給比對專員判斷"})}]
        msg, u = llm.chat_tools(msgs, TOOLS)
        return {"messages": msgs + [msg], "usage": s["usage"] + [u]}

    def n_tools(s: State) -> State:
        s = dict(s)
        calls = s["messages"][-1].get("tool_calls") or []
        if not calls:
            s["messages"] = s["messages"] + [{"role": "user", "content": "請用工具行動，不要只回文字。"}]
            s["steps"] += 1
            text = str(s["messages"][-2].get("content") or "")[:100]
            s["trajectory"] = s["trajectory"] + [{"tool": "（沒有呼叫工具）", "why": text, "error": "只回文字"}]
        for c in calls:
            name, args = c["function"]["name"], _args(c["function"].get("arguments"))
            s["steps"] += 1
            if name not in TOOL_FUNCS:
                s["fallback"] = True
                s["trajectory"] = s["trajectory"] + [{"tool": name, "why": "", "error": "不存在的工具"}]
                break
            s, result = run_tool(s, ctx, name, args)
            s["messages"] = s["messages"] + [{"role": "tool", "tool_call_id": c["id"], "content": _dump(result)}]
            if s.get("done"):
                break
        if not s.get("done") and s["steps"] >= MAX_STEPS:
            s["fallback"] = True
        return s

    def n_fixed(s: State) -> State:
        """固定順序：比對 → 情資 → 分級 → 審查；審查不過依問題重做一次。也用來接手失控的 supervisor。"""
        s = dict(s)

        def do(name: str, **args):
            nonlocal s
            s, _ = run_tool(s, ctx, name, {"why": "固定順序", **args})

        hint = ""
        for _ in range(2):
            if s.get("affected") is None:
                do("match_assets", focus=hint)
            if not s.get("affected"):
                break
            if s.get("intel") is None:
                do("lookup_intel")
            if s.get("level") is None:
                do("classify", note=hint)
            if s.get("level") is not None and s.get("review") is None:
                do("review")
            r = s.get("review")
            if r is None or r["pass"]:
                break
            hint = r["why"]
            s["affected" if r["problem"] == "match" else "level"] = None
        s["done"] = True
        return s

    def n_finalize(s: State) -> State:
        s = dict(s)
        affected = [ctx.by_id[i] for i in s.get("affected") or []]
        if not affected:
            s["level"] = "無關"
            s["reasons"] = s.get("reasons") or ["沒有設備受影響"]
            return s
        intel = s.get("intel") or ctx.intel[s["vuln"]["id"]]
        if s.get("level") not in LEVELS:  # AI 分級始終失敗：以規則版代替並註明
            s["level"], s["reasons"] = grade(intel, affected, ctx.epss_high)
            s["review_log"] = s["review_log"] + ["AI 分級失敗，改用規則版結果"]
        if hard_level(intel, affected) == "高" and s["level"] != "高":
            s["review_log"] = s["review_log"] + [f"程式套用硬條件：{s['level']} → 高（已列入 KEV 且受影響設備對外或重要度 3）"]
            s["level"] = "高"
        return s

    g = StateGraph(State)
    for name, fn in (("prefilter", n_prefilter), ("supervisor", n_supervisor), ("tools", n_tools),
                     ("fixed", n_fixed), ("finalize", n_finalize)):
        g.add_node(name, fn)
    g.set_entry_point("prefilter")
    g.add_conditional_edges("prefilter", lambda s: "finalize" if s.get("done") else
                            ("supervisor" if mode == "agent" else "fixed"))
    g.add_edge("supervisor", "tools")
    g.add_conditional_edges("tools", lambda s: "finalize" if s.get("done") else
                            ("fixed" if s.get("fallback") else "supervisor"))
    g.add_edge("fixed", "finalize")
    if not human:
        g.add_edge("finalize", END)
        return g.compile()
    def n_human(s: State) -> Command:
        """人工確認：判高或有版本待確認時暫停（interrupt）。人可以確認、改等級定案，
        或排除確認不受影響的設備、附上意見退回 AI 重做；重做完會再停下來等人。"""
        if s.get("level") != "高" and not s.get("version_uncertain"):
            return Command(goto=END)
        d = interrupt({"等級": s["level"], "受影響設備": s["affected"], "版本待確認": s["version_uncertain"]})
        note = str(d.get("note") or "").strip()
        tail = f"（{note}）" if note else ""
        if d.get("action") == "redo":
            out = [i for i in d.get("exclude") or [] if i in s["affected"]]
            keep = [i for i in s["affected"] if i not in out]
            log = f"人退回 AI 重做：{'排除 ' + '、'.join(out) if out else '重新判斷'}{tail}"
            step = {"tool": "human", "why": note, "result": {"AI 等級": s["level"], "人的決定": "退回重做", "排除": out}}
            msg = {"role": "user", "content": _dump({"人工確認": "退回重做", "人確認不受影響、已排除的設備": out,
                                                       "人的意見": note, "要求": "依人的意見重新處理，分級、審查後再交卷"})}
            # 人的排除優先於「寧可多報」：比對不再看到這些設備；之前的分級與審查作廢，步數重新計算
            return Command(goto="supervisor" if mode == "agent" else "fixed", update={
                "affected": keep, "ever_affected": keep, "human_excluded": s.get("human_excluded", []) + out,
                "version_uncertain": [i for i in s["version_uncertain"] if i in keep],
                "level": None, "reasons": [], "review": None, "done": False, "fallback": False, "steps": 0,
                "messages": s["messages"] + [msg] if s["messages"] else [],
                "review_log": s["review_log"] + [log], "trajectory": s["trajectory"] + [step]})
        level = d.get("level") if d.get("level") in LEVELS else s["level"]
        log = (f"人確認：維持 {level}" if level == s["level"] else f"人確認：AI 判 {s['level']}，改為 {level}") + tail
        step = {"tool": "human", "why": note, "result": {"AI 等級": s["level"], "人的決定": level}}
        return Command(goto=END, update={"level": level, "review_log": s["review_log"] + [log],
                                         "trajectory": s["trajectory"] + [step]})

    g.add_node("human", n_human, destinations=("supervisor", "fixed", END))
    g.add_edge("finalize", "human")
    # 暫停時要記住進度；demo 用記憶體就夠。狀態裡有自訂型別，明列允許還原
    serde = JsonPlusSerializer(allowed_msgpack_modules=[("vuln_triage.assets", "Asset"),
                                                        ("vuln_triage.rules", "Intel"), ("vuln_triage.llm", "Usage")])
    return g.compile(checkpointer=InMemorySaver(serde=serde))


# ---------- 執行 ----------

def init_state(vuln: dict) -> State:
    return {"vuln": vuln, "candidates": [], "affected": None, "ever_affected": [], "match_doubt": None,
            "version_uncertain": [],
            "match_evidence": [], "intel": None, "level": None, "reasons": [], "review": None,
            "review_log": [], "trajectory": [], "messages": [], "steps": 0, "done": False,
            "fallback": False, "usage": []}


RUN_CONFIG = {"recursion_limit": 4 * MAX_STEPS + 10}


def to_row(s: State, mode: str = "agent", use_prefilter: bool = False) -> dict:
    """把跑完的 state 整理成一筆結果（存檔、評分、報告都用這個格式）。"""
    us = s["usage"]
    return {"id": s["vuln"]["id"], "affected": s["affected"] or [], "version_uncertain": s["version_uncertain"],
            "match_evidence": s["match_evidence"], "level": s["level"], "reasons": s["reasons"],
            "review_log": s["review_log"], "trajectory": s["trajectory"], "fallback": s["fallback"], "mode": mode,
            "prefilter": use_prefilter,
            "usage": {"calls": len(us), "prompt_tokens": sum(u.prompt_tokens for u in us),
                      "completion_tokens": sum(u.completion_tokens for u in us),
                      "seconds": round(sum(u.seconds for u in us), 2), "model": us[0].model if us else None}}


def run_one(vuln: dict, ctx: Ctx, mode: str = "agent", graph=None, use_prefilter: bool = False) -> dict:
    graph = graph or build(ctx, mode, use_prefilter)
    return to_row(graph.invoke(init_state(vuln), RUN_CONFIG), mode, use_prefilter)


def load_ctx() -> Ctx:
    intel = load_intel(SNAP)
    return Ctx(load_assets(), intel, epss_threshold(intel))


def error_row(vuln: dict, mode: str, use_prefilter: bool, err: Exception) -> dict:
    """模型服務出錯、備援也失敗：留一筆「錯誤」，評分照算（不假裝答對），報告看得到。"""
    return {"id": vuln["id"], "affected": [], "version_uncertain": [], "match_evidence": [], "level": "錯誤",
            "reasons": [f"模型服務錯誤，未完成判斷：{err}"], "review_log": [], "fallback": True, "mode": mode,
            "prefilter": use_prefilter, "trajectory": [{"tool": "（模型服務錯誤）", "why": "", "error": str(err)[:200]}],
            "usage": {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0, "model": None}}


# 模型服務端的錯誤（500、逾時、連不上、限流或額度用完）：該筆改走固定順序，不中斷整批
SERVICE_ERRORS = (openai.InternalServerError, openai.APIConnectionError, openai.RateLimitError)


def run_all(vulns: list[dict], ctx: Ctx, mode: str = "agent", use_prefilter: bool = False) -> list[dict]:
    """逐筆跑；模型服務回 5xx（例如本地模型重複輸出被中止）時改走固定順序重試一次，仍失敗就記錯誤、繼續下一筆。"""
    graph = build(ctx, mode, use_prefilter)
    fixed = build(ctx, "fixed", use_prefilter)
    rows = []
    for i, v in enumerate(vulns, 1):
        try:
            r = run_one(v, ctx, mode, graph, use_prefilter)
        except SERVICE_ERRORS as e:
            try:
                r = run_one(v, ctx, "fixed", fixed, use_prefilter) | {"fallback": True, "mode": mode}
                r["review_log"] = [f"模型服務錯誤，改走固定順序重跑：{str(e)[:100]}"] + r["review_log"]
            except SERVICE_ERRORS as e2:
                r = error_row(v, mode, use_prefilter, e2)
        rows.append(r)
        path = " → ".join(t["tool"] for t in r["trajectory"])
        print(f"[{i}/{len(vulns)}] {v['id']} {r['level']} {r['affected']}{'（備援）' if r['fallback'] else ''}：{path}")
    return rows


def select_vulns(vulns: list[dict], limit: int | None = None, sample: int | None = None,
                 ids: str | None = None) -> list[dict]:
    """挑要跑的漏洞：--ids 指定、--sample 依題型分層等距抽樣（可重現）、--limit 取前 N 筆。"""
    if ids:
        want = set(ids.split(","))
        vulns = [v for v in vulns if v["id"] in want]
    if sample and sample < len(vulns):
        xs = sorted(vulns, key=lambda v: (v.get("bucket", ""), v["id"]))
        step = len(xs) / sample
        vulns = [xs[int(i * step)] for i in range(sample)]
    return vulns[:limit] if limit else vulns


def save_rows(rows: list[dict], mode: str) -> Path:
    """存 agent.json，另存帶時間與筆數的備份（demo 只讀檔，不現場跑）。mode 是檔名標籤，例如 agent_pf。"""
    OUT.mkdir(parents=True, exist_ok=True)
    text = json.dumps(rows, ensure_ascii=False, indent=1)
    (OUT / f"agent_{datetime.now():%Y%m%d_%H%M}_{mode}_n{len(rows)}.json").write_text(text, encoding="utf-8")
    (OUT / "agent.json").write_text(text, encoding="utf-8")
    return OUT / "agent.json"


def main() -> None:
    ap = argparse.ArgumentParser(description="只跑 multi-agent（完整流程請用 uv run vt run）")
    ap.add_argument("--limit", type=int, help="只跑前 N 筆")
    ap.add_argument("--sample", type=int, help="依題型分層抽 N 筆")
    ap.add_argument("--ids", help="只跑指定漏洞，逗號分隔")
    ap.add_argument("--mode", choices=("agent", "fixed"), default="agent")
    ap.add_argument("--prefilter", action="store_true", help="先用廠商預篩")
    a = ap.parse_args()
    vulns = select_vulns(json.loads((SNAP / "vulns.json").read_text(encoding="utf-8")), a.limit, a.sample, a.ids)
    rows = run_all(vulns, load_ctx(), a.mode, a.prefilter)
    print(f"完成 n={len(rows)}，存到 {save_rows(rows, a.mode + ('_pf' if a.prefilter else ''))}")


if __name__ == "__main__":
    main()
