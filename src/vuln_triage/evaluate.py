"""評估：AI 答案卷（agent.json）對標準答案（CPE 比對＋規則分級），全部跑完後才算。

三個指標：
1. 比對準不準：資產×漏洞配對的 precision／recall；多報再拆「版本不確定」與「其他」。
2. 高風險漏判數：標準為高、AI 不是高（最貴的錯，目標 0）。
3. 與規則版一致率：等級不一致逐筆列出，給人判斷 AI 偏離得有沒有道理。
另附審查、決策軌跡、成本統計。每項帶 n。

用法：uv run python -m vuln_triage.evaluate [agent.json 路徑]
"""

import json
import sys
from collections import Counter
from pathlib import Path

from vuln_triage.assets import Asset, load_assets, truth_affected
from vuln_triage.rules import Intel, epss_threshold, grade, load_intel

SNAP = Path("data/snapshot")
OUT = Path("data/out")
LEVELS = ("高", "中", "低", "無關")


def _ratio(a: int, b: int) -> float | None:
    return a / b if b else None


def evaluate(agent: list[dict], vulns: list[dict], assets: list[Asset], intel: dict[str, Intel]) -> dict:
    """只評估 agent 裡有的漏洞（試跑 --limit 也能算）。缺軌跡、成本欄位視為沒有（規則版結果也能評）。"""
    by_vuln = {v["id"]: v for v in vulns}
    by_asset = {a.id: a for a in assets}
    thr = epss_threshold(intel)  # 門檻用整批算，跟規則版一致

    tp = fp = fn = fp_unc = 0
    false_pos, false_neg, misses, disagree = [], [], [], []
    confusion = {s: Counter() for s in LEVELS}
    review = Counter()
    review_reasons = []
    traj = Counter()
    tool_calls = []
    cost = []

    for r in agent:
        v = by_vuln[r["id"]]
        truth = set(truth_affected(v, assets))
        got, unc = set(r.get("affected") or []), set(r.get("version_uncertain") or [])
        tp, fn = tp + len(got & truth), fn + len(truth - got)
        for aid in sorted(got - truth):
            fp += 1
            fp_unc += aid in unc
            false_pos.append({"id": r["id"], "asset": aid, "version_uncertain": aid in unc})
        false_neg += [{"id": r["id"], "asset": aid} for aid in sorted(truth - got)]

        std, _ = grade(intel[r["id"]], [by_asset[i] for i in sorted(truth)], thr)
        level = r.get("level")
        confusion[std][level] += 1
        item = {"id": r["id"], "bucket": v.get("bucket"), "standard": std, "agent": level,
                "truth_affected": sorted(truth), "agent_affected": sorted(got), "reasons": r.get("reasons", [])}
        if std != level:
            disagree.append(item)
        if std == "高" and level != "高":
            misses.append(item)

        rejects = [x for x in r.get("review_log", []) if x.startswith("不通過")]
        review["vulns_with_rejection"] += bool(rejects)
        review["rejections"] += len(rejects)
        review["to_match"] += sum("問題在比對" in x for x in rejects)
        review["to_classify"] += sum("問題在分級" in x for x in rejects)
        review_reasons += rejects

        tools = [t["tool"] for t in r.get("trajectory", [])]
        if tools == ["prefilter"]:
            traj["prefilter_only"] += 1
        elif tools:
            tool_calls.append(len(tools))
            traj["early_finish"] += "classify" not in tools and "finish" in tools
            traj["rematch"] += tools.count("match_assets") > 1
            traj["reclassify"] += tools.count("classify") > 1
        traj["fallback"] += bool(r.get("fallback"))

        u = r.get("usage") or {}
        if u.get("calls"):
            cost.append((u["prompt_tokens"] + u["completion_tokens"], u["seconds"]))

    n = len(agent)
    return {
        "n": n,
        "match": {"n_vulns": n, "tp": tp, "fp": fp, "fn": fn,
                  "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
                  "fp_version_uncertain": fp_unc, "fp_other": fp - fp_unc,
                  "false_positives": false_pos, "false_negatives": false_neg},
        "high_miss": {"count": len(misses), "n_truth_high": sum(confusion["高"].values()), "items": misses},
        "levels": {"n": n, "agree": n - len(disagree), "agreement": _ratio(n - len(disagree), n),
                   "confusion": {s: dict(c) for s, c in confusion.items()}, "disagreements": disagree},
        "review": {"n": n, **{k: review[k] for k in ("vulns_with_rejection", "rejections", "to_match",
                                                      "to_classify")}, "reasons": review_reasons},
        "trajectory": {"n_agent": len(tool_calls), "prefilter_only": traj["prefilter_only"],
                       "avg_tool_calls": _ratio(sum(tool_calls), len(tool_calls)),
                       **{k: traj[k] for k in ("early_finish", "rematch", "reclassify", "fallback")}},
        "cost": {"n": len(cost), "total_tokens": sum(t for t, _ in cost),
                 "avg_tokens": _ratio(sum(t for t, _ in cost), len(cost)),
                 "avg_seconds": _ratio(sum(s for _, s in cost), len(cost)),
                 "total_seconds": round(sum(s for _, s in cost), 1)},
    }


def _pct(x: float | None) -> str:
    return "—" if x is None else f"{x:.1%}"


def summary(e: dict) -> str:
    m, h, lv, t, c = e["match"], e["high_miss"], e["levels"], e["trajectory"], e["cost"]
    return "\n".join([
        f"本批 n={e['n']} 筆漏洞的觀察",
        f"① 比對：precision {_pct(m['precision'])}（AI 報 {m['tp'] + m['fp']} 對）、recall {_pct(m['recall'])}"
        f"（標準 {m['tp'] + m['fn']} 對）；多報 {m['fp']}（版本不確定 {m['fp_version_uncertain']}、其他 {m['fp_other']}），漏報 {m['fn']}",
        f"② 高風險漏判：{h['count']}（標準為高 n={h['n_truth_high']}）",
        f"③ 與規則版一致：{lv['agree']}/{lv['n']}（{_pct(lv['agreement'])}）",
        f"審查：{e['review']['vulns_with_rejection']} 筆被退回過（退比對 {e['review']['to_match']}、退分級 {e['review']['to_classify']}）",
        f"決策軌跡：AI 處理 {t['n_agent']} 筆，平均 {t['avg_tool_calls'] or 0:.1f} 步；預篩直接無關 {t['prefilter_only']}、"
        f"提早交卷 {t['early_finish']}、重做比對 {t['rematch']}、重做分級 {t['reclassify']}、備援 {t['fallback']}",
        f"成本：n={c['n']}，平均 {c['avg_tokens'] or 0:.0f} token、{c['avg_seconds'] or 0:.1f} 秒／筆，共 {c['total_seconds']} 秒",
    ])


def main() -> None:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT / "agent.json"
    agent = json.loads(path.read_text(encoding="utf-8"))
    vulns = json.loads((SNAP / "vulns.json").read_text(encoding="utf-8"))
    e = evaluate(agent, vulns, load_assets(), load_intel(SNAP))
    (OUT / "metrics.json").write_text(json.dumps(e, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"評估對象：{path}")
    print(summary(e))


if __name__ == "__main__":
    main()
