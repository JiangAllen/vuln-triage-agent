"""Demo 網頁：選一筆漏洞，現場呼叫雲端模型，看 agent 一步步判斷。

啟動：uv run streamlit run src/vuln_triage/app.py（或雙擊 demo.bat）。需要 OPENAI_API_KEY。
判高或有版本待確認時暫停，由人確認或改等級後才定案。不寫任何結果檔，不會蓋掉報告。
"""
import json
import os
import uuid
from html import escape
from pathlib import Path

import streamlit as st
from langgraph.types import Command

from vuln_triage.assets import Asset, truth_affected
from vuln_triage.graph import RUN_CONFIG, SERVICE_ERRORS, build, describe_ranges, init_state, load_ctx, to_row
from vuln_triage.rules import grade

VULNS = Path(__file__).resolve().parents[2] / "data" / "snapshot" / "vulns.json"
DEFAULT_ID = "CVE-2023-21529"

# 每種工具一個顏色，步驟一眼分得出來
TOOLS = {"match_assets": ("比對", "#2F6FB0"), "lookup_intel": ("查情資", "#0F7B6C"),
         "classify": ("分級", "#6B4FBB"), "review": ("審查", "#B5491A"), "finish": ("完成", "#2E7D32"), "human": ("人確認", "#8A3410"),
         "（沒有呼叫工具）": ("只回文字", "#888888")}
LEVELS = {"高": ("#FBE3E0", "#A3261A"), "中": ("#FFF0D9", "#9A5B00"), "低": ("#E3EEFA", "#1D4F86"),
          "無關": ("#ECECEC", "#555555")}
EXPOSURE = {"internet": "對外", "internal": "內網", "isolated": "隔離網段"}

CSS = """
<style>
.block-container {max-width: 1100px; padding-top: 2.5rem;}
html, body, [class*="css"] {font-size: 18px;}
.step {border-left: 6px solid var(--c); background: #FAFAF7; border-radius: 10px;
       padding: 14px 20px; margin: 14px 0;}
.step .head {display: flex; align-items: center; gap: 12px; font-size: 20px; font-weight: 700;}
.step .no {color: #888;}
.step .tag {background: var(--c); color: white; border-radius: 999px; padding: 2px 14px; font-size: 17px;}
.step .res {margin-top: 10px; font-size: 18px; line-height: 1.6;}
.step .why {margin-top: 8px; color: #666; font-size: 15px; line-height: 1.6;}
.step .back {margin-top: 12px; padding-top: 10px; border-top: 1px dashed #D5D5D0;}
.step ul {margin: 4px 0 0 0; font-size: 16px; line-height: 1.6;}
.lv {border-radius: 999px; padding: 2px 14px; font-weight: 700;}
.box {border: 2px solid var(--c); border-radius: 12px; padding: 16px 22px; line-height: 2;}
.box h4 {margin: 0 0 6px 0; color: var(--c);}
</style>
"""


@st.cache_data
def load_vulns() -> list[dict]:
    return json.loads(VULNS.read_text(encoding="utf-8"))


@st.cache_resource
def ctx():
    return load_ctx()


def truth(vuln: dict) -> tuple[list[str], str]:
    """標準答案：程式用設備精確產品碼＋規則算，跟評分用的是同一套。"""
    c = ctx()
    ids = truth_affected(vuln, c.assets)
    return ids, grade(c.intel[vuln["id"]], [c.by_id[i] for i in ids], c.epss_high)[0]


def lv(level: str | None) -> str:
    bg, fg = LEVELS.get(level or "", ("#ECECEC", "#555555"))
    return f'<span class="lv" style="background:{bg};color:{fg}">{escape(level or "—")}</span>'


def ids_text(ids: list[str]) -> str:
    return "、".join(ids) if ids else "沒有"


def bullets(xs) -> str:
    return "<ul>" + "".join(f"<li>{escape(str(x))}</li>" for x in xs) + "</ul>" if xs else ""


def step_report(step: dict) -> str:
    """專員做完回報給 supervisor 的內容（HTML；模型產生的文字一律 escape）。"""
    r, tool = step.get("result") or {}, step["tool"]
    if tool == "match_assets":
        txt = f"受影響：<b>{escape(ids_text(r.get('受影響設備') or []))}</b>"
        if r.get("版本不確定"):
            txt += f"　｜　版本待確認：{escape(ids_text(r['版本不確定']))}"
        if r.get("程式保留"):
            txt += f'<div class="why">程式保留：{escape(r["程式保留"])}</div>'
        return txt + (f'<div class="why">依據：</div>{bullets(r.get("依據"))}' if r.get("依據") else "")
    if tool == "lookup_intel" and r:
        kev = f'<b style="color:#A3261A">已列入 KEV</b>（{r["kev_date"]}，已被拿來攻擊）' if r["in_kev"] else "未列入 KEV"
        return (f"{kev}　｜　CVSS <b>{r['cvss']}</b>　｜　EPSS <b>{r['epss']}</b>"
                f"（本批高門檻 {r['本批EPSS高門檻']}）")
    if tool == "classify" and r:
        return f"等級：{lv(r['等級'])}{bullets(r.get('理由'))}"
    if tool == "review" and r:
        if r["pass"]:
            return f'<b style="color:#2E7D32">✔ 通過</b>　{escape(r["why"])}'
        where = "比對" if r["problem"] == "match" else "分級"
        return f'<b style="color:#B5491A">✘ 退回（問題在{where}）</b>　{escape(r["why"])}'
    return ""


def show_step(i: int, step: dict):
    """一步拆成兩行：Supervisor → 專員（為什麼、交代什麼），專員 → Supervisor（回報什麼）。"""
    name, color = TOOLS.get(step["tool"], (step["tool"], "#888888"))
    fixed = step.get("why") == "固定順序"
    boss = "程式（固定順序）" if fixed else "Supervisor"
    tag = f'<span class="tag">{name}</span>'
    if step["tool"] == "human":
        r = step.get("result") or {}
        ai, final = r.get("AI 等級"), r.get("人的決定")
        if final == "退回重做":
            txt = "退回 AI 重做" + (f"：排除 {escape('、'.join(r['排除']))}" if r.get("排除") else "")
        else:
            txt = f"維持 {lv(final)}" if ai == final else f"AI 判 {lv(ai)} → 改為 {lv(final)}"
        note = f'<div class="why">意見：{escape(step["why"])}</div>' if step.get("why") else ""
        st.markdown(f'<div class="step" style="--c:{color}"><div class="head"><span class="no">{i}</span>人 → {tag}</div>'
                    f'<div class="res">{txt}</div>{note}</div>', unsafe_allow_html=True)
        return
    if step["tool"] == "（沒有呼叫工具）":
        go, back, report = f"{boss} 只回文字，沒有派工", f"程式 → {boss}", "提醒它用工具行動"
    elif step.get("error"):
        go, back = f"{boss} → {tag}", f"程式 → {boss}"
        report = f'<span style="color:#A3261A">擋下：{escape(step["error"].replace("交卷", "完成"))}</span>'
    elif step["tool"] == "finish":
        go, back, report = f"{boss} → {tag}", "程式檢查", '<b style="color:#2E7D32">條件齊全，完成</b>'
    else:
        go, back, report = f"{boss} → {tag}", f"{tag} → {boss}", step_report(step)
    asks = "" if fixed else f'<div class="why">為什麼：{escape(step.get("why") or "—")}</div>'
    asks += "".join(f'<div class="why">交代：{escape(step[k])}</div>' for k in ("focus", "note") if step.get(k))
    st.markdown(
        f'<div class="step" style="--c:{color}"><div class="head"><span class="no">{i}</span>{go}</div>{asks}'
        f'<div class="head back">{back}</div><div class="res">{report}</div></div>',
        unsafe_allow_html=True)


def show_result(row: dict, vuln: dict):
    t_aff, t_level = truth(vuln)
    hs = [t for t in row.get("trajectory") or [] if t["tool"] == "human"]
    ai_level = hs[-1]["result"]["AI 等級"] if hs else row["level"]
    st.markdown("### 結果")
    a, b = st.columns(2)
    unsure = f"<br>版本待確認：{escape(ids_text(row['version_uncertain']))}" if row.get("version_uncertain") else ""
    a.markdown(f'<div class="box" style="--c:#2F6FB0"><h4>AI 判斷</h4>等級：{lv(ai_level)}<br>'
               f'受影響：{escape(ids_text(row["affected"]))}{unsure}</div>', unsafe_allow_html=True)
    b.markdown(f'<div class="box" style="--c:#888888"><h4>標準答案（程式依規則算）</h4>等級：{lv(t_level)}<br>'
               f'受影響：{escape(ids_text(t_aff))}</div>', unsafe_allow_html=True)
    st.write("")
    if ai_level == t_level and set(row["affected"]) == set(t_aff):
        st.success("跟標準答案一致")
    else:
        st.warning("跟標準答案不同")
    if hs:
        st.info([x for x in row["review_log"] if x.startswith("人確認")][-1].replace("人確認", "人拍板定案", 1))
    elif row["level"] == "高":
        st.error("高風險：交由人確認後才處理")
    st.markdown("**理由**")
    for r in row.get("reasons") or []:
        st.markdown(f"- {r}")
    u = row.get("usage") or {}
    st.caption(f"模型 {u.get('model')}｜{u.get('prompt_tokens', 0) + u.get('completion_tokens', 0):,} token｜"
               f"{u.get('seconds')} 秒{'｜走備援（程式接手）' if row.get('fallback') else ''}")


@st.cache_resource
def human_graph():
    """demo 用：判高或有版本待確認時暫停等人；checkpointer 記住每次執行停在哪。"""
    return build(ctx(), "agent", human=True)


def status_label(cfg: dict) -> str:
    snap = human_graph().get_state(cfg)
    return "AI 判完，等人確認" if snap.next else f"完成，共 {len(snap.values.get('trajectory', []))} 步"


def run(vuln: dict):
    os.environ["VT_PROFILE"] = "cloud"
    cfg = RUN_CONFIG | {"configurable": {"thread_id": uuid.uuid4().hex}}
    shown = 0
    with st.status("agent 判斷中…", expanded=True) as status:
        try:
            for s in human_graph().stream(init_state(vuln), cfg, stream_mode="values"):
                for step in s.get("trajectory", [])[shown:]:
                    shown += 1
                    show_step(shown, step)
        except SERVICE_ERRORS as e:
            status.update(label="模型服務錯誤", state="error")
            st.error(f"連不上模型或服務出錯：{e}")
            return
        except RuntimeError as e:  # 例如沒設 OPENAI_API_KEY
            status.update(label="設定錯誤", state="error")
            st.error(str(e))
            return
        status.update(label=status_label(cfg), state="complete", expanded=True)
    st.session_state.run = {"vid": vuln["id"], "cfg": cfg}
    show_after(vuln, cfg)


def replay(vuln: dict, cfg: dict):
    """送出人工確認後網頁會重新整理：從 checkpointer 把剛才的步驟畫回來。"""
    with st.status(status_label(cfg), state="complete", expanded=True):
        for i, step in enumerate(human_graph().get_state(cfg).values.get("trajectory", []), 1):
            show_step(i, step)
    show_after(vuln, cfg)


def show_after(vuln: dict, cfg: dict):
    """還在等人：顯示 AI 的判斷和確認表單；已定案：顯示結果。"""
    snap = human_graph().get_state(cfg)
    if not snap.next:
        show_result(to_row(snap.values), vuln)
        return
    s = snap.values
    st.markdown("### 等人確認")
    unsure = f"，版本待確認：{ids_text(s['version_uncertain'])}" if s.get("version_uncertain") else ""
    st.warning(f"AI 判 {s['level']}，受影響：{ids_text(s['affected'])}{unsure}。由人確認後才定案。")
    st.markdown("**AI 的理由**")
    for r in s.get("reasons") or []:
        st.markdown(f"- {r}")
    redo = "退回 AI 重做"
    n = sum(t["tool"] == "human" for t in s.get("trajectory", []))  # 每輪確認用不同表單，避免沿用上一輪的選擇
    with st.form(f"human{n}"):
        choice = st.radio("人的決定", [f"確認 {s['level']}"] + [f"改成 {x}" for x in ("高", "中", "低") if x != s["level"]]
                          + [redo], horizontal=True)
        out = st.multiselect(f"{redo}時：排除你確認不受影響的設備（選填）", s["affected"])
        note = st.text_input("意見或備註（退回時 AI 會看到）")
        if st.form_submit_button("送出", type="primary"):
            resume = ({"action": "redo", "exclude": out, "note": note} if choice == redo
                      else {"level": choice.split()[-1], "note": note})
            try:
                with st.spinner("AI 依人的意見重做中…" if choice == redo else "定案中…"):
                    human_graph().invoke(Command(resume=resume), cfg)
            except SERVICE_ERRORS as e:
                st.error(f"連不上模型或服務出錯：{e}")
                return
            st.rerun()


def asset_table(assets: list[Asset]) -> list[dict]:
    return [{"編號": a.id, "名稱（盤點表原文）": a.name, "類型": a.type, "網路": EXPOSURE.get(a.exposure, a.exposure),
             "重要度": a.criticality} for a in assets]


def main():
    st.set_page_config(page_title="弱點通報分級 Demo")
    st.markdown(CSS, unsafe_allow_html=True)
    st.title("弱點通報分級 Multi-Agent")
    legend = "　".join(f'<span class="step" style="--c:{c};border:0;padding:0;background:none">'
                      f'<span style="background:{c};color:white;border-radius:999px;padding:2px 12px">{n}</span></span>'
                      for k, (n, c) in TOOLS.items() if k != "（沒有呼叫工具）")
    st.markdown(legend, unsafe_allow_html=True)
    st.write("")

    vulns = load_vulns()
    by_id = {v["id"]: v for v in vulns}
    ids = list(by_id)
    vid = st.selectbox("漏洞（可打字搜尋編號）", ids, index=ids.index(DEFAULT_ID) if DEFAULT_ID in ids else 0,
                       format_func=lambda i: f"{i}　{by_id[i]['description'][:60]}")
    vuln = by_id[vid]
    with st.expander("漏洞內容（agent 看到的）"):
        st.markdown("**說明（NVD 原文）**")
        st.write(vuln["description"])
        st.markdown("**受影響產品與版本（NVD 公布）**")
        for line in describe_ranges(vuln):
            st.markdown(f"- {line}")
    with st.expander(f"設備清單（{len(ctx().assets)} 台，agent 只看得到這些欄位）"):
        st.dataframe(asset_table(ctx().assets), hide_index=True, use_container_width=True)
    st.write("")
    if st.button("開始分析", type="primary", use_container_width=True):
        run(vuln)
    elif (r := st.session_state.get("run")) and r["vid"] == vid and human_graph().get_state(r["cfg"]).values:
        replay(vuln, r["cfg"])


main()
