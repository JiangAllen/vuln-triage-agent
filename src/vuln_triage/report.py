"""靜態 HTML 報告：單一檔案、無外部資源，斷網可看。

用法：uv run python -m vuln_triage.report [結果檔，預設 data/out/agent.json] [--no-llm]
規則版結果（rules.json）也能出報告（備案 C）。
"""

import argparse
import json
from html import escape
from pathlib import Path

from vuln_triage import llm
from vuln_triage.assets import Asset, load_assets
from vuln_triage.evaluate import evaluate
from vuln_triage.rules import Intel, load_intel

SNAP = Path("data/snapshot")
OUT = Path("data/out")
ORDER = {"高": 0, "中": 1, "低": 2, "無關": 3}
TOP_N = 10  # 先處理清單只列前幾筆，其餘在全部漏洞裡
SUMMARY_SYSTEM = """你是資安主管的助理。根據本批分級結果，寫給主管看的摘要：3–5 點，每點一句白話。
先講要先處理哪幾個、為什麼（引用 KEV、CVSS、受影響設備），最後一點提醒高風險都要人工確認。不要編造數字。"""


def _e(x) -> str:
    return escape(str(x))


def _pct(x) -> str:
    return "—" if x is None else f"{x:.1%}"


def priority(rows: list[dict], intel: dict[str, Intel], by_asset: dict[str, Asset]) -> list[dict]:
    """先處理清單：判高的，依「在 KEV → 有對外設備 → CVSS」排序。"""
    def key(r):
        i = intel[r["id"]]
        exposed = any(by_asset[a].exposure == "internet" for a in r["affected"])
        return (not i.in_kev, not exposed, -(i.cvss or 0))
    return sorted((r for r in rows if r.get("level") == "高"), key=key)


def fallback_summary(rows: list[dict], intel: dict[str, Intel], by_asset: dict[str, Asset]) -> list[str]:
    """沒有 LLM 時的摘要（程式產生）。"""
    top = priority(rows, intel, by_asset)
    n_kev = sum(intel[r["id"]].in_kev for r in top)
    out = [f"本批 n={len(rows)} 筆漏洞中，{len(top)} 筆判為高風險，其中 {n_kev} 筆已列入 CISA KEV（已有人實際利用）。"]
    if top:
        names = "、".join(f"{r['id']}（{'、'.join(r['affected'])}）" for r in top[:3])
        out.append(f"建議先處理：{names}。")
    out.append("所有高風險項目都標為「待人工確認」，由資安人員決定是否停機修補。")
    return out


def llm_summary(rows, intel, by_asset) -> list[str]:
    top = priority(rows, intel, by_asset)[:8]
    user = json.dumps({"總筆數": len(rows),
                       "各級筆數": {lv: sum(r.get("level") == lv for r in rows) for lv in ORDER},
                       "高風險前幾筆": [{"漏洞": r["id"], "設備": [by_asset[a].name for a in r["affected"]],
                                         "在KEV": intel[r["id"]].in_kev, "CVSS": intel[r["id"]].cvss,
                                         "理由": r.get("reasons", [])[:2]} for r in top]},
                      ensure_ascii=False)
    d, _ = llm.chat_json(SUMMARY_SYSTEM, user, '{"points": [str]}')
    return [str(p) for p in d.get("points", [])] or fallback_summary(rows, intel, by_asset)


def _asset_chip(a: Asset, uncertain: bool) -> str:
    tags = [a.type, {"internet": "對外", "internal": "內網", "isolated": "隔離"}[a.exposure], f"重要度 {a.criticality}"]
    unc = '<span class="tag warn">版本待確認</span>' if uncertain else ""
    return f'<li><b>{_e(a.id)}</b> {_e(a.name)} <span class="muted">（{"、".join(tags)}）</span>{unc}</li>'


def _vuln_detail(r: dict, v: dict, i: Intel, by_asset: dict[str, Asset], std: str | None) -> str:
    lv = r.get("level") or "—"
    unc = set(r.get("version_uncertain") or [])
    names = "、".join(by_asset[a].name for a in r["affected"]) or "無受影響設備"
    flags = []
    if lv == "高":
        flags.append('<span class="tag hi">待人工確認</span>')
    if i.in_kev:
        flags.append('<span class="tag">KEV</span>')
    if unc:
        flags.append('<span class="tag warn">版本待確認</span>')
    if any("審查疑慮" in x for x in r.get("review_log") or []):
        flags.append('<span class="tag warn">審查疑慮</span>')
    if r.get("fallback"):
        flags.append('<span class="tag muted-tag">備援</span>')
    if std and std != lv:
        flags.append(f'<span class="tag diff">規則版：{_e(std)}</span>')
    traj = "".join(
        f'<li><code>{_e(t["tool"])}</code> {_e(t.get("why", ""))}'
        + (f' <span class="muted">（{_e(t.get("focus") or t.get("note"))}）</span>' if t.get("focus") or t.get("note") else "")
        + (f' <span class="err">{_e(t["error"])}</span>' if t.get("error") else "") + "</li>"
        for t in r.get("trajectory", []))
    lists = [("理由", r.get("reasons")), ("比對依據", r.get("match_evidence")), ("審查紀錄", r.get("review_log"))]
    blocks = "".join(f"<h4>{t}</h4><ul>{''.join(f'<li>{_e(x)}</li>' for x in xs)}</ul>" for t, xs in lists if xs)
    if traj:
        blocks += f"<h4>決策軌跡</h4><ol class='traj'>{traj}</ol>"
    epss = "—" if i.epss is None else f"{i.epss:.3f}（贏過 {i.epss_percentile:.0%} 的漏洞）"
    return f"""<details class="vuln" data-level="{_e(lv)}">
<summary><span class="lv lv-{_e(lv)}">{_e(lv)}</span><b>{_e(r['id'])}</b><span class="names">{_e(names)}</span>{''.join(flags)}</summary>
<div class="body">
<table class="kv"><tr><th>KEV</th><td>{'是，' + _e(i.kev_date) + ' 加入' if i.in_kev else '未列入'}</td>
<th>CVSS</th><td>{_e(i.cvss if i.cvss is not None else '—')}</td><th>EPSS</th><td>{_e(epss)}</td><th>NVD 公布</th><td>{_e(v.get('published', '—'))}</td></tr></table>
{('<h4>受影響設備</h4><ul>' + ''.join(_asset_chip(by_asset[a], a in unc) for a in r['affected']) + '</ul>') if r['affected'] else ''}
{blocks}
<h4>漏洞說明（NVD 原文）</h4><p class="desc">{_e(v.get('description', ''))}</p>
</div></details>"""


def build_html(rows: list[dict], metrics: dict, vulns: list[dict], assets: list[Asset],
               intel: dict[str, Intel], summary: list[str], meta: dict) -> str:
    by_vuln, by_asset = {v["id"]: v for v in vulns}, {a.id: a for a in assets}
    std = {d["id"]: d["standard"] for d in metrics["levels"]["disagreements"]}
    rows = sorted(rows, key=lambda r: (ORDER.get(r.get("level"), 9), r["id"]))
    n = len(rows)
    counts = "".join(f'<div class="count lv-{lv}"><b>{sum(r.get("level") == lv for r in rows)}</b>{lv}</div>' for lv in ORDER)
    top = priority(rows, intel, by_asset)
    top_rows = "".join(
        f"<tr><td>{k}</td><td class='id'><b>{_e(r['id'])}</b></td><td>{_e('、'.join(by_asset[a].name for a in r['affected']))}</td>"
        f"<td>{'是' if intel[r['id']].in_kev else '—'}</td><td>{_e(intel[r['id']].cvss or '—')}</td>"
        f"<td>{_e((r.get('reasons') or [''])[0])}</td></tr>" for k, r in enumerate(top[:TOP_N], 1))
    m, h, lv, rv, t, c = (metrics[k] for k in ("match", "high_miss", "levels", "review", "trajectory", "cost"))
    conf_head = "".join(f"<th>{x}</th>" for x in ORDER)
    prefilter_note = ("<li>本次開啟預篩：廠商對不上的漏洞由程式直接判無關，不經 AI；預篩的廠商取自設備的精確產品碼，"
                      "比真實盤點表理想。</li>" if any(r.get("prefilter") for r in rows) else "")
    conf = "".join(f"<tr><th>{s}</th>" + "".join(f"<td>{lv['confusion'][s].get(a, 0) or ''}</td>" for a in ORDER) + "</tr>"
                   for s in ORDER)
    misses = "".join(f"<li><b>{_e(x['id'])}</b>：標準 {x['standard']}、AI {_e(x['agent'])}</li>" for x in h["items"]) or "<li>無</li>"
    details = "".join(_vuln_detail(r, by_vuln[r["id"]], intel[r["id"]], by_asset, std.get(r["id"])) for r in rows)
    filters = "".join(f'<button data-f="{x}">{x}</button>' for x in ("全部", *ORDER))
    return f"""<!doctype html>
<html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>弱點通報分級報告</title>
<style>
:root{{--bg:#f7f7f5;--fg:#1d1d1f;--muted:#6b6b70;--card:#fff;--line:#e3e3e0;--hi:#c0362c;--mid:#c27c0e;--lo:#2f6fb0;--na:#8a8a8f;--warn:#9a6700}}
@media (prefers-color-scheme:dark){{:root{{--bg:#16171a;--fg:#e8e8ea;--muted:#9a9aa2;--card:#1f2024;--line:#33343a;--hi:#ff6b5e;--mid:#f0a93a;--lo:#6aa8ef;--na:#8a8a8f;--warn:#e0b44c}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 system-ui,"Microsoft JhengHei","PingFang TC",sans-serif}}
main{{max-width:1080px;margin:0 auto;padding:24px 16px 48px}}h1{{margin:0 0 4px;font-size:26px}}h2{{margin:32px 0 12px;font-size:19px}}
h4{{margin:14px 0 4px;font-size:14px;color:var(--muted)}}.muted{{color:var(--muted)}}section{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin-top:16px}}
.counts{{display:flex;gap:10px;flex-wrap:wrap}}.count{{flex:1;min-width:110px;border:1px solid var(--line);border-radius:8px;padding:10px 12px}}.count b{{display:block;font-size:28px}}
.lv-高{{color:var(--hi)}}.lv-中{{color:var(--mid)}}.lv-低{{color:var(--lo)}}.lv-無關{{color:var(--na)}}
table{{border-collapse:collapse;width:100%}}th,td{{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;font-size:14px}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}}.metric{{border:1px solid var(--line);border-radius:8px;padding:12px}}.metric b{{font-size:24px;display:block}}
.tag{{display:inline-block;font-size:12px;border:1px solid var(--line);border-radius:999px;padding:0 8px;margin-left:6px}}.tag.hi{{color:var(--hi);border-color:var(--hi)}}
.tag.warn{{color:var(--warn);border-color:var(--warn)}}.tag.diff{{color:var(--lo);border-color:var(--lo)}}.muted-tag{{color:var(--muted)}}
.vuln{{border-top:1px solid var(--line);padding:8px 0}}.vuln summary{{cursor:pointer;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}}
.lv{{font-weight:700;min-width:2.2em}}.names{{color:var(--muted);font-size:14px}}.body{{padding:4px 0 8px 2.6em}}.kv th{{color:var(--muted);font-weight:400;white-space:nowrap}}
.id{{white-space:nowrap}}.desc{{font-size:13px;color:var(--muted)}}.traj code{{font-size:12px}}.err{{color:var(--hi);font-size:12px}}
.filters button{{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:999px;padding:2px 12px;margin:0 6px 8px 0;cursor:pointer}}
.filters button.on{{border-color:var(--fg)}}footer{{margin-top:28px;font-size:12px;color:var(--muted)}}
@media (max-width:640px){{.body{{padding-left:0}}.kv th,.kv td{{display:block}}}}
</style></head><body><main>
<h1>弱點通報分級報告</h1>
<div class="muted">示範製造廠（虛構）｜快照 {_e(meta['snapshot'])}｜KEV 版本 {_e(meta['kev_version'])}｜模型 {_e(meta['model'])}｜模式 {_e(meta['mode'])}｜本批 n={n}</div>

<section><h2 style="margin-top:0">摘要</h2><ul>{''.join(f'<li>{_e(x)}</li>' for x in summary)}</ul>
<div class="muted">摘要由 {_e(meta['summary_by'])} 產生。AI 只負責初步篩選與排序；高風險一律待人工確認，由人決定是否停機修補。</div></section>

<section><h2 style="margin-top:0">總覽</h2><div class="counts">{counts}</div></section>

<section><h2 style="margin-top:0">先處理清單（判為高 n={len(top)}，列前 {min(TOP_N, len(top))} 筆）</h2>
<table><tr><th>#</th><th>漏洞</th><th>受影響設備</th><th>KEV</th><th>CVSS</th><th>主要理由</th></tr>{top_rows or '<tr><td colspan=6>無</td></tr>'}</table></section>

<section><h2 style="margin-top:0">驗證（本批 n={n} 的觀察）</h2>
<p class="muted">標準答案不是人工標的：受影響設備＝設備的隱藏產品碼（AI 看不到）對 NVD 公布的版本範圍；標準等級＝公開情資套固定規則。</p>
<div class="metrics">
<div class="metric">① 比對準確度<b>{_pct(m['precision'])} ／ {_pct(m['recall'])}</b><span class="muted">precision ／ recall，設備×漏洞配對 n={m['tp'] + m['fn']}；多報 {m['fp']}（版本待確認 {m['fp_version_uncertain']}）、漏報 {m['fn']}</span></div>
<div class="metric">② 高風險漏判<b class="lv-高">{h['count']}</b><span class="muted">標準為高 n={h['n_truth_high']}，目標 0</span></div>
<div class="metric">③ 與規則版一致<b>{_pct(lv['agreement'])}</b><span class="muted">{lv['agree']}/{lv['n']}；不一致逐筆列在下方明細（藍色標籤）</span></div>
</div>
<h4>高風險漏判清單</h4><ul>{misses}</ul>
<h4>等級對照（列＝標準，欄＝AI）</h4><table><tr><th></th>{conf_head}</tr>{conf}</table>
<h4>過程</h4><ul>
<li>審查：{rv['vulns_with_rejection']} 筆被退回過（退比對 {rv['to_match']} 次、退分級 {rv['to_classify']} 次）</li>
<li>決策軌跡：AI 處理 {t['n_agent']} 筆，平均 {t['avg_tool_calls'] or 0:.1f} 步；預篩直接無關 {t['prefilter_only']}、提早交卷 {t['early_finish']}、重做比對 {t['rematch']}、重做分級 {t['reclassify']}、走備援 {t['fallback']}</li>
<li>成本：n={c['n']}，平均 {c['avg_tokens'] or 0:.0f} token、{c['avg_seconds'] or 0:.1f} 秒／筆，共 {c['total_seconds']} 秒</li></ul></section>

<section><h2 style="margin-top:0">全部漏洞</h2><div class="filters">{filters}</div>{details}</section>

<section><h2 style="margin-top:0">已知限制</h2><ul>
<li>設備清單為虛構示範工廠；產品與版本真實存在，能對上官方資料。</li>
<li>盤點表版本或硬體型號不足時，一律先算受影響並標「版本待確認」（寧可多報，交人確認）。</li>
<li>NVD 的組合條件（A 與 B 同時存在才受影響）未展開，可能多報少數筆。</li>
<li>標準等級是依公開情資定的優先順序，不是唯一正解；與規則版不一致不一定是 AI 錯。</li>
<li>AI 結果為單次執行；同一筆重跑，決策路徑可能不同。</li>{prefilter_note}</ul></section>

<footer>
<p>This product uses the NVD API but is not endorsed or certified by the NVD.</p>
<p>KEV：CISA Known Exploited Vulnerabilities Catalog（CC0）｜EPSS：FIRST（first.org/epss）｜漏洞資料：NIST NVD｜快照日期 {_e(meta['snapshot'])}</p>
</footer></main>
<script>
document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{{
 document.querySelectorAll('.filters button').forEach(x=>x.classList.toggle('on',x===b));
 document.querySelectorAll('.vuln').forEach(d=>d.hidden=!(b.dataset.f==='全部'||d.dataset.level===b.dataset.f));}});
document.querySelector('.filters button').classList.add('on');
</script></body></html>"""


def render(rows: list[dict], use_llm: bool = True, out: Path = OUT / "report.html") -> Path:
    vulns = json.loads((SNAP / "vulns.json").read_text(encoding="utf-8"))
    kev = json.loads((SNAP / "kev.json").read_text(encoding="utf-8"))
    assets, intel = load_assets(), load_intel(SNAP)
    by_asset = {a.id: a for a in assets}
    metrics = evaluate(rows, vulns, assets, intel)
    summary, by = fallback_summary(rows, intel, by_asset), "程式（未使用 AI）"
    if use_llm:
        try:
            summary, by = llm_summary(rows, intel, by_asset), f"AI（{llm.load_config()['model']}）"
        except Exception as e:  # 摘要是錦上添花：失敗就用程式版，報告照出
            print(f"摘要改用程式版：{type(e).__name__}: {e}")
    models = {(r.get("usage") or {}).get("model") for r in rows} - {None}
    meta = {"snapshot": kev["dateReleased"][:10], "kev_version": kev["catalogVersion"],
            "model": "、".join(sorted(models)) or "無（規則版）",
            "mode": "、".join(sorted({(r.get("mode") or "規則版") + ("＋預篩" if r.get("prefilter") else "") for r in rows})),
            "summary_by": by}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_html(rows, metrics, vulns, assets, intel, summary, meta), encoding="utf-8")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="產生 data/out/report.html")
    ap.add_argument("path", nargs="?", default=str(OUT / "agent.json"))
    ap.add_argument("--no-llm", action="store_true", help="摘要不用 AI（離線或沒金鑰時）")
    a = ap.parse_args()
    rows = json.loads(Path(a.path).read_text(encoding="utf-8"))
    print(f"報告：{render(rows, not a.no_llm)}（來源 {a.path}，n={len(rows)}）")


if __name__ == "__main__":
    main()
