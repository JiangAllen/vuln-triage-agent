from pathlib import Path

import pytest

from vuln_triage import llm, report
from vuln_triage.evaluate import evaluate
from vuln_triage.report import build_html, fallback_summary, priority
from test_evaluate import AGENT, ASSETS, INTEL, VULNS, row

META = {"snapshot": "2026-11-13", "kev_version": "2026.11.13", "model": "fake", "mode": "agent", "summary_by": "測試"}


def html_for(rows):
    return build_html(rows, evaluate(rows, VULNS, ASSETS, INTEL), VULNS, ASSETS, INTEL, ["摘要一"], META)


def test_required_footer_and_human_review():
    h = html_for([row("V1", ["fw-01"], "高"), row("V2", ["vc-01"], "中"), row("V3", [], "無關")])
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in h
    assert "CC0" in h and "first.org/epss" in h and "2026-11-13" in h
    assert h.count("待人工確認") >= 1 and "n=3" in h


def test_no_hidden_fields_and_escaping():
    rows = [row("V1", ["fw-01"], "高", reasons=["<script>alert(1)</script>"]), row("V2", ["vc-01"], "中"),
            row("V3", [], "無關")]
    h = html_for(rows)
    assert "<script>alert(1)</script>" not in h and "&lt;script&gt;" in h
    assert all(a.cpe not in h for a in ASSETS) and "kev_asset" not in h


def test_agent_rows_show_trajectory_and_flags():
    h = html_for(AGENT)
    assert "決策軌跡" in h and "match_assets" in h
    assert "版本待確認" in h and "備援" in h and "規則版：高" in h  # V1 不一致：標準高、AI 中


def test_priority_orders_kev_then_exposure():
    rows = [row("V3", ["vc-01"], "高"), row("V1", ["fw-01"], "高"), row("V2", ["vc-01"], "中")]
    by = {a.id: a for a in ASSETS}
    assert [r["id"] for r in priority(rows, INTEL, by)] == ["V1", "V3"]  # V1 KEV＋對外優先
    assert "V1" in fallback_summary(rows, INTEL, by)[1]


def test_render_falls_back_when_llm_fails(tmp_path, monkeypatch):
    if not Path("data/snapshot/vulns.json").exists():
        pytest.skip("沒有快照")
    import json
    vulns = json.loads(Path("data/snapshot/vulns.json").read_text(encoding="utf-8"))[:5]
    rows = [{"id": v["id"], "affected": [], "level": "無關", "reasons": []} for v in vulns]

    def boom(*a, **k):
        raise RuntimeError("沒有金鑰")
    monkeypatch.setattr(llm, "chat_json", boom)
    out = report.render(rows, use_llm=True, out=tmp_path / "r.html")
    assert "程式（未使用 AI）" in out.read_text(encoding="utf-8")


def test_review_doubt_is_tagged():
    r = row("V2", ["vc-01"], "中", review_log=["通過：審查疑慮：名稱不同；比對重做後結果相同，程式不再退回，記下疑慮交人確認"])
    h = html_for([row("V1", ["fw-01"], "高"), r, row("V3", [], "無關")])
    assert '審查疑慮</span>' in h
