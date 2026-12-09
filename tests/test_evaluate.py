from vuln_triage.assets import Asset
from vuln_triage.evaluate import evaluate
from vuln_triage.rules import Intel

FW = Asset("fw-01", "FortiGate 7.2", "IT", "internet", 3, "cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*")
VC = Asset("vc-01", "vCenter 7.0", "IT", "internal", 2, "cpe:2.3:a:vmware:vcenter_server:7.0:*:*:*:*:*:*:*")
ASSETS = [FW, VC]


def m(cpe_prefix, **rng):
    return {"criteria": cpe_prefix + ":*:*:*:*:*:*:*:*", "vulnerable": True} | rng


VULNS = [  # 標準答案：V1 影響 fw（KEV → 高）；V2 影響 vc（CVSS 7.5 → 中）；V3 無人受影響（無關）
    {"id": "V1", "bucket": "kev_asset", "cpe_matches": [m("cpe:2.3:o:fortinet:fortios", versionEndExcluding="7.2.5")]},
    {"id": "V2", "bucket": "nonkev_asset", "cpe_matches": [m("cpe:2.3:a:vmware:vcenter_server")]},
    {"id": "V3", "bucket": "distractor", "cpe_matches": [m("cpe:2.3:a:acme:widget")]},
]
INTEL = {"V1": Intel(True, "2026-01-01", 9.8, 0.9, 0.99), "V2": Intel(False, None, 7.5, 0.1, 0.5),
         "V3": Intel(True, "2026-02-01", 8.0, 0.5, 0.9)}


def row(id, affected, level, **kw):
    return {"id": id, "affected": affected, "level": level, "reasons": ["r"]} | kw


AGENT = [
    row("V1", ["fw-01"], "中",  # 漏判高風險
        review_log=["不通過（問題在分級）：x", "通過：y"],
        trajectory=[{"tool": t} for t in ("match_assets", "lookup_intel", "classify", "review",
                                         "classify", "review", "finish")],
        usage={"calls": 8, "prompt_tokens": 100, "completion_tokens": 20, "seconds": 4.0}),
    row("V2", ["vc-01", "fw-01"], "中", version_uncertain=["fw-01"],  # 多報 fw（版本不確定）
        trajectory=[{"tool": t} for t in ("match_assets", "match_assets", "lookup_intel", "classify",
                                         "review", "finish")], fallback=True,
        usage={"calls": 6, "prompt_tokens": 60, "completion_tokens": 10, "seconds": 2.0}),
    row("V3", [], "無關", trajectory=[{"tool": "prefilter"}], usage={"calls": 0, "prompt_tokens": 0,
                                                                     "completion_tokens": 0, "seconds": 0}),
]


def test_match_precision_recall():
    r = evaluate(AGENT, VULNS, ASSETS, INTEL)["match"]
    assert (r["tp"], r["fp"], r["fn"]) == (2, 1, 0)
    assert r["precision"] == 2 / 3 and r["recall"] == 1.0
    assert r["fp_version_uncertain"] == 1 and r["fp_other"] == 0
    assert r["false_positives"] == [{"id": "V2", "asset": "fw-01", "version_uncertain": True}]
    assert r["n_vulns"] == 3


def test_high_risk_misses_listed():
    r = evaluate(AGENT, VULNS, ASSETS, INTEL)["high_miss"]
    assert r["count"] == 1 and r["n_truth_high"] == 1
    assert r["items"][0] | {} == r["items"][0] and r["items"][0]["id"] == "V1"
    assert r["items"][0]["standard"] == "高" and r["items"][0]["agent"] == "中"


def test_level_agreement_and_confusion():
    r = evaluate(AGENT, VULNS, ASSETS, INTEL)["levels"]
    assert r["n"] == 3 and r["agree"] == 2
    assert r["confusion"]["高"]["中"] == 1 and r["confusion"]["無關"]["無關"] == 1
    assert [d["id"] for d in r["disagreements"]] == ["V1"]


def test_review_and_trajectory_stats():
    e = evaluate(AGENT, VULNS, ASSETS, INTEL)
    assert e["review"] == {"n": 3, "vulns_with_rejection": 1, "rejections": 1, "to_match": 0,
                           "to_classify": 1, "reasons": ["不通過（問題在分級）：x"]}
    t = e["trajectory"]
    assert t["n_agent"] == 2 and t["prefilter_only"] == 1
    assert t["avg_tool_calls"] == 6.5  # (7 + 6) / 2
    assert t["rematch"] == 1 and t["reclassify"] == 1 and t["fallback"] == 1


def test_cost_averages_over_llm_rows():
    c = evaluate(AGENT, VULNS, ASSETS, INTEL)["cost"]
    assert c["n"] == 2 and c["avg_tokens"] == 95 and c["avg_seconds"] == 3.0
    assert c["total_tokens"] == 190


def test_rules_rows_evaluate_without_agent_fields():
    """備案 C：規則版結果也能直接評估（缺軌跡、成本欄位）。"""
    rows = [row("V1", ["fw-01"], "高"), row("V2", ["vc-01"], "中"), row("V3", [], "無關")]
    e = evaluate(rows, VULNS, ASSETS, INTEL)
    assert e["match"]["precision"] == 1.0 and e["high_miss"]["count"] == 0 and e["levels"]["agree"] == 3
    assert e["cost"]["n"] == 0 and e["cost"]["avg_tokens"] is None


def test_only_evaluates_rows_present():
    e = evaluate(AGENT[:1], VULNS, ASSETS, INTEL)
    assert e["n"] == 1 and e["levels"]["n"] == 1
