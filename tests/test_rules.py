from vuln_triage.assets import Asset
from vuln_triage.rules import Intel, epss_threshold, grade, hard_level


def A(exp="internal", crit=2):
    return Asset("x", "x", "IT", exp, crit, "cpe:2.3:a:v:p:1:*:*:*:*:*:*:*")


def I(**kw):
    return Intel(**({"in_kev": False, "kev_date": None, "cvss": None, "epss": None, "epss_percentile": None} | kw))


def lv(intel, affected, thr=0.5):
    return grade(intel, affected, thr)[0]


def test_none_affected():
    assert lv(I(in_kev=True, cvss=10.0), []) == "無關"
    assert hard_level(I(in_kev=True), []) == "無關"


def test_kev_internet_hard():
    assert hard_level(I(in_kev=True), [A("internet")]) == "高"
    assert hard_level(I(in_kev=True), [A(crit=3)]) == "高"


def test_kev_isolated_crit1_still_high_but_not_hard():
    assert lv(I(in_kev=True), [A("isolated", 1)]) == "高"
    assert hard_level(I(in_kev=True), [A("isolated", 1)]) is None


def test_no_hard_without_kev():
    assert hard_level(I(cvss=10.0), [A("internet", 3)]) is None


def test_cvss_9_critical():
    assert lv(I(cvss=9.0), [A(crit=3)]) == "高"
    assert lv(I(cvss=9.0), [A("internet", 1)]) == "高"


def test_cvss_9_internal():
    assert lv(I(cvss=9.8), [A()]) == "中"


def test_cvss_7_boundary():
    assert lv(I(cvss=7.0), [A()]) == "中"
    assert lv(I(cvss=6.9), [A()]) == "低"


def test_epss_high():
    assert lv(I(cvss=5.0, epss=0.6), [A()]) == "中"
    assert lv(I(cvss=5.0, epss=0.4), [A()]) == "低"


def test_missing_everything():
    assert lv(I(), [A()]) == "低"


def test_reasons_cite_fields():
    _, reasons = grade(I(cvss=9.8), [A()], 0.5)
    assert any("CVSS 9.8" in r for r in reasons)
    _, reasons = grade(I(in_kev=True, kev_date="2025-01-14"), [A("internet")], 0.5)
    assert any("KEV" in r and "2025-01-14" in r for r in reasons)


def test_epss_threshold_top_10pct():
    intel = {str(i): I(epss=i / 100) for i in range(1, 101)}
    intel["none"] = I()
    assert 0.89 <= epss_threshold(intel) <= 0.91
