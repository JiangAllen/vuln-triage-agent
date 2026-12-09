from vuln_triage.cpe import cpe_match, is_affected, version_key

FORTI = "cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*"


def m(**kw):
    return {"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True, **kw}


def test_version_key_numeric():
    assert version_key("7.2.10") > version_key("7.2.9")


def test_version_key_alpha_no_crash():
    assert version_key("10.0.17763.5000") > version_key("10.0.17763.999")
    version_key("2019") < version_key("r2")  # 只要不丟例外


def test_range_inside():
    assert cpe_match(FORTI, m(versionStartIncluding="7.2.0", versionEndExcluding="7.2.5"))


def test_range_end_excluded():
    assert not cpe_match(FORTI, m(versionStartIncluding="7.2.0", versionEndExcluding="7.2.4"))


def test_range_end_included():
    assert cpe_match(FORTI, m(versionEndIncluding="7.2.4"))


def test_range_start_excluded():
    assert not cpe_match(FORTI, m(versionStartExcluding="7.2.4"))


def test_other_product():
    assert not cpe_match(FORTI, m(criteria="cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*"))


def test_not_vulnerable_entry():
    assert not cpe_match(FORTI, m(vulnerable=False))


def test_exact_version_and_update():
    ex = "cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_13:*:*:*:*:*:*"
    assert cpe_match(ex, {"criteria": ex, "vulnerable": True})
    assert not cpe_match(ex, {"criteria": ex.replace("_13", "_14"), "vulnerable": True})


def test_case_insensitive():
    assert cpe_match(FORTI, m(criteria="cpe:2.3:o:Fortinet:FortiOS:7.2.4:*:*:*:*:*:*:*"))


def test_escaped_colon():
    asset = "cpe:2.3:h:siemens:a\\:b:1:*:*:*:*:*:*:*"
    assert cpe_match(asset, {"criteria": "cpe:2.3:h:siemens:a\\:b:*:*:*:*:*:*:*:*", "vulnerable": True})
    assert not cpe_match(asset, {"criteria": "cpe:2.3:h:siemens:a:*:*:*:*:*:*:*:*", "vulnerable": True})


def test_is_affected_any():
    assert is_affected(FORTI, [m(vulnerable=False), m()])
    assert not is_affected(FORTI, [])
