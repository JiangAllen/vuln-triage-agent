import pytest

from vuln_triage.assets import Asset, load_assets, product_keys, public_view, truth_affected

ROW = "- {id: a1, name: 測試, type: IT, exposure: internet, criticality: 3, cpe: 'cpe:2.3:o:fortinet:fortios:7.2.4:*:*:*:*:*:*:*'}\n"


def test_load_real_file():
    a = load_assets()
    assert 15 <= len(a) <= 25
    assert {x.type for x in a} == {"IT", "OT"}


def test_public_view_hides_cpe():
    for a in load_assets():
        v = public_view(a)
        assert "cpe" not in v and "cpe:2.3" not in str(v)


def test_bad_exposure(tmp_path):
    p = tmp_path / "a.yaml"
    p.write_text(ROW.replace("internet", "cloud"), encoding="utf-8")
    with pytest.raises(ValueError, match="a1"):
        load_assets(p)


def test_duplicate_id(tmp_path):
    p = tmp_path / "a.yaml"
    p.write_text(ROW * 2, encoding="utf-8")
    with pytest.raises(ValueError, match="a1"):
        load_assets(p)


def test_truth_affected_and_keys(tmp_path):
    p = tmp_path / "a.yaml"
    p.write_text(ROW, encoding="utf-8")
    assets = load_assets(p)
    m = {"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True, "versionEndExcluding": "7.2.5"}
    assert truth_affected({"cpe_matches": [m]}, assets) == ["a1"]
    assert truth_affected({"cpe_matches": [m | {"versionEndExcluding": "7.2.4"}]}, assets) == []
    assert product_keys(assets) == ["cpe:2.3:o:fortinet:fortios"]
