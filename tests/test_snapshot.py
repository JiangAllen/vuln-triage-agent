import io
from urllib.error import HTTPError

import pytest

from vuln_triage import snapshot
from vuln_triage.snapshot import fetch_json, normalize

MATCH = {"criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", "vulnerable": True,
         "versionEndExcluding": "7.2.5", "matchCriteriaId": "X"}


def item(configs=True, metrics=None):
    cve = {"id": "CVE-2026-1", "published": "2026-05-01T10:00:00.000",
           "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "bad bug"}],
           "metrics": metrics or {}}
    if configs:
        cve["configurations"] = [{"nodes": [{"cpeMatch": [MATCH]}, {"cpeMatch": [MATCH | {"vulnerable": False}]}]}]
    return {"cve": cve}


def test_normalize_no_config():
    assert normalize(item(configs=False)) is None


def test_normalize_flattens_nodes():
    v = normalize(item())
    assert v["id"] == "CVE-2026-1" and v["published"] == "2026-05-01" and v["description"] == "bad bug"
    assert len(v["cpe_matches"]) == 2
    assert "matchCriteriaId" not in v["cpe_matches"][0]
    assert v["cpe_matches"][0]["versionEndExcluding"] == "7.2.5"


def test_normalize_no_cvss():
    v = normalize(item())
    assert v["cvss"] is None and v["cvss_version"] is None


def test_normalize_cvss_fallback():
    m = {"cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 8.7}}]}
    v = normalize(item(metrics=m))
    assert (v["cvss"], v["cvss_version"]) == (8.7, "4.0")


def test_normalize_cvss_prefers_primary_v31():
    m = {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 5.0}},
                           {"type": "Primary", "cvssData": {"baseScore": 9.8}}],
         "cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 1.0}}]}
    assert normalize(item(metrics=m))["cvss"] == 9.8


def _fake_urlopen(fail_times):
    calls = {"n": 0}

    def urlopen(req, timeout=None):
        calls["n"] += 1
        if calls["n"] <= fail_times:
            raise HTTPError("u", 503, "busy", {}, None)
        return io.BytesIO(b'{"ok": 1}')
    return urlopen, calls


def test_fetch_retries(monkeypatch, tmp_path):
    urlopen, calls = _fake_urlopen(2)
    monkeypatch.setattr(snapshot, "urlopen", urlopen)
    monkeypatch.setattr(snapshot.time, "sleep", lambda s: None)
    cache = tmp_path / "c.json"
    assert fetch_json("http://x", cache) == {"ok": 1}
    assert cache.exists() and calls["n"] == 3
    assert fetch_json("http://x", cache) == {"ok": 1} and calls["n"] == 3  # 第二次讀快取


def test_fetch_gives_up(monkeypatch, tmp_path):
    urlopen, _ = _fake_urlopen(99)
    monkeypatch.setattr(snapshot, "urlopen", urlopen)
    monkeypatch.setattr(snapshot.time, "sleep", lambda s: None)
    cache = tmp_path / "c.json"
    with pytest.raises(HTTPError):
        fetch_json("http://x", cache)
    assert not cache.exists() and not list(tmp_path.iterdir())
