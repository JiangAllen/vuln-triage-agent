import pytest

from vuln_triage.cli import parser
from vuln_triage.graph import select_vulns

VULNS = [{"id": f"K{i}", "bucket": "kev_asset"} for i in range(6)] + \
        [{"id": f"N{i}", "bucket": "nonkev_asset"} for i in range(6)] + \
        [{"id": f"D{i}", "bucket": "distractor"} for i in range(3)]


def test_sample_covers_every_bucket_and_is_reproducible():
    s = select_vulns(VULNS, sample=6)
    assert len(s) == 6 and {v["bucket"] for v in s} == {"kev_asset", "nonkev_asset", "distractor"}
    assert s == select_vulns(VULNS, sample=6)


def test_ids_and_limit():
    assert [v["id"] for v in select_vulns(VULNS, ids="N1,K2")] == ["K2", "N1"]
    assert len(select_vulns(VULNS, limit=4)) == 4
    assert select_vulns(VULNS, sample=100) == VULNS


def test_parser_defaults_and_choices():
    a = parser().parse_args(["run", "--sample", "10", "--profile", "local"])
    assert (a.sample, a.profile, a.mode) == (10, "local", "agent")
    with pytest.raises(SystemExit):
        parser().parse_args(["run", "--mode", "chaos"])
