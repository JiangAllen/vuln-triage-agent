"""下載 CISA KEV、NVD、FIRST EPSS，建置 demo 用的漏洞集快照。

這是整個專案唯一會連網的模組；demo 只讀 data/snapshot/。
用法：uv run python -m vuln_triage.snapshot
"""

import hashlib
import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from vuln_triage.assets import load_assets, product_keys, truth_affected

SNAP = Path("data/snapshot")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"

# 挑題參數（builder 決定，可調）
KEV_SINCE = "2024-01-01"  # 只取 2024 年後加入 KEV 的
KEV_PER_PRODUCT = 6
NONKEV_PER_PRODUCT = 4
NONKEV_WINDOWS = (  # NVD 單次上限 120 天；OT 漏洞少，所以拉長到約一年；避開 NVD 尚未補 CPE 的最近幾月
    ("2025-07-01T00:00:00.000", "2025-10-28T23:59:59.999"),
    ("2025-11-01T00:00:00.000", "2026-02-28T23:59:59.999"),
    ("2026-03-01T00:00:00.000", "2026-06-28T23:59:59.999"),
)
DISTRACTORS = 30
DISTRACTOR_WINDOW = ("2026-07-01T00:00:00.000", "2026-10-28T23:59:59.999")

RETRY_CODES = (403, 429, 500, 502, 503, 504)  # NVD 限速時回 403／503
_RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")


def fetch_json(url: str, cache: Path | None = None, headers: dict | None = None) -> dict:
    """抓 JSON；有快取直接讀。暫時性錯誤等待後重試，最多 5 次。"""
    if cache and cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    for attempt in range(5):
        try:
            body = urlopen(Request(url, headers=headers or {}), timeout=90).read()
            break
        except (HTTPError, URLError, TimeoutError) as e:
            if (isinstance(e, HTTPError) and e.code not in RETRY_CODES) or attempt == 4:
                raise
            wait = 30 * (attempt + 1)
            print(f"  請求失敗（{e}），{wait} 秒後重試")
            time.sleep(wait)
    data = json.loads(body)
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache.with_suffix(".tmp")
        tmp.write_bytes(body)
        tmp.replace(cache)  # 先寫暫存再改名，中斷也不會留下半份檔案
    return data


def nvd(query: str) -> list[dict]:
    """查 NVD CVE API（快取在 raw/，依 NVD 限速間隔）。"""
    cache = SNAP / "raw" / f"nvd_{hashlib.md5(query.encode()).hexdigest()}.json"
    key = os.environ.get("NVD_API_KEY")
    if not cache.exists():
        time.sleep(0.7 if key else 6.5)  # 無 key 約 5 次／30 秒
    d = fetch_json(f"{NVD_URL}?{query}&noRejected&resultsPerPage=2000", cache, {"apiKey": key} if key else None)
    if d["totalResults"] > len(d["vulnerabilities"]):
        # ponytail: 不做分頁，目前每個查詢都在 2000 筆內；超過時要補 startIndex 迴圈
        print(f"  警告：{query} 共 {d['totalResults']} 筆，只取前 {len(d['vulnerabilities'])} 筆")
    return d["vulnerabilities"]


def _cvss(metrics: dict) -> tuple[float | None, str | None]:
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"), ("cvssMetricV30", "3.0")):
        if ms := metrics.get(key):
            m = next((x for x in ms if x.get("type") == "Primary"), ms[0])
            return m["cvssData"]["baseScore"], ver
    return None, None


def normalize(item: dict) -> dict | None:
    """NVD 原始紀錄 → 精簡格式；沒有 CPE 設定（無標準答案）回 None。"""
    c = item["cve"]
    matches = [
        {k: m[k] for k in ("criteria", "vulnerable", *_RANGE_KEYS) if k in m}
        for cf in c.get("configurations", []) for n in cf["nodes"] for m in n["cpeMatch"]
    ]
    if not matches:
        return None
    cvss, ver = _cvss(c.get("metrics", {}))
    return {
        "id": c["id"],
        "published": c["published"][:10],
        "description": next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), ""),
        "cvss": cvss,
        "cvss_version": ver,
        "cpe_matches": matches,
    }


def _spread(items: list, k: int) -> list:
    """依序等距取 k 筆（可重現，不用亂數）。"""
    if len(items) <= k:
        return items
    step = len(items) / k
    return [items[int(i * step)] for i in range(k)]


def build() -> None:
    assets = load_assets()
    kev = fetch_json(KEV_URL, SNAP / "kev.json")
    kev_date = {v["cveID"]: v["dateAdded"] for v in kev["vulnerabilities"]}
    print(f"KEV 版本 {kev['catalogVersion']}，共 {len(kev_date)} 筆")

    chosen: dict[str, dict] = {}

    def add(items: list[dict], bucket: str) -> None:
        for v in items:
            chosen.setdefault(v["id"], v | {"bucket": bucket})

    for key in product_keys(assets):
        q = f"virtualMatchString={quote(key, safe=':')}"
        recs = [r for r in map(normalize, nvd(q + "&hasKev")) if r and kev_date.get(r["id"], "") >= KEV_SINCE]
        recs.sort(key=lambda r: kev_date[r["id"]], reverse=True)
        add(recs[:KEV_PER_PRODUCT], "kev_asset")
        raw = [x for s, e in NONKEV_WINDOWS for x in nvd(f"{q}&pubStartDate={s}&pubEndDate={e}")]
        recs = sorted((r for r in map(normalize, raw) if r and r["id"] not in kev_date), key=lambda r: r["id"])
        if recs:
            add(_spread(recs, NONKEV_PER_PRODUCT), "nonkev_asset")
        else:  # OT 設備漏洞少又舊，時間窗內沒有就查全部歷史、取最新幾筆
            recs = [r for r in map(normalize, nvd(q)) if r and r["id"] not in kev_date]
            add(sorted(recs, key=lambda r: r["published"], reverse=True)[:NONKEV_PER_PRODUCT], "nonkev_asset")
        print(f"  {key}：累計 {len(chosen)} 筆")

    s, e = DISTRACTOR_WINDOW
    recs = sorted((r for r in map(normalize, nvd(f"hasKev&kevStartDate={s}&kevEndDate={e}"))
                   if r and r["id"] not in chosen and not truth_affected(r, assets)), key=lambda r: r["id"])
    add(_spread(recs, DISTRACTORS), "distractor")

    ids = sorted(chosen)
    epss = {}
    for i in range(0, len(ids), 50):
        batch = ",".join(ids[i:i + 50])
        d = fetch_json(f"{EPSS_URL}?cve={batch}&limit=100",
                       SNAP / "raw" / f"epss_{hashlib.md5(batch.encode()).hexdigest()}.json")
        epss |= {r["cve"]: {"epss": float(r["epss"]), "percentile": float(r["percentile"])} for r in d["data"]}

    vulns = [chosen[i] for i in ids]
    (SNAP / "vulns.json").write_text(json.dumps(vulns, ensure_ascii=False, indent=1), encoding="utf-8")
    (SNAP / "epss.json").write_text(json.dumps(epss, indent=1), encoding="utf-8")
    _summary(vulns, assets, kev_date, epss)


def _summary(vulns, assets, kev_date, epss) -> None:
    from collections import Counter
    print(f"\n漏洞集 n={len(vulns)}：{dict(Counter(v['bucket'] for v in vulns))}")
    print(f"有 EPSS：{sum(v['id'] in epss for v in vulns)}，有 CVSS：{sum(v['cvss'] is not None for v in vulns)}")
    hits = {a.id: [0, 0] for a in assets}
    for v in vulns:
        for aid in truth_affected(v, assets):
            hits[aid][0] += 1
            hits[aid][1] += v["id"] in kev_date
    print("每台資產命中（全部／其中 KEV）：")
    for aid, (n, k) in hits.items():
        print(f"  {aid:10} {n:3} / {k:2}{'  ← 沒有 KEV 考題' if k == 0 else ''}")


if __name__ == "__main__":
    build()
