"""純規則分級（設計文件 §7）：不經 LLM，當對照組，也提供審查用的硬條件。

名詞：
- KEV：CISA「已知遭利用漏洞」清單，列入代表已有人實際拿來攻擊。
- CVSS：0–10 的嚴重度分數，越高越嚴重。
- EPSS：未來 30 天被利用的機率估計（0–1）。

用法：uv run python -m vuln_triage.rules
"""

import json
import statistics
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from vuln_triage.assets import Asset, load_assets, truth_affected

SNAP = Path("data/snapshot")
OUT = Path("data/out")


@dataclass(frozen=True)
class Intel:
    in_kev: bool
    kev_date: str | None
    cvss: float | None
    epss: float | None
    epss_percentile: float | None


def load_intel(snapshot_dir: Path | str = SNAP) -> dict[str, Intel]:
    """從快照查情資（確定性，不靠 LLM）。"""
    d = Path(snapshot_dir)
    kev = {v["cveID"]: v["dateAdded"] for v in json.loads((d / "kev.json").read_text(encoding="utf-8"))["vulnerabilities"]}
    epss = json.loads((d / "epss.json").read_text(encoding="utf-8"))
    vulns = json.loads((d / "vulns.json").read_text(encoding="utf-8"))
    return {
        v["id"]: Intel(
            in_kev=v["id"] in kev,
            kev_date=kev.get(v["id"]),
            cvss=v["cvss"],
            epss=epss.get(v["id"], {}).get("epss"),
            epss_percentile=epss.get(v["id"], {}).get("percentile"),
        )
        for v in vulns
    }


def epss_threshold(intel: dict[str, Intel]) -> float:
    """EPSS「高」的門檻：本批第 90 百分位（約前 10%）。"""
    return statistics.quantiles([i.epss for i in intel.values() if i.epss is not None], n=10)[-1]


def _exposed(affected: list[Asset]) -> list[str]:
    """對外或關鍵的受影響資產 id。"""
    return [a.id for a in affected if a.exposure == "internet" or a.criticality == 3]


def hard_level(intel: Intel, affected: list[Asset]) -> str | None:
    """硬條件（LLM 不能推翻）：無受影響 → 無關；KEV 且對外或關鍵 → 高。"""
    if not affected:
        return "無關"
    if intel.in_kev and _exposed(affected):
        return "高"
    return None


def grade(intel: Intel, affected: list[Asset], epss_high: float) -> tuple[str, list[str]]:
    """回傳（等級, 白話理由）。缺值的條件視為不成立。"""
    if not affected:
        return "無關", ["依產品與版本比對，沒有資產受影響"]
    ids, exposed = "、".join(a.id for a in affected), _exposed(affected)
    kev = f"已列入 CISA KEV（{intel.kev_date} 加入，代表已有人實際利用）"
    if intel.in_kev and exposed:
        return "高", [kev, f"受影響資產 {'、'.join(exposed)} 對外或為關鍵設備（硬條件：必為高）"]
    if intel.in_kev:
        return "高", [kev, f"受影響資產 {ids} 不對外也非最關鍵，但已遭利用仍列高"]
    if intel.cvss is not None and intel.cvss >= 9 and exposed:
        return "高", [f"CVSS {intel.cvss} ≥ 9（極嚴重）", f"受影響資產 {'、'.join(exposed)} 對外或為關鍵設備"]
    reasons = []
    if intel.cvss is not None and intel.cvss >= 7:
        reasons.append(f"CVSS {intel.cvss} ≥ 7（嚴重）")
    if intel.epss is not None and intel.epss >= epss_high:
        reasons.append(f"EPSS {intel.epss:.3f} ≥ 本批前 10% 門檻 {epss_high:.3f}")
    if reasons:
        return "中", reasons + [f"受影響資產：{ids}"]
    cvss = "無資料" if intel.cvss is None else intel.cvss
    epss = "無資料" if intel.epss is None else f"{intel.epss:.3f}"
    return "低", [f"未列入 KEV，CVSS {cvss}、EPSS {epss} 皆未達門檻", f"受影響資產：{ids}"]


def main() -> None:
    assets = load_assets()
    by_id = {a.id: a for a in assets}
    vulns = json.loads((SNAP / "vulns.json").read_text(encoding="utf-8"))
    intel = load_intel()
    thr = epss_threshold(intel)
    rows = []
    for v in vulns:
        affected = [by_id[i] for i in truth_affected(v, assets)]
        level, reasons = grade(intel[v["id"]], affected, thr)
        rows.append({"id": v["id"], "affected": [a.id for a in affected], "level": level, "reasons": reasons})
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "rules.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"本批 n={len(rows)}，EPSS 門檻 {thr:.3f}")
    print("各級：", dict(Counter(r["level"] for r in rows)))
    print("題型 × 等級：", dict(Counter((v["bucket"], r["level"]) for v, r in zip(vulns, rows))))


if __name__ == "__main__":
    main()
