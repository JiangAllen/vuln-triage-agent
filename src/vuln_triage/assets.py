"""資產清單：讀取、驗證，並以隱藏的 CPE 產生標準答案。"""

from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from vuln_triage.cpe import fields, is_affected

ASSETS_PATH = Path("data/assets.yaml")


@dataclass(frozen=True)
class Asset:
    id: str
    name: str  # 盤點表上的自由文字，agent 只看得到這類欄位
    type: str  # IT / OT
    exposure: str  # internet（對外）/ internal（內網）/ isolated（隔離網段）
    criticality: int  # 1–3，3 最關鍵
    cpe: str  # 隱藏欄位：只給評分用


def load_assets(path: Path | str = ASSETS_PATH) -> list[Asset]:
    rows = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    assets, seen = [], set()
    for r in rows:
        a = Asset(**r)
        problems = []
        if a.id in seen:
            problems.append("id 重複")
        if a.type not in ("IT", "OT"):
            problems.append(f"type={a.type}")
        if a.exposure not in ("internet", "internal", "isolated"):
            problems.append(f"exposure={a.exposure}")
        if a.criticality not in (1, 2, 3):
            problems.append(f"criticality={a.criticality}")
        if not a.cpe.startswith("cpe:2.3:"):
            problems.append("cpe 格式錯誤")
        if problems:
            raise ValueError(f"資產 {a.id} 不合法：{'、'.join(problems)}")
        seen.add(a.id)
        assets.append(a)
    return assets


def public_view(a: Asset) -> dict:
    """給 LLM 看的資產欄位（不含 CPE）。"""
    v = asdict(a)
    del v["cpe"]
    return v


def truth_affected(vuln: dict, assets: list[Asset]) -> list[str]:
    """標準答案：CPE＋版本範圍命中的資產 id。"""
    return [a.id for a in assets if is_affected(a.cpe, vuln["cpe_matches"])]


def product_keys(assets: list[Asset]) -> list[str]:
    """去重的 cpe:2.3:種類:廠商:產品，供 NVD 查詢。"""
    keys = []
    for a in assets:
        part, vendor, product = fields(a.cpe)[:3]
        k = f"cpe:2.3:{part}:{vendor}:{product}"
        if k not in keys:
            keys.append(k)
    return keys
