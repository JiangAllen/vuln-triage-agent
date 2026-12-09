"""CPE 2.3 與 NVD 版本範圍比對：用來產生「標準答案」的受影響資產。

CPE（Common Platform Enumeration）是 NVD 用來標示產品的標準名稱，
格式為 cpe:2.3:種類:廠商:產品:版本:更新:...，共 11 個欄位。
"""

import re

_SPLIT = re.compile(r"(?<!\\):")  # 不切開以反斜線跳脫的冒號


def version_key(v: str) -> tuple:
    """把版本字串切段成可比較的 tuple，數字段依數值比較（7.2.10 > 7.2.9）。"""
    parts = re.findall(r"\d+|[a-zA-Z]+", v)
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts)


def fields(cpe: str) -> list[str]:
    """回傳 part 起的 11 個欄位（小寫）。"""
    return [f.lower() for f in _SPLIT.split(cpe)[2:]]


def _in_range(version: str, m: dict) -> bool:
    k = version_key(version)
    if "versionStartIncluding" in m and k < version_key(m["versionStartIncluding"]):
        return False
    if "versionStartExcluding" in m and k <= version_key(m["versionStartExcluding"]):
        return False
    if "versionEndIncluding" in m and k > version_key(m["versionEndIncluding"]):
        return False
    if "versionEndExcluding" in m and k >= version_key(m["versionEndExcluding"]):
        return False
    return True


def cpe_match(asset_cpe: str, m: dict) -> bool:
    """資產 CPE 是否落在一筆 NVD cpeMatch（含版本範圍）內。"""
    if not m.get("vulnerable"):
        return False
    a, c = fields(asset_cpe), fields(m["criteria"])
    for i, (af, cf) in enumerate(zip(a, c)):
        if i == 3 and cf == "*":  # 版本欄位為萬用時改看範圍
            if af != "*" and not _in_range(af, m):
                return False
        elif cf != "*" and af != "*" and af != cf:
            return False
    return True


def is_affected(asset_cpe: str, matches: list[dict]) -> bool:
    """任一 cpeMatch 命中即視為受影響。

    ponytail: 忽略 NVD configuration 的 AND 結構（例如「某韌體＋某硬體」才算），
    只看標為 vulnerable 的項目；資產只有一個 CPE，誤判風險低，必要時再展開 node。
    """
    return any(cpe_match(asset_cpe, m) for m in matches)
