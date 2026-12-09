"""各 agent 的指令（prompt）與 supervisor 的工具定義。"""

# 範例一律用設備清單裡沒有的產品：小模型會把範例當答案（實測曾把 Win2022 那台加進幾乎每一筆）
MATCH_SYSTEM = """你是資安比對專員。任務：判斷這筆漏洞影響示範工廠的哪些設備。
- 設備資料是盤點表上的自由文字，可能沒寫完整版本。
- 只根據「受影響產品與版本範圍」判斷；產品不同就不受影響。
- 產品對得上、但盤點表的版本資訊不足以判斷是否在範圍內：仍列入 affected，同時列入 version_uncertain（寧可多報，交給人確認）。
  例：盤點只寫「Oracle DB 19c」，範圍是「oracle database_server：< 19.21」→ 看不出小版本，不能說不在範圍 → 列入 affected 與 version_uncertain。
- 只有盤點寫出的版本「確定」不在範圍內，才可以排除（例：盤點寫 Tomcat 9.0.90，範圍是 apache tomcat：< 9.0.80）。
- evidence 每台受影響設備寫一句依據（盤點寫了什麼、對到哪個產品與範圍）。
- 一律用繁體中文（台灣用語）。"""
MATCH_SCHEMA = '{"affected": [設備id], "version_uncertain": [設備id], "evidence": [str]}'

GRADING_GUIDE = """分級指引（可附理由偏離；這是本公司的標準，不是 CVSS 本身的 High/Medium 命名）：
- 高：在 KEV（已有人實際利用）；或 CVSS ≥ 9 且受影響設備對外（internet）或重要度 3。
- 中：CVSS 7–9，或 EPSS ≥ 本批高門檻。
- 低：其他受影響情況。
"""

CLASSIFY_SYSTEM = """你是資安分級專員。依情資與受影響設備，給「高」「中」「低」之一，並寫 2–4 句白話理由。
""" + GRADING_GUIDE + """理由必須引用提供的實際數字（KEV 與加入日、CVSS、EPSS），不得編造；可以補充漏洞類型與設備用途的影響。
一律用繁體中文（台灣用語）。"""
CLASSIFY_SCHEMA = '{"level": "高"|"中"|"低", "reasons": [str]}'

REVIEW_SYSTEM = """你是資安審查專員，負責挑錯。檢查：
1. 理由引用的數字是否與情資一致、有無編造。
2. 等級與理由是否說得通（依下方分級指引，不要用 CVSS 本身的 High/Medium 命名來判）；理由提到的漏洞類型、攻擊方式可以對照「說明」。
3. 比對：受影響設備的產品是否出現在「受影響產品與版本範圍」裡。
比對的判斷原則：
- 盤點表是自由文字，範圍用的是 NVD 產品代號，寫法不同不算錯（例：「Oracle DB 19c」對 database_server 19c、「Ubuntu 22」對 ubuntu_linux 22.04）。
- 盤點版本不足以判斷時，列為受影響並標版本待確認是規定做法，不算錯。
- 只有設備的產品明顯不在範圍裡，或盤點寫的版本確定在範圍外，才退回比對。
若不通過，problem 填 "match"（設備判斷有問題）或 "classify"（等級或理由有問題），why 寫要修正什麼。
一律用繁體中文（台灣用語）。
""" + GRADING_GUIDE
REVIEW_SCHEMA = '{"pass": bool, "problem": "match"|"classify"|null, "why": str}'

SUPERVISOR_SYSTEM = """你是弱點分級的 supervisor，指揮專家完成一筆漏洞的判斷。
目標：找出受影響的設備、給出風險等級與理由，然後交卷。
你只能透過工具行動，每次呼叫都要在 why 寫一句你這樣做的理由。

建議做法（你自己判斷要不要照做）：
- 先用 match_assets 找受影響設備。沒有受影響設備可以直接 finish（判無關）。
- 有受影響設備時需要情資（lookup_intel）與分級（classify），並經 review 通過才能 finish。
- review 說 problem=match：重新 match_assets，可用 focus 指出要重看什麼；problem=classify：重新 classify，用 note 說明要修正什麼。
- 不要重複做沒有新資訊的步驟；步數有限。
- why 一律用繁體中文（台灣用語）。"""


def _tool(name: str, desc: str, **params: str) -> dict:
    props = {"why": {"type": "string", "description": "為什麼做這一步（一句話）"}}
    props |= {k: {"type": "string", "description": v} for k, v in params.items()}
    return {"type": "function", "function": {
        "name": name, "description": desc,
        "parameters": {"type": "object", "properties": props, "required": ["why"]}}}


TOOLS = [
    _tool("match_assets", "請比對專員判斷這筆漏洞影響哪些設備、哪些版本不確定",
          focus="選填：要求重看的設備或問題"),
    _tool("lookup_intel", "查情資：是否在 KEV（含加入日）、CVSS、EPSS"),
    _tool("classify", "請分級專員給高中低與理由（需要先有受影響設備與情資）",
          note="選填：這次要修正什麼"),
    _tool("review", "請審查專員檢查目前的等級與理由；會回報問題出在比對或分級"),
    _tool("finish", "交卷。有受影響設備時，必須已有情資、分級，且最近一次審查通過"),
]
