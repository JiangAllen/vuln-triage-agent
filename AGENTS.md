# vuln-triage-agent

弱點通報分級 multi-agent：漏洞清單＋資產清單 → 影響哪台設備、高／中／低、理由與依據；高風險一律由人確認。

## 背景（新 session 先讀）

- 定位：把資安人員「讀通報 → 對設備 → 排先修順序 → 寫理由」的重複工作自動化，並用標準答案驗證結果。不是展示資安專業；資安名詞第一次出現要用白話解釋。
- 設備清單是虛構的「示範製造廠」（IT＋OT 共 20 台），不得出現任何真實公司的名義或資料。

## 環境與規範

- Windows 11、PowerShell；Python 用 `uv`（3.12），不用全域 Python。
- LLM：OpenAI API（`OPENAI_API_KEY` 環境變數，**不寫進任何檔案**）為預設；本地備援 Ollama `qwen2.5:7b-instruct`，以 base_url／model 設定切換。
- 資料全為公開（CISA KEV、NVD、FIRST EPSS）或虛構（「示範製造廠」資產），demo 只讀 `data/snapshot/` 快照。
- 程式註解、docstring、log 用繁體中文（台灣用語）；commit 用繁中 Conventional Commits。
- 數字一律標 n，不宣稱普遍性。
