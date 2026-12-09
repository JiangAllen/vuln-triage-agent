# vuln-triage-agent：弱點通報分級 multi-agent

每天新公布上百個漏洞，資安人員看不完。這個 demo 讓一組 AI agent 把漏洞對上公司的設備清單，判斷**影響哪幾台、高／中／低、理由與依據**；高風險一律交給人確認，AI 不做最後決定。

- 設備清單是虛構的「示範製造廠」（20 台，含 8 台工控 OT 設備），產品與版本真實存在。
- 漏洞資料全部來自公開來源：CISA KEV、NIST NVD、FIRST EPSS。demo 只讀快照，不需連網。
- AI 的答案用客觀標準答案評分，數字一律標 n，只代表本批觀察。

## 快速開始

需要 [uv](https://docs.astral.sh/uv/)。雲端模型需要環境變數 `OPENAI_API_KEY`（不要寫進任何檔案）；本地模型需要 [Ollama](https://ollama.com/) 與 `qwen2.5:7b-instruct`。

```powershell
uv sync
uv run vt run --sample 10                 # 試跑：依題型分層抽 10 筆
uv run vt run                             # 全部 156 筆
uv run vt run --profile local --sample 3  # 改用本地模型（資料不出公司）
uv run vt report data/out/rules.json --no-llm  # 不用 AI，用規則版結果出報告
```

跑完打開 `data/out/report.html`（單一檔案，離線可看）。

**Demo 影片**：[`docs/demo.mp4`](docs/demo.mp4)（約 3MB，不用安裝即可看實際操作）。

**Demo 網頁**：雙擊 `demo.bat`（或 `uv run streamlit run src/vuln_triage/app.py`），瀏覽器開 http://localhost:8501 。選一筆漏洞，現場呼叫雲端模型，看 supervisor 一步步叫專家與每步結果，最後對照標準答案（每筆約 0.02 美元）。網頁不寫任何結果檔。

| 指令 | 做什麼 |
| --- | --- |
| `vt run` | 跑 AI 分級 → 評估 → 報告。`--mode fixed` 改用固定順序（備援）；`--prefilter` 先用廠商篩掉明顯無關的（省成本，預設關閉，干擾題才會考到 AI）；`--no-llm-summary` 摘要不用 AI |
| `vt report [檔案]` | 用現有結果重出報告，不重跑 AI |
| `vt rules` | 重算規則版標準答案 `data/out/rules.json` |
| `python -m vuln_triage.snapshot` | 重新下載資料、建快照（唯一會連網的步驟，平常不用跑） |

切換雲端／本地：改 `config.toml` 的 `profile` 一行，或 `--profile`、環境變數 `VT_PROFILE`。

## 怎麼運作

```
一筆漏洞（自動批次，不是對話）
 → Supervisor agent 自己決定下一步：
      比對 agent（20 台設備全看：影響哪幾台、版本是否確定）
      情資查表（KEV、CVSS、EPSS，程式查，不靠 AI）
      分級 agent（高中低＋理由，必須引用情資數字）
      審查 agent（挑錯，回報問題在比對還是分級）
      交卷
 → 程式再套一次硬條件 → 結果
```

AI 決定怎麼走，規則決定哪些線不能跨：

- 交卷前必須審查通過；「已列入 KEV 且設備對外或關鍵」一律判高，AI 不能推翻。
- 重新比對不能拿掉先前判為受影響的設備，只能改標「版本待確認」交人確認（寧可多報）。
- 比對重做後結果相同、審查又以同樣理由退回時，程式不再退回，記為「審查疑慮」交人確認。
- 每筆最多 8 步，超過或出錯就改走固定順序；每一步的決策軌跡都記在報告裡。
- AI 只看得到盤點表上的文字，看不到設備的精確產品碼（那是改考卷用的）。

## 評分

標準答案不是人工標的：設備的隱藏產品碼（CPE）對 NVD 公布的受影響版本範圍，得到「影響哪幾台」；再用公開情資套固定規則，得到「標準等級」。

| 指標 | 意思 |
| --- | --- |
| ① 比對 precision／recall | AI 判斷影響哪幾台，對不對（設備×漏洞配對 n=141） |
| ② 高風險漏判數 | 標準為高、AI 沒判高的筆數（標準為高 n=57），目標 0 |
| ③ 與規則版一致率 | 不一致的逐筆列出，給人判斷 AI 偏離得有沒有道理 |

另有審查退回、決策軌跡、每筆 token 與秒數。

## 已知限制

- 設備清單是虛構的；盤點表版本不夠細時，一律先算受影響並標「版本待確認」。
- NVD 的組合條件（A 與 B 同時存在才受影響）未展開。
- 標準等級是依公開情資定的優先順序，不是唯一正解。
- AI 結果是單次執行（n=156）：雲端 gpt-6.1-terra precision 98.6%、recall 100%、高風險漏判 0/57；本地 qwen2.5:7b 31.8%、44.0%、26/57。本地流程跑得通但判斷力明顯較弱，主力用雲端模型。
- 快照日期 2026-11-13；KEV、NVD、EPSS 都會更新，重抓後題目與數字可能不同。

## 錄影腳本（約 3 分鐘）

1. 問題一句：「每天上百個漏洞，哪些跟我們有關、先修哪個？」
2. 一條指令：`uv run vt run --sample 10`，看終端機每筆的決策軌跡。
3. 打開報告：摘要 → 先處理清單 → 點開一筆高風險，看理由、依據、決策軌跡、「待人工確認」。
4. 驗證區：三個指標與 n。
5. 改設定切本地模型跑一筆：「資料不出公司也能跑」。

## 檔案

| 路徑 | 內容 |
| --- | --- |
| `data/assets.yaml` | 虛構設備清單 |
| `data/snapshot/` | KEV 原檔、156 筆考題、EPSS（demo 只讀這裡） |
| `data/out/` | 結果、評估、報告（不進 git，可重產） |
| `src/vuln_triage/` | `cpe` 比對、`assets`、`snapshot`、`rules`、`llm`、`prompts`、`graph`、`evaluate`、`report`、`cli` |
| `docs/data-explained.md` | 資料與流程的白話說明 |

測試：`uv run pytest`。

## 資料來源

- This product uses the NVD API but is not endorsed or certified by the NVD.
- CISA Known Exploited Vulnerabilities Catalog（CC0）。
- EPSS：FIRST（first.org/epss）。
