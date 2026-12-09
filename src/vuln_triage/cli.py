"""一條指令跑完 demo：讀快照 → multi-agent → 評估 → HTML 報告。

uv run vt run [--sample N | --limit N | --ids ...] [--profile local] [--mode agent|fixed] [--prefilter] [--no-llm-summary]
uv run vt report [結果檔] [--no-llm]     # 重出報告，不重跑 AI
uv run vt rules                           # 重算規則版標準答案（data/out/rules.json）
"""

import argparse
import json
import os
import sys
from pathlib import Path

SNAP = Path("data/snapshot")


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vt", description="弱點通報分級 multi-agent demo")
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="跑 AI 分級＋評估＋報告")
    run.add_argument("--sample", type=int, help="依題型分層抽 N 筆（試跑用，可重現）")
    run.add_argument("--limit", type=int, help="只跑前 N 筆")
    run.add_argument("--ids", help="只跑指定漏洞，逗號分隔")
    run.add_argument("--profile", choices=("cloud", "local"), help="覆寫 config.toml 的 profile")
    run.add_argument("--mode", choices=("agent", "fixed"), default="agent",
                     help="agent：supervisor 自己決定；fixed：固定順序（備援）")
    run.add_argument("--prefilter", action="store_true",
                     help="先用廠商篩掉明顯無關的設備（省成本）；預設 20 台全交給 AI 判斷")
    run.add_argument("--no-llm-summary", action="store_true", help="報告摘要不用 AI")
    rep = sub.add_parser("report", help="用現有結果重出報告")
    rep.add_argument("path", nargs="?", default="data/out/agent.json")
    rep.add_argument("--no-llm", action="store_true")
    sub.add_parser("rules", help="重算規則版標準答案")
    return ap


def main(argv: list[str] | None = None) -> None:
    for stream in (sys.stdout, sys.stderr):  # Windows 終端機或轉向檔案時避免 cp950 亂碼
        stream.reconfigure(encoding="utf-8")
    a = parser().parse_args(argv)
    if a.cmd == "rules":
        from vuln_triage import rules
        rules.main()
        return
    from vuln_triage.assets import load_assets
    from vuln_triage.evaluate import evaluate, summary
    from vuln_triage.report import render
    from vuln_triage.rules import load_intel
    if a.cmd == "report":
        rows = json.loads(Path(a.path).read_text(encoding="utf-8"))
        print(f"報告：{render(rows, not a.no_llm)}（來源 {a.path}，n={len(rows)}）")
        return
    if a.profile:
        os.environ["VT_PROFILE"] = a.profile
    from vuln_triage.graph import load_ctx, run_all, save_rows, select_vulns
    vulns = select_vulns(json.loads((SNAP / "vulns.json").read_text(encoding="utf-8")), a.limit, a.sample, a.ids)
    print(f"開始：n={len(vulns)}，模式 {a.mode}，預篩 {'開' if a.prefilter else '關'}，"
          f"profile {os.environ.get('VT_PROFILE') or 'config.toml 預設'}")
    rows = run_all(vulns, load_ctx(), a.mode, a.prefilter)
    print(f"結果：{save_rows(rows, a.mode + ('_pf' if a.prefilter else ''))}")
    all_vulns = json.loads((SNAP / "vulns.json").read_text(encoding="utf-8"))
    print(summary(evaluate(rows, all_vulns, load_assets(), load_intel(SNAP))))
    print(f"報告：{render(rows, not a.no_llm_summary)}")


if __name__ == "__main__":
    main()
