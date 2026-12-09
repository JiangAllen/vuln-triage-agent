@echo off
REM Double-click to start the demo page; close this window to stop.
cd /d %~dp0
start "" http://localhost:8501
uv run streamlit run src\vuln_triage\app.py
