@echo off
rem Rebuild the demo mailbox, then start Claude Code on it with the analyst prompt.
rem Needs uv and Claude Code on PATH (see demo\README.md).
cd /d "%~dp0.."
echo Rebuilding the demo mailbox...
uv run python demo\run_demo.py >nul 2>&1
if errorlevel 1 (
  echo The scripted demo failed. Run "uv run python demo\run_demo.py" to see why.
  pause
  exit /b 1
)
claude --strict-mcp-config --mcp-config demo/claude/mcp.json --settings demo/claude/settings.json --append-system-prompt-file demo/claude/analyst.txt "Triage the reported-phishing queue now."
