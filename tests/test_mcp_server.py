import json
import os
import subprocess
import sys

import joblib
import pytest
from mcp.server.mcpserver.exceptions import ToolError

REFUSED = (ValueError, ToolError)

from phishingguard.model import make_model

PHISH = ["Verify your account now or it will be suspended. Click here to confirm your password.",
         "Urgent: your mailbox is full. Log in at the link below to keep receiving email.",
         "You have won a prize. Send your bank details to claim your reward today."] * 4
LEGIT = ["Hi team, the meeting notes from Tuesday are attached. Lunch is at noon on Friday.",
         "Thanks for the update on the project timeline. Let's review the budget next week.",
         "Your order has shipped and should arrive on Thursday. Thanks for shopping with us."] * 4


@pytest.fixture()
def model_file(tmp_path):
    model = make_model()
    model.fit(PHISH + LEGIT, [1] * len(PHISH) + [0] * len(LEGIT))
    path = tmp_path / "tiny.joblib"
    joblib.dump(model, path)
    return path


def rpc(proc, message):
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()
    if "id" not in message:
        return None
    while True:
        reply = json.loads(proc.stdout.readline())
        if reply.get("id") == message["id"]:
            return reply


def test_stdio_server_lists_and_runs_tools(model_file, tmp_path):
    eml = tmp_path / "sample.eml"
    eml.write_text("Subject: Account notice\nContent-Type: text/plain\n\nVerify your password now or your account will be suspended.\n")
    env = {**os.environ, "PHISHINGGUARD_MODEL": str(model_file), "PHISHINGGUARD_ALLOWED_DIR": str(tmp_path)}
    proc = subprocess.Popen([sys.executable, "-m", "phishingguard.mcp_server"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env)
    try:
        init = rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}})
        assert init["result"]["serverInfo"]["name"] == "phishingguard"
        rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]
        assert {tool["name"] for tool in tools} == {"analyze_email", "analyze_eml_file", "analyze_raw_email", "triage_folder"}
        assert all(tool["annotations"]["readOnlyHint"] for tool in tools)

        call = rpc(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "analyze_email", "arguments": {"subject": "Account notice", "body": PHISH[0]}}})["result"]
        assert not call.get("isError")
        result = call["structuredContent"]
        assert result["classification"] in {"Phishing", "Legitimate"} and 0 <= result["probability"] <= 1
        assert result["risk"] in {"Low", "Medium", "High"}

        file_call = rpc(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "analyze_eml_file", "arguments": {"path": str(eml)}}})["result"]
        assert not file_call.get("isError")
        assert file_call["structuredContent"]["header_risk"] in {"none", "low", "medium", "high"}
        assert isinstance(file_call["structuredContent"]["header_findings"], list)

        outside = rpc(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "analyze_eml_file", "arguments": {"path": str(model_file.parent.parent / "x.eml")}}})["result"]
        assert outside.get("isError")
    finally:
        proc.kill()


def test_missing_model_message(tmp_path, monkeypatch):
    from phishingguard import mcp_server
    monkeypatch.setenv("PHISHINGGUARD_MODEL", str(tmp_path / "none.joblib"))
    with pytest.raises(REFUSED, match="No trained model"):
        mcp_server.analyze_email(subject="hi", body="hello")


def test_rejects_other_file_types(tmp_path, model_file, monkeypatch):
    from phishingguard import mcp_server
    monkeypatch.setenv("PHISHINGGUARD_MODEL", str(model_file))
    monkeypatch.setenv("PHISHINGGUARD_ALLOWED_DIR", str(tmp_path))
    secret = tmp_path / "id_rsa"
    secret.write_text("not an email")
    with pytest.raises(REFUSED, match=".eml and .txt"):
        mcp_server.analyze_eml_file(str(secret))


def test_server_survives_bad_requests(model_file, tmp_path):
    env = {**os.environ, "PHISHINGGUARD_MODEL": str(model_file)}
    env.pop("PHISHINGGUARD_ALLOWED_DIR", None)
    proc = subprocess.Popen([sys.executable, "-m", "phishingguard.mcp_server"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env)
    try:
        rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
        rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        bad_calls = [
            {"name": "no_such_tool", "arguments": {}},
            {"name": "analyze_email", "arguments": {"subject": 123, "body": ["not", "text"]}},
            {"name": "analyze_email", "arguments": {"body": "x" * 250_000}},
            {"name": "analyze_eml_file", "arguments": {"path": "/etc/passwd"}},
            {"name": "analyze_eml_file", "arguments": {}},
        ]
        for i, params in enumerate(bad_calls, start=10):
            reply = rpc(proc, {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params})
            assert "error" in reply or reply["result"].get("isError"), params
        good = rpc(proc, {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {
            "name": "analyze_email", "arguments": {"subject": "Hi", "body": LEGIT[0]}}})["result"]
        assert not good.get("isError")
        denied = rpc(proc, {"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {
            "name": "analyze_eml_file", "arguments": {"path": "/etc/passwd"}}})["result"]
        assert "disabled" in json.dumps(denied)
    finally:
        proc.kill()
