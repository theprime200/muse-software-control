"""Unit tests for policy, approvals, audit, and BearerAuthMiddleware."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from muse_software_control.adapter_manager import AdapterManager
from muse_software_control.approvals import ApprovalError, ApprovalStore
from muse_software_control.audit import AuditLogger, redact_value
from muse_software_control.config import EXAMPLE_ADAPTERS_PATH, EXAMPLE_POLICY_PATH, PluginConfig
from muse_software_control.desktop_win32 import (
    _char_unicode_events,
    _is_fullwidth_or_cjk_punct,
    _needs_clipboard_paste,
)
from muse_software_control.http_auth import BearerAuthMiddleware
from muse_software_control.policy import PolicyEngine, normalize_hotkey


class SoftwareControlUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        adapters_data = json.loads(EXAMPLE_ADAPTERS_PATH.read_text(encoding="utf-8"))
        for name in ("matlab", "origin", "drawio"):
            adapters_data["adapters"][name]["enabled"] = True
        temp_adapters = self.tmp / "adapters.json"
        temp_adapters.write_text(json.dumps(adapters_data), encoding="utf-8")

        self.cfg = PluginConfig(
            policy_path=EXAMPLE_POLICY_PATH,
            adapters_path=temp_adapters,
            approvals_path=self.tmp / "approvals.json",
        )
        self.policy = PolicyEngine(self.cfg)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_blocked_apps_denied(self) -> None:
        for exe in ("cmd.exe", "powershell.exe", "pwsh.exe", "KeePassXC.exe", "regedit.exe", "taskmgr.exe"):
            for cap in ("observe", "control", "launch", "close"):
                dec = self.policy.check_desktop_window(exe, cap)
                self.assertEqual(dec.action, "deny", f"Expected deny for {exe}/{cap}, got {dec}")

    def test_whitelisted_app_balanced_mode(self) -> None:
        self.assertEqual(self.policy.check_desktop_window("matlab.exe", "observe").action, "allow")
        self.assertEqual(self.policy.check_desktop_window("matlab", "control").action, "allow")
        self.assertEqual(self.policy.check_desktop_window("notepad.exe", "launch").action, "allow")
        self.assertEqual(self.policy.check_desktop_window("notepad.exe", "close").action, "confirm")
        self.assertEqual(self.policy.check_desktop_window("explorer.exe", "close").action, "deny")
        self.assertEqual(self.policy.check_desktop_window("Muse.exe", "close").action, "deny")
        self.assertEqual(self.policy.check_desktop_window("Muse.Root.exe", "close").action, "deny")

    def test_unlisted_app_behavior(self) -> None:
        self.assertEqual(self.policy.check_desktop_window("some_random_app.exe", "observe").action, "allow")
        self.assertEqual(self.policy.check_desktop_window("some_random_app.exe", "control").action, "allow")
        self.assertEqual(self.policy.check_desktop_window("some_random_app.exe", "launch").action, "allow")
        self.assertEqual(self.policy.check_desktop_window("some_random_app.exe", "close").action, "confirm")

    def test_hotkeys(self) -> None:
        self.assertEqual(normalize_hotkey(["Control", "Alt", "Del"]), "ctrl+alt+delete")
        self.assertEqual(normalize_hotkey("Win+R"), "win+r")
        self.assertEqual(self.policy.check_hotkey("notepad.exe", ["win", "r"]).action, "deny")
        self.assertEqual(self.policy.check_hotkey("notepad.exe", ["ctrl", "alt", "del"]).action, "deny")
        self.assertEqual(self.policy.check_hotkey("notepad.exe", ["alt", "f4"]).action, "confirm")
        self.assertEqual(self.policy.check_hotkey("notepad.exe", ["ctrl", "c"]).action, "allow")

    def test_high_risk_ui_labels(self) -> None:
        self.assertEqual(self.policy.check_ui_element_action("notepad.exe", "invoke", "删除文件", "Button").action, "confirm")
        self.assertEqual(self.policy.check_ui_element_action("chrome.exe", "click", "Pay Now", "Button").action, "confirm")
        self.assertEqual(self.policy.check_ui_element_action("notepad.exe", "invoke", "确定", "Button").action, "allow")
        self.assertEqual(self.policy.check_ui_element_action("notepad.exe", "set_value", "Delete note input", "Edit").action, "allow")

    def test_matlab_code_scanner(self) -> None:
        self.assertEqual(
            self.policy.check_adapter_call("matlab", "evaluate_matlab_code", {"code": "restoredefaultpath"}).action,
            "deny",
        )
        self.assertEqual(
            self.policy.check_adapter_call("matlab", "evaluate_matlab_code", {"code": "system('whoami')"}).action,
            "confirm",
        )
        self.assertEqual(
            self.policy.check_adapter_call("matlab", "evaluate_matlab_code", {"code": "delete('tmp.mat')"}).action,
            "confirm",
        )
        self.assertEqual(
            self.policy.check_adapter_call("matlab", "evaluate_matlab_code", {"code": "!dir"}).action,
            "confirm",
        )
        self.assertEqual(
            self.policy.check_adapter_call("matlab", "evaluate_matlab_code", {"code": "disp(sin(1))"}).action,
            "allow",
        )
        risky_m = self.tmp / "risky.m"
        risky_m.write_text("x = 1;\nsystem('echo hi');\n", encoding="utf-8")
        self.assertEqual(
            self.policy.check_adapter_call("matlab", "run_matlab_file", {"script_path": str(risky_m)}).action,
            "confirm",
        )

    def test_approval_store_single_use_and_cancel(self) -> None:
        store = ApprovalStore(self.tmp / "apr.json")
        item = store.create(
            module="desktop",
            tool="app_window_action",
            action_summary="Close notepad",
            risk_reason="Close requires approval",
            target_app="notepad",
            payload={"action": "close", "hwnd": 123},
            ttl_sec=60,
        )
        aid = item["approval_id"]
        self.assertEqual(item["status"], "confirmation_required")
        self.assertEqual(len(store.list_pending()), 1)
        consumed = store.consume(aid)
        self.assertEqual(consumed["payload"]["hwnd"], 123)
        with self.assertRaises(ApprovalError):
            store.consume(aid)
        item2 = store.create(
            module="matlab", tool="x", action_summary="s", risk_reason="r",
            target_app="matlab", payload={}, ttl_sec=60,
        )
        self.assertTrue(store.cancel(item2["approval_id"]))
        self.assertFalse(store.cancel(item2["approval_id"]))

    def test_audit_redaction_and_query(self) -> None:
        cleaned = redact_value({"api_key": "supersecret", "note": "Authorization: Bearer abcdef1234567890", "ok": True})
        self.assertEqual(cleaned["api_key"], "***REDACTED***")
        self.assertIn("***REDACTED***", cleaned["note"])
        self.assertTrue(cleaned["ok"])

        logger = AuditLogger(self.tmp / "audit.jsonl")
        logger.record(module="desktop", tool="app_list_windows", decision="allow", ok=True, args={"token": "xyz"})
        logger.record(module="matlab", tool="matlab_eval", decision="deny", ok=False, error="blocked")
        all_rows = logger.read_recent(limit=10)
        self.assertEqual(len(all_rows), 2)
        self.assertEqual(all_rows[0]["module"], "matlab")
        self.assertEqual(all_rows[1]["args_preview"]["token"], "***REDACTED***")
        filtered = logger.read_recent(limit=10, module="desktop", decision="allow")
        self.assertEqual(len(filtered), 1)

    def test_bearer_auth_middleware(self) -> None:
        test_token = "unit-test-token-not-a-secret-123456"

        async def ok_app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = BearerAuthMiddleware(ok_app, api_key=test_token)

        async def call(path: str, method: str, headers: list[tuple[bytes, bytes]]):
            events = []
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}
            async def send(msg):
                events.append(msg)
            await mw({"type": "http", "path": path, "method": method, "headers": headers}, receive, send)
            return events[0]["status"]

        self.assertEqual(asyncio.run(call("/health", "GET", [])), 200)
        self.assertEqual(asyncio.run(call("/mcp", "POST", [])), 401)
        self.assertEqual(asyncio.run(call("/mcp", "POST", [(b"authorization", b"Bearer wrong")])), 401)
        self.assertEqual(asyncio.run(call("/mcp", "POST", [(b"authorization", f"Bearer {test_token}".encode())])), 200)

    def test_typing_strategy_and_punctuation_helpers(self) -> None:
        self.assertTrue(_is_fullwidth_or_cjk_punct("："))
        self.assertTrue(_is_fullwidth_or_cjk_punct("「"))
        self.assertTrue(_is_fullwidth_or_cjk_punct("，"))
        self.assertTrue(_is_fullwidth_or_cjk_punct("。"))
        self.assertFalse(_is_fullwidth_or_cjk_punct(":"))
        self.assertFalse(_is_fullwidth_or_cjk_punct("a"))

        self.assertTrue(_needs_clipboard_paste("Muse 调用测试：请只回复「收到，Gemini 派活通道正常」。"))
        self.assertTrue(_needs_clipboard_paste("line1\nline2"))
        self.assertTrue(_needs_clipboard_paste("col1\tcol2"))
        self.assertTrue(_needs_clipboard_paste("a" * 41))
        self.assertFalse(_needs_clipboard_paste("ab:cd,ef.gh;ij"))
        self.assertEqual(len(_char_unicode_events("🚀")), 4)

    def test_adapter_running_state_persistence(self) -> None:
        cfg = PluginConfig(
            policy_path=EXAMPLE_POLICY_PATH,
            adapters_path=EXAMPLE_ADAPTERS_PATH,
            approvals_path=self.tmp / "approvals.json",
            running_adapters_path=self.tmp / "running_adapters.json",
        )
        mgr = AdapterManager(cfg)
        self.assertEqual(mgr._load_running_state(), [])
        mgr._mark_adapter_running("origin")
        mgr._mark_adapter_running("drawio")
        mgr._mark_adapter_running("origin")
        self.assertEqual(mgr._load_running_state(), ["drawio", "origin"])
        mgr._unmark_adapter_running("drawio")
        self.assertEqual(mgr._load_running_state(), ["origin"])


if __name__ == "__main__":
    unittest.main()
