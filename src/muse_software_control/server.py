"""FastMCP 4.x server exposing unified software MCP adapters + guarded Windows desktop control."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastmcp import FastMCP
from fastmcp.tools.base import ToolResult
from fastmcp.utilities.types import Image
from mcp_types import TextContent

from .adapter_manager import AdapterManager
from .approvals import ApprovalError, ApprovalStore
from .audit import AuditLogger, Timer, new_request_id
from .config import ARTIFACTS_DIR, DEFAULT_AUDIT_LOG_PATH, PluginConfig
from .desktop_win32 import DesktopController
from .policy import PolicyDecision, PolicyEngine, normalize_hotkey

READ_ANN = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
WRITE_ANN = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}
EXEC_ANN = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}


class SoftwareControlRuntime:
    """Shared runtime wiring config, policy, approvals, audit, desktop controller, and MCP adapters."""

    def __init__(self, config: PluginConfig | None = None) -> None:
        self.config = config or PluginConfig()
        audit_cfg = self.config.policy.get("audit") or {}
        self.audit = AuditLogger(
            audit_cfg.get("log_path") or DEFAULT_AUDIT_LOG_PATH,
            max_bytes=int(audit_cfg.get("max_bytes") or 10 * 1024 * 1024),
            backup_count=int(audit_cfg.get("backup_count") or 5),
            max_arg_preview_chars=int(audit_cfg.get("max_arg_preview_chars") or 400),
        )
        self.policy = PolicyEngine(self.config)
        self.approvals = ApprovalStore(self.config.approvals_path)
        self.desktop = DesktopController()
        self.adapters = AdapterManager(self.config)

    def _deny_payload(self, decision: PolicyDecision) -> dict[str, Any]:
        return {
            "status": "denied",
            "risk_level": decision.risk_level,
            "target_app": decision.target_app,
            "reason": decision.reason,
        }

    def _confirm_payload(
        self,
        *,
        module: str,
        tool: str,
        action_summary: str,
        decision: PolicyDecision,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        return self.approvals.create(
            module=module,
            tool=tool,
            action_summary=action_summary,
            risk_reason=decision.reason,
            target_app=decision.target_app,
            payload=payload,
            ttl_sec=self.policy.approval_ttl(),
        )

    def _resolve_screenshot_save_path(self, save_path: str | None) -> Path | None:
        if not save_path:
            return None
        candidate = Path(save_path)
        if not candidate.is_absolute():
            candidate = ARTIFACTS_DIR / candidate
        resolved = candidate.resolve()
        allowed_roots = [ARTIFACTS_DIR.resolve()]
        extra = (os.getenv("MUSE_APPS_EXTRA_ARTIFACT_DIRS") or "").strip()
        for raw_dir in extra.split(";"):
            raw_dir = raw_dir.strip()
            if raw_dir:
                allowed_roots.append(Path(raw_dir).resolve())
        if not any(resolved.is_relative_to(root) for root in allowed_roots):
            roots_str = ", ".join(str(r) for r in allowed_roots)
            raise ValueError(
                f"save_path must stay inside allowed artifact directories ({roots_str}); got {resolved}."
            )
        if resolved.suffix.lower() != ".png":
            resolved = resolved.with_suffix(".png")
        return resolved

    # ---- Guarded Action Executors (used directly and on approval replay) ----
    async def run_app_launch(
        self,
        *,
        app: str,
        args: list[str] | None = None,
        working_dir: str | None = None,
        wait_window_sec: float = 5.0,
        bypass_confirm: bool = False,
        req_id: str | None = None,
    ) -> dict[str, Any]:
        req_id = req_id or new_request_id()
        timer = Timer()
        audit_args = {"app": app, "args": args, "working_dir": working_dir, "bypass_confirm": bypass_confirm}
        decision = self.policy.check_desktop_window(app, "launch")
        if decision.action == "deny":
            self.audit.record(
                module="desktop", tool="app_launch", target_app=decision.target_app,
                decision="deny", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason, request_id=req_id,
            )
            return self._deny_payload(decision)
        if decision.action == "confirm" and not bypass_confirm:
            pending = self._confirm_payload(
                module="desktop", tool="app_launch",
                action_summary=f"Launch application '{app}' with args {args or []}",
                decision=decision,
                payload={"app": app, "args": args, "working_dir": working_dir, "wait_window_sec": wait_window_sec},
            )
            self.audit.record(
                module="desktop", tool="app_launch", target_app=decision.target_app,
                decision="confirm_required", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return pending

        alias, entry = self.config.resolve_app_entry(app)
        if entry:
            launch_path = str(entry.get("launch_path") or "").strip()
            if not launch_path:
                err = f"Whitelisted app '{alias}' has no configured launch_path in policy.json."
                self.audit.record(
                    module="desktop", tool="app_launch", target_app=alias,
                    decision="approved" if bypass_confirm else "allow", args=audit_args,
                    duration_ms=timer.elapsed_ms(), ok=False, error=err, request_id=req_id,
                )
                raise ValueError(err)
            expected_exes = [str(e) for e in (entry.get("executables") or [])]
        else:
            launch_path = app
            expected_exes = [Path(app).name]

        try:
            res = await self.desktop.launch_app(
                launch_path=launch_path,
                args=args,
                working_dir=working_dir,
                expected_exes=expected_exes,
                wait_window_sec=wait_window_sec,
            )
            self.audit.record(
                module="desktop", tool="app_launch", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return {"status": "ok", **res}
        except Exception as exc:
            self.audit.record(
                module="desktop", tool="app_launch", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=str(exc), request_id=req_id,
            )
            raise

    async def run_window_action(
        self,
        *,
        action: Literal["focus", "minimize", "maximize", "restore", "move_resize", "close"],
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
        bypass_confirm: bool = False,
        req_id: str | None = None,
    ) -> dict[str, Any]:
        req_id = req_id or new_request_id()
        timer = Timer()
        win = await self.desktop.resolve_window(hwnd=hwnd, app_name=app_name, title_contains=title_contains)
        cap: Literal["observe", "control", "close"] = "close" if action == "close" else "control"
        decision = self.policy.check_desktop_window(win["exe_name"], cap)
        audit_args = {"action": action, "hwnd": win["hwnd"], "title": win["title"][:80], "x": x, "y": y, "width": width, "height": height}
        if decision.action == "deny":
            self.audit.record(
                module="desktop", tool="app_window_action", target_app=decision.target_app,
                decision="deny", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason, request_id=req_id,
            )
            return self._deny_payload(decision)
        if decision.action == "confirm" and not bypass_confirm:
            pending = self._confirm_payload(
                module="desktop", tool="app_window_action",
                action_summary=f"{action} window hwnd={win['hwnd']} ({win['exe_name']}: '{win['title'][:60]}')",
                decision=decision,
                payload={"action": action, "hwnd": win["hwnd"], "x": x, "y": y, "width": width, "height": height},
            )
            self.audit.record(
                module="desktop", tool="app_window_action", target_app=decision.target_app,
                decision="confirm_required", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return pending
        try:
            res = await self.desktop.window_action(
                hwnd=win["hwnd"], action=action, x=x, y=y, width=width, height=height
            )
            self.audit.record(
                module="desktop", tool="app_window_action", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return {"status": "ok", **res}
        except Exception as exc:
            self.audit.record(
                module="desktop", tool="app_window_action", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=str(exc), request_id=req_id,
            )
            raise

    async def run_ui_act(
        self,
        *,
        action: Literal["invoke", "click", "double_click", "set_value", "toggle", "select", "expand", "collapse", "focus"],
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        element_id: str | None = None,
        name: str | None = None,
        automation_id: str | None = None,
        control_type: str | None = None,
        text: str | None = None,
        bypass_confirm: bool = False,
        req_id: str | None = None,
    ) -> dict[str, Any]:
        req_id = req_id or new_request_id()
        timer = Timer()
        win = await self.desktop.resolve_window(hwnd=hwnd, app_name=app_name, title_contains=title_contains)
        base_dec = self.policy.check_desktop_window(win["exe_name"], "control")
        if base_dec.action == "deny":
            self.audit.record(
                module="desktop", tool="app_ui_act", target_app=base_dec.target_app,
                decision="deny", risk_reason=base_dec.reason,
                args={"hwnd": win["hwnd"], "action": action, "element_id": element_id, "name": name},
                duration_ms=timer.elapsed_ms(), ok=False, error=base_dec.reason, request_id=req_id,
            )
            return self._deny_payload(base_dec)

        meta = await self.desktop.resolve_ui_element(
            hwnd=win["hwnd"], element_id=element_id, name=name, automation_id=automation_id, control_type=control_type
        )
        decision = self.policy.check_ui_element_action(
            win["exe_name"], action, meta.get("name"), meta.get("control_type")
        )
        audit_args = {
            "hwnd": win["hwnd"],
            "action": action,
            "element_id": element_id,
            "element_name": meta.get("name"),
            "control_type": meta.get("control_type"),
            "text": text,
        }
        if decision.action == "deny":
            self.audit.record(
                module="desktop", tool="app_ui_act", target_app=decision.target_app,
                decision="deny", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason, request_id=req_id,
            )
            return self._deny_payload(decision)
        if decision.action == "confirm" and not bypass_confirm:
            pending = self._confirm_payload(
                module="desktop", tool="app_ui_act",
                action_summary=(
                    f"{action} UI element '{meta.get('name') or meta.get('automation_id')}' "
                    f"({meta.get('control_type')}) in {win['exe_name']} (hwnd={win['hwnd']})"
                ),
                decision=decision,
                payload={
                    "hwnd": win["hwnd"],
                    "action": action,
                    "element_id": element_id,
                    "name": name or meta.get("name") or None,
                    "automation_id": automation_id or meta.get("automation_id") or None,
                    "control_type": control_type or meta.get("control_type") or None,
                    "text": text,
                },
            )
            self.audit.record(
                module="desktop", tool="app_ui_act", target_app=decision.target_app,
                decision="confirm_required", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return pending
        try:
            res = await self.desktop.execute_ui_element_action(
                hwnd=win["hwnd"], action=action, element_id=element_id,
                name=name, automation_id=automation_id, control_type=control_type, text=text,
            )
            self.audit.record(
                module="desktop", tool="app_ui_act", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return {"status": "ok", **res}
        except Exception as exc:
            self.audit.record(
                module="desktop", tool="app_ui_act", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=str(exc), request_id=req_id,
            )
            raise

    async def run_app_input(
        self,
        *,
        action: Literal["type_text", "hotkey", "click_relative", "double_click_relative", "right_click_relative", "scroll"],
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        text: str | None = None,
        keys: list[str] | None = None,
        x: int | None = None,
        y: int | None = None,
        delta: int = -360,
        input_method: Literal["auto", "clipboard", "keystrokes"] = "auto",
        bypass_confirm: bool = False,
        req_id: str | None = None,
    ) -> dict[str, Any]:
        req_id = req_id or new_request_id()
        timer = Timer()
        win = await self.desktop.resolve_window(hwnd=hwnd, app_name=app_name, title_contains=title_contains)
        if action == "hotkey":
            decision = self.policy.check_hotkey(win["exe_name"], keys or [])
        else:
            decision = self.policy.check_desktop_window(win["exe_name"], "control")
        audit_args = {
            "hwnd": win["hwnd"],
            "action": action,
            "text": text,
            "keys": keys,
            "x": x,
            "y": y,
            "delta": delta,
            "input_method": input_method,
        }
        if decision.action == "deny":
            self.audit.record(
                module="desktop", tool="app_input", target_app=decision.target_app,
                decision="deny", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason, request_id=req_id,
            )
            return self._deny_payload(decision)
        if decision.action == "confirm" and not bypass_confirm:
            detail = normalize_hotkey(keys or []) if action == "hotkey" else action
            pending = self._confirm_payload(
                module="desktop", tool="app_input",
                action_summary=f"Send {detail} to {win['exe_name']} (hwnd={win['hwnd']}, title='{win['title'][:50]}')",
                decision=decision,
                payload={
                    "hwnd": win["hwnd"],
                    "action": action,
                    "text": text,
                    "keys": keys,
                    "x": x,
                    "y": y,
                    "delta": delta,
                    "input_method": input_method,
                },
            )
            self.audit.record(
                module="desktop", tool="app_input", target_app=decision.target_app,
                decision="confirm_required", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return pending
        try:
            res = await self.desktop.window_input(
                hwnd=win["hwnd"],
                action=action,
                text=text,
                keys=keys,
                x=x,
                y=y,
                delta=delta,
                input_method=input_method,
            )
            self.audit.record(
                module="desktop", tool="app_input", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return {"status": "ok", **res}
        except Exception as exc:
            self.audit.record(
                module="desktop", tool="app_input", target_app=decision.target_app,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=str(exc), request_id=req_id,
            )
            raise

    async def run_adapter_tool(
        self,
        *,
        adapter: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        bypass_confirm: bool = False,
        req_id: str | None = None,
    ) -> dict[str, Any]:
        req_id = req_id or new_request_id()
        timer = Timer()
        args = arguments or {}
        is_ro = self.adapters.is_tool_read_only(adapter, tool_name)
        decision = self.policy.check_adapter_call(adapter, tool_name, args, is_read_only=is_ro)
        audit_args = {"adapter": adapter, "tool_name": tool_name, "arguments": args}
        if decision.action == "deny":
            self.audit.record(
                module=adapter, tool=f"software_call_tool:{tool_name}", target_app=adapter,
                decision="deny", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason, request_id=req_id,
            )
            return self._deny_payload(decision)
        if decision.action == "confirm" and not bypass_confirm:
            pending = self._confirm_payload(
                module=adapter, tool=f"software_call_tool:{tool_name}",
                action_summary=f"Call {adapter}.{tool_name} with args {json.dumps(args, ensure_ascii=False)[:220]}",
                decision=decision,
                payload={"adapter": adapter, "tool_name": tool_name, "arguments": args},
            )
            self.audit.record(
                module=adapter, tool=f"software_call_tool:{tool_name}", target_app=adapter,
                decision="confirm_required", risk_reason=decision.reason, args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=True, request_id=req_id,
            )
            return pending
        try:
            res = await self.adapters.call_tool(adapter, tool_name, args)
            out: dict[str, Any] = {"status": "ok", "adapter": adapter, "tool_name": tool_name, **res}
            if adapter == "drawio":
                text_blob = " ".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
                if tool_name == "list-documents" and ("[]" in text_blob or "no document" in text_blob.lower()):
                    out["hint"] = "No draw.io document is open yet. Open http://localhost:3002/ (or call software_adapter_control(adapter='drawio', action='open_editor'))."
                elif res.get("isError") and ("no document" in text_blob.lower() or "not connected" in text_blob.lower() or "no active" in text_blob.lower()):
                    out["hint"] = "Open the dedicated draw.io editor at http://localhost:3002/ via software_adapter_control(adapter='drawio', action='open_editor')."
            self.audit.record(
                module=adapter, tool=f"software_call_tool:{tool_name}", target_app=adapter,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=not res.get("isError", False), request_id=req_id,
            )
            return out
        except Exception as exc:
            self.audit.record(
                module=adapter, tool=f"software_call_tool:{tool_name}", target_app=adapter,
                decision="approved" if bypass_confirm else "allow", args=audit_args,
                duration_ms=timer.elapsed_ms(), ok=False, error=str(exc), request_id=req_id,
            )
            raise

    async def execute_approved(self, record: dict[str, Any]) -> dict[str, Any]:
        tool = str(record.get("tool") or "")
        payload = dict(record.get("payload") or {})
        if tool == "app_launch":
            return await self.run_app_launch(**payload, bypass_confirm=True)
        if tool == "app_window_action":
            return await self.run_window_action(**payload, bypass_confirm=True)
        if tool == "app_ui_act":
            return await self.run_ui_act(**payload, bypass_confirm=True)
        if tool == "app_input":
            return await self.run_app_input(**payload, bypass_confirm=True)
        if tool.startswith("software_call_tool:"):
            return await self.run_adapter_tool(**payload, bypass_confirm=True)
        raise ValueError(f"Unsupported approved tool type: {tool!r}")


def create_server(config: PluginConfig | None = None) -> tuple[FastMCP, SoftwareControlRuntime]:
    """Create the FastMCP 4.x server with all 21 tools and clean lifecycle management."""
    rt = SoftwareControlRuntime(config)

    @asynccontextmanager
    async def lifespan(_app: Any):
        rt.adapters.start_reaper()
        rt.adapters.schedule_startup_warmup()
        try:
            yield
        finally:
            await rt.adapters.shutdown_all()
            rt.desktop.shutdown()

    mcp = FastMCP(
        "muse_software_control",
        instructions=(
            "Unified software control plugin for Muse on Windows (balanced security mode). "
            "Use software_* / matlab_* / origin_* / drawio_* tools for bridged professional software MCPs "
            "(MATLAB/Simulink, OriginPro, draw.io on dedicated editor http://localhost:3002/), "
            "and app_* tools for guarded Windows desktop software discovery, launch, UI Automation, scoped input, "
            "window-only screenshots, and clipboard. If a tool returns status='confirmation_required', show "
            "action_summary and risk_reason to the user and ONLY call confirm_pending_action(approval_id) after approval."
        ),
        lifespan=lifespan,
    )

    # ==================== Desktop Software Control (9 tools) ====================
    @mcp.tool(annotations=READ_ANN)
    async def app_list_windows(
        include_minimized: bool = True,
        include_hidden: bool = False,
        filter_app: str | None = None,
        filter_title: str | None = None,
    ) -> dict[str, Any]:
        """List desktop windows (visible by default; include_hidden=True or filter_* also finds tray-hidden app windows)."""
        timer = Timer()
        wins = await rt.desktop.list_windows(
            include_minimized=include_minimized,
            include_hidden=include_hidden,
            filter_app=filter_app,
            filter_title=filter_title,
        )
        rt.audit.record(
            module="desktop", tool="app_list_windows", decision="allow", ok=True,
            args={
                "include_minimized": include_minimized,
                "include_hidden": include_hidden,
                "filter_app": filter_app,
                "filter_title": filter_title,
            },
            duration_ms=timer.elapsed_ms(), extra={"count": len(wins)},
        )
        return {"count": len(wins), "windows": wins}

    @mcp.tool(annotations=READ_ANN)
    async def app_list_whitelist() -> dict[str, Any]:
        """List whitelisted apps, blocked apps, and current balanced-mode desktop settings."""
        pol = rt.config.policy
        return {
            "mode": pol.get("mode", "balanced"),
            "unlisted_app_policy": pol.get("unlisted_app_policy", "confirm"),
            "allowed_apps": pol.get("allowed_apps") or {},
            "blocked_apps": pol.get("blocked_apps") or [],
            "no_close_apps": pol.get("no_close_apps") or [],
        }

    @mcp.tool(annotations=WRITE_ANN)
    async def app_launch(
        app: str,
        args: list[str] | None = None,
        working_dir: str | None = None,
        wait_window_sec: float = 5.0,
    ) -> dict[str, Any]:
        """Launch a desktop application by whitelist alias (e.g. 'matlab', 'origin', 'notepad') or executable path."""
        return await rt.run_app_launch(app=app, args=args, working_dir=working_dir, wait_window_sec=wait_window_sec)

    @mcp.tool(annotations=WRITE_ANN)
    async def app_window_action(
        action: Literal["focus", "minimize", "maximize", "restore", "move_resize", "close"],
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> dict[str, Any]:
        """Focus, minimize, maximize, restore, move/resize, or close a desktop window (close requires confirmation)."""
        return await rt.run_window_action(
            action=action, hwnd=hwnd, app_name=app_name, title_contains=title_contains,
            x=x, y=y, width=width, height=height,
        )

    @mcp.tool(annotations=READ_ANN)
    async def app_inspect_ui(
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        max_depth: int = 4,
        max_nodes: int = 120,
        control_type: str | None = None,
        name_contains: str | None = None,
        interactive_only: bool = False,
    ) -> dict[str, Any]:
        """Inspect a window's UI Automation control tree and cache element_id handles (u0, u1, ...) for app_ui_act."""
        timer = Timer()
        win = await rt.desktop.resolve_window(hwnd=hwnd, app_name=app_name, title_contains=title_contains)
        decision = rt.policy.check_desktop_window(win["exe_name"], "observe")
        if decision.action == "deny":
            rt.audit.record(
                module="desktop", tool="app_inspect_ui", target_app=decision.target_app,
                decision="deny", risk_reason=decision.reason, args={"hwnd": win["hwnd"]},
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason,
            )
            return rt._deny_payload(decision)
        res = await rt.desktop.inspect_ui(
            hwnd=win["hwnd"], max_depth=max_depth, max_nodes=max_nodes,
            control_type=control_type, name_contains=name_contains, interactive_only=interactive_only,
        )
        rt.audit.record(
            module="desktop", tool="app_inspect_ui", target_app=decision.target_app,
            decision="allow", args={"hwnd": win["hwnd"], "max_depth": max_depth, "max_nodes": max_nodes},
            duration_ms=timer.elapsed_ms(), ok=True, extra={"count": res["count"]},
        )
        return {"window": {"hwnd": win["hwnd"], "exe_name": win["exe_name"], "title": win["title"]}, **res}

    @mcp.tool(annotations=WRITE_ANN)
    async def app_ui_act(
        action: Literal["invoke", "click", "double_click", "set_value", "toggle", "select", "expand", "collapse", "focus"],
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        element_id: str | None = None,
        name: str | None = None,
        automation_id: str | None = None,
        control_type: str | None = None,
        text: str | None = None,
    ) -> dict[str, Any]:
        """Act on a UI Automation element inside a window (high-risk labels like Delete/Pay trigger confirmation)."""
        return await rt.run_ui_act(
            action=action, hwnd=hwnd, app_name=app_name, title_contains=title_contains,
            element_id=element_id, name=name, automation_id=automation_id, control_type=control_type, text=text,
        )

    @mcp.tool(annotations=WRITE_ANN)
    async def app_input(
        action: Literal["type_text", "hotkey", "click_relative", "double_click_relative", "right_click_relative", "scroll"],
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        text: str | None = None,
        keys: list[str] | None = None,
        x: int | None = None,
        y: int | None = None,
        delta: int = -360,
        input_method: Literal["auto", "clipboard", "keystrokes"] = "auto",
    ) -> dict[str, Any]:
        """Send window-scoped text (auto uses IME-safe clipboard paste for CJK/multiline/long text), hotkeys, relative clicks, or scroll wheel events."""
        return await rt.run_app_input(
            action=action,
            hwnd=hwnd,
            app_name=app_name,
            title_contains=title_contains,
            text=text,
            keys=keys,
            x=x,
            y=y,
            delta=delta,
            input_method=input_method,
        )

    @mcp.tool(annotations=READ_ANN)
    async def app_screenshot(
        hwnd: int | None = None,
        app_name: str | None = None,
        title_contains: str | None = None,
        max_width: int = 1280,
        save_path: str | None = None,
    ) -> ToolResult:
        """Capture a PNG screenshot strictly of the target window (no full-desktop capture)."""
        timer = Timer()
        win = await rt.desktop.resolve_window(hwnd=hwnd, app_name=app_name, title_contains=title_contains)
        decision = rt.policy.check_desktop_window(win["exe_name"], "observe")
        if decision.action == "deny":
            denied = rt._deny_payload(decision)
            rt.audit.record(
                module="desktop", tool="app_screenshot", target_app=decision.target_app,
                decision="deny", risk_reason=decision.reason, args={"hwnd": win["hwnd"]},
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason,
            )
            return ToolResult(content=[TextContent(type="text", text=json.dumps(denied, ensure_ascii=False))], structured_content=denied)

        target_save = rt._resolve_screenshot_save_path(save_path)
        png_bytes, meta = await rt.desktop.capture_window_screenshot(
            hwnd=win["hwnd"], max_width=max_width, save_path=target_save
        )
        full_meta = {"status": "ok", "exe_name": win["exe_name"], "title": win["title"], **meta}
        rt.audit.record(
            module="desktop", tool="app_screenshot", target_app=decision.target_app,
            decision="allow", args={"hwnd": win["hwnd"], "max_width": max_width, "save_path": save_path},
            duration_ms=timer.elapsed_ms(), ok=True, extra={"bytes": meta["bytes"], "method": meta["method"]},
        )
        img_content = Image(data=png_bytes, format="png").to_image_content()
        return ToolResult(
            content=[TextContent(type="text", text=json.dumps(full_meta, ensure_ascii=False)), img_content],
            structured_content=full_meta,
        )

    @mcp.tool(annotations=WRITE_ANN)
    async def app_clipboard(
        action: Literal["read", "write"],
        text: str | None = None,
    ) -> dict[str, Any]:
        """Read or write the Windows clipboard (max 64 KB)."""
        timer = Timer()
        decision = rt.policy.check_clipboard(action)
        if decision.action == "deny":
            rt.audit.record(
                module="desktop", tool="app_clipboard", target_app="clipboard",
                decision="deny", risk_reason=decision.reason, args={"action": action},
                duration_ms=timer.elapsed_ms(), ok=False, error=decision.reason,
            )
            return rt._deny_payload(decision)
        res = await rt.desktop.clipboard_op(action=action, text=text)
        rt.audit.record(
            module="desktop", tool="app_clipboard", target_app="clipboard",
            decision="allow", args={"action": action, "length": len(text or "")},
            duration_ms=timer.elapsed_ms(), ok=True,
        )
        return {"status": "ok", **res}

    # ==================== Software MCP Adapter Bridge (8 tools) ====================
    @mcp.tool(annotations=READ_ANN)
    async def software_list_adapters() -> dict[str, Any]:
        """List registered professional software MCP adapters (matlab, origin, drawio, and custom entries)."""
        return {"adapters": rt.adapters.list_adapters(), "adapters_config_error": rt.config.adapters_error}

    @mcp.tool(annotations=READ_ANN)
    async def software_list_tools(adapter: str, live: bool = False) -> dict[str, Any]:
        """List tools exposed by a software adapter. live=False returns fast cached catalog; live=True starts the adapter."""
        tools = await rt.adapters.list_tools(adapter, live=live)
        return {"adapter": adapter, "source": "live" if live else "cached_or_live", "count": len(tools), "tools": tools}

    @mcp.tool(annotations=EXEC_ANN)
    async def software_call_tool(
        adapter: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Call any tool on a registered software MCP adapter with balanced policy checks and audit logging."""
        return await rt.run_adapter_tool(adapter=adapter, tool_name=tool_name, arguments=arguments)

    @mcp.tool(annotations=WRITE_ANN)
    async def software_adapter_control(
        adapter: str,
        action: Literal["start", "stop", "restart", "open_editor", "warm", "status"],
    ) -> dict[str, Any]:
        """Start, stop, restart, warm (background, supports adapter='all'), inspect status, or open web editor for a software MCP adapter."""
        timer = Timer()
        if action == "start":
            h = await rt.adapters.ensure_started(adapter)
            res = {"adapter": adapter, "status": h.status, "tool_count": len(h.tools), "child_pids": list(h.child_pids)}
        elif action == "stop":
            res = await rt.adapters.stop(adapter)
        elif action == "restart":
            res = await rt.adapters.restart(adapter)
        elif action == "open_editor":
            res = await rt.adapters.open_editor(adapter)
        elif action == "warm":
            res = await rt.adapters.warm_background(adapter)
        elif action == "status":
            all_adapters = rt.adapters.list_adapters()
            if adapter == "all":
                res = {"adapters": all_adapters}
            else:
                matches = [a for a in all_adapters if a["name"] == adapter]
                if not matches:
                    raise ValueError(f"Unknown adapter {adapter!r}.")
                res = matches[0]
        else:
            raise ValueError(f"Unsupported action: {action!r}")
        rt.audit.record(
            module=adapter, tool="software_adapter_control", target_app=adapter,
            decision="allow", args={"adapter": adapter, "action": action},
            duration_ms=timer.elapsed_ms(), ok=True,
        )
        return {"status_ok": True, **res}

    @mcp.tool(annotations=EXEC_ANN)
    async def matlab_eval(code: str, project_path: str | None = None) -> dict[str, Any]:
        """Evaluate MATLAB/Simulink code via the official MATLAB MCP adapter (scans for blocked/risky OS calls)."""
        args: dict[str, Any] = {"code": code}
        if project_path:
            args["project_path"] = project_path
        return await rt.run_adapter_tool(adapter="matlab", tool_name="evaluate_matlab_code", arguments=args)

    @mcp.tool(annotations=EXEC_ANN)
    async def matlab_run_script(
        action: Literal["check", "run", "test", "detect_toolboxes"],
        script_path: str | None = None,
    ) -> dict[str, Any]:
        """Static-check, run, or test a MATLAB script (.m/.p), or list installed toolboxes."""
        mapping = {
            "check": "check_matlab_code",
            "run": "run_matlab_file",
            "test": "run_matlab_test_file",
            "detect_toolboxes": "detect_matlab_toolboxes",
        }
        tool_name = mapping[action]
        args: dict[str, Any] = {}
        if action != "detect_toolboxes":
            if not script_path:
                raise ValueError(f"script_path is required for matlab_run_script(action={action!r}).")
            args["script_path"] = script_path
        return await rt.run_adapter_tool(adapter="matlab", tool_name=tool_name, arguments=args)

    @mcp.tool(annotations=WRITE_ANN)
    async def origin_run(
        tool_name: Literal[
            "origin_connect",
            "origin_create_worksheet",
            "origin_import_csv",
            "origin_list_session",
            "origin_create_plot",
            "origin_set_axes",
            "origin_export_graph",
            "origin_save_project",
        ],
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Invoke an Origin / OriginPro plotting tool via the local Origin COM MCP adapter."""
        return await rt.run_adapter_tool(adapter="origin", tool_name=tool_name, arguments=arguments)

    @mcp.tool(annotations=WRITE_ANN)
    async def drawio_run(
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Invoke any of the 30 draw.io MCP tools on the dedicated editor instance (http://localhost:3002/)."""
        return await rt.run_adapter_tool(adapter="drawio", tool_name=tool_name, arguments=arguments)

    # ==================== Security, Approval & Audit (4 tools) ====================
    @mcp.tool(annotations=WRITE_ANN)
    async def confirm_pending_action(approval_id: str) -> dict[str, Any]:
        """Execute a previously paused action ONLY AFTER explicit user approval (single-use approval_id, TTL 180s)."""
        timer = Timer()
        try:
            record = rt.approvals.consume(approval_id)
        except ApprovalError as exc:
            rt.audit.record(
                module="governance", tool="confirm_pending_action", decision="deny",
                risk_reason=str(exc), args={"approval_id": approval_id},
                duration_ms=timer.elapsed_ms(), ok=False, error=str(exc),
            )
            return {"status": "error", "message": str(exc)}
        res = await rt.execute_approved(record)
        rt.audit.record(
            module=record.get("module", "governance"), tool="confirm_pending_action",
            target_app=record.get("target_app"), decision="approved",
            risk_reason=record.get("risk_reason"), args={"approval_id": approval_id, "replayed_tool": record.get("tool")},
            duration_ms=timer.elapsed_ms(), ok=(res.get("status") != "denied"),
        )
        return {"approval_id": approval_id, "replayed_tool": record.get("tool"), "result": res}

    @mcp.tool(annotations=WRITE_ANN)
    async def cancel_pending_action(approval_id: str) -> dict[str, Any]:
        """Cancel and discard a pending approval_id."""
        cancelled = rt.approvals.cancel(approval_id)
        rt.audit.record(
            module="governance", tool="cancel_pending_action", decision="cancelled",
            args={"approval_id": approval_id}, ok=cancelled,
        )
        return {"approval_id": approval_id, "cancelled": cancelled}

    @mcp.tool(annotations=READ_ANN)
    async def policy_get() -> dict[str, Any]:
        """Return current balanced security policy summary, module toggles, and pending approvals."""
        pol = rt.config.policy
        return {
            "mode": pol.get("mode", "balanced"),
            "unlisted_app_policy": pol.get("unlisted_app_policy", "confirm"),
            "approval_ttl_seconds": pol.get("approval_ttl_seconds", 180),
            "modules": pol.get("modules") or {},
            "blocked_hotkeys": pol.get("blocked_hotkeys") or [],
            "confirm_hotkeys": pol.get("confirm_hotkeys") or [],
            "allowed_app_aliases": sorted((pol.get("allowed_apps") or {}).keys()),
            "blocked_apps": pol.get("blocked_apps") or [],
            "pending_approvals": rt.approvals.list_pending(),
            "policy_config_error": rt.config.policy_error,
        }

    @mcp.tool(annotations=READ_ANN)
    async def audit_recent(
        limit: int = 20,
        module: str | None = None,
        decision: str | None = None,
    ) -> dict[str, Any]:
        """Query the most recent audit log entries (secrets redacted)."""
        entries = rt.audit.read_recent(limit=limit, module=module, decision=decision)
        return {"log_path": str(rt.audit.log_path), "count": len(entries), "entries": entries}

    return mcp, rt
