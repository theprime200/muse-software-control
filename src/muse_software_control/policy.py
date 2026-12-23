"""Balanced security policy evaluator for desktop control and software MCP adapters."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .config import PluginConfig

DecisionAction = Literal["allow", "confirm", "deny"]

_KEY_ALIASES = {
    "control": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl",
    "ctrl": "ctrl",
    "alt": "alt",
    "menu": "alt",
    "lalt": "alt",
    "ralt": "alt",
    "shift": "shift",
    "lshift": "shift",
    "rshift": "shift",
    "win": "win",
    "lwin": "win",
    "rwin": "win",
    "meta": "win",
    "super": "win",
    "windows": "win",
    "del": "delete",
    "delete": "delete",
    "esc": "escape",
    "escape": "escape",
    "return": "enter",
    "enter": "enter",
}
_MOD_ORDER = {"ctrl": 0, "alt": 1, "shift": 2, "win": 3}


def normalize_hotkey(keys: list[str] | str) -> str:
    """Normalize key combos like ['Control', 'Alt', 'Del'] -> 'ctrl+alt+delete'."""
    parts = [p.strip() for p in keys.split("+")] if isinstance(keys, str) else list(keys)
    norm = []
    for p in parts:
        token = str(p).strip().lower()
        if not token:
            continue
        norm.append(_KEY_ALIASES.get(token, token))
    mods = sorted({k for k in norm if k in _MOD_ORDER}, key=lambda k: _MOD_ORDER[k])
    others = [k for k in norm if k not in _MOD_ORDER]
    return "+".join([*mods, *others])


@dataclass(frozen=True)
class PolicyDecision:
    action: DecisionAction
    risk_level: Literal["low", "medium", "high", "blocked"]
    reason: str
    target_app: str | None = None


class PolicyEngine:
    """Evaluates balanced security policy rules for every tool invocation."""

    def __init__(self, config: PluginConfig) -> None:
        self.config = config

    def _policy(self) -> dict[str, Any]:
        return self.config.policy

    def _mode(self) -> str:
        return str(self._policy().get("mode") or "balanced").lower()

    def _module_cfg(self, module: str) -> dict[str, Any]:
        modules = self._policy().get("modules") or {}
        cfg = modules.get(module)
        return cfg if isinstance(cfg, dict) else {"enabled": True, "allow_read": True, "allow_write": True}

    def check_module_enabled(self, module: str) -> PolicyDecision | None:
        cfg = self._module_cfg(module)
        if not cfg.get("enabled", True):
            return PolicyDecision(
                action="deny",
                risk_level="blocked",
                reason=f"Module '{module}' is disabled in policy.json.",
                target_app=module,
            )
        return None

    def check_desktop_window(
        self,
        exe_or_alias: str,
        capability: Literal["observe", "control", "launch", "close"],
    ) -> PolicyDecision:
        disabled = self.check_module_enabled("desktop")
        if disabled:
            return disabled
        desk_cfg = self._module_cfg("desktop")
        if capability == "observe" and not desk_cfg.get("allow_read", True):
            return PolicyDecision("deny", "blocked", "desktop.allow_read is disabled.", exe_or_alias)
        if capability in ("control", "close") and not desk_cfg.get("allow_control", True):
            return PolicyDecision("deny", "blocked", "desktop.allow_control is disabled.", exe_or_alias)
        if capability == "launch" and not desk_cfg.get("allow_launch", True):
            return PolicyDecision("deny", "blocked", "desktop.allow_launch is disabled.", exe_or_alias)

        policy = self._policy()
        exe_base = Path(exe_or_alias).name.strip().lower() if exe_or_alias else ""
        blocked = {str(x).lower() for x in (policy.get("blocked_apps") or [])}
        no_close = {str(x).lower() for x in (policy.get("no_close_apps") or [])}

        if exe_base in blocked:
            return PolicyDecision(
                action="deny",
                risk_level="blocked",
                reason=f"Application '{exe_base}' is hard-blocked by security policy.",
                target_app=exe_base,
            )

        alias, entry = self.config.resolve_app_entry(exe_or_alias)
        if alias and entry:
            for e in entry.get("executables") or []:
                if str(e).lower() in blocked:
                    return PolicyDecision(
                        "deny", "blocked", f"Application '{alias}' maps to blocked exe '{e}'.", alias
                    )
            if capability == "close":
                exes_low = {str(e).lower() for e in (entry.get("executables") or [])}
                if exe_base in no_close or (exes_low & no_close):
                    return PolicyDecision(
                        "deny", "blocked", f"Closing protected system/host app '{exe_base}' is forbidden.", alias
                    )
            caps = entry.get("capabilities") or {}
            cap_val = caps.get(capability)
            if cap_val is True:
                if self._mode() == "strict" and capability != "observe":
                    return PolicyDecision(
                        "confirm", "medium", f"Strict mode requires confirmation for '{capability}' on '{alias}'.", alias
                    )
                return PolicyDecision("allow", "low", f"Allowed '{capability}' on whitelisted app '{alias}'.", alias)
            if cap_val is False:
                if capability == "close":
                    return PolicyDecision(
                        "confirm", "high", f"Closing '{alias}' requires user confirmation in balanced mode.", alias
                    )
                return PolicyDecision(
                    "confirm", "medium", f"Capability '{capability}' on '{alias}' requires user confirmation.", alias
                )

        # App is not in whitelist
        if capability == "close" and exe_base in no_close:
            return PolicyDecision(
                "deny", "blocked", f"Closing protected system/host app '{exe_base}' is forbidden.", exe_base
            )
        if capability == "observe":
            return PolicyDecision("allow", "low", f"Observing non-blocked app '{exe_base}'.", exe_base)

        unlisted = str(policy.get("unlisted_app_policy") or "confirm").lower()
        if unlisted == "deny":
            return PolicyDecision(
                "deny", "blocked", f"App '{exe_base}' is not in allowed_apps whitelist (unlisted_app_policy=deny).", exe_base
            )
        if unlisted == "allow" and self._mode() != "strict" and capability != "close":
            return PolicyDecision("allow", "medium", f"Allowed '{capability}' on unlisted app '{exe_base}'.", exe_base)
        return PolicyDecision(
            "confirm",
            "high" if capability == "close" else "medium",
            f"App '{exe_base}' is not in allowed_apps whitelist; '{capability}' requires user confirmation.",
            exe_base,
        )

    def check_hotkey(self, exe_name: str, keys: list[str] | str) -> PolicyDecision:
        base = self.check_desktop_window(exe_name, "control")
        if base.action == "deny":
            return base
        combo = normalize_hotkey(keys)
        policy = self._policy()
        blocked = {normalize_hotkey(k) for k in (policy.get("blocked_hotkeys") or [])}
        confirm = {normalize_hotkey(k) for k in (policy.get("confirm_hotkeys") or [])}
        if combo in blocked:
            return PolicyDecision(
                "deny", "blocked", f"Hotkey '{combo}' is blocked by security policy.", base.target_app
            )
        if combo in confirm:
            return PolicyDecision(
                "confirm", "high", f"Hotkey '{combo}' is potentially destructive and requires confirmation.", base.target_app
            )
        return base

    def check_ui_element_action(
        self,
        exe_name: str,
        action: str,
        element_name: str | None,
        control_type: str | None = None,
    ) -> PolicyDecision:
        base = self.check_desktop_window(exe_name, "control")
        if base.action == "deny":
            return base
        label = (element_name or "").strip().lower()
        if label and action.lower() in ("invoke", "click", "double_click", "toggle", "select"):
            for kw in self._policy().get("high_risk_ui_keywords") or []:
                kw_low = str(kw).strip().lower()
                if not kw_low:
                    continue
                if kw_low.isascii():
                    if re.search(rf"\b{re.escape(kw_low)}\b", label):
                        return PolicyDecision(
                            "confirm",
                            "high",
                            f"UI element '{element_name}' ({control_type or 'control'}) matches high-risk keyword '{kw}'.",
                            base.target_app,
                        )
                elif kw_low in label:
                    return PolicyDecision(
                        "confirm",
                        "high",
                        f"UI element '{element_name}' ({control_type or 'control'}) matches high-risk keyword '{kw}'.",
                        base.target_app,
                    )
        return base

    def check_clipboard(self, action: Literal["read", "write"]) -> PolicyDecision:
        disabled = self.check_module_enabled("desktop")
        if disabled:
            return disabled
        desk_cfg = self._module_cfg("desktop")
        flag = "allow_clipboard_read" if action == "read" else "allow_clipboard_write"
        if not desk_cfg.get(flag, True):
            return PolicyDecision("deny", "blocked", f"desktop.{flag} is disabled.", "clipboard")
        if self._mode() == "strict":
            return PolicyDecision("confirm", "medium", f"Clipboard {action} requires confirmation in strict mode.", "clipboard")
        return PolicyDecision("allow", "low", f"Clipboard {action} allowed.", "clipboard")

    def _scan_matlab_code(self, code: str, source_label: str) -> PolicyDecision | None:
        cfg = self._module_cfg("matlab")
        for pat in cfg.get("blocked_code_patterns") or []:
            try:
                if re.search(pat, code):
                    return PolicyDecision(
                        "deny",
                        "blocked",
                        f"MATLAB {source_label} matches blocked pattern: {pat}",
                        "matlab",
                    )
            except re.error:
                continue
        for pat in cfg.get("confirm_code_patterns") or []:
            try:
                if re.search(pat, code):
                    return PolicyDecision(
                        "confirm",
                        "high",
                        f"MATLAB {source_label} contains potentially risky OS/file call matching: {pat}",
                        "matlab",
                    )
            except re.error:
                continue
        return None

    def check_adapter_call(
        self,
        adapter_name: str,
        tool_name: str,
        arguments: dict[str, Any] | None,
        *,
        is_read_only: bool = False,
    ) -> PolicyDecision:
        adapters = self.config.adapters
        adapter_cfg = adapters.get(adapter_name)
        if not adapter_cfg:
            return PolicyDecision("deny", "blocked", f"Unknown software adapter '{adapter_name}'.", adapter_name)
        if not adapter_cfg.get("enabled", True):
            return PolicyDecision("deny", "blocked", f"Adapter '{adapter_name}' is disabled in adapters.json.", adapter_name)

        disabled = self.check_module_enabled(adapter_name)
        if disabled:
            return disabled

        mod_cfg = self._module_cfg(adapter_name)
        if is_read_only:
            if not mod_cfg.get("allow_read", True):
                return PolicyDecision("deny", "blocked", f"{adapter_name}.allow_read is disabled.", adapter_name)
            return PolicyDecision("allow", "low", f"Read-only tool '{adapter_name}.{tool_name}' allowed.", adapter_name)

        write_key = "allow_exec" if adapter_name == "matlab" else "allow_write"
        if not mod_cfg.get(write_key, True):
            return PolicyDecision("deny", "blocked", f"{adapter_name}.{write_key} is disabled.", adapter_name)

        args = arguments or {}
        if adapter_name == "matlab":
            if tool_name == "evaluate_matlab_code":
                code = str(args.get("code") or "")
                scan = self._scan_matlab_code(code, "code")
                if scan:
                    return scan
            elif tool_name in ("run_matlab_file", "run_matlab_test_file"):
                script_path = args.get("script_path")
                if script_path:
                    p = Path(str(script_path))
                    if p.suffix.lower() == ".m" and p.is_file() and p.stat().st_size <= 2_000_000:
                        try:
                            text = p.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            text = ""
                        scan = self._scan_matlab_code(text, f"script '{p.name}'")
                        if scan:
                            return scan

        if self._mode() == "strict":
            return PolicyDecision(
                "confirm", "medium", f"Strict mode requires confirmation for '{adapter_name}.{tool_name}'.", adapter_name
            )
        return PolicyDecision("allow", "low", f"Tool '{adapter_name}.{tool_name}' allowed in balanced mode.", adapter_name)

    def approval_ttl(self) -> int:
        return int(self._policy().get("approval_ttl_seconds") or 180)
