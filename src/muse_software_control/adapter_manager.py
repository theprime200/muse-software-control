"""Lazy-spawned stdio MCP adapter manager with task-local anyio scopes and process-tree cleanup."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from .config import PluginConfig

_STRIP_ENV_KEYS = {"MUSE_APPS_API_KEY", "MUSE_APPS_KEY_FILE"}


def _taskkill_tree(pid: int) -> None:
    if pid <= 0:
        return
    try:
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except Exception:
        try:
            proc = psutil.Process(pid)
            for child in proc.children(recursive=True):
                child.kill()
            proc.kill()
        except Exception:
            pass


def _kill_port_listeners(ports: list[int]) -> list[int]:
    killed: list[int] = []
    if not ports:
        return killed
    port_set = {int(p) for p in ports}
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr and conn.laddr.port in port_set:
                pid = conn.pid or 0
                if pid and pid != os.getpid():
                    _taskkill_tree(pid)
                    killed.append(pid)
    except Exception:
        pass
    return killed


def _format_tool_result(result: Any) -> dict[str, Any]:
    content_out: list[dict[str, Any]] = []
    for block in getattr(result, "content", None) or []:
        btype = getattr(block, "type", type(block).__name__)
        if btype == "text":
            content_out.append({"type": "text", "text": getattr(block, "text", "")})
        elif btype == "image":
            data = getattr(block, "data", "")
            content_out.append(
                {
                    "type": "image",
                    "mimeType": getattr(block, "mimeType", None) or getattr(block, "mime_type", "image/png"),
                    "data_bytes_b64_len": len(data) if isinstance(data, str) else 0,
                }
            )
        else:
            content_out.append({"type": str(btype), "repr": str(block)[:400]})
    out: dict[str, Any] = {
        "isError": bool(
            result.is_error if hasattr(result, "is_error") else getattr(result, "isError", False)
        ),
        "content": content_out,
    }
    structured = (
        result.structured_content
        if hasattr(result, "structured_content")
        else getattr(result, "structuredContent", None)
    )
    if structured is not None:
        out["structuredContent"] = structured
    return out


@dataclass
class _RpcRequest:
    op: str
    args: dict[str, Any]
    future: asyncio.Future[Any]


@dataclass
class _AdapterHandle:
    name: str
    task: asyncio.Task[None] | None = None
    queue: asyncio.Queue[_RpcRequest] = field(default_factory=asyncio.Queue)
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    status: str = "stopped"
    last_error: str | None = None
    started_at: float | None = None
    last_used_at: float | None = None
    child_pids: list[int] = field(default_factory=list)
    managed_ports: list[int] = field(default_factory=list)
    tools: list[dict[str, Any]] = field(default_factory=list)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class AdapterManager:
    """Manages local stdio MCP software adapters (MATLAB, Origin, draw.io, custom)."""

    def __init__(self, config: PluginConfig) -> None:
        self.config = config
        self._handles: dict[str, _AdapterHandle] = {}
        self._reaper_task: asyncio.Task[None] | None = None
        self._warmup_tasks: list[asyncio.Task[None]] = []
        self._running_state_path: Path = config.running_adapters_path

    def _load_running_state(self) -> list[str]:
        if not self._running_state_path.exists():
            return []
        try:
            raw = json.loads(self._running_state_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                return [str(x) for x in raw if x]
        except Exception:
            pass
        return []

    def _save_running_state(self, names: list[str]) -> None:
        try:
            self._running_state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._running_state_path.with_name(f"{self._running_state_path.name}.{os.getpid()}.tmp")
            unique = sorted(set(str(x) for x in names if x))
            tmp.write_text(json.dumps(unique, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self._running_state_path)
        except Exception:
            pass

    def _mark_adapter_running(self, name: str) -> None:
        names = set(self._load_running_state())
        if name not in names:
            names.add(name)
            self._save_running_state(list(names))

    def _unmark_adapter_running(self, name: str) -> None:
        names = set(self._load_running_state())
        if name in names:
            names.discard(name)
            self._save_running_state(list(names))

    def schedule_startup_warmup(self) -> list[str]:
        """Warm enabled auto_start adapters and previously running adapters asynchronously."""
        root_cfg = self.config.adapters_root
        restore_flag = root_cfg.get("restore_running_adapters_on_startup", True)
        to_warm: set[str] = set()
        if restore_flag:
            to_warm.update(self._load_running_state())
        for name, cfg in self.config.adapters.items():
            if cfg.get("enabled", True) and cfg.get("auto_start", False):
                to_warm.add(name)
        started: list[str] = []
        for name in sorted(to_warm):
            cfg = self.config.adapters.get(name)
            if not cfg or not cfg.get("enabled", True):
                continue
            started.append(name)
            self._warmup_tasks.append(
                asyncio.create_task(self._warm_one(name), name=f"muse-warm-{name}")
            )
        return started

    async def _warm_one(self, name: str) -> None:
        try:
            await self.ensure_started(name)
        except asyncio.CancelledError:
            return
        except Exception:
            return

    async def warm_background(self, name: str) -> dict[str, Any]:
        targets = (
            [n for n, c in self.config.adapters.items() if c.get("enabled", True)]
            if name == "all"
            else [name]
        )
        scheduled: list[str] = []
        for target in targets:
            self._adapter_cfg(target)
            h = self._get_handle(target)
            if h.status == "running" and h.task and not h.task.done():
                continue
            self._warmup_tasks.append(
                asyncio.create_task(self._warm_one(target), name=f"muse-warm-{target}")
            )
            scheduled.append(target)
        return {"action": "warm", "scheduled": scheduled, "adapters": self.list_adapters()}

    def _get_handle(self, name: str) -> _AdapterHandle:
        if name not in self._handles:
            self._handles[name] = _AdapterHandle(name=name)
        return self._handles[name]

    def _adapter_cfg(self, name: str) -> dict[str, Any]:
        cfg = self.config.adapters.get(name)
        if not cfg:
            raise ValueError(f"Unknown adapter {name!r}. Available: {list(self.config.adapters)}")
        return cfg

    def start_reaper(self) -> None:
        if self._reaper_task is None or self._reaper_task.done():
            self._reaper_task = asyncio.create_task(self._reaper_loop(), name="muse-adapter-reaper")

    async def _reaper_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(60)
                now = time.monotonic()
                for name, h in list(self._handles.items()):
                    if h.status != "running" or h.last_used_at is None:
                        continue
                    cfg = self.config.adapters.get(name) or {}
                    idle_limit = float(cfg.get("idle_timeout_sec") or 1800)
                    if idle_limit > 0 and (now - h.last_used_at) > idle_limit:
                        await self.stop(name)
        except asyncio.CancelledError:
            return

    def list_adapters(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for name, cfg in self.config.adapters.items():
            h = self._handles.get(name)
            cached = cfg.get("cached_tools") or []
            live_tools = h.tools if h and h.tools else None
            out.append(
                {
                    "name": name,
                    "enabled": bool(cfg.get("enabled", True)),
                    "description": cfg.get("description", ""),
                    "status": h.status if h else "stopped",
                    "last_error": h.last_error if h else None,
                    "tool_count": len(live_tools) if live_tools is not None else len(cached),
                    "tools_source": "live" if live_tools is not None else "cached",
                    "editor_url": cfg.get("editor_url") or None,
                    "managed_ports": cfg.get("managed_ports") or [],
                    "child_pids": list(h.child_pids) if h else [],
                    "idle_seconds": round(time.monotonic() - h.last_used_at, 1)
                    if (h and h.status == "running" and h.last_used_at)
                    else None,
                }
            )
        return out

    def is_tool_read_only(self, adapter_name: str, tool_name: str) -> bool:
        cfg = self.config.adapters.get(adapter_name) or {}
        if tool_name in set(cfg.get("read_only_tools") or []):
            return True
        h = self._handles.get(adapter_name)
        if h:
            for t in h.tools:
                if t.get("name") == tool_name and t.get("read_only") is True:
                    return True
        for t in cfg.get("cached_tools") or []:
            if t.get("name") == tool_name and t.get("read_only") is True:
                return True
        return False

    def _build_env(self, extra: dict[str, Any] | None) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k.upper() not in _STRIP_ENV_KEYS}
        if isinstance(extra, dict):
            for k, v in extra.items():
                if v is not None:
                    env[str(k)] = str(v)
        return env

    async def _worker(self, handle: _AdapterHandle, cfg: dict[str, Any]) -> None:
        me = psutil.Process(os.getpid())
        before_children = {p.pid for p in me.children(recursive=False)}
        handle.managed_ports = [int(p) for p in (cfg.get("managed_ports") or [])]

        params = StdioServerParameters(
            command=str(cfg["command"]),
            args=[str(a) for a in (cfg.get("args") or [])],
            env=self._build_env(cfg.get("env")),
            cwd=str(cfg["cwd"]) if cfg.get("cwd") else None,
        )
        # Log adapter stderr to a dedicated file in the logs directory.
        from .config import LOGS_DIR

        err_log_dir = self.config.policy.get("audit", {}).get("log_path", "")
        err_fh = None
        try:
            from pathlib import Path

            log_dir = Path(err_log_dir).parent if err_log_dir else LOGS_DIR
            log_file = log_dir / f"adapter-{handle.name}.err.log"
            log_file.parent.mkdir(parents=True, exist_ok=True)
            err_fh = log_file.open("a", encoding="utf-8", errors="replace")
        except OSError:
            err_fh = None

        try:
            async with stdio_client(params, errlog=err_fh or os.sys.stderr) as (read, write):
                try:
                    after_children = {p.pid for p in me.children(recursive=False)}
                    handle.child_pids = sorted(after_children - before_children)
                except Exception:
                    handle.child_pids = []

                async with ClientSession(read, write) as session:
                    startup_timeout = float(cfg.get("startup_timeout_sec") or 25)
                    await asyncio.wait_for(session.initialize(), timeout=startup_timeout)
                    listed = await asyncio.wait_for(session.list_tools(), timeout=startup_timeout)
                    tools_meta: list[dict[str, Any]] = []
                    for t in getattr(listed, "tools", None) or []:
                        ann = getattr(t, "annotations", None)
                        ro = bool(
                            ann.read_only_hint
                            if (ann is not None and hasattr(ann, "read_only_hint"))
                            else getattr(ann, "readOnlyHint", False)
                        )
                        if t.name in set(cfg.get("read_only_tools") or []):
                            ro = True
                        schema = (
                            t.input_schema
                            if hasattr(t, "input_schema")
                            else getattr(t, "inputSchema", None)
                        )
                        tools_meta.append(
                            {
                                "name": t.name,
                                "description": (getattr(t, "description", "") or "")[:400],
                                "read_only": ro,
                                "inputSchema": schema or {},
                            }
                        )
                    handle.tools = tools_meta
                    handle.status = "running"
                    handle.last_error = None
                    handle.started_at = time.monotonic()
                    handle.last_used_at = time.monotonic()
                    handle.ready.set()

                    while True:
                        req = await handle.queue.get()
                        if req.op == "stop":
                            if not req.future.done():
                                req.future.set_result(True)
                            break
                        try:
                            handle.last_used_at = time.monotonic()
                            if req.op == "list_tools":
                                if not req.future.done():
                                    req.future.set_result(list(handle.tools))
                            elif req.op == "call_tool":
                                timeout = float(cfg.get("call_timeout_sec") or 120)
                                res = await asyncio.wait_for(
                                    session.call_tool(req.args["tool_name"], req.args.get("arguments") or {}),
                                    timeout=timeout,
                                )
                                formatted = _format_tool_result(res)
                                if not req.future.done():
                                    req.future.set_result(formatted)
                            else:
                                raise ValueError(f"Unknown RPC op: {req.op}")
                        except Exception as exc:
                            if not req.future.done():
                                req.future.set_exception(exc)
        except Exception as exc:
            handle.last_error = str(exc)
            handle.status = "error"
            if not handle.ready.is_set():
                handle.ready.set()
        finally:
            if handle.status == "running":
                handle.status = "stopped"
            # Drain any waiting requests.
            while not handle.queue.empty():
                try:
                    pending = handle.queue.get_nowait()
                    if not pending.future.done():
                        pending.future.set_exception(
                            RuntimeError(f"Adapter '{handle.name}' stopped: {handle.last_error or 'closed'}")
                        )
                except asyncio.QueueEmpty:
                    break
            for pid in list(handle.child_pids):
                _taskkill_tree(pid)
            handle.child_pids = []
            _kill_port_listeners(handle.managed_ports)
            if err_fh is not None:
                try:
                    err_fh.close()
                except Exception:
                    pass

    async def ensure_started(self, name: str) -> _AdapterHandle:
        cfg = self._adapter_cfg(name)
        if not cfg.get("enabled", True):
            raise RuntimeError(f"Adapter '{name}' is disabled in adapters.json.")
        h = self._get_handle(name)
        async with h.lock:
            if h.status == "running" and h.task and not h.task.done():
                return h
            if h.task and not h.task.done():
                await self._stop_unlocked(h)
            # Clear stale listeners on managed ports (e.g. leftover drawio-mcp-server) before spawn.
            ports = [int(p) for p in (cfg.get("managed_ports") or [])]
            if ports:
                _kill_port_listeners(ports)
            h.ready = asyncio.Event()
            h.queue = asyncio.Queue()
            h.status = "starting"
            h.last_error = None
            h.task = asyncio.create_task(self._worker(h, cfg), name=f"muse-adapter-{name}")
            startup_timeout = float(cfg.get("startup_timeout_sec") or 30) + 10.0
            await asyncio.wait_for(h.ready.wait(), timeout=startup_timeout)
            if h.status != "running":
                raise RuntimeError(
                    f"Adapter '{name}' failed to start: {h.last_error or 'unknown error'}"
                )
            self._mark_adapter_running(name)
            return h

    async def list_tools(self, name: str, *, live: bool = True) -> list[dict[str, Any]]:
        cfg = self._adapter_cfg(name)
        h = self._handles.get(name)
        if not live:
            return list(h.tools) if (h and h.tools) else list(cfg.get("cached_tools") or [])
        h = await self.ensure_started(name)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        await h.queue.put(_RpcRequest(op="list_tools", args={}, future=fut))
        return await fut

    async def call_tool(self, name: str, tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        h = await self.ensure_started(name)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        await h.queue.put(
            _RpcRequest(op="call_tool", args={"tool_name": tool_name, "arguments": arguments or {}}, future=fut)
        )
        return await fut

    async def _stop_unlocked(self, h: _AdapterHandle) -> None:
        pids = list(h.child_pids)
        ports = list(h.managed_ports)
        if h.task and not h.task.done():
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[Any] = loop.create_future()
            try:
                await h.queue.put(_RpcRequest(op="stop", args={}, future=fut))
                await asyncio.wait_for(h.task, timeout=6.0)
            except Exception:
                h.task.cancel()
                try:
                    await asyncio.wait_for(h.task, timeout=3.0)
                except Exception:
                    pass
        for pid in pids:
            _taskkill_tree(pid)
        _kill_port_listeners(ports)
        h.status = "stopped"
        h.child_pids = []
        h.last_used_at = None

    async def stop(self, name: str) -> dict[str, Any]:
        self._adapter_cfg(name)
        h = self._get_handle(name)
        async with h.lock:
            await self._stop_unlocked(h)
        self._unmark_adapter_running(name)
        return {"adapter": name, "status": "stopped"}

    async def restart(self, name: str) -> dict[str, Any]:
        await self.stop(name)
        h = await self.ensure_started(name)
        return {"adapter": name, "status": h.status, "tool_count": len(h.tools), "child_pids": list(h.child_pids)}

    async def open_editor(self, name: str) -> dict[str, Any]:
        cfg = self._adapter_cfg(name)
        url = str(cfg.get("editor_url") or "").strip()
        if not url:
            raise ValueError(f"Adapter '{name}' has no configured editor_url.")
        h = await self.ensure_started(name)
        try:
            os.startfile(url)
        except Exception as exc:
            raise RuntimeError(f"Started adapter '{name}' but failed to open browser {url}: {exc}") from exc
        return {"adapter": name, "status": h.status, "editor_url": url, "opened": True}

    async def shutdown_all(self) -> None:
        if self._reaper_task and not self._reaper_task.done():
            self._reaper_task.cancel()
            try:
                await self._reaper_task
            except asyncio.CancelledError:
                pass
        for t in list(self._warmup_tasks):
            if not t.done():
                t.cancel()
        if self._warmup_tasks:
            await asyncio.gather(*self._warmup_tasks, return_exceptions=True)
            self._warmup_tasks.clear()
        # Preserve running_adapters.json on graceful shutdown so the next startup restores warm adapters.
        for name in list(self._handles.keys()):
            try:
                h = self._handles[name]
                async with h.lock:
                    await self._stop_unlocked(h)
            except Exception:
                pass
