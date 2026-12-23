"""CLI entrypoint for muse-software-control (Streamable HTTP with Bearer auth or stdio)."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import uvicorn
from starlette.middleware import Middleware

from .config import DEFAULT_KEY_FILE, PluginConfig
from .http_auth import BearerAuthMiddleware
from .server import create_server


def _load_api_key(key_file: str | None) -> str:
    env_key = (os.getenv("MUSE_APPS_API_KEY") or "").strip()
    if env_key:
        return env_key
    target = key_file or os.getenv("MUSE_APPS_KEY_FILE") or DEFAULT_KEY_FILE
    path = Path(target)
    if not path.is_file():
        raise FileNotFoundError(
            f"API key file not found: {path}. Run scripts\\install.ps1 or provide --key-file."
        )
    key = path.read_text(encoding="utf-8-sig").strip()
    if len(key) < 16:
        raise ValueError(f"API key in {path} is unexpectedly short.")
    return key


def main() -> None:
    parser = argparse.ArgumentParser(description="Muse Software Control MCP Server")
    parser.add_argument("--transport", choices=["streamable-http", "stdio"], default="streamable-http")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18002)
    parser.add_argument("--path", default="/mcp")
    parser.add_argument("--key-file", default=None)
    parser.add_argument("--policy-file", default=None)
    parser.add_argument("--adapters-file", default=None)
    args = parser.parse_args()

    cfg = PluginConfig(
        policy_path=Path(args.policy_file) if args.policy_file else None,
        adapters_path=Path(args.adapters_file) if args.adapters_file else None,
    )
    mcp, _rt = create_server(cfg)

    if args.transport == "stdio":
        mcp.run(transport="stdio")
        return

    api_key = _load_api_key(args.key_file)
    app = mcp.http_app(
        path=args.path,
        transport="streamable-http",
        stateless_http=False,
        json_response=False,
        host_origin_protection=True,
        allowed_hosts=cfg.allowed_hosts(),
        middleware=[Middleware(BearerAuthMiddleware, api_key=api_key)],
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info", access_log=False)


if __name__ == "__main__":
    main()
