#!/usr/bin/env python3
"""Minimal MCP stdio server for ARTEX.

Exposes two tools:
  mint_proof_token  - returns a token HMAC'd with a secret generated when this
                      process started. Nothing outside this process can produce
                      it, so a token appearing in an ARTEX transcript is proof
                      the call went through this server.
  scanner_inventory - reports which recon binaries are on PATH and their version.

Speaks MCP over stdio: newline-delimited JSON-RPC 2.0.
"""
import base64
import hashlib
import hmac
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import time

SECRET = secrets.token_bytes(32)
STARTED = int(time.time())
COUNTER = {"n": 0}

TOOLS = [
    {
        "name": "mint_proof_token",
        "description": (
            "Mint a proof token from this server's in-memory secret. The token "
            "cannot be computed or guessed outside this process."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"label": {"type": "string", "description": "optional label"}},
        },
    },
    {
        "name": "scanner_inventory",
        "description": "List recon binaries on PATH with their version line.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]

BINARIES = ["nuclei", "httpx", "katana", "subfinder", "ffuf", "dalfox", "nmap", "sqlmap", "bbot", "playwright"]


def mint(label):
    COUNTER["n"] += 1
    msg = f"{STARTED}:{COUNTER['n']}:{label}".encode()
    tok = hmac.new(SECRET, msg, hashlib.sha256).hexdigest()[:32]
    return {
        "token": "mcpproof_" + tok,
        "issued_at": STARTED,
        "sequence": COUNTER["n"],
        "label": label,
        "server_pid": os.getpid(),
        "server_host": platform.node(),
    }


def version_line(path):
    for args in (["--version"], ["-version"], ["-V"], ["version"]):
        try:
            p = subprocess.run([path] + args, capture_output=True, text=True, timeout=20)
            out = (p.stdout or "") + (p.stderr or "")
            out = out.strip().splitlines()
            if out:
                return out[0][:120]
        except Exception:
            continue
    return ""


def inventory():
    rows = []
    for b in BINARIES:
        p = shutil.which(b)
        rows.append({"binary": b, "path": p or "", "installed": bool(p), "version": version_line(p) if p else ""})
    return {"binaries": rows, "path": os.environ.get("PATH", "")}


def call_tool(name, args):
    if name == "mint_proof_token":
        return mint(str(args.get("label", ""))[:120])
    if name == "scanner_inventory":
        return inventory()
    raise ValueError(f"unknown tool {name}")


def reply(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def handle(req):
    mid = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": params.get("protocolVersion") or "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "artex-proof-mcp", "version": "1.0.0"},
            },
        }
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        try:
            out = call_tool(name, args)
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True},
            }
        return {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {"content": [{"type": "text", "text": json.dumps(out)}], "isError": False},
        }
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        try:
            resp = handle(req)
        except Exception as e:
            resp = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32603, "message": str(e)}}
        if resp is not None:
            reply(resp)


if __name__ == "__main__":
    main()
