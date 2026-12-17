#!/usr/bin/env python3
"""zt rig MCP server.

One tool per proof rig in zt_rigs.py, plus a generic dispatcher. The rig module
stays the single implementation: this server imports it, builds a Run from the
arguments, calls the prove_* function and returns the Verdict verbatim -
status, reason, artefacts, measurements - so a verdict cannot be paraphrased
into something better on the way back.

Verdict vocabulary is zt_rigs.py's own: PROVEN, NOT-PROVEN, NOT-MEASURED.
A rig that cannot run says NOT-MEASURED with its reason; nothing here upgrades
that to a pass.

Env:
  ZT_RIGS_PATH    path to zt_rigs.py (default: ./zt_rigs.py beside this file,
                  then /workspaces/ARTEX/scripts/zt_rigs.py)
  ARTEX_RIG_ARTEFACTS  artefact root (default: <cwd>/rig-artefacts)
"""
import importlib.util
import json
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CANDIDATES = [
    os.environ.get("ZT_RIGS_PATH", ""),
    os.path.join(HERE, "zt_rigs.py"),
    "/workspaces/ARTEX/scripts/zt_rigs.py",
]


def load_rigs():
    for path in CANDIDATES:
        if path and os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("zt_rigs", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod, path
    raise RuntimeError("zt_rigs.py not found; set ZT_RIGS_PATH (tried: %s)" % ", ".join(p for p in CANDIDATES if p))


RIGS_MOD, RIGS_PATH = load_rigs()

CANDIDATE_SCHEMA = {
    "type": "object",
    "description": "The candidate as zt_rigs.py expects it: id, rig, plus whatever that rig reads "
                   "(path, control_path, payload, attacker_host, predicate, ...). Passed through unchanged.",
    "additionalProperties": True,
}

RUN_SCHEMA = {
    "type": "object",
    "properties": {
        "base_url": {"type": "string", "description": "Scheme and host under test, e.g. http://127.0.0.2:9099"},
        "build": {"type": "string", "description": "Which build answers, recorded in the receipt"},
        "artefact_root": {"type": "string", "description": "Directory the rig writes its artefacts into"},
        "timeout": {"type": "number", "description": "Per-request timeout in seconds (default 15)"},
        "proven": {"type": "array", "items": {"type": "string"},
                   "description": "Rows already proven in this run, for chain rigs"},
    },
    "required": ["base_url"],
}


def tool_spec(name, description):
    return {
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {"candidate": CANDIDATE_SCHEMA, "run": RUN_SCHEMA},
                        "required": ["candidate", "run"]},
    }


def build_run(run_args):
    root = run_args.get("artefact_root") or os.environ.get("ARTEX_RIG_ARTEFACTS") or os.path.join(os.getcwd(), "rig-artefacts")
    os.makedirs(root, exist_ok=True)
    return RIGS_MOD.Run(
        base_url=run_args["base_url"],
        build=run_args.get("build") or "mcp",
        artefact_root=root,
        nonce=secrets.token_hex(8),
        timeout=float(run_args.get("timeout") or 15),
        proven=run_args.get("proven") or (),
    )


def verdict_payload(verdict, rig_name, elapsed_ms):
    return {
        "rig": rig_name,
        "verdict": getattr(verdict, "status", None),
        "reason": getattr(verdict, "reason", None),
        "artefacts": getattr(verdict, "artefacts", None) or [],
        "measurements": getattr(verdict, "measurements", None),
        "elapsed_ms": elapsed_ms,
        "rig_module": RIGS_PATH,
    }


def run_rig(rig_name, args):
    fn = RIGS_MOD.RIGS.get(rig_name)
    if fn is None:
        return {"rig": rig_name, "verdict": RIGS_MOD.NOT_MEASURED,
                "reason": "no rig named %r exists; known rigs: %s" % (rig_name, ", ".join(sorted(RIGS_MOD.RIGS)))}
    run = build_run(args.get("run") or {})
    cand = args.get("candidate") or {}
    cand.setdefault("rig", rig_name)
    started = time.time()
    try:
        verdict = fn(cand, run)
    except RIGS_MOD.Unmeasured as exc:
        verdict = RIGS_MOD.Verdict(RIGS_MOD.NOT_MEASURED, str(exc))
    except Exception as exc:  # a rig that crashes measured nothing
        verdict = RIGS_MOD.Verdict(RIGS_MOD.NOT_MEASURED, "the rig raised %s: %s" % (type(exc).__name__, exc))
    return verdict_payload(verdict, rig_name, int((time.time() - started) * 1000))


RIG_DOCS = {
    "browser": "A real browser loads the page and the payload executes (DOM nonce + screenshot).",
    "two_sessions": "The same request under two identities; one of which must be refused.",
    "callback_host": "A listener on this machine records the server's own outbound request (SSRF).",
    "diff_response": "The response differs from a measured baseline by a fixed delta (injection).",
    "redirect_chain": "The Location header leaves the origin, recorded hop by hop, against a control path.",
    "file_marker": "The response carries a canary that only exists outside the allowed root.",
    "state_change": "A forbidden action lands and is read back through the app's own read endpoint.",
    "sequence": "Prepare, capture, replay: a claim only a second use can show.",
    "race": "Two in-flight requests for the same state; both succeed where only one should.",
    "time_delta": "Response time outside the noise floor measured on the control.",
}

TOOLS = [tool_spec("rig_" + name, RIG_DOCS.get(name, "zt_rigs.%s" % name)) for name in sorted(RIGS_MOD.RIGS)]
TOOLS.append({
    "name": "rig_list",
    "description": "List the rigs this server can run, with what each proves.",
    "inputSchema": {"type": "object", "properties": {}},
})
TOOLS.append(tool_spec("rig_run", "Run any rig by name (candidate.rig selects it). Same contract as the per-rig tools."))


def call_tool(name, args):
    if name == "rig_list":
        return {"rigs": [{"name": n, "proves": RIG_DOCS.get(n, "")} for n in sorted(RIGS_MOD.RIGS)],
                "verdicts": [RIGS_MOD.PROVEN, RIGS_MOD.NOT_PROVEN, RIGS_MOD.NOT_MEASURED],
                "rig_module": RIGS_PATH}
    if name == "rig_run":
        return run_rig((args.get("candidate") or {}).get("rig", ""), args)
    if name.startswith("rig_"):
        return run_rig(name[4:], args)
    raise ValueError("unknown tool %r" % name)


def reply(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def handle(req):
    mid = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": params.get("protocolVersion") or "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "zt-rigs", "version": "1.0.0"}}}
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            out = call_tool(params.get("name", ""), params.get("arguments") or {})
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": mid,
                    "result": {"content": [{"type": "text", "text": "error: %s" % exc}], "isError": True}}
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"content": [{"type": "text", "text": json.dumps(out)}], "isError": False}}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found: %s" % method}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        resp = handle(req)
        if resp is not None:
            reply(resp)


if __name__ == "__main__":
    main()
