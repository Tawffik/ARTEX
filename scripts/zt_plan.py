#!/usr/bin/env python3
"""zt_plan - turn one queue row into one testable thing, or take the row out of the queue.

The stage the loop did not have. Six lanes agreed on 2026-12-16 that the receipt is the load-bearing artefact and that
everything between the queue and the report which neither produces nor consumes one is decoration; this is the stage
that decides, per row, whether there is anything to test at all.

INPUT  one row of `submissions/_QUEUE-TRIAGE.md`, plus its plan block at `_shared/plans/<id>.md`.

OUTPUT one spec at `_shared/plans/<id>.json`, carrying programme, asset, the pinned scope object and its sha256, the
objective, the hypothesis, its falsifier, the class, the named reader, the budget, the attribution header, and the
engine tree and commit. A spec that cannot be completed is not written as a partial one: the record says NOT-MEASURED
with the missing field named, and the row leaves the queue. That is the ratio fix - a row the next stage cannot accept
stops being carried forward as if it were work. The triage file holds 587 rows and its own header says none of them is
a candidate; a queue that cannot say that about itself per row is a backlog nobody can size.

A row is REFUSED, not NOT-MEASURED, when it states everything and the estate still cannot test it: the asset is not in
the programme's pinned scope, or the attribution header a HackerOne programme requires is not stated.

Exit codes: 0 every row in scope of the request materialised, 1 at least one row left the queue, 2 at least one row
was refused, 3 nothing to read.

  python3 scripts/zt_plan.py --repo . --row TRI-012
  python3 scripts/zt_plan.py --repo . --all
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import subprocess
import time
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zt_keys as K
import zt_scope as S

# Every field a spec must carry. `programme`, `asset` and `scope_ref` come from the row and the tree; the rest are a
# lane's statements about what it means to test, and a lane that has not made one has not planned anything.
LANE_FIELDS = ("objective", "hypothesis", "falsifier", "class", "reader", "budget", "attribution", "engine",
               "url", "falsifier_pattern")
REQUIRED = ("programme", "asset", "scope_ref", "lens") + LANE_FIELDS
PLACEHOLDERS = {"", "none", "unknown", "not written", "tbd", "n/a", "no", "not measured"}


def rows(path):
    """The queue's rows, as dicts keyed by the header. The triage file is generated, so the header is read, not assumed."""
    out = []
    if not os.path.isfile(path):
        return out
    head = None
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.rstrip("\n")
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if head is None:
            head = [c.lower() for c in cells]
            continue
        if set("".join(cells)) <= set("-: "):
            continue
        if len(cells) < len(head):
            cells += [""] * (len(head) - len(cells))
        out.append(dict(zip(head, cells)))
    return out


def plan_block(repo, row_id):
    """The lane's statements for one row, as `key: value` lines. A block with no file is a row with no plan."""
    path = os.path.join(repo, "_shared", "plans", row_id + ".md")
    if not os.path.isfile(path):
        return {}, path
    fields = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"^\s*[-*]?\s*\**([a-z ]+)\**\s*:\s*(.+?)\s*$", line)
        if m:
            fields[m.group(1).strip().lower()] = m.group(2).strip()
    return fields, path


def engine(repo, name):
    """The engine tree and commit, plus the file's own sha256: a measurement is only a measurement from a named build."""
    path = os.path.join(repo, name)
    if not os.path.isfile(path):
        return None
    try:
        commit = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%H", "--", name],
                                capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        commit = ""
    return {"tool": name, "tree": os.path.basename(os.path.abspath(repo)), "commit": commit or "uncommitted",
            "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest()}


TABLE_PATH = os.path.join("_knowledge", "method", "attack-table.json")


def table_ids(repo):
    """The attack table's row ids. A plan's primitive is checked against these, not against a second list."""
    try:
        doc = json.load(open(os.path.join(repo, TABLE_PATH), encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return {r.get("id") for r in (doc.get("rows") or []) if r.get("id")}


GAP_DIR = os.path.join("_shared", "plan-gaps")


def gap_list(repo, records, at):
    """One file per plan run: the rows the queue produced and the table cannot cover.

    A row the planner cannot name a primitive for is a work item, not a dead end. The gap is keyed by the class the
    plan states - that is what a table row would have to cover - so the list sorts by how often a gap appears, which is
    the order in which the table should grow. The rows stay in the queue and stay refused; this is the record of why.
    """
    by_key = {}
    for rec in records:
        spec = rec.get("spec") or {}
        if spec.get("primitive"):
            continue
        # Two different gaps, kept apart: a row with no plan block states no class at all, and a row whose plan states a
        # class the table does not cover is the one that says what row to write. Only the second drives table growth.
        key = (spec.get("class") or "").strip() or \
            "no plan block: the row states no class, so nothing says which primitive it tests"
        entry = by_key.setdefault(key, {"gap": key, "count": 0, "rows": [],
                                        "why": spec.get("primitive_missing") or ""})
        entry["count"] += 1
        if len(entry["rows"]) < 25:
            entry["rows"].append({"id": rec.get("id"), "programme": spec.get("programme"),
                                  "asset": spec.get("asset"), "state": rec.get("state")})
    gaps = sorted(by_key.values(), key=lambda e: (-e["count"], e["gap"]))
    doc = {"schema": "zt.plan.gaps.v1", "run": at, "at": at, "rows_scanned": len(records),
           "rows_without_a_primitive": sum(g["count"] for g in gaps), "gaps": gaps}
    out = os.path.join(repo, GAP_DIR)
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, at + ".json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    return path, doc


def spec_for(repo, row):
    row_id = row.get("id") or ""
    slug = row.get("programme") or ""
    asset = (row.get("asset") or "").strip().strip("`").lower()
    block, block_path = plan_block(repo, row_id)
    obj_path = os.path.join(repo, "programmes", slug, "scope.json")
    obj, scope_sha = None, ""
    if os.path.isfile(obj_path):
        try:
            obj = json.load(open(obj_path, encoding="utf-8"))
            scope_sha = hashlib.sha256(open(obj_path, "rb").read()).hexdigest()
        except (OSError, ValueError):
            obj = None

    primitive = (block.get("primitive") or block.get("primitive id") or "").strip()
    known = table_ids(repo)
    if primitive and primitive not in known:
        primitive = ""
        primitive_missing = ("the plan block names a primitive %r that is not a row in %s"
                             % ((block.get("primitive") or block.get("primitive id")).strip(), TABLE_PATH))
    elif primitive:
        primitive_missing = ""
    else:
        primitive_missing = ("the plan block does not name the attack-table row this tests, so nothing says which "
                             "primitive a proof would be a proof of")
    spec = {"id": row_id, "programme": slug, "asset": asset,
            # The primitive is decided at plan time and carried forward from here: the queue row names it, the
            # verdict copies it, and the prove link looks the row up by it. A mapping from row to primitive kept
            # anywhere else is a second list that drifts from this one.
            "primitive": primitive or None, "primitive_missing": primitive_missing,
            # The canonical key, resolved from the primitive through the one lookup that translates between them. A row
            # with no primitive has no key, and says so the same way it says why it has no primitive.
            "key": K.key_for_primitive(repo, primitive) if primitive else None,
            "scope_ref": {"path": "programmes/%s/scope.json" % slug, "sha256": scope_sha} if scope_sha else {},
            "objective": block.get("objective", ""), "hypothesis": block.get("hypothesis", ""),
            "falsifier": block.get("falsifier", ""), "class": block.get("class", ""),
            # The lens the hypothesis came from, decided at plan time like the primitive. The round
            # record's own lens column and the pattern ledger both read it from here, so a plan
            # without one is not a plan the round can attribute.
            "lens": (block.get("lens") or "").strip(),
            "reader": block.get("reader", ""), "budget": block.get("budget", ""),
            "attribution": block.get("attribution", ""),
            "url": block.get("url", "").strip(),
            "falsifier_pattern": block.get("falsifier pattern", block.get("falsifier_pattern", "")).strip(),
            # Which of the two proof shapes this row can carry. A row that can be neither is not a test: a clickjacking
            # claim is decided by a render and by frame-ancestors, so it needs a rig, while a BOLA claim is one value
            # apart and is proved by a pair. Saying which is a plan-time decision, not a reader's guess at prove time.
            "provable_by": block.get("provable by", block.get("provable_by", "")).strip(),
            "engine": engine(repo, block.get("engine", "").strip()) if block.get("engine") else None,
            "plan_block": os.path.relpath(block_path, repo), "row_state": row.get("state", "")}

    missing = []
    for field in REQUIRED:
        value = spec.get(field)
        if field == "scope_ref":
            if not value:
                missing.append("scope_ref (no pinned scope object at programmes/%s/scope.json)" % slug)
            continue
        if field == "engine":
            if not value:
                missing.append("engine (no engine file named, or the named file is not in the tree)")
            continue
        if str(value or "").strip().lower() in PLACEHOLDERS:
            missing.append(field)
    if str(spec.get("provable_by") or "").strip().lower() not in ("rig", "differential"):
        missing.append("provable_by (one of rig or differential: a row that can be neither is not a test)")
    if spec["reader"] and str(spec["reader"]).strip().lower() in PLACEHOLDERS:
        missing.append("reader (a writer with no named reader is not a test)")
    if missing:
        return {"id": row_id, "state": "NOT-MEASURED", "missing": missing, "spec": spec}

    # A lens id that is not in the index is refused rather than written: a typo would pass as an
    # attribution and split one pattern into two rows in the ledger, which is the opposite of what
    # the ledger is for. An absent index refuses everything, because the round then cannot attribute
    # anything and should say so instead of writing unattributed rows.
    try:
        lens_doc = json.load(open(os.path.join(repo, "_knowledge", "lenses", "INDEX.json"), encoding="utf-8"))
        lens_ids = {l.get("id") for l in (lens_doc.get("lenses") or [])}
    except (OSError, ValueError):
        lens_ids = set()
    if spec["lens"] not in lens_ids:
        return {"id": row_id, "state": "REFUSED",
                "why": "spec.lens %r is not a lens in _knowledge/lenses/INDEX.json" % spec["lens"],
                "spec": spec}

    # Stated, and the estate still cannot test it: the asset is not in the pinned scope.
    if obj is not None and asset and not S.covered(asset, obj):
        return {"id": row_id, "state": "REFUSED",
                "why": "the asset is not in the pinned scope (%s)" % spec["scope_ref"]["path"], "spec": spec}
    # A HackerOne programme requires the handle on every request; a plan that does not state it is refused, because the
    # header is what correlates the traffic and reports without it are rejected. Measured on corporate-tools,
    # 2026-12-16: every request before 03:29 went out without it.
    platform = str((obj or {}).get("platform") or "").lower()
    if platform == "hackerone" and "x-hackerone" not in spec["attribution"].lower():
        return {"id": row_id, "state": "REFUSED",
                "why": "the programme is HackerOne and the attribution header is not stated as X-HackerOne-Handle",
                "spec": spec}
    return {"id": row_id, "state": "READY", "missing": [], "spec": spec}


def prove():
    """The stage's cases, on a repository built for them. A row that states everything materialises; a row missing the
    named reader does not, and says which field; a row whose asset the pinned scope does not authorise is refused."""
    import shutil
    import tempfile
    root = tempfile.mkdtemp()
    results = []

    def check(what, ok, got):
        results.append((what, bool(ok), got))

    try:
        prog = os.path.join(root, "programmes", "demo")
        os.makedirs(prog)
        os.makedirs(os.path.join(root, "_shared", "plans"))
        os.makedirs(os.path.join(root, "submissions"))
        with open(os.path.join(prog, "scope.json"), "w", encoding="utf-8") as fh:
            json.dump({"slug": "demo", "platform": "Bugcrowd", "in_scope_hosts": ["app.demo.test"],
                       "out_of_scope_hosts": [], "read_on": "2026-12-16"}, fh)
        with open(os.path.join(root, "engine.py"), "w", encoding="utf-8") as fh:
            fh.write("# the engine\n")
        head = ("| id | programme | asset | class | impact | bar | attacker_win | state | date |\n"
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
        with open(os.path.join(root, "submissions", "_QUEUE-TRIAGE.md"), "w", encoding="utf-8") as fh:
            fh.write(head)
            fh.write("| TRI-1 | demo | app.demo.test | x | y | z | w | gated | 2026-12-16 |\n")
            fh.write("| TRI-2 | demo | app.demo.test | x | y | z | w | gated | 2026-12-16 |\n")
            fh.write("| TRI-3 | demo | not-in-scope.test | x | y | z | w | gated | 2026-12-16 |\n")
            fh.write("| TRI-4 | demo | app.demo.test | x | y | z | w | gated | 2026-12-16 |\n")
        full = ("- objective: o\n- hypothesis: h\n- falsifier: f\n- class: c\n- reader: r\n- budget: b\n"
                "- attribution: none required\n- engine: engine.py\n- url: https://app.demo.test/\n"
                "- falsifier pattern: (?i)content-security-policy\n- provable by: rig\n")
        with open(os.path.join(root, "_shared", "plans", "TRI-1.md"), "w", encoding="utf-8") as fh:
            fh.write(full)
        with open(os.path.join(root, "_shared", "plans", "TRI-2.md"), "w", encoding="utf-8") as fh:
            fh.write(full.replace("- reader: r\n", ""))
        with open(os.path.join(root, "_shared", "plans", "TRI-3.md"), "w", encoding="utf-8") as fh:
            fh.write(full)
        with open(os.path.join(root, "_shared", "plans", "TRI-4.md"), "w", encoding="utf-8") as fh:
            fh.write(full.replace("- provable by: rig\n", "- provable by: neither\n"))
        table = {r["id"]: r for r in rows(os.path.join(root, "submissions", "_QUEUE-TRIAGE.md"))}
        a = spec_for(root, table["TRI-1"])
        check("a row that states every field materialises, with the scope object's hash in the spec",
              a["state"] == "READY" and len(a["spec"]["scope_ref"]["sha256"]) == 64, a["state"])
        b = spec_for(root, table["TRI-2"])
        check("a row with no named reader leaves the queue, and the missing field is named",
              b["state"] == "NOT-MEASURED" and "reader" in b["missing"], str(b.get("missing")))
        d = spec_for(root, table["TRI-4"])
        check("a row that can be proved by neither a rig nor a differential leaves the queue and names the cell",
              d["state"] == "NOT-MEASURED" and any("provable_by" in m for m in d["missing"]), str(d.get("missing")))
        c = spec_for(root, table["TRI-3"])
        check("a row whose asset the pinned scope does not authorise is refused, not measured",
              c["state"] == "REFUSED", c["state"])
    finally:
        shutil.rmtree(root, ignore_errors=True)
    bad = [r for r in results if not r[1]]
    for what, ok, got in results:
        print(f"{'PASS' if ok else 'FAIL'}  {what}: {got}")
    print(f"prove: {len(results) - len(bad)}/{len(results)} cases hold")
    return 0 if not bad else 1


def main(argv):
    ap = argparse.ArgumentParser(prog="zt_plan")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--row")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--prove", action="store_true", help="run the stage's own cases on a repository it builds")
    a = ap.parse_args(argv)
    if a.prove:
        return prove()
    if not a.row and not a.all:
        ap.error("--row or --all")

    queue = os.path.join(a.repo, "submissions", "_QUEUE-TRIAGE.md")
    table = rows(queue)
    if not table:
        print(f"REFUSED: no readable queue at {os.path.relpath(queue, a.repo)}")
        return 3
    wanted = table if a.all else [r for r in table if r.get("id") == a.row]
    if not wanted:
        print(f"REFUSED: no row {a.row} in the queue")
        return 3

    out_dir = os.path.join(a.repo, "_shared", "plans")
    os.makedirs(out_dir, exist_ok=True)
    tally = {"READY": 0, "NOT-MEASURED": 0, "REFUSED": 0}
    left = []
    records = []
    for row in wanted:
        record = spec_for(a.repo, row)
        records.append(record)
        # A row that left the queue is recorded in the drain file, not as a file of its own: 586 empty records in the
        # tree would be the same noise the queue itself is. What earns a file is a spec the run stage can take.
        if record["state"] != "NOT-MEASURED":
            path = os.path.join(out_dir, record["id"] + ".json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(record, fh, indent=2, sort_keys=True)
                fh.write("\n")
        tally[record["state"]] = tally.get(record["state"], 0) + 1
        if record["state"] == "NOT-MEASURED":
            left.append((record["id"], ", ".join(record["missing"])))
        if not a.all:
            if record["state"] == "READY":
                s = record["spec"]
                print(f"READY {record['id']}: {s['programme']} / {s['asset']}, scope {s['scope_ref']['sha256'][:12]}, "
                      f"engine {s['engine']['tool']} at {s['engine']['commit'][:8]}")
            else:
                print(f"{record['state']} {record['id']}: "
                      + (", ".join(record["missing"]) if record["state"] == "NOT-MEASURED" else record["why"]))

    if a.all:
        drain = {"schema": 1, "at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                 .isoformat(timespec="seconds"), "rows": len(wanted), "ready": tally["READY"],
                 "left_for_a_missing_field": tally["NOT-MEASURED"], "refused": tally["REFUSED"],
                 "left": [{"id": i, "missing": w.split(", ")} for i, w in left]}
        with open(os.path.join(out_dir, "_DRAIN.json"), "w", encoding="utf-8") as fh:
            json.dump(drain, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print(f"\n{len(wanted)} row(s): {tally['READY']} materialised, {tally['NOT-MEASURED']} left the queue "
              f"for a missing field, {tally['REFUSED']} refused with every field stated")
        if left:
            print("left the queue, by missing field:")
            for row_id, why in left[:20]:
                print(f"  {row_id}: {why}")
            if len(left) > 20:
                print(f"  ... and {len(left) - 20} more")
        at = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        gap_path, gap_doc = gap_list(a.repo, records, at)
        print(f"gap list: {os.path.relpath(gap_path, a.repo)} - {gap_doc['rows_without_a_primitive']} of "
              f"{gap_doc['rows_scanned']} row(s) name no attack-table primitive, in {len(gap_doc['gaps'])} gap(s)")
        for gap in gap_doc["gaps"][:5]:
            print(f"  {gap['count']:4d}  {gap['gap'][:100]}")
    # Leaving the queue is this stage's normal output, not a failure: a row the next stage cannot accept is a row the
    # pipeline stopped carrying, which is the point. A REFUSED row - everything stated and still untestable - is the
    # failure, because that is a disagreement between the queue and the estate that a person has to settle.
    return 2 if tally["REFUSED"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
