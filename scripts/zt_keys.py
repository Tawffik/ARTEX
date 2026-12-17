#!/usr/bin/env python3
"""One canonical key per row, in every artifact that holds rows.

Three id-space gaps tonight had one cause: each artifact invented its own key. The attack table keys on primitive ids
(BFLA-FUNCTION), the queue and verdicts on target rows (TRI-002), the coverage map on WSTG ids (WSTG-CLNT-01), and the
plans on the queue's row id. A reader written against one dialect silently finds nothing in another, and nothing says so.

So: every row in every artifact carries `key`, a stable opaque id. The WSTG id, the primitive id and the class become
attributes beside it and never keys again. A key is assigned once and never renumbered: if a row is retired its key goes
with it and is not reused, because a reused key is two rows a reader cannot tell apart.

    python3 scripts/zt_keys.py --check  _knowledge/method/attack-table.json ...
    python3 scripts/zt_keys.py --assign _knowledge/method/attack-table.json ...   # only fills rows that lack one
"""
from __future__ import annotations

import argparse
import os
import json
import re
import sys

KEY_RE = re.compile(r"^ZT-\d{4}$")
# One block per artifact, so a key says which document it came from and two artifacts cannot collide by accident.
BLOCKS = {
    "_knowledge/method/coverage-map-139.json": 1,     # ZT-0001..ZT-0199
    "_knowledge/method/attack-table.json": 2,         # ZT-0201..ZT-0399
}


def block_for(path):
    for suffix, block in BLOCKS.items():
        if path.endswith(suffix):
            return block
    return 9


def rows_of(doc):
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict) and isinstance(doc.get("rows"), list):
        return doc["rows"]
    return []


def check(path):
    """(missing, duplicate, malformed) for one file. Reads only; never writes."""
    doc = json.load(open(path, encoding="utf-8"))
    rows = rows_of(doc)
    missing, malformed, seen, dup = [], [], {}, []
    for i, row in enumerate(rows):
        key = row.get("key")
        if not key:
            missing.append(i)
            continue
        if not KEY_RE.match(str(key)):
            malformed.append((i, key))
        if key in seen:
            dup.append((seen[key], i, key))
        seen[key] = i
    return {"path": path, "rows": len(rows), "missing": missing, "malformed": malformed, "duplicate": dup}


def assign(path):
    """Fill a key on every row that lacks one. Never touches an existing key."""
    doc = json.load(open(path, encoding="utf-8"))
    rows = rows_of(doc)
    taken = {r.get("key") for r in rows if r.get("key")}
    block = block_for(path)
    n = 1
    added = 0
    for row in rows:
        if row.get("key"):
            continue
        while ("ZT-%04d" % (block * 100 + n)) in taken:
            n += 1
        row["key"] = "ZT-%04d" % (block * 100 + n)
        taken.add(row["key"])
        added += 1
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    return added


TABLE = os.path.join("_knowledge", "method", "attack-table.json")


def key_for_primitive(repo, primitive):
    """The canonical key of the attack-table row with this primitive id, or None.

    This is the one place the two names meet: a plan records the primitive it decided, and this turns it into the key
    every other artifact carries. Nothing else may translate between them.
    """
    if not primitive:
        return None
    try:
        doc = json.load(open(os.path.join(repo, TABLE), encoding="utf-8"))
    except (OSError, ValueError):
        return None
    for row in rows_of(doc):
        if row.get("id") == primitive:
            return row.get("key")
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(prog="zt_keys")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", nargs="+")
    g.add_argument("--assign", nargs="+")
    a = ap.parse_args(argv)
    bad = 0
    if a.assign:
        for path in a.assign:
            added = assign(path)
            res = check(path)
            print("%s: %d key(s) assigned, %d row(s), %d missing" % (path, added, res["rows"], len(res["missing"])))
        return 0
    for path in a.check:
        res = check(path)
        ok = not res["missing"] and not res["malformed"] and not res["duplicate"]
        print("%-52s rows %4d  missing %d  malformed %d  duplicate %d  %s"
              % (path, res["rows"], len(res["missing"]), len(res["malformed"]), len(res["duplicate"]),
                 "OK" if ok else "FAIL"))
        if not ok:
            bad += 1
            if res["missing"]:
                print("   rows with no key: %r" % res["missing"][:10])
            if res["malformed"]:
                print("   keys that are not ZT-nnnn: %r" % res["malformed"][:5])
            if res["duplicate"]:
                print("   duplicated keys: %r" % res["duplicate"][:5])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
