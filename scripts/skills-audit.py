#!/usr/bin/env python3
"""skills-audit - the count in the description, made checkable, and the chain, measured.

The defect this exists for: the repository description said "the eight estate skills" while `skills/` held 21
directories. A count in prose that nothing verifies is a claim, and this estate has produced enough of them.

Two questions per skill, both mechanical so the answer can be checked rather than argued:

  provenance  the commit that first added `skills/<name>/SKILL.md`, from `git log --reverse`
  chain       how many sibling skills that file names

    python3 scripts/skills-audit.py            # the table, and the count
    python3 scripts/skills-audit.py --check    # exit 1 when a skill names no sibling

`--check` fails on an unlinked skill rather than on the total, because the standard is chaining and not quantity: a
directory of 21 unlinked skills is worse than five that point at each other.
"""
import argparse
import os
import re
import subprocess
import sys


def git(*args):
    return subprocess.run(["git"] + list(args), capture_output=True, text=True)


def skills(root):
    base = os.path.join(root, "skills")
    return sorted(d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))


def audit(root):
    names = skills(root)
    rows = []
    for n in names:
        path = os.path.join("skills", n, "SKILL.md")
        full = os.path.join(root, path)
        if not os.path.isfile(full):
            rows.append({"name": n, "bytes": 0, "date": "", "commit": "NO SKILL.md", "refs": []})
            continue
        body = open(full, encoding="utf-8", errors="replace").read()
        log = git("-C", root, "log", "--reverse", "--format=%ad|%s", "--date=short", "--", path).stdout.strip().splitlines()
        date, subj = (log[0].split("|", 1) if log else ("", ""))
        refs = [m for m in names
                if m != n and re.search(r"(?<![a-z0-9-])" + re.escape(m) + r"(?![a-z0-9-])", body)]
        inherited = "inherited, unverified" in body
        rows.append({"name": n, "bytes": len(body.encode()), "date": date, "commit": subj, "refs": refs,
                     "inherited": inherited})
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="The skills count and the chain, measured.")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--check", action="store_true", help="exit 1 when a skill names no sibling")
    a = ap.parse_args(argv)
    rows = audit(a.repo)
    print(f"{'skill':28}{'bytes':>7} {'chains':>7}  {'added':10} commit")
    unlinked = []
    for r in rows:
        # A skill either names a sibling or declares in its own file that it is inherited and unverified. Those are
        # the only two honest states: silence about both is what this check refuses.
        if not r["refs"] and not r.get("inherited"):
            unlinked.append(r["name"])
        print(f"{r['name']:28}{r['bytes']:7} {len(r['refs']):7}  {r['date']:10} {r['commit'][:60]}")
    chained = sum(1 for r in rows if r["refs"])
    declared = sum(1 for r in rows if not r["refs"] and r.get("inherited"))
    print(f"\n{len(rows)} skills: {chained} chain to a sibling, {declared} declare themselves inherited and "
          f"unverified, {len(unlinked)} do neither")
    if a.check and unlinked:
        print("skills-audit: %d skill(s) name no sibling: %s" % (len(unlinked), ", ".join(unlinked)))
        print("skills-audit: the standard is a chain, so a skill that names no sibling and does not declare itself "
              "inherited and unverified is a failure rather than a small file")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
