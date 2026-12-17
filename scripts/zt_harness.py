#!/usr/bin/env python3
"""
ZT harness, phase one: target ledger, lane brief, exhaustion verdict.

Reads one programme folder from Tawffik/bounty-targets (a local snapshot of it),
compiles a machine-readable ledger of what has actually been tested, ranks the
cells nobody has touched, and states whether the target is exhausted or only quiet.

No network. No third-party packages. Deterministic: same input bytes -> same ledger.

**What makes an asset row.** A verdict table contributes asset rows only when its header cell is one of
`Asset`, `Assets`, `Host`, `Hosts`, `Hostname`, `Domain`, `Domains`, `URL`, `URLs`, `Endpoint`, `Endpoints`,
`Target`, `Targets`, `Subdomain` or `Subdomains` - case-insensitive, one trailing qualifier in parentheses
allowed. A table headed `Area`, `Item`, `Candidate`, `Surface` or anything else contributes its verdicts and no
asset, because those columns name what was looked at, not what we may test. If you are adding a findings table
and you want its rows counted as assets, head the column `Asset` or `Host`. A table with no header row
contributes none. A malformed row inside an accepted table still fails.


Usage:
  python3 zt_harness.py compile --record ./targets/vercel --slug vercel --out ./out/vercel
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

LEDGER_VERSION = "zt-ledger/1"

# ---------------------------------------------------------------- classes
# One row per hypothesis class we hunt. `cost` is how expensive one cell is to
# settle: 1 = a static read or a local repro, 2 = needs a local build or a small
# harness, 3 = needs an account or a live surface. Ranking is judgement, and it
# is labelled as judgement in the output.
CLASSES = [
    ("authz",       "Authorisation: object-level, function-level, tenant isolation", 2,
     ["bola", "bfla", "authorization", "authorisation", "tenant", "idor", "permission",
      "capability", "privilege", "escalation", "access control", "subscriber", "cross-account",
      "bypass", "isolation", "allowlist bypass"]),
    ("authn",       "Authentication, session and token lifecycle", 2,
     ["authentication", "login", "logout", "session", "token", "otp", "nonce", "signon",
      "sso", "oauth", "password", "credential", "refresh"]),
    ("injection",   "Injection: SQL, command, template, expression", 2,
     ["sqli", "sql injection", "injection", "command injection", "rce", "eval", "ssti",
      "template injection", "deserial", "unserialize", "shell"]),
    ("ssrf",        "Server-side request forgery and URL fetch", 2,
     ["ssrf", "request forgery", "url fetch", "internal fetch", "redirect", "metadata",
      "allowlist", "169.254"]),
    ("routing",     "Path, matcher and normalisation confusion", 1,
     ["matcher", "normalisation", "normalization", "percent-encod", "traversal", "middleware",
      "proxy", "segment", "path confusion", "encoded path"]),
    ("cache",       "Cache key, cache poisoning, stale object reuse", 2,
     ["cache", "cdn", "poison", "stale", "cache key"]),
    ("upload",      "File write, upload and archive extraction", 2,
     ["upload", "file write", "archive", "extract", "zip", "symlink", "attachment"]),
    ("xss",         "Cross-site scripting and escaping guarantees", 1,
     ["xss", "escaping", "sanitisation", "sanitization", "kses", "hydration", "innertext",
      "clobber", "raw sink", "stored script", "javascript:"]),
    ("race",        "Race conditions and TOCTOU", 3,
     ["race condition", "toctou", "concurren", "replay", "double spend"]),
    ("disclosure",  "Unauthenticated data, configuration and endpoint disclosure", 1,
     ["disclosure", "leak", "exposure", "swagger", "openapi", "debug", "nopriv",
      "__return_true", "enumeration", "public endpoint"]),
    ("supply",      "Supply chain, build pipeline and dependency trust", 2,
     ["supply chain", "build pipeline", "dependency", "npm", "svn", "vendored", "package"]),
    ("crypto",      "Cryptography, secrets and credential handling", 2,
     ["crypto", "secret", "hmac", "encrypt", "signature"]),
    ("logic",       "Business logic and value transfer", 3,
     ["business logic", "payment", "price", "coupon", "order", "checkout", "refund", "loyalty",
      "inventory", "subscription", "plan"]),
]
CLASS_KEYS = [c[0] for c in CLASSES]
CLASS_LABEL = {c[0]: c[1] for c in CLASSES}
CLASS_COST = {c[0]: c[2] for c in CLASSES}
CLASS_HINTS = {c[0]: c[3] for c in CLASSES}

# Status vocabulary. Terminal means the cell carries a verdict someone can read.
class StructError(Exception):
    """A row the compiler cannot read with confidence.

    A shifted row is worse than a missing one: it parses into a different claim, and every
    reader downstream trusts it. So a structural defect stops the compile and names the file
    and the line, and the run is red. Exclusion is reserved for the model working as designed
    (a falsifier that is present and empty), which stays green.
    """

    def __init__(self, path: str, line: int, message: str):
        self.path, self.line, self.message = path, line, message
        super().__init__(f"{path}:{line}: {message}")


TERMINAL = {"tested_clean", "tested_negative", "candidate", "filed", "dead", "na", "closed_unproven"}
STATUS_LABEL = {
    "untested": "never touched",
    "blocked": "blocked",
    "tested_clean": "tested, clean",
    "tested_negative": "tested, negative",
    "candidate": "candidate held",
    "filed": "filed, awaiting triage",
    "dead": "closed, dead",
    "na": "not applicable, with a reason",
    "closed_unproven": "closed without a run",
}

STOP_TOKENS = {
    "vercel", "the", "and", "plus", "includes", "include", "all", "other", "others", "covers",
    "platform", "open", "source", "tier", "rest", "api", "sandbox", "dashboard", "deployments",
    "projects", "you", "own", "maintained", "sites", "supporting", "these", "projects",
    "e.g.", "such", "as", "under", "with", "smaller", "user", "bases", "niche", "use",
    "cases", "requiring", "non-standard", "experimental", "configurations", "reproduce",
    "github.com", "http", "https", "any", "operator", "running", "it", "anywhere", "where",
    "reproduced", "even", "hosting", "edge", "network", "tenancy", "model", "code", "affect",
    "framework", "library", "finding", "that", "would", "depend", "vulnerability", "in",
}


# ---------------------------------------------------------------- helpers
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def rel(path: str, root: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s[:60] or "x"


# ---------------------------------------------------------------- scope
def looks_like_prose(text: str) -> bool:
    """True for a sentence, False for a name. A name has no sentence punctuation inside it,
    is not long, and does not read as a clause."""
    t = text.strip().strip("`").strip()
    if len(t) > 60 or len(t.split()) > 6:
        return True
    if t.endswith((".", ";", ":")) and " " in t:
        return True
    if ";" in t or re.search(r"\.\s+[A-Z0-9]", t):
        return True
    return False


NAME_RECORD_FIELDS = ("host", "kind", "date", "evidence")
NAME_RECORD_KINDS = ("related", "excluded")
NAME_RECORD_SECTION = re.compile(r"(?im)^##\s+(?:\d+\.\s*)?(?:names? that are not assets|related and excluded names)\s*$")


def parse_name_records(text: str, source: str):
    """Names that are not assets of ours, or that we decided not to probe.

    A CNAME target and a tenant host are facts about a target, not targets. Written into a row's
    description they are read by the scope gate's host harvest as if the ledger named them, so the
    record here is what says what the string is: host, kind, date, evidence. The gate prints every
    record and judges neither kind. A name in prose with no record is still judged, which is what
    keeps this from being an escape hatch - the record has to exist before the name stops being a
    target.
    """
    out = []
    m = NAME_RECORD_SECTION.search(text or "")
    if not m:
        return out
    body = text[m.end():]
    stop = re.search(r"(?m)^##\s", body)
    if stop:
        body = body[:stop.start()]
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip().strip("`").strip() for c in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        if all(re.fullmatch(r":?-{2,}:?", c) for c in cells[:4]):
            continue
        if cells[0].lower() in ("host", "name"):
            continue
        out.append({"host": cells[0], "kind": cells[1].lower(), "date": cells[2],
                    "evidence": cells[3], "source": source})
    return out

# The shapes a scope page states its assets in, in the page's own words.
#
# A page that names its assets in a column of their own ("| Asset | Category |", "| # | Asset | URI |") is read
# as what it says: the cell is the asset. Requiring one particular column shape ("| Tier | Covers | Band |") made
# five programmes whose tables name their assets plainly come out unreadable, and the fix for that belongs in the
# reader, not in five scope pages rewritten to suit it. A table that is a bounty grid states prices, not assets,
# and is skipped rather than refused. A table in none of these shapes is still refused, with its header named.
ASSET_HEADS = ("asset", "assets", "target", "targets", "host", "hostname", "domain", "endpoint", "uri", "url")
MONEY_HEADS = ("tier", "bounty", "reward", "payout", "band", "severity", "amount", "price")
PLACEHOLDER_ROW = re.compile(r"(?i)\bplaceholder\b")
# A row a table carries to say "everything else" or "nothing" is not an asset name in any language.
RESIDUAL_CELLS = {"other", "others", "n/a", "na", "none", "total", "-", ""}
OUT_OF_SCOPE_HEAD = re.compile(r"(?i)out[ -]?of[ -]?scope|not[ -]in[ -]scope|exclude")
SCOPE_SECTION_HEAD = re.compile(r"(?i)^#+\s*(?:in[ -]?scope|scope|targets?|assets?)\b")
BACKTICK_HOST = re.compile(r"`([A-Za-z0-9*][A-Za-z0-9.*_-]*\.[A-Za-z]{2,})`")
# A scope sentence names hosts. A backticked file name in the same section is a file, and `scope.json` passed the
# host pattern on 2026-12-12: doit's SCOPE.md says "`scope.json` beside it is generated from this file", and the
# compiler wrote a ledger row for it that `scope-gate` then failed as an asset the page does not cover.
FILE_SUFFIX = re.compile(r"\.(json|jsonl|md|py|txt|ya?ml|html?|pdf|csv|js|jsx|ts|tsx|sh|lock|toml|ini|xml|png|jpe?g|svg|zip|gz|log|diff|patch)$", re.I)


def clean_cell(cell: str) -> str:
    """A table cell without its markdown: backticks and the bold a programme puts round a row it means."""
    return re.sub(r"^\*\*|\*\*$", "", cell.replace("`", "").strip()).strip()


def heading_tier(heading: str) -> str:
    """A table's heading as the tier a row under it inherits: 'In scope - Tier I' -> 'Tier I'."""
    h = re.sub(r"(?i)^in[ -]?scope\s*[-:]\s*", "", (heading or "").strip())
    return h.split("(")[0].strip().rstrip(".")


def asset_rows(scope_text: str, source: str = ""):
    """(rows, unreadable) - the asset rows a scope page's own tables state.

    A row is {"covers", "tier", "band", "line", "source"}. `unreadable` holds the tables in no recognised shape,
    each with its header text and the line the header sits on, so the caller can name it rather than read it as a
    scope that states nothing. A table under an out-of-scope heading is neither: its rows are not ours to hold.
    """
    rows, unreadable = [], []
    for tbl in parse_tables(scope_text, source or "scope.md"):
        if OUT_OF_SCOPE_HEAD.search(tbl["heading"] or ""):
            continue
        heads = [h.lower().strip() for h in tbl["headers"]]
        covers_i = next((i for i, h in enumerate(heads) if "covers" in h), None)
        asset_i = next((i for i, h in enumerate(heads) if h in ASSET_HEADS or h.endswith(" asset")), None)
        if covers_i is not None:
            band_i = next((i for i, h in enumerate(heads)
                           if any(w in h for w in ("band", "bounty", "payout", "reward"))), None)
            for r, line in zip(tbl["rows"], tbl["row_lines"]):
                if covers_i >= len(r):
                    continue
                rows.append({"covers": r[covers_i], "shape": "covers",
                             "tier": (r[0].strip().strip("*`") if r else ""),
                             "band": (r[band_i].strip() if band_i is not None and band_i < len(r) else ""),
                             "line": line, "source": tbl["source"]})
            continue
        if asset_i is not None:
            band_i = next((i for i, h in enumerate(heads) if any(w in h for w in MONEY_HEADS)), None)
            tier_i = next((i for i, h in enumerate(heads) if any(w in h for w in ("tier", "class", "type"))), None)
            uri_i = next((i for i, h in enumerate(heads) if h in ("uri", "url", "host", "hostname", "domain", "endpoint")), None)
            for r, line in zip(tbl["rows"], tbl["row_lines"]):
                if asset_i >= len(r):
                    continue
                cell = clean_cell(r[asset_i])
                if not cell or cell.lower() in RESIDUAL_CELLS or PLACEHOLDER_ROW.search(" ".join(r)):
                    continue
                # The row names the asset and its address in two cells; keep both, because the address is the
                # only part a host can be matched against ("Vinted Careers" alone backs no host).
                if uri_i is not None and uri_i < len(r):
                    uri = clean_cell(r[uri_i])
                    if uri and uri.lower() not in cell.lower() and uri.lower() not in RESIDUAL_CELLS:
                        cell = "%s (%s)" % (cell, uri)
                tier = (clean_cell(r[tier_i]) if tier_i is not None and tier_i < len(r) else "") or heading_tier(tbl["heading"])
                rows.append({"covers": cell, "shape": "asset", "tier": tier,
                             "band": (clean_cell(r[band_i]) if band_i is not None and band_i < len(r) else ""),
                             "line": line, "source": tbl["source"]})
            continue
        if any(any(w in h for w in MONEY_HEADS) for h in heads):
            continue
        unreadable.append(tbl)
    return rows, unreadable


def backticked_scope_hosts(scope_text: str):
    """Hosts and wildcard patterns the page's own scope sections name in backticks.

    Some pages state their scope as a sentence with the hosts in it and carry no asset table at all ("in practice:
    `*.google.com`, `*.youtube.com`, ..."). Reading those is reading the page; reading hosts out of prose anywhere
    else on the page would be minting them, so only the sections whose heading says scope are read.
    """
    out, seen = [], set()
    for section in sections_by_heading(scope_text, SCOPE_SECTION_HEAD):
        for m in BACKTICK_HOST.finditer(section):
            tok = m.group(1).strip().strip(".")
            if not tok or tok.lower() in seen or FILE_SUFFIX.search(tok):
                continue
            seen.add(tok.lower())
            out.append(tok)
    return out


def sections_by_heading(text: str, heading_re):
    """Every section whose heading matches, as text, headings included."""
    out, cur = [], None
    for line in text.splitlines():
        if line.startswith("#"):
            if cur is not None:
                out.append("\n".join(cur))
            cur = [line] if heading_re.match(line) else None
            continue
        if cur is not None:
            cur.append(line)
    if cur is not None:
        out.append("\n".join(cur))
    return out


def parse_assets(scope_text: str, source: str):
    """Assets as the programme names them: the page's own tables, then an 'In scope' bullet list, then the hosts
    its scope sentence names in backticks. Each asset keeps the row it came from."""
    assets, seen = [], set()

    def add(name, tier, band, src):
        name = name.strip().strip("`").strip()
        if not name or len(name) < 2:
            return
        key = re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()
        if key in seen:
            return
        seen.add(key)
        assets.append({"id": slugify(name), "name": name, "tier": tier, "band": band, "source": src})

    rows, unreadable = asset_rows(scope_text, source)
    for row in rows:
        # A row in a Covers column lists several assets in one cell; a row in an Asset column is one asset,
        # and splitting it on commas or "and" would cut a product's own name in half.
        pieces = [row["covers"]] if row.get("shape") == "asset" else split_covers(row["covers"])
        for piece in pieces:
            add(piece, row["tier"], row["band"], '%s :: table row "%s"' % (row["source"], row["tier"]))
    if assets:
        return assets

    # fallback: bullets under a heading that says "in scope"
    section = section_after(scope_text, re.compile(r"^#+\s*.*in scope", re.I), stop_re=re.compile(r"^#+\s"))
    for line in section.splitlines():
        m = re.match(r"^\s*[-*]\s+(.+)$", line)
        if m:
            cand = m.group(1).split(" - ")[0].strip()
            # a bullet that is a sentence about the programme, not the name of an asset
            # ("All X products unless noted. 19 assets listed...", "X pays the most; ..."),
            # must not become a row in the asset grid: it can never hold a class.
            if looks_like_prose(cand):
                continue
            add(cand, "unstated", "", f"{source} :: in-scope bullet")

    # fallback: the hosts the scope sentence itself names, in backticks
    for piece in backticked_scope_hosts(scope_text):
        add(piece, "unstated", "", f"{source} :: host named in the scope sentence")

    # A table this compiler cannot read is not a scope that states nothing. Returning [] here wrote a ledger
    # whose only asset was the "no scope read" placeholder, and every gate downstream reads that placeholder as
    # "nothing here is authorised": cloudinary's five in-scope hosts sat behind a ledger that named none of them
    # while the loop read CLEAN. So name the header and the line, and stop, rather than return a zero that cannot
    # be told apart from a scope which genuinely states no asset.
    if unreadable and not assets:
        # Name the table that was meant to be the asset table where the file has one: a scope page also carries
        # reading logs and exclusion tables, and pointing a reader at the wrong header sends them to the wrong line.
        assetish = [t for t in unreadable
                    if any(k in h.lower() for h in t["headers"] for k in ("asset", "class", "tier", "target"))]
        t = (assetish or unreadable)[0]
        line = t.get("header_line") or (t["row_lines"][0] - 1 if t["row_lines"] else 1)
        raise StructError(
            t["source"], line,
            "scope table header `%s` has no column saying what each row covers, so no asset row can be read "
            "from it, and an empty asset list is not the same as a scope that states nothing. Give the table a "
            "coverage column (for example `| Tier | Covers | Band |`), or list the assets as bullets under an "
            "'In scope' heading" % " | ".join(t["headers"]))
    return assets


def split_covers(cell: str):
    """Turn one 'Covers' cell into named assets. Keeps the programme's own names,
    drops prose fragments that are clearly not an asset name."""
    text = cell.replace("`", "")
    text = re.sub(r'"[^"]*"', lambda m: m.group(0).strip('"'), text)
    parts = re.split(r",| and | plus | including ", text)
    out = []
    for part in parts:
        p = part.strip().strip('"').strip()
        p = re.sub(r"^(the|a|an)\s+", "", p, flags=re.I).strip()
        if not p or len(p) > 48:
            continue
        words = p.split()
        if len(words) > 5:
            continue
        low = p.lower()
        if low in STOP_TOKENS or all(w.lower() in STOP_TOKENS for w in words):
            continue
        if not re.search(r"[a-z]", low):
            continue
        # a named product: has a dot-domain, a slash, or starts with a capital,
        # or is a short lowercase product word the programme itself listed
        if re.search(r"\.(com|dev|app|io|ai|live|org)\b", low) or "/" in p or p[0].isupper() \
                or (len(words) == 1 and len(p) <= 18):
            out.append(p)
    return out


def section_after(text: str, heading_re, stop_re=None):
    lines = text.splitlines()
    out, on = [], False
    for line in lines:
        if heading_re.match(line):
            on = True
            continue
        if on and stop_re and stop_re.match(line):
            break
        if on:
            out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------- tables
def parse_tables(md: str, source: str):
    """Every markdown table in the document, with the nearest heading above it.

    Each table also carries `row_lines`: the file line number of every body row. A structural
    error has to name the line a reader has to go and fix, and a table parser that forgets the
    line is how a defect becomes a message nobody can act on.
    """
    tables, heading, buf = [], "", []
    lines = md.splitlines()

    def flush():
        nonlocal buf
        if len(buf) >= 2 and buf[0][1].lstrip().startswith("|"):
            rows, lines_no = [], []
            for no, ln in buf:
                if not ln.lstrip().startswith("|"):
                    continue
                cells = [c.strip().replace("\\|", "|")
                         for c in ln.strip().strip("|").replace("\\|", "\x00").split("|")]
                cells = [c.replace("\x00", "|") for c in cells]
                rows.append(cells)
                lines_no.append(no)
            if len(rows) >= 2:
                body, body_lines = [], []
                for r, no in zip(rows[1:], lines_no[1:]):
                    if all(re.fullmatch(r":?-{2,}:?", c or "--") for c in r):
                        continue
                    body.append(r)
                    body_lines.append(no)
                tables.append({"heading": heading, "headers": rows[0], "rows": body,
                               "row_lines": body_lines, "header_line": lines_no[0],
                               "source": source})
        buf = []

    for i, ln in enumerate(lines, 1):
        if ln.startswith("#"):
            flush()
            heading = ln.lstrip("#").strip()
            continue
        if ln.lstrip().startswith("|"):
            buf.append((i, ln))
        else:
            flush()
    flush()
    return tables


# ---------------------------------------------------------------- surfaces
def hits(hint: str, low: str) -> bool:
    if " " in hint or "-" in hint:
        return hint in low
    return re.search(r"(?<![a-z0-9])" + re.escape(hint) + r"(?![a-z0-9])", low) is not None


def classify(text: str):
    low = text.lower()
    best, best_score = None, 0
    for key in CLASS_KEYS:
        score = 0
        for hint in CLASS_HINTS[key]:
            if hits(hint, low):
                score += 2 if len(hint) > 5 else 1
        if score > best_score:
            best, best_score = key, score
    return best or "unclassified"


OPEN_HEADING = re.compile(r"(disagree|places to test|unread|leads?\b|open question|where to test|"
                          r"remaining surface|not yet|candidate yet)", re.I)


def status_from_text(text: str, default="tested_negative", heading=""):
    if heading and OPEN_HEADING.search(heading):
        return "untested"
    # A filed finding is terminal for its cell and must read as filed, not as a live
    # candidate: the work stopped when it was sent, and the answer is the programme's
    # to give. Uppercase only, so prose like "not filed" cannot trip it.
    if re.search(r"\b(SUBMITTED|FILED)\b", text):
        return "filed"
    low = text.lower()
    if "nothing here is a candidate" in low or "not a candidate yet" in low:
        return "untested"
    if re.search(r"\bcandidate\b", low) and not re.search(r"no (\w+ )?candidate|not a candidate", low):
        return "candidate"
    if re.search(r"\bdead\b", low):
        return "dead"
    if "not pursued" in low:
        return "dead"
    if "watch item" in low:
        return "untested"
    if "open" in low and "closed" not in low and "no candidate" not in low:
        return "untested"
    if "closed" in low or "ruled out" in low or "not a candidate" in low or "negative" in low:
        return "tested_negative"
    return default


def parse_state_surfaces(state_text: str, source: str):
    """Surface entries in STATE.md: the numbered bold entries that carry a shape
    and a verdict, the 'ruled out' list, and the findings table."""
    out = []
    lines = state_text.splitlines()
    heading = ""
    lead_in = ""
    for i, line in enumerate(lines):
        if line.startswith("#"):
            heading = line.lstrip("#").strip()
            lead_in = ""
        elif line.strip() and not re.match(r"^(\d+\.|[-*|]|\*\*)", line.strip()):
            lead_in = line.strip()
        m = re.match(r"^\*\*(\d+)\.\s*(.+?)\.\*\*(.*)$", line.strip())
        if m:
            body = m.group(3)
            j = i + 1
            while j < len(lines) and not re.match(r"^\*\*\d+\.", lines[j].strip()) and not lines[j].startswith("##"):
                body += " " + lines[j].strip()
                j += 1
            out.append({
                "title": m.group(2).strip(),
                "text": body.strip(),
                "status": status_from_text(body, heading=heading + " " + lead_in),
                "heading": heading + " | " + lead_in,
                "source": f"{source}:{i + 1}",
            })
            continue
        m2 = re.match(r"^(\d+)\.\s+\*\*(.+?)\*\*(.*)$", line.strip())
        if m2:
            body = m2.group(3)
            j = i + 1
            while j < len(lines) and lines[j].strip() and not re.match(r"^\d+\.\s+\*\*", lines[j].strip()):
                body += " " + lines[j].strip()
                j += 1
            out.append({
                "title": m2.group(2).strip(),
                "text": body.strip(),
                "status": status_from_text(body, heading=heading + " " + lead_in),
                "heading": heading + " | " + lead_in,
                "source": f"{source}:{i + 1}",
            })
    # findings index table
    for tbl in parse_tables(state_text, source):
        heads = [h.lower() for h in tbl["headers"]]
        if not any("candidate" in h for h in heads):
            continue
        ci = next(i for i, h in enumerate(heads) if "candidate" in h)
        si = next((i for i, h in enumerate(heads) if "state" in h), None)
        for row in tbl["rows"]:
            if ci >= len(row):
                continue
            st = row[si] if si is not None and si < len(row) else ""
            out.append({
                "title": row[ci].strip("`* "),
                "text": " ".join(row),
                "status": "candidate" if "candidate" in st.lower() or "ready" in st.lower() or "held" in st.lower() else status_from_text(st),
                "source": f'{source} :: table "{tbl["heading"]}"',
            })
    return out


def parse_verdict_lines(note_path: str, source: str):
    """A note that opens with **Verdict: ...** carries one verdict about one asset,
    named by the note's own folder (members-diff-read/notes.md -> members)."""
    text = read(note_path)
    m = re.search(r"\*\*Verdict:\s*(.+?)\*\*", text)
    if not m:
        return []
    verdict = m.group(1)
    parts0 = note_path.split(os.sep)
    stem0 = parts0[-2] if parts0[-1] == "notes.md" else parts0[-1][:-3]
    if re.match(r"(ROUND|CALIBRATION)", stem0, re.I):
        return []                      # an aggregate sweep, not one asset
    if re.search(r"across \d+|total local|plugins\b|pool\b", verdict, re.I):
        return []
    head = next((ln.lstrip("# ").strip() for ln in text.splitlines() if ln.startswith("#")), "")
    parts = note_path.split(os.sep)
    stem = parts[-2] if parts[-1] == "notes.md" and len(parts) > 1 else parts[-1][:-3]
    stem = re.sub(r"-(diff-read|read)$", "", stem)
    return [{
        "asset_name": stem,
        "asset_col": False,          # a note's filename names the note, not an asset: it keeps its verdict and makes no row
        "title": f"{stem} - {verdict[:120]}",
        "text": head + " " + text[:600],
        "status": status_from_text(verdict, default="tested_negative"),
        "source": f"{source} :: Verdict line",
    }]


def parse_queue_assets(note_path: str, source: str):
    """A queue table in notes/ names the assets a lane is meant to work through."""
    out = []
    for tbl in parse_tables(read(note_path), source):
        heads = [h.lower() for h in tbl["headers"]]
        ni = next((i for i, h in enumerate(heads) if h in ("plugin", "target", "asset", "host", "programme")), None)
        if ni is None:
            continue
        bi = next((i for i, h in enumerate(heads) if "install" in h), None)
        for row in tbl["rows"]:
            if ni >= len(row) or not row[ni].strip():
                continue
            name = row[ni].strip("`* ")
            band = row[bi].strip() if bi is not None and bi < len(row) else ""
            out.append({"name": name, "tier": f"queue band {band}" if band else "queue", "band": band, "source": source})
    return out


def parse_note_verdicts(note_path: str, source: str):
    """Verdict tables in notes/: one row per target-and-surface with a verdict."""
    out = []
    for tbl in parse_tables(read(note_path), source):
        heads = [h.lower() for h in tbl["headers"]]
        vi = next((i for i, h in enumerate(heads) if "verdict" in h), None)
        if vi is None:
            continue
        ai = 0  # first column is the asset name in every one of our tables
        si = next((i for i, h in enumerate(heads) if "surface" in h), None)
        for row in tbl["rows"]:
            if vi >= len(row) or ai >= len(row):
                continue
            verdict = row[vi]
            surface = row[si] if si is not None and si < len(row) else ""
            out.append({
                "asset_name": row[ai].strip("`* "),
                "title": row[ai].strip("`* ") + (" - " + surface.strip("`* ") if surface else ""),
                "text": " ".join(row),
                "status": status_from_text(verdict, default="untested"),
                "source": f'{source} :: table "{tbl["heading"]}"',
            })
    return out


VERDICT_HEADS = ("verdict", "status", "state", "outcome")

# A verdict table may name an asset in its first column, and it may name something that is not an asset at all:
# a surface ("Agents (ARTEX)"), an area, a component. Only these headers make a column an asset column, and a
# table with any other header produces no asset - a ledger that manufactures asset rows teaches us to ignore
# the gate that reads it. A trailing qualifier in parentheses is allowed ("Host (primary)"). A table with no
# header row produces none. Row validation inside an accepted table is unchanged (ruling by main, 2026-12-09).
ASSET_HEADS = ("asset", "assets", "host", "hosts", "hostname", "domain", "domains", "url", "urls",
               "endpoint", "endpoints", "target", "targets", "subdomain", "subdomains")


def is_asset_head(head: str) -> bool:
    """True when a table header names an asset column. Case-insensitive, one trailing qualifier allowed."""
    h = re.sub(r"\([^)]*\)\s*$", "", (head or "").strip()).strip().lower()
    return h in ASSET_HEADS


def parse_verdict_tables(path: str, source: str):
    """Verdict tables anywhere in the record, not only under notes/: the findings
    index, the asset map, the scenario catalogue. A column headed verdict, status,
    state or outcome is read as the verdict; a table that says why something was
    closed is read as a negative verdict with the reason kept in the text.

    This exists because a verdict the compiler cannot find becomes a 0% cell, and a
    0% that came from a parse gap looks exactly like evidence."""
    out = []
    for tbl in parse_tables(read(path), source):
        heads = [h.lower() for h in tbl["headers"]]
        vi = next((i for i, h in enumerate(heads) if h in VERDICT_HEADS or h.startswith("verdict")), None)
        ci = next((i for i, h in enumerate(heads) if "closed by" in h or "why it is closed" in h), None)
        if vi is None and ci is None:
            continue
        ai = next((i for i, h in enumerate(heads) if is_asset_head(h)), None)
        asset_col = ai is not None
        for row in tbl["rows"]:
            if not row:
                continue
            name = (row[ai] if ai is not None and ai < len(row) else row[0]).strip("`* ").strip()
            if len(name) < 3 or name.isdigit() or not re.search(r"[A-Za-z]", name):
                continue
            if vi is not None and vi < len(row):
                verdict = row[vi]
                status = status_from_text(verdict, default="untested")
            else:
                verdict = "closed: " + (row[ci] if ci is not None and ci < len(row) else "")
                status = "tested_negative"
            out.append({
                "asset_name": name,
                "asset_col": asset_col,
                "title": f"{name} - {verdict[:120]}",
                "text": " ".join(row),
                "status": status,
                "source": f'{source} :: table "{tbl["heading"]}"',
            })
    return out


# ---------------------------------------------------------------- grid
def match_asset(surface_text: str, assets):
    low = surface_text.lower()
    best, best_len = None, 0
    for a in assets:
        for token in {a["name"].lower(), re.split(r"[\s(]", a["name"].lower())[0]}:
            if len(token) < 3:
                continue
            if re.search(r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])", low) and len(token) > best_len:
                best, best_len = a, len(token)
    return best


JUNK_ASSET = re.compile(r"^(wildcard|every host|both occ hosts|healthcare|the estate|none|unknown)$", re.I)

SCOPE_TTL_DAYS = 30        # a scope read older than this is stale, not current
STATE_TTL_DAYS = 14        # the state of a live target decays faster than its scope


REF_PATH = re.compile(r"`([^`\n]+?\.(?:md|tsv|json|txt|py))`")


def resolves(ref: str, folder: str, root: str) -> bool:
    """Whether a backticked path in a brief points at something that exists.

    Backticks in a brief read as "this path is here". The audit on 2026-12-08 found 51 references in the generated
    briefs that resolved under none of the three bases, and a lane had spent six hours working from its own
    description because its evidence file named a plan path that did not exist. So a path is only written in
    backticks when it resolves; otherwise the sentence keeps the name in plain text and the brief says it is absent.
    """
    ref = ref.strip()
    if not ref or ref.startswith(("http://", "https://")) or "<" in ref or "*" in ref:
        return True                     # a URL, a placeholder, or a glob is not a claim about a file here
    for base in (root, folder, os.path.join(root, "programmes")):
        if os.path.exists(os.path.join(base, ref)):
            return True
    return False


def unclaim_paths(text: str, folder: str, root: str):
    """(text with unresolvable paths un-backticked, the paths that did not resolve).

    Used on anything quoted from STATE.md or the index, because that wording is the programme's own and cannot be
    rewritten here: the quote stays word for word, and only the mark that claims the file exists comes off.
    """
    missing = []

    def sub(m):
        if resolves(m.group(1), folder, root):
            return m.group(0)
        missing.append(m.group(1).strip())
        return m.group(1)

    return REF_PATH.sub(sub, text), missing


def freshness(record: str, slug: str, scope_text: str, state_text: str):
    """When each external fact was last read, and whether that is too long ago.
    'Always current' is a number, not an intention."""
    out = []
    # No clock here. The age of a read used to be measured from today, so every derived file changed at
    # midnight and the whole tree read as stale against a generator that had produced exactly the same bytes
    # the day before. A day counter is not an input: the record says when the page was read and what the limit
    # is, and the gate computes the age on the day it runs.

    def find(text, label, ttl):
        best = None
        for m in re.finditer(r"(?:scope|policy|page|programme page|page read|read)[^0-9\n]{0,24}"
                             r"(\d{4}-\d{2}-\d{2})", text, re.I):
            d = m.group(1)
            if best is None or d > best:
                best = d
        if not best:
            return {"what": label, "read_at": None, "max_age_days": ttl, "why": "no read date in the file"}
        try:
            read_at = datetime.strptime(best, "%Y-%m-%d").date()
        except ValueError:
            return None
        return {"what": label, "read_at": best, "max_age_days": ttl}

    # A programme pinned as `scope.json`, carrying its own `read_on` and no prose page, is a recorded read and not a
    # missing one. Until 2026-12-16 the reader only ever looked at SCOPE.md/scope.md, so the programmes pinned as
    # objects read as "no read date in the file" and the chain's first link refused on them. The pinned object's own
    # field is the record of when the page was read; a prose page is a second way of saying it, not the only one.
    # A programme that holds neither still refuses, and still says which file it looked in.
    if not re.search(r"\d{4}-\d{2}-\d{2}", scope_text or ""):
        pinned = os.path.join(record, "programmes", slug, "scope.json")
        pinned_read_on = ""
        if os.path.isfile(pinned):
            try:
                pinned_read_on = str((json.load(open(pinned, encoding="utf-8")) or {}).get("read_on") or "")
            except (OSError, ValueError):
                pinned_read_on = ""
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", pinned_read_on):
            scope_text = "the pinned scope object was read on %s" % pinned_read_on

    for row in (find(scope_text, "the programme's scope page", SCOPE_TTL_DAYS),
                find(state_text, "the programme's state", STATE_TTL_DAYS)):
        if row:
            out.append(row)
    return out


def index_row(record: str, slug: str):
    """The estate index's row for this programme: its state, next action and move.
    This is the claim the ledger has to be checked against."""
    p = os.path.join(record, "programmes", "_INDEX.md")
    if not os.path.isfile(p):
        return None
    for tbl in parse_tables(read(p), "programmes/_INDEX.md"):
        heads = [h.lower() for h in tbl["headers"]]
        if "state" not in heads:
            continue
        si = heads.index("state")
        ni = next((i for i, h in enumerate(heads) if "next action" in h), None)
        mi = next((i for i, h in enumerate(heads) if h == "move"), None)
        bi = next((i for i, h in enumerate(heads) if "blocked" in h), None)
        for row in tbl["rows"]:
            if not row or "`" + slug + "`" not in row[0]:
                continue
            return {
                "entry": row[0].strip(),
                "state": row[si].strip().strip("*` ") if si < len(row) else "",
                "next_action": row[ni].strip() if ni is not None and ni < len(row) else "",
                "move": row[mi].strip() if mi is not None and mi < len(row) else "",
                "blocked_on": row[bi].strip() if bi is not None and bi < len(row) else "",
                "source": "programmes/_INDEX.md",
            }
    return None


def paying_classes(scope_text: str):
    """Classes the programme itself says it pays for. Read from lines that talk
    about paying, crediting or qualifying, so the boost is the programme's rule
    and not our guess."""
    if not scope_text:
        return set()
    paying = set()
    paragraphs = re.split(r"\n\s*\n", scope_text)
    for para in paragraphs:
        if not re.search(r"\b(pay|pays|paid|credit|creditable|qualif|accept|reward)\b", para, re.I):
            continue
        low = para.lower()
        for key in CLASS_KEYS:
            if any(hits(h, low) for h in CLASS_HINTS[key]):
                paying.add(key)
    return paying


def build(record: str, slug: str):
    root = os.path.join(record, "programmes", slug)
    if not os.path.isdir(root):
        sys.exit(f"no programme folder at {root}")

    inputs, assets, surfaces, queue_assets = [], [], [], []

    scope_path = None
    for cand in ("SCOPE.md", "scope.md"):
        p = os.path.join(root, cand)
        if os.path.isfile(p):
            scope_path = p
            break
    state_path = os.path.join(root, "STATE.md")

    scope_text = ""
    if scope_path:
        src = rel(scope_path, record)
        inputs.append({"path": src, "sha256": sha256_file(scope_path)})
        scope_text = read(scope_path)
        assets = parse_assets(scope_text, src)

    state_text = ""
    if os.path.isfile(state_path):
        src = rel(state_path, record)
        inputs.append({"path": src, "sha256": sha256_file(state_path)})
        state_text = read(state_path)
        surfaces += parse_state_surfaces(state_text, src)

    notes_dir = os.path.join(root, "notes")
    if os.path.isdir(notes_dir):
        # os.walk yields a directory's subdirectories in filesystem order, which differs between two
        # clones of the same commit. The derived files are stamped by content, so an order that depends
        # on the clone makes the same inputs produce two different LEDGER.json - which is how the
        # wordpress-plugins pair went "stale" after every regeneration by another lane.
        for dirpath, dirnames, files in os.walk(notes_dir):
            dirnames.sort()
            for fn in sorted(files):
                if not fn.endswith(".md"):
                    continue
                p = os.path.join(dirpath, fn)
                src = rel(p, record)
                inputs.append({"path": src, "sha256": sha256_file(p)})
                surfaces += parse_note_verdicts(p, src)
                surfaces += parse_verdict_lines(p, src)
                queue_assets += parse_queue_assets(p, src)

    # verdicts that live outside notes/: the findings index, the asset map, the
    # scenario catalogue. Missing any of them turns work into an empty cell.
    extra = [os.path.join(root, "ASSET-MAP.md"), os.path.join(root, "findings", "README.md")]
    for sub in ("06-catalogue", "findings"):
        d = os.path.join(root, sub)
        if os.path.isdir(d):
            extra += [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(".md")]
    name_records = []
    seen_extra = set()
    for p_ in extra:
        if not os.path.isfile(p_) or p_ in seen_extra:
            continue
        seen_extra.add(p_)
        src = rel(p_, record)
        inputs.append({"path": src, "sha256": sha256_file(p_)})
        surfaces += parse_verdict_tables(p_, src)
        if os.path.basename(p_) == "ASSET-MAP.md":
            name_records += parse_name_records(read(p_), src)

    # findings on disk: a folder with a DUPECHECK is a gated candidate
    findings_dir = os.path.join(root, "findings")
    gated = []
    declared_not_candidates = []
    if os.path.isdir(findings_dir):
        for name in sorted(os.listdir(findings_dir)):
            d = os.path.join(findings_dir, name)
            if os.path.isdir(d):
                files = sorted(os.listdir(d))
                # A folder that declares itself not a candidate is not one, and owes no duplicate check. The
                # declaration already existed - mattermost's `boards-addmember-guest-schemeadmin/NOT-A-CANDIDATE.md`
                # says so in its own words, and that its folder "sits under findings/, where the duplicate guard counts
                # candidates. A folder should say what it is rather than need an exception list, so this file is the
                # declaration the guard reads." It was written and nothing read it, so the gate asked two closed
                # folders for a DUPECHECK.md on 2026-12-16. Declared, and counted apart, so the declaration is visible.
                if "NOT-A-CANDIDATE.md" in files:
                    declared_not_candidates.append(name)
                    continue
                gated.append({"name": name, "dupecheck": "DUPECHECK.md" in files, "files": files})

    # A gated findings directory is a candidate, and a candidate's slug is not an asset: the verdict it holds
    # still reaches the surfaces below, and the directory is reported by the dupe-check gate. It used to be added
    # as an asset with tier "candidate", which put a slug in the ledger that the scope page could never name.
    for g in gated:
        g["asset"] = False

    if not assets:
        assets.append({"id": "unscoped", "name": "(no scope read: the programme itself)", "tier": "unscoped",
                       "band": "", "source": "no scope.md and no asset table: nothing here is authorised yet"})

    # attach assets that only appear in notes (queue rows) so the grid can hold them
    known = {a["name"].lower() for a in assets}
    for q in queue_assets:
        if q["name"].lower() not in known:
            assets.append({"id": slugify(q["name"]), "name": q["name"], "tier": q["tier"],
                           "band": q["band"], "source": q["source"]})
            known.add(q["name"].lower())
    for s in surfaces:
        an = s.get("asset_name") or ""
        # a verdict table often names a group of hosts in prose ("every host", "both OCC hosts").
        # Those are not assets: an asset the grid can hold is a name, not a sentence.
        if "`" in an or JUNK_ASSET.match(an.strip()) or len(an) > 60 or an.strip().isdigit():
            continue
        if an and an.lower() not in known and s.get("asset_col", True):
            assets.append({"id": slugify(an), "name": an, "tier": "from notes", "band": "", "source": s["source"]})
            known.add(an.lower())

    # resolve each surface to (asset, class)
    for s in surfaces:
        a = next((x for x in assets if x["tier"] == "candidate" and x["name"].lower() in s["title"].lower()), None)
        if a is None:
            a = match_asset(s.get("asset_name", "") + " " + s["title"] + " " + s["text"], assets)
        if a is None:
            a = match_asset(s.get("heading", ""), assets)
        if a is None:
            a = match_asset(s["title"].replace("-", " ").replace("_", " "), assets)
        s["asset"] = a["id"] if a else None
        s["asset_name"] = a["name"] if a else (s.get("asset_name") or "unassigned")
        s["class"] = classify(s["title"] + " " + s["text"])
        s["grade"] = "verified live" if re.search(r"\b(ran|run we made|verified|executed|reproduced)\b", s["text"], re.I) else "judgement"

    # the grid: every asset x every class
    cells = {}
    for a in assets:
        for k in CLASS_KEYS:
            cells[(a["id"], k)] = {
                "asset": a["id"], "asset_name": a["name"], "tier": a["tier"],
                "class": k, "class_label": CLASS_LABEL[k], "cost": CLASS_COST[k],
                "status": "untested", "surfaces": [],
            }
    for s in surfaces:
        if not s["asset"] or s["class"] not in CLASS_KEYS:
            continue
        c = cells[(s["asset"], s["class"])]
        c["surfaces"].append({"title": s["title"], "status": s["status"], "grade": s["grade"], "source": s["source"]})
        if c["status"] == "untested":
            c["status"] = s["status"]

    # A filing outranks class-level history. A cell whose surfaces include a filed
    # finding reads `filed`, whatever an earlier negative on the same class said: a
    # grid that contradicts the submission record gets read as "we never filed it".
    # Nothing is overwritten - every surface stays in the cell, and the statuses in
    # the order they were recorded stay in `status_history`, so the detail still
    # shows what came before.
    for c in cells.values():
        hist = [x["status"] for x in c["surfaces"]]
        if not hist:
            continue
        c["status_history"] = hist
        if "filed" in hist:
            c["status"] = "filed"

    # A verdict that names an asset but no class ("Playbooks: dead, full mutating-surface review")
    # cannot fill a cell in an asset x class grid without inventing the class. It is recorded
    # separately instead of being dropped, because dropping it makes real work look untouched.
    asset_verdicts, seen_av = [], set()
    for s in surfaces:
        if s["status"] in TERMINAL and s["class"] not in CLASS_KEYS:
            key = (s["asset_name"], s["status"])
            if key in seen_av:
                continue
            seen_av.add(key)
            asset_verdicts.append({"asset": s["asset_name"], "verdict": s["status"],
                                   "title": s["title"][:160], "source": s["source"]})

    leads = [s for s in surfaces if s["status"] == "untested"]
    total = len(cells)
    claims = parse_claims(record, slug)
    kept, excluded, open_claims, claim_blocking, disputes, claim_counts = claims_checks(cells, claims)
    terminal = sum(1 for c in cells.values() if c["status"] in TERMINAL
                   and not any(b["cell"] == f"{c['asset']} | {CLASS_LABEL.get(c['class'], c['class'])}"
                               for b in claim_blocking))
    open_cells = [c for c in cells.values() if c["status"] not in TERMINAL]

    # ranking: tier weight x class weight / cost. Judgement, labelled as such.
    def tier_weight(t):
        t = (t or "").lower()
        m = re.search(r"band\s*([\d,]+)", t)
        if m:
            installs = int(m.group(1).replace(",", ""))
            if installs:
                import math
                return round(1.0 + min(2.0, math.log10(max(installs, 10000) / 10000.0)), 2)
        if "tier 1" in t or "platform" in t:
            return 3.0
        if "tier 2" in t:
            return 2.0
        if "from notes" in t or t == "queue":
            return 1.5
        return 1.0

    SERVICE_CLASSES = {"disclosure", "logic", "crypto", "race"}

    paying = paying_classes(scope_text)

    def class_weight(k, tier):
        # a class that already produced a closed surface in this programme is live
        # in this ecosystem this year, so it is worth more than an untouched guess
        seen_here = any(c["class"] == k and c["status"] in TERMINAL for c in cells.values())
        w = 1.5 if seen_here else 1.0
        if k in paying:
            w *= 2.0
        if "platform" not in (tier or "").lower() and k in SERVICE_CLASSES:
            w *= 0.4   # a library asset does not own a service surface
        return w

    lead_cells = {(s["asset"], s["class"]) for s in surfaces if s["status"] == "untested" and s["asset"]}
    for c in open_cells:
        cost = c["cost"]
        note = ""
        if "platform" in (c["tier"] or "").lower():
            cost += 2
            note = "needs an account and deployments we own; the rules forbid testing anyone else's"
        c["effective_cost"] = cost
        c["access_note"] = note
        bonus = 2.0 if (c["asset"], c["class"]) in lead_cells else 0.0
        c["is_lead"] = bonus > 0
        c["score"] = round(tier_weight(c["tier"]) * class_weight(c["class"], c["tier"]) / cost + bonus, 3)
    ordered = sorted(open_cells, key=lambda c: (0 if c["is_lead"] else 1, -c["score"], c["asset_name"], c["class"]))
    ranked, per_asset, seen_class = [], {}, set()
    for c in ordered:                        # pass 1: one cell per asset and per class
        if per_asset.get(c["asset"], 0) >= 1 or c["class"] in seen_class:
            continue
        per_asset[c["asset"]] = 1
        seen_class.add(c["class"])
        ranked.append(c)
    for c in ordered:                        # pass 2: a second cell per asset
        if per_asset.get(c["asset"], 0) >= 1:
            continue
        per_asset[c["asset"]] = 1
        ranked.append(c)
    for c in ordered:                       # second pass, max two per asset
        if len(ranked) >= 14:
            break
        if c in ranked or sum(1 for r in ranked if r["asset"] == c["asset"]) >= 2:
            continue
        ranked.append(c)

    unfiled = [g for g in gated if g["dupecheck"]]
    idx = index_row(record, slug)
    state_titles = " ".join(x["title"].lower() for x in surfaces if "STATE.md" in x["source"])
    drift = {
        "candidates_not_in_state": [g["name"] for g in gated if g["name"].lower() not in state_titles],
        "candidates_without_dupecheck": [g["name"] for g in gated if not g["dupecheck"]],
        "unclassified_surfaces": [x["title"] for x in surfaces if x["class"] == "unclassified"],
    }
    # The stamp is the content, not the clock. mtime belongs to the working copy, so a fresh
    # checkout restamped identical inputs and a compile could move backwards in time and overwrite
    # a newer lane's output. A hash of the inputs is the same in every tree, so two compiles of the
    # same record produce byte-identical files and no push ever commits a timestamp.
    digest = hashlib.sha256()
    for i in sorted(inputs, key=lambda x: x["path"]):
        digest.update(i["path"].encode("utf-8") + b"\0")
        try:
            with open(os.path.join(record, i["path"]), "rb") as fh:
                digest.update(hashlib.sha256(fh.read()).digest())
        except OSError:
            digest.update(b"<unreadable>")
    inputs_stamp = "sha256:" + digest.hexdigest()[:16]
    # No clock anywhere in the output. An advisory timestamp was the first thing I tried, and it
    # put the mtime straight back into the files: moving every input's mtime to 2001 rewrote all 75
    # derived files again. When this ran belongs in git history, which already records it.

    # An unknown grid is not a zero. When the assets are the compiler's placeholder, or
    # when the record holds verdicts the compiler could not read into a surface, no
    # coverage number is written at all: a number that came from a parse gap reads as
    # evidence, and evidence it is not.
    placeholder = len(assets) == 1 and assets[0].get("tier") == "unscoped"
    record_text = (scope_text or "") + "\n" + (state_text or "")
    verdict_words = re.search(r"\b(verdict|tested|negative|ruled out|closed|dead|not a candidate)\b",
                              record_text, re.I)
    unknown_reason = None
    if placeholder:
        unknown_reason = ("no scope file and no asset table: the grid is one placeholder asset, so any cell "
                          "count here would be invented. Write scope.md from the programme page, then recompile")
    elif not surfaces and verdict_words:
        unknown_reason = ("the record holds verdicts the compiler could not read into a surface, so a 0% here "
                          "would be a parse gap and not coverage. Name the record shape in the lane brief")

    ex = exhaustion_verdict(total, terminal, unfiled, unknown_reason)
    av_note = "" if unknown_reason else asset_level_note(len(assets), len({v["asset"] for v in asset_verdicts}))
    if av_note:
        ex["reason"] = ex["reason"].rstrip() + " " + av_note

    ledger = {
        "ledger_version": LEDGER_VERSION,
        "programme": slug,
        "compiled_at": inputs_stamp,
        # Where the record was read from is a fact about the invocation, not about the programme, so it is
        # written as a fixed label. It used to hold the --repo string, which made the generated bytes depend on
        # how the path was spelled: `--repo .` produced one file and `--repo /abs/path` another, so every
        # programme read as "LEDGER.json is stale" under an absolute path and clean under a dot. A derived file
        # is a pure function of its inputs, and a path spelling is not an input. 2026-12-07.
        "record_root": ".",
        "inputs": sorted(inputs, key=lambda i: i["path"]),
        "assets": assets,
        "classes": [{"key": k, "label": CLASS_LABEL[k], "cost": CLASS_COST[k]} for k in CLASS_KEYS],
        "surfaces": surfaces,
        "candidates_on_disk": gated,
        "declared_not_candidates": declared_not_candidates,
        "drift": drift,
        "coverage": {
            "cells": None if unknown_reason else total,
            "terminal": None if unknown_reason else terminal,
            "open": None if unknown_reason else total - terminal,
            "percent_terminal": None if unknown_reason else (round(100.0 * terminal / total, 1) if total else 0.0),
            "grid": "unknown" if unknown_reason else "read",
            "assets": len(assets),
            "assets_terminal": len({v["asset"] for v in asset_verdicts}),
        },
        "coverage_note": "Coverage in this file is what the lanes have landed, not the programme's coverage.",
        "asset_verdicts": asset_verdicts,
        "exhaustion": ex,
        "index": idx,
        "contradiction": contradiction(idx, None if unknown_reason else total, terminal),
        "leads": leads,
        "ranked_open": [] if unknown_reason else ranked[:12],
        "ranking_note": "score = asset tier weight x class weight / cost. Judgement, not a measurement.",
        "claims": kept,
        "excluded_claims": excluded + scope_verdicts(root, slug, {a.get("name") for a in assets}),
        "open_claims": open_claims,
        "claims_blocking": claim_blocking,
        "disputes": disputes,
        "claim_counts": claim_counts,
        "anomalies": parse_anomalies(record, slug),
        "flows": parse_flows(record, slug),
        "flow_pairs": flow_pairs(parse_flows(record, slug)),
        "freshness": freshness(record, slug, scope_text, read(state_path) if os.path.isfile(state_path) else ""),
        "constraints": scope_constraints(record, slug),
        "state_constraints": state_constraints(read(state_path)) if os.path.isfile(state_path) else [],
        "open_questions": state_open_questions(read(state_path)) if os.path.isfile(state_path) else [],
        "work_queue": state_work_queue(read(state_path)) if os.path.isfile(state_path) else [],
        "paying_classes": sorted(paying_classes(scope_text)),
    }
    # Written only when there is a record to write: an empty list in every programme's ledger is a
    # schema change in thirty-one files to say nothing.
    if name_records:
        ledger["name_records"] = name_records
    ledger["rows"] = ([{"type": "flow_pair", **r} for r in ledger["flow_pairs"]]
                      + [{"type": "claim", **c} for c in ledger["claims"]]
                      + [{"type": "anomaly", **a} for a in ledger["anomalies"]])
    return ledger, root


# ---------------------------------------------------------------- anomalies
def parse_anomalies(record: str, slug: str):
    """Observations that do not fit a cell yet: seen, dated, sourced, not yet triaged.

    Two cells are required: what was seen, and where it was seen. A row that cannot supply
    both is a structural error and stops the compile. Skipping it is what hides an anomaly,
    and an anomaly nobody can see is the one thing this row type exists to prevent.
    """
    folder = os.path.join(record, "programmes", slug)
    path = os.path.join(folder, "ANOMALIES.md")
    if not os.path.isfile(path):
        return []
    out = []
    src = rel(path, record)
    for tbl in parse_tables(read(path), src):
        hdr = [h.lower() for h in tbl["headers"]]
        def col(*names):
            for i, h in enumerate(hdr):
                if any(n in h for n in names):
                    return i
            return None
        i_seen = col("seen", "observation", "anomaly", "what")
        if i_seen is None:
            if tbl["rows"] and any(col(n) is not None for n in ("asset", "class", "status", "source")):
                raise StructError(src, tbl["row_lines"][0],
                                  "anomaly table has no Seen/observation column, so no row in it can say what "
                                  "was seen; name the column, or move the table out of ANOMALIES.md")
            continue
        i_asset, i_class = col("asset"), col("class")
        i_state, i_src = col("status", "state", "triaged"), col("source", "where")
        for r, no in zip(tbl["rows"], tbl["row_lines"]):
            if not any((c or "").strip() for c in r):
                continue
            def cell(i):
                return r[i].strip().strip("`") if i is not None and i < len(r) else ""
            seen = cell(i_seen)
            if not seen:
                raise StructError(src, no,
                                  "anomaly row has no Seen cell: a row that cannot say what was observed cannot "
                                  "be triaged, and skipping it hides it")
            source = cell(i_src)
            if not source:
                raise StructError(src, no,
                                  "anomaly row has no Source cell: an observation without a source is a memory, "
                                  "not a record")
            out.append({"seen": seen, "asset": slugify(cell(i_asset)) if cell(i_asset) else "",
                        "asset_name": cell(i_asset), "class": cell(i_class),
                        "status": cell(i_state) or "untriaged", "source": source})
    return out


# ---------------------------------------------------------------- claims
# A claim is an assertion about one cell that a lane has not settled. Three rules,
# and they exist before the first CLAIMS.md does, because a check that ships after
# the data it guards is how the false closures happened:
#   1. a cell cannot go terminal while a claim on it is open
#   2. two incompatible open claims on one cell are a dispute, and the dispute names
#      the cheapest observation that would settle it
#   3. a claim with no falsifier is excluded, not carried

POLARITY_WORDS = {
    "vulnerable": ("vulnerable", "allows", "leaks", "returns another", "does not check", "bypass",
                   "missing", "unauthenticated", "escalat", "exposed"),
    "clean": ("clean", "enforces", "rejects", "denies", "403", "401", "not vulnerable", "checks ownership",
              "no divergence", "cannot"),
}
CLOSED_CLAIM_STATES = ("closed", "resolved", "refuted", "settled", "withdrawn")
# A status cell must open with one of these. It is the field that catches a shifted row:
# delete the falsifier and the status moves into its slot, so the only cheap way to tell a
# six-field row from a row that lost a field is whether the status still reads as a state.
CLAIM_STATES = CLOSED_CLAIM_STATES + ("open", "blocked", "unproven", "triaged", "confirmed", "disproven")


def claim_files(record: str, slug: str):
    folder = os.path.join(record, "programmes", slug)
    out = []
    for name in ("CLAIMS.md", "claims.md"):
        if os.path.isfile(os.path.join(folder, name)):
            out.append(os.path.join(folder, name))
    d = os.path.join(folder, "claims")
    if os.path.isdir(d):
        for f in sorted(os.listdir(d)):
            if f.endswith(".md"):
                out.append(os.path.join(d, f))
    return out


def polarity_of(text: str, declared: str = ""):
    if declared:
        d = declared.strip().lower()
        if d in ("vulnerable", "clean"):
            return d
    t = (text or "").lower()
    for pol, words in POLARITY_WORDS.items():
        if any(w in t for w in words):
            return pol
    return "unknown"


def parse_claims(record: str, slug: str):
    """Every claim a lane has written about a cell, with the observation that would
    refute it. A claim without one is not a claim, it is an opinion."""
    claims = []
    for path in claim_files(record, slug):
        src = rel(path, record)
        for ln_no, ln in enumerate(read(path).splitlines(), 1):
            if not re.match(r"^\s*[A-Z]{1,4}-\d+\s*\|", ln):
                continue
            f = [x.strip() for x in ln.strip().strip("|").split("|")]
            if len(f) not in (6, 7):
                raise StructError(src, ln_no,
                                  f"claim row has {len(f)} fields, not 6 or 7 "
                                  "(id | cell | belief | evidence | falsifier | status | lane). A row with a field "
                                  "missing shifts every field after it, so it is not parsed and the run is red")
            cell = f[1]
            asset, klass = (cell, "")
            if "·" in cell:
                asset, klass = [x.strip() for x in cell.split("·", 1)]
            elif "/" in cell:
                asset, klass = [x.strip() for x in cell.split("/", 1)]
            key = next((k for k, lbl in CLASS_LABEL.items() if lbl.lower() == klass.lower()), None)
            if key is None and klass:
                key = klass.lower() if klass.lower() in CLASS_KEYS else "unclassified"
            state_word = re.split(r"[\s,;:]", f[5].strip().lower())[0] if f[5].strip() else ""
            if state_word not in CLAIM_STATES:
                raise StructError(src, ln_no,
                                  f"claim status field is {f[5]!r}, which is not a claim state "
                                  f"({', '.join(CLAIM_STATES)}). A row whose status does not read as a state has "
                                  "probably lost a field, and a shifted row is not parsed")
            claims.append({
                "id": f[0], "text": f[2], "asset": slugify(asset), "asset_name": asset,
                "class": key or "", "source": f[3], "falsifier": f[4],
                "status": (f[5] or "open").lower(), "lane": f[6] if len(f) > 6 else "",
                "cost": "", "polarity": polarity_of(f[2]),
            })
        for tbl in parse_tables(read(path), src):
            hdr = [h.lower() for h in tbl["headers"]]
            def col(*names):
                for i, h in enumerate(hdr):
                    if any(n in h for n in names):
                        return i
                return None
            i_text = col("claim", "assertion", "statement")
            if i_text is None:
                continue
            if col("falsif", "would refute", "refuted by", "settles") is None and tbl["rows"]:
                raise StructError(src, tbl["row_lines"][0],
                                  "claims table has no falsifier column: a claim without one is a comment, so the "
                                  "table cannot be read as claims")
            i_cell = col("cell", "asset")
            i_class = col("class")
            i_state = col("status", "state")
            i_fal = col("falsif", "would refute", "refuted by", "settles")
            i_cost = col("cost", "effort")
            i_pol = col("polarity", "verdict")
            i_src = col("source", "where", "evidence")
            for r, no in zip(tbl["rows"], tbl["row_lines"]):
                def cell(i):
                    return r[i].strip().strip("`") if i is not None and i < len(r) else ""
                text = cell(i_text)
                if not text:
                    if any((c or "").strip() for c in r):
                        raise StructError(src, no, "claim row has no claim text in its claim column")
                    continue
                asset = cell(i_cell)
                klass = cell(i_class)
                if not klass and ("|" in asset or "·" in asset):
                    parts = re.split(r"[|·]", asset)
                    asset, klass = parts[0].strip(), parts[1].strip()
                key = next((k for k, lbl in CLASS_LABEL.items() if lbl.lower() == klass.lower()), None)
                if key is None and klass:
                    key = klass.lower() if klass.lower() in CLASS_KEYS else "unclassified"
                claims.append({
                    "id": f"{slug}#{len(claims) + 1}",
                    "text": text,
                    "asset": slugify(asset) if asset else "",
                    "asset_name": asset,
                    "class": key or "",
                    "status": (cell(i_state) or "open").lower(),
                    "falsifier": cell(i_fal),
                    "cost": cell(i_cost) or "",
                    "polarity": polarity_of(text, cell(i_pol)),
                    "source": cell(i_src) or src,
                })
    return claims


def claims_checks(cells, claims):
    """The three rules, applied to the cells this ledger just built."""
    kept, excluded = [], []
    for c in claims:
        (kept if c["falsifier"].strip() else excluded).append(c)
    for c in excluded:
        c["excluded_because"] = ("no falsifier: nothing was named that would show this claim is wrong, so it "
                                 "cannot be settled and cannot be carried")
    open_claims = [c for c in kept if not any(w in c["status"] for w in CLOSED_CLAIM_STATES)]

    blocking = []
    for c in open_claims:
        cell = cells.get((c["asset"], c["class"]))
        if cell and cell["status"] in TERMINAL:
            blocking.append({
                "cell": f"{c['asset']} | {CLASS_LABEL.get(c['class'], c['class'])}",
                "cell_status": cell["status"],
                "claim": c["id"], "text": c["text"], "falsifier": c["falsifier"], "source": c["source"],
                "why": ("the cell carries a verdict and a claim on it is still open: one of the two is wrong, "
                        "and until the falsifier is run the cell is not terminal"),
            })

    disputes = []
    by_cell = {}
    for c in open_claims:
        if c["polarity"] == "unknown":
            continue
        by_cell.setdefault((c["asset"], c["class"]), []).append(c)
    for (asset, klass), group in by_cell.items():
        pols = {c["polarity"] for c in group}
        if len(pols) < 2:
            continue
        def cost_of(c):
            try:
                return int(re.sub(r"\D", "", c["cost"]) or 9)
            except ValueError:
                return 9
        cheap = sorted(group, key=lambda c: (cost_of(c), c["id"]))[0]
        disputes.append({
            "cell": f"{asset} | {CLASS_LABEL.get(klass, klass)}",
            "claims": [{"id": c["id"], "polarity": c["polarity"], "text": c["text"],
                        "falsifier": c["falsifier"], "cost": c["cost"], "source": c["source"]} for c in group],
            "distinguishing_observation": cheap["falsifier"],
            "cheapest_claim": cheap["id"],
            "owner": cheap.get("lane") or "the lane that owns the cheaper environment",
            "costs": {c["id"]: (c["cost"] or "unstated") for c in group},
            "why": ("two open claims disagree about the same cell. The cheapest observation that separates them is "
                    f"the falsifier of {cheap['id']}: run that one first"),
        })
    disputed_cells = {d["cell"] for d in disputes}
    for b in blocking:
        b["disputed"] = b["cell"] in disputed_cells
    counts = {
        "open": len(open_claims),
        "disputed": len(disputes),
        "settled": len([c for c in kept if any(w in c["status"] for w in CLOSED_CLAIM_STATES)]),
        "excluded": len(excluded),
    }
    return kept, excluded, open_claims, blocking, disputes, counts


def contradiction(idx, total, terminal):
    """A target the index calls dead or closed while most of its cells are empty.
    This is the failure the harness exists to catch, so it is stated, not implied."""
    if not idx or not total:
        return None
    closed = re.search(r"\b(dead|closed|delivered)\b", idx["state"], re.I)
    if not closed:
        return None
    pct = round(100.0 * terminal / total, 1)
    if pct >= 100.0:
        return None
    return {
        "index_state": idx["state"],
        "percent_terminal": pct,
        "cells": total,
        "terminal": terminal,
        "statement": (f"The index calls this target `{idx['state']}`. The ledger shows {terminal} of {total} "
                      f"cells with a verdict ({pct}%). The target was closed on the surfaces a lane happened to "
                      f"walk, not on coverage. Quiet was read as exhausted."),
    }


def exhaustion_verdict(total, terminal, unfiled, unknown_reason=None):
    open_n = total - terminal
    if unknown_reason:
        return {"verdict": "unknown",
                "label": "coverage cannot be stated",
                "reason": f"coverage cannot be stated: {unknown_reason}. Unknown is not zero and not finished."}
    if total == 0:
        return {"verdict": "uncompiled", "label": "not compiled", "reason": "no assets or no surfaces parsed"}
    if open_n == 0 and not unfiled:
        return {"verdict": "exhausted",
                "label": f"all {total} cells carry a verdict",
                "reason": f"all {total} cells carry a verdict and no candidate is unfiled"}
    if open_n == 0 and unfiled:
        return {"verdict": "held",
                "label": f"all {total} cells carry a verdict, {len(unfiled)} candidate(s) unfiled",
                "reason": f"every cell has a verdict, but {len(unfiled)} candidate(s) are still unfiled"}
    pct = round(100.0 * terminal / total, 1)
    return {"verdict": "quiet",
            "label": f"{terminal} of {total} scenario cells carry a verdict ({pct}%)",
            "reason": f"{open_n} of {total} cells have never been touched. The grid counts scenario cells, and a "
                      f"cell with no verdict is not the same as a class nobody has answered."}


# ---------------------------------------------------------------- writers
# A ledger compiled before the exhaustion label existed has no `label` field, and a
# brief that falls back to the raw verdict key prints a code word instead of the
# measurement. These two are the only keys whose code word is not a readable sentence.
EXHAUSTION_LABEL = {
    "unknown": "coverage cannot be stated",
    "uncompiled": "not compiled",
}
# ---------------------------------------------------------------- flows
# The per-endpoint grid is coverage accounting. The flow pairs are the hunting
# surface: an authorization inconsistency lives between two flows that both look
# fine alone, so the question is never "is endpoint X broken" but "does flow B
# enforce the check flow A enforces, on the same object".

FLOW_DIMENSIONS = [
    ("authn", ("authenticat", "login", "log in", "sign in", "signin", "session", "password",
               "credential", "token", "mfa", "otp", "2fa")),
    ("ownership", ("owner", "belongs", "tenant", "org id", "account id", "user id",
                   "their own", "own account")),
    ("scope", ("scope", "permission", "role", "capabilit", "entitle", "privilege", "admin")),
    ("reverification", ("re-verify", "reverify", "re-authenticat", "reauthenticat", "current password",
                        "confirm password", "second factor", "step-up", "step up")),
]
DIM_WEIGHT = {"ownership": 5, "reverification": 4, "scope": 3, "authn": 2}


NEGATION = re.compile(r"\b(nothing|no check|none|n/a|not checked|unchecked)\b", re.I)
UNAUTH = re.compile(r"(no user authentication|unauthenticated|anonymous)", re.I)


def dimensions_of(text: str):
    """What a step checks, by dimension. A step that says it checks nothing is taken
    at its word even when the sentence mentions an object it does not verify."""
    t = (text or "").lower()
    if NEGATION.search(t) and not re.search(r"\b(and|but)\b", t):
        return []
    dims = [k for k, keys in FLOW_DIMENSIONS if any(w in t for w in keys)]
    if "scope" in dims and "authn" not in dims:
        dims.append("authn")   # a permission check presupposes an authenticated caller
    return dims


def flow_files(record: str, slug: str):
    folder = os.path.join(record, "programmes", slug)
    out = []
    single = os.path.join(folder, "FLOWS.md")
    if os.path.isfile(single):
        out.append(single)
    d = os.path.join(folder, "flows")
    if os.path.isdir(d):
        for f in sorted(os.listdir(d)):
            if f.endswith(".md"):
                out.append(os.path.join(d, f))
    return out


def parse_flows(record: str, slug: str):
    """Flow inventory: every multi-step flow that touches identity or money, its
    steps, and what it checks at each one, each line keeping its source."""
    flows = []
    for path in flow_files(record, slug):
        src = rel(path, record)
        text = read(path)
        blocks = re.split(r"(?im)^#{1,4}\s*flow\s*[:\-]\s*", text)
        for b in blocks[1:]:
            lines = b.splitlines()
            name = lines[0].strip().strip("*").strip()
            if not name:
                continue
            meta = {"asset": "", "identity": "", "object": "", "assumption": "", "source": src}
            for ln in lines[1:]:
                m = re.match(r"\s*[-*]\s*(asset|identity|object|assumption|source)\s*:\s*(.+)$", ln, re.I)
                if m:
                    meta[m.group(1).lower()] = m.group(2).strip().strip("`")
            steps = []
            for tbl in parse_tables(b, src):
                hdr = [h.lower() for h in tbl["headers"]]
                if not any("step" in h for h in hdr):
                    continue
                def col(*names):
                    for i, h in enumerate(hdr):
                        if any(n in h for n in names):
                            return i
                    return None
                i_step = col("step")
                i_action = col("action", "endpoint", "request")
                i_check = col("check", "what it checks", "verifies", "validation")
                i_src = col("source", "where")
                for r in tbl["rows"]:
                    if i_step is None or i_step >= len(r):
                        continue
                    checks = r[i_check] if i_check is not None and i_check < len(r) else ""
                    action = (r[i_action] if i_action is not None and i_action < len(r) else "")
                    dims = dimensions_of(checks)
                    unauth_here = bool(UNAUTH.search(checks or ""))
                    if unauth_here:
                        dims = [d for d in dims if d != "authn"]
                    steps.append({
                        "step": r[i_step],
                        "action": action,
                        "checks": checks,
                        "dimensions": dims,
                        "unauthenticated": unauth_here,
                        "source": (r[i_src] if i_src is not None and i_src < len(r) else src),
                    })
            if steps:
                flows.append({"name": name, "asset": meta["asset"], "identity": meta["identity"],
                              "object": meta["object"] or meta["identity"],
                              "assumption": meta["assumption"], "source": meta["source"], "steps": steps})
    return flows


def flow_pairs(flows):
    """Every pair of flows that touches the same asset or the same identity, with
    the check one enforces and the other does not."""
    rows, same_host = [], []
    for i in range(len(flows)):
        for j in range(i + 1, len(flows)):
            a, b = flows[i], flows[j]
            shared = []
            obj_a, obj_b = a.get("object") or a["identity"], b.get("object") or b["identity"]
            if obj_a and obj_a == obj_b:
                shared.append(f"object {obj_a}")
            if not shared:
                if a["asset"] and a["asset"] == b["asset"]:
                    same_host.append({"a": a["name"], "b": b["name"], "asset": a["asset"],
                                      "why": "same host, no shared identity: the pair has no object to disagree about"})
                continue
            if a["asset"] and a["asset"] == b["asset"]:
                shared.append(f"asset {a['asset']}")
            gaps = []
            for dim, _ in FLOW_DIMENSIONS:
                a_steps = [s for s in a["steps"] if dim in s["dimensions"]]
                b_steps = [s for s in b["steps"] if dim in s["dimensions"]]
                if bool(a_steps) == bool(b_steps):
                    continue
                holder, missing, steps = ((a, b, a_steps) if a_steps else (b, a, b_steps))
                at = steps[0]["action"] or f"step {steps[0]['step']}"
                gaps.append({"dimension": dim, "enforced_by": holder["name"], "missing_in": missing["name"],
                             "at": at, "source": steps[0]["source"]})
            if not gaps:
                rows.append({"a": a["name"], "b": b["name"], "shared": shared, "gaps": [],
                             "weaker": "", "score": 0,
                             "why": "both flows enforce the same checks at the shared object"})
                continue
            unauth = [f["name"] for f in (a, b)
                      if any(st["unauthenticated"] for st in f["steps"])
                      or not any("authn" in st["dimensions"] for st in f["steps"])]
            score = (10 if unauth else 0)
            score += sum(DIM_WEIGHT[g["dimension"]] for g in gaps)
            score += max(0, len(shared) - 1)
            weaker = gaps[0]["missing_in"]
            why = "; ".join(f"{g['missing_in']} does not check {g['dimension']} where {g['enforced_by']} does "
                            f"({g['at']})" for g in gaps)
            if unauth:
                why += f". {unauth[0]} reaches the shared object with no authentication step at all"
            rows.append({"a": a["name"], "b": b["name"], "shared": shared, "gaps": gaps,
                         "object": obj_a,
                         "door_a": f"{a['name']} ({a['asset']})" if a["asset"] else a["name"],
                         "door_b": f"{b['name']} ({b['asset']})" if b["asset"] else b["name"],
                         "assumption_differs": "; ".join(x for x in (a.get("assumption"), b.get("assumption")) if x),
                         "weaker": weaker, "score": score, "why": why, "unauthenticated": unauth})
    rows.sort(key=lambda r: (-r["score"], r["a"], r["b"]))
    flow_pairs.last_same_host = same_host
    return rows


class StaleRegeneration(RuntimeError):
    """The generator would write a stamp older than the one already on disk."""


_STAMP_IN_MD = re.compile(r'(?:Compiled|Generated)\s+(sha256:[0-9a-f]+|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\+00:00)?)')


def stamp_on_disk(path):
    """The `compiled_at` the file already carries, read from the file itself, or ''."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return ""
    if path.endswith(".json"):
        try:
            return (json.loads(text) or {}).get("compiled_at") or ""
        except ValueError:
            return ""
    m = _STAMP_IN_MD.search(text)
    return m.group(1) if m else ""


def as_timestamp(value):
    """A datetime if `value` is an ISO timestamp the compiler wrote, else None."""
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def emit(path, text, stamp):
    """Write a derived file, unless the regeneration is stamped older than the copy on disk.

    `compiled_at` is the newest input file's mtime, and mtime belongs to the working copy, not to the
    content: a fresh clone stamps every input with the checkout time, so identical content compiles to a
    different stamp in a different tree. When the new stamp is older than the one already in the file,
    the write is a generator defect, not an update - it would silently replace another lane's newer
    output with older content - so it refuses and leaves the file alone.
    """
    old = stamp_on_disk(path)
    try:
        existing = open(path, encoding="utf-8").read()
    except OSError:
        existing = ""
    if existing.strip() and not old:
        # The blind spot has to be a failure, not a pass: a derived file that carries no stamp line
        # cannot be compared with anything, so regenerating it is a write nothing checks. FLOW-PAIRS.md
        # carried no stamp for its whole life and was rewritten on every compile without a word.
        raise StaleRegeneration(
            f"{path}: the file exists and carries no stamp line, so there is nothing to compare this "
            f"compile against and no way to tell what produced the copy on disk. Add the stamp line back, "
            f"or delete the file if it is not derived. The file is untouched")
    if old and not stamp:
        raise StaleRegeneration(
            f"{path}: the file on disk carries the stamp {old} and this compile produced none. "
            f"An unstamped regeneration does not replace a stamped file. The file is untouched")
    if old.startswith("sha256:") and not stamp.startswith("sha256:"):
        # A file stamped by content must not be replaced by one stamped by anything else: the whole
        # point of the hash is that it can be recomputed, and an unparseable stamp that sorted after
        # every timestamp is the bug that made the first version of this guard look present while
        # doing nothing.
        raise StaleRegeneration(
            f"{path}: the file on disk is stamped {old} (input content) and this compile is stamped "
            f"{stamp!r}, which is not a content stamp. The file is untouched")
    old_ts, new_ts = as_timestamp(old), as_timestamp(stamp)
    if old_ts and new_ts and new_ts < old_ts:
        # Legacy files still carrying an mtime stamp: keep the ordering rule until the next compile
        # replaces them with a content stamp.
        raise StaleRegeneration(
            f"{path}: this compile is stamped {stamp}, older than {old} already on disk. The file is untouched")
    try:
        if open(path, encoding="utf-8").read() == text:
            return path                      # identical content: leave the file, and its mtime, alone
    except OSError:
        pass
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def write_flow_pairs(ledger, out_dir):
    flows = ledger.get("flows") or []
    pairs = ledger.get("flow_pairs") or []
    # The stamp line is what the write guard reads back; a file without one cannot be compared,
    # so it would be rewritten on every compile whatever its content.
    L = [f"# Flow pairs - {ledger['programme']}", "",
         f"Compiled {ledger['compiled_at']} from the programme folder.", ""]
    if not flows:
        L += ["**No flow inventory.** There is no FLOWS.md in this programme folder, so no pair has been asked.",
              "",
              "That is not the same as finding nothing. The per-endpoint grid says which cells were walked; it says",
              "nothing about whether two flows enforce the same check on the same object, which is where an",
              "authorization inconsistency shows up.", "",
              "What the inventory needs, per flow: its name, the asset, the identity it acts on, and one row per",
              "step with what that step checks and where in the record that came from. `FLOWS.md` at the",
              "programme root or `flows/*.md`, headings of the form `## Flow: <name>`.", ""]
        return emit(os.path.join(out_dir, "FLOW-PAIRS.md"), "\n".join(L) + "\n", ledger.get("compiled_at"))

    gapped = [r for r in pairs if r["gaps"]]
    L += [f"{len(flows)} flow(s), {len(pairs)} pair(s) sharing an asset or an identity, "
          f"{len(gapped)} with a check one side enforces and the other does not.", ""]
    if gapped:
        top = gapped[0]
        L += ["## Start here", "",
              f"**{top['a']}** vs **{top['b']}** ({', '.join(top['shared'])})", "",
              top["why"] + ".", "",
              "Before the first request: confirm both flows still behave as the inventory says, then prove the",
              "difference the way the gate wants it, one variable at a time.", ""]
        L += ["## Ranked pairs", "",
              "The row shape is the model's: the object, the two doors and what each checks, the assumption that",
              "differs between them, and the gap that follows.", "",
              "| # | Object | Door A and its check | Door B and its check | Assumption that differs | The gap | Score |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
        for i, r in enumerate(gapped, 1):
            checks_a = "; ".join(f"{g['at']}: {g['dimension']}" for g in r["gaps"] if g["enforced_by"] == r["a"]) or "-"
            checks_b = "; ".join(f"{g['at']}: {g['dimension']}" for g in r["gaps"] if g["enforced_by"] == r["b"]) or "-"
            L.append(f"| {i} | {r.get('object') or ', '.join(r['shared'])} | {r['door_a']}: {checks_a} | "
                     f"{r['door_b']}: {checks_b} | {r.get('assumption_differs') or 'not recorded'} | "
                     f"{r['why']} | {r['score']} |")
        L.append("")
    same_host = getattr(flow_pairs, "last_same_host", [])
    if same_host:
        L += [f"## Same host, not paired ({len(same_host)})", "",
              "Two flows on one host share nothing else: no identity, no object. They are listed so nobody",
              "mistakes the absence of a pair for an absence of work.", ""]
        for r in same_host[:12]:
            L.append(f"- {r['a']} vs {r['b']} ({r['asset']})")
        L.append("")
    consistent = [r for r in pairs if not r["gaps"]]
    if consistent:
        L += [f"## Consistent pairs ({len(consistent)})", "",
              "Both sides enforce the same checks at the shared object. These are the control: if a pair here",
              "turns out to diverge, the inventory is wrong, not the target.", ""]
        for r in consistent:
            L.append(f"- {r['a']} vs {r['b']} ({', '.join(r['shared'])})")
        L.append("")
    L += ["## How the score reads", "",
          "10 if one side reaches the shared object with no authentication step at all, plus the weight of each",
          "missing check (ownership 5, re-verification 4, scope 3, authentication 2), plus one per extra shared",
          "object. A pair where the weaker side is unauthenticated outranks one where both need a session,",
          "which is the point: the cheaper the attacker's position, the more the gap is worth.", "",
          "A pair is a hypothesis. The gate proves it, or the pair stays a guess.", ""]
    return emit(os.path.join(out_dir, "FLOW-PAIRS.md"), "\n".join(L) + "\n", ledger.get("compiled_at"))


def asset_level_note(n_assets, n_terminal):
    """The sentence a ledger needs when verdicts exist at asset level but name no class."""
    if not n_terminal:
        return ""
    return (f"{n_terminal} of {n_assets} assets carry a verdict that names no class, so the asset x class grid "
            f"cannot hold it; they are listed under asset_verdicts and are real coverage, not empty cells.")


SCOPE_VERDICT_REASONS = {"not-named-in-scope", "apex-not-covered", "contracts-only"}


def scope_verdicts(record, slug, names):
    """SCOPE-VERDICTS.json folded into excluded_claims, the machine-read place for a verdict.

    Read from the programme folder rather than from the write destination: the gate regenerates a ledger into a
    temporary directory to prove it is not stale, and a verdict read from the destination would be missing there and
    make every programme with a verdict look hand-edited. Reasons come from a closed vocabulary, and an entry naming a
    row the ledger does not carry is refused: that is a typo or a leftover, and both hide.
    """
    path = os.path.join(record, "SCOPE-VERDICTS.json")
    if not os.path.isfile(path):
        return []
    data = json.load(open(path, encoding="utf-8"))
    entries = data.get("excluded") if isinstance(data, dict) else data
    out, errors = [], []
    for e in entries or []:
        if not isinstance(e, dict):
            errors.append(f"{slug}: SCOPE-VERDICTS entry is not an object")
            continue
        name, reason = e.get("name"), str(e.get("reason") or "")
        crossed = reason.startswith("cross-filed-to:") and reason.split(":", 1)[1].strip()
        if not crossed and reason not in SCOPE_VERDICT_REASONS:
            errors.append(f"{slug}: SCOPE-VERDICTS reason {reason!r} for {name!r} is not in the closed vocabulary "
                          f"({', '.join(sorted(SCOPE_VERDICT_REASONS))}, cross-filed-to:<programme>); a row that does "
                          f"not fit stays red")
            continue
        if name not in names:
            errors.append(f"{slug}: SCOPE-VERDICTS names {name!r}, which is not a row in LEDGER.json")
            continue
        out.append({"name": name, "reason": reason, "source": str(e.get("source") or "")})
    if errors:
        raise SystemExit("::error::" + "\n::error::".join(errors))
    return sorted(out, key=lambda x: x["name"])


def write_ledger(ledger, out_dir):
    """Write the ledger, carrying forward any block this run does not produce.

    On 2026-12-09 a lane added a `name_records` block to programmes/wordpress-plugins/LEDGER.json by hand, because
    that programme has no ASSET-MAP.md for the compiler to read one out of. The next run of this compiler rebuilt
    the file from its own schema and the block was gone: the only record attempt-gate had to read was deleted by a
    routine recompile, and nothing printed a word about it. A generated file that silently eats input it did not
    generate is a file nobody can put a fact in.

    So: a top-level key this run does not set is carried forward from the file being replaced, and the carry is
    printed with the key names. Carried, not trusted - the value is exactly what was there, so the next reader can
    see it is old, and a key this compiler does produce is always the compiled value, never the old one.
    """
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "LEDGER.json")
    carried = []
    if os.path.isfile(path):
        try:
            prev = json.load(open(path, encoding="utf-8"))
        except ValueError:
            prev = {}
        if isinstance(prev, dict):
            for k in sorted(prev):
                if k not in ledger:
                    ledger[k] = prev[k]
                    carried.append(k)
    if carried:
        print("ledger: carried forward %d block(s) this run does not generate: %s"
              % (len(carried), ", ".join(carried)))
    return emit(path, json.dumps(ledger, indent=2, ensure_ascii=False) + "\n", ledger.get("compiled_at"))


def write_exhaustion(ledger, out_dir):
    c = ledger["coverage"]
    e = ledger["exhaustion"]
    fl = ledger.get("flows") or []
    gapped = sum(1 for r in (ledger.get("flow_pairs") or []) if r["gaps"])
    lines = [
        f"# Exhaustion - {ledger['programme']}",
        "",
        f"Compiled {ledger['compiled_at']} by `{LEDGER_VERSION}` from {len(ledger['inputs'])} input file(s). "
        f"The stamp is the content of those files, not the clock.",
        "",
        f"**State: {e.get('label') or EXHAUSTION_LABEL.get(e['verdict'], e['verdict'])}.** {e['reason']}",
        "",
    ]
    if ledger.get("contradiction"):
        c0 = ledger["contradiction"]
        lines += [f"**This contradicts the record.** {c0['statement']}", ""]
    if c.get("cells") is None:
        lines += [
            "**No coverage number is stated.** The grid could not be read, so this file refuses to print a",
            "fraction. A 0% from an unread grid is the same lie as a 100%, only quieter: it looks like a",
            "measurement. Fix what the reason above names, then recompile.",
            "",
            "| | |",
            "| --- | --- |",
            f"| Assets named | {len(ledger['assets'])} |",
            "| Cells | unknown |",
            "| Cells with a verdict | unknown |",
            "| Cells never touched | unknown |",
            f"| Flow inventory | {('%d flow(s), %d pair(s) with a gap' % (len(fl), gapped)) if fl else 'absent: no FLOWS.md'} |",
            f"| Open anomalies | {len([a for a in (ledger.get('anomalies') or []) if 'untriag' in (a.get('status') or '').lower()])} |",
            "",
        ]
        return emit(os.path.join(out_dir, "EXHAUSTION.md"), "\n".join(lines) + "\n",
                    ledger.get("compiled_at"))
    lines += [
        "| | |",
        "| --- | --- |",
        f"| Assets | {len(ledger['assets'])} |",
        f"| Classes | {len(ledger['classes'])} |",
        f"| Cells | {c['cells']} |",
        f"| Cells with a verdict | {c['terminal']} ({c['percent_terminal']}%) |",
        f"| Cells never touched | {c['open']} |",
        f"| Flow inventory | {('%d flow(s), %d pair(s) with a gap' % (len(fl), gapped)) if fl else 'absent: no FLOWS.md'} |",
        f"| Open anomalies | {len([a for a in (ledger.get('anomalies') or []) if 'untriag' in (a.get('status') or '').lower()])} |",
        "",
        "A cell is terminal only when the record shows a verdict someone can read: tested clean, tested",
        "negative, a candidate held, closed dead, or not applicable with a reason. An empty cell is not a",
        "clean cell, and a target is not exhausted because a run finished.",
        "",
    ]
    if ledger.get("asset_verdicts"):
        lines += ["## Verdicts at asset level", "",
                  "These are verdicts the record states about a whole asset, with no class named. They are coverage;",
                  "they just cannot fill a cell in an asset x class grid without inventing the class.", "",
                  "| Asset | Verdict | Evidence |", "| --- | --- | --- |"]
        for v in ledger["asset_verdicts"]:
            lines.append(f"| `{v['asset']}` | {v['verdict']} | {v['title'][:100]} ({v['source']}) |")
        lines.append("")
    if ledger["ranked_open"]:
        lines += ["## The twelve cheapest open cells", "",
                  "| # | Asset | Class | Cost | Score |", "| --- | --- | --- | --- | --- |"]
        for i, cell in enumerate(ledger["ranked_open"], 1):
            lines.append(f"| {i} | `{cell['asset_name']}` | {cell['class_label']} | {cell['cost']} | {cell['score']} |")
        lines.append("")
    return emit(os.path.join(out_dir, "EXHAUSTION.md"), "\n".join(lines) + "\n", ledger.get("compiled_at"))


def state_open_questions(state_text: str):
    """The decisions a previous lane already wrote down and did not settle."""
    out, on = [], False
    for line in state_text.splitlines():
        if re.match(r"^#+\s*.*(open question|open decisions)", line, re.I):
            on = True
            continue
        if on and line.startswith("#"):
            break
        if on:
            t = line.strip().lstrip("-*").strip()
            if t and len(t) > 20:
                out.append(t)
    return out


def state_work_queue(state_text: str):
    """The order a previous lane wrote for the next one, when STATE.md carries one.

    A programme's STATE.md can name the next host to test before any coverage cell is
    ranked. That order is the record's own and it beats the cell order, so the brief has
    to carry it: a lane reads the brief, not the folder.
    """
    out, on, cur = [], False, None
    for line in state_text.splitlines():
        if re.match(r"^#+\s*.*work queue", line, re.I):
            on = True
            continue
        if on and line.startswith("#"):
            break
        if not on:
            continue
        stripped = line.strip()
        m = re.match(r"^\d+\.\s+(.*)", stripped)
        if m:
            if cur:
                out.append(cur)
            cur = m.group(1).strip()
            continue
        if not stripped:
            continue
        if cur and not stripped.startswith(("|", "-", "*")):
            cur = (cur + " " + stripped).strip()
    if cur:
        out.append(cur)
    out = [re.sub(r"\s+", " ", t).strip() for t in out if len(t) > 20]
    return out[:8]


def state_constraints(state_text: str):
    """Rules the previous lane set that change what the next one may count."""
    out = []
    for para in re.split(r"\n\s*\n", state_text):
        t = re.sub(r"\s+", " ", para.strip().lstrip("-* ").strip())
        if not t or t.startswith("|") or len(t) > 400 or "Shape:" in t:
            continue
        if re.search(r"\b(money filter|only when|counts as money|never counted|nothing is filed|"
                     r"do not re-walk|never (filed|submitted))\b", t, re.I):
            out.append(t)
    return out[:5]


def scope_constraints(record: str, slug: str):
    for cand in ("SCOPE.md", "scope.md"):
        p = os.path.join(record, "programmes", slug, cand)
        if os.path.isfile(p):
            out = []
            for line in read(p).splitlines():
                t = line.strip().lstrip("-*").strip()
                if not t or t.startswith("|") or t.startswith("#"):
                    continue
                if re.search(r"\b(do not|must|only|never|required|forbid|no production|local|rate limit|"
                             r"excluded|not considered|out of scope)\b", t, re.I) and len(t) > 25:
                    out.append(t)
            return out[:8]
    return []


def binding_section(ledger, root):
    """The interlock: every attempt names a SYSTEM-MAP row and a KNOWLEDGE primitive.

    Emitted into every brief so a lane knows before its first request what it has to cite,
    and so a programme with no map yet is told that rather than inventing an id (rule 61).
    """
    slug = ledger["programme"]
    # `root` arrives as the repo snapshot from one caller and as the programme folder from another
    # (compile hands back programmes/<slug>). Resolve it against the files instead of assuming depth:
    # a brief that says "no map yet" about a folder that has one is worse than no line at all.
    cands = [root, os.path.join(root, "programmes", slug)]
    folder = next((c for c in cands
                   if os.path.isfile(os.path.join(c, "SYSTEM-MAP.md"))
                   or os.path.isfile(os.path.join(c, "KNOWLEDGE.md"))), cands[0])
    map_p = os.path.join(folder, "SYSTEM-MAP.md")
    kn_p = os.path.join(folder, "KNOWLEDGE.md")
    out = ["## Name the row and the primitive before you spend an attempt", ""]
    if os.path.exists(map_p):
        text = open(map_p, encoding="utf-8").read()
        fams = sorted({m for m in re.findall(r"^\|\s*([A-Z]{1,2})\d+\s*\|", text, re.M)})
        out += [f"- **The map row you attack.** `programmes/{slug}/SYSTEM-MAP.md` numbers its rows by family: "
                + ", ".join("`%s*`" % f for f in fams)
                + ". Quote the exact id in your report, not the family."]
    else:
        out += [f"- **No SYSTEM-MAP.md in this folder yet.** There is no row to cite, so open the header with "
                f"`map_missing: SYSTEM-MAP.md absent - <why>` instead of a row id and say in your report that the map "
                f"does not exist yet. Do not invent an id: `scripts/zt_bind.py` treats that form as the legal one for a "
                f"target with no map, and carries the attempt as map debt a gate counts."]
    if os.path.exists(kn_p):
        text = open(kn_p, encoding="utf-8").read()
        nums = [int(n) for n in re.findall(r"^\|\s*(\d+)\s*\|", text, re.M)]
        top = max(nums) if nums else 0
        out += [f"- **The primitive you use.** `programmes/{slug}/KNOWLEDGE.md` maps this programme onto the "
                f"repo-level library in `_knowledge/` (rows 1 to {top} exist). Cite the number, and the `SMAP` cell "
                f"beside it in that mapping, which is the map row the primitive attaches to."]
    else:
        out += [f"- **No KNOWLEDGE.md in this folder yet.** Cite the primitive from the repo-level library instead: "
                f"a `C<n>` row of `_knowledge/classes/PRIMITIVES.md`, which is citable exactly where a number is and "
                f"needs no `KNOWLEDGE.md`. Do not invent one, and do not report the attempt as unbindable: "
                f"`map_missing:` plus a `C<n>` row binds it."]
    out += [
        "- An attempt that cites neither is refused before it is spent, and the refusal is logged with its "
        "reason (rule 61). Both citations are available in every folder: the row from the map, or "
        "`map_missing:` when there is no map, and the primitive from `KNOWLEDGE.md`, or a `C<n>` row of "
        "`_knowledge/classes/PRIMITIVES.md` when there is no knowledge table.",
        "- **The record.** Write the attempt at `programmes/%s/attempts/<date>-<what>.md` and open it with "
        "three lines: `map_row: <id>` (or `map_missing: SYSTEM-MAP.md absent - <why>`), `primitive: <number or "
        "C<n>>`, and a blank line, then what you tried and what came back. `scripts/zt_bind.py` reads that header and refuses the attempt if it cites neither, names "
        "a row the map does not hold, or names a primitive the knowledge table does not hold." % slug,
        "- **Your commits name your lane.** First line: `<lane>: <what changed>`, using the lane name this brief "
        "gives you. The author field cannot tell his commits from an agent's, so the message carries it "
        "(WORKING-STANDARD.md 12). If your commit adds or removes a tracked file, run "
        "`python3 scripts/gen_start_here.py --repo . --write` **after** `git add` and commit the result: the "
        "generator counts tracked files, so run before staging it counts the tree you are about to replace and "
        "leaves that gate red.",
        "- **A chain is not finished until the record says three more things:** `verdict:` holds, dead, or "
        "blocked with `blocked_on:` naming what it waits for; `lead:` yes or no; and `minutes:` spent. Those "
        "three are what `scripts/zt_measure.py` counts, and a chain with no verdict is an open chain, not a "
        "resolved one.",
        "- **Loop back.** Whatever you measure goes into the row you came from: "
        + ("a dated line in that `SYSTEM-MAP.md` row, " if os.path.exists(map_p)
           else "a dated line in the SYSTEM-MAP.md row once this programme has one, ")
        + (f"the `Measured here` cell of the mapping in `programmes/{slug}/KNOWLEDGE.md`, "
           if os.path.exists(kn_p) else "the `Measured here` cell of the mapping once this programme has a KNOWLEDGE.md, ")
        + "and the `Tested against` and `Result` cells of the primitive's row in `_knowledge/<stack>/PRIMITIVES.md`. "
        "That is the part that stops the next lane rediscovering it.",
        "",
    ]
    return out


def write_brief(ledger, out_dir, root):
    # The brief may be written anywhere - zt_gate regenerates it into a temporary directory to compare bytes - so
    # existence is judged against the programme's own folder under `root`, never against where the file is going.
    # Judged against out_dir, a reference to `scope.md` resolved in the folder and did not resolve in a temp dir,
    # so the same ledger produced two different briefs and the gate called the committed one stale.
    prog_dir = os.path.join(root, "programmes", str(ledger.get("programme") or ""))
    e = ledger["exhaustion"]
    c = ledger["coverage"]
    top = ledger["ranked_open"][0] if ledger["ranked_open"] else None
    closed = [s for s in ledger["surfaces"] if s["status"] in TERMINAL]
    out = [
        f"# Lane brief - {ledger['programme']}",
        "",
        f"Generated {ledger['compiled_at']} from the programme folder. This is the whole handover: read the",
        "owner rules, then start at the first row below. Nothing here re-derives what the record already holds.",
        "",
        f"**State: {e.get('label') or EXHAUSTION_LABEL.get(e['verdict'], e['verdict'])}.** {e['reason']}",
        "",
    ]
    out += binding_section(ledger, root)
    if ledger.get("contradiction"):
        q, q_missing = unclaim_paths(str(ledger["index"]["next_action"]), prog_dir, root)
        out += [f"**The record and the folder disagree.** {ledger['contradiction']['statement']}", "",
                f"The index's next action for this programme reads: \"{q}\" "
                f"(move: {ledger['index']['move']}). Until that is corrected, any lane reading the index will "
                f"treat this target as finished.", ""]
        if q_missing:
            out += ["**Paths in that quote that are not in this tree:** " + ", ".join(sorted(set(q_missing)))
                    + ". Quoted from the index, not checked against it.", ""]
    fl = ledger.get("flows") or []
    fp = ledger.get("flow_pairs") or []
    if fl:
        gapped = [r for r in fp if r["gaps"]]
        out += ["", f"**Flow pairs:** {len(fl)} flow(s), {len(gapped)} pair(s) where one side checks what the",
                f"other does not. `FLOW-PAIRS.md` ranks them. The grid below says what has been walked; the",
                f"pairs say where two flows disagree about the same object, which is the class that pays.", ""]
    else:
        out += ["", "**Flow pairs:** no FLOWS.md in this folder, so no pair has been asked. That is not the same",
                "as finding nothing: the grid records which cells were walked, not whether two flows enforce the",
                "same check.", ""]
    if top:
        out += [
            "## Start here",
            "",
            f"`{top['asset_name']}` · {top['class_label']} · cost {top['effective_cost']}/3 · score {top['score']}"
            + (" · **a lead the record already wrote down and nobody ran**" if top.get("is_lead") else ""),
            "",
            (top.get("access_note") + ". " if top.get("access_note") else ""),
            "",
            f"Nothing in the record shows this cell has been touched. Before the first request: read",
            f"`scope.md` (date it was read), confirm the asset is named in it, and re-read the rules of",
            "engagement for this programme. Then prove the finding the way the gate wants it: a control run",
            "that does not show the behaviour, a test run that does, both re-runnable by someone else, and a",
            "DUPECHECK with a verdict before any write-up. Phase two of the harness runs that proof; until it",
            "lands, do it by hand and leave the two runs in `evidence/`.",
            "",
        ]
    out += [
        "## Before a hunt path: the reads that settle what a link, a bundle and a value can do", "",
        "**A negative written from a value you invented is not a negative, it is an unmeasured question.** Before any",
        "value is invented - a slug, an id, a route, a page number - find the index that names real values and take the",
        "shapes from it. `programmes/perlego/attempts/2026-12-09-topic-subtopic-surface.md` is the case: six routes were",
        "recorded as 410 Gone from slugs built by hand, and the sitemap's own URLs answered 200 the same day. The cost of",
        "that error is not the hour it took, it is a surface closed that nobody opens again.", "",
        "The order matters more than the reads. Each item is one grep or one file, and each ends in a line written into",
        "`ENDPOINTS.md` or the ledger, so the next lane reads the answer instead of paying for it again. **Items 1 to 3",
        "apply where the surface asks a client to sign something - a wallet, a checkout, a typed-data signature. Items 4",
        "to 7 apply to any client-rendered surface.** The order came out of",
        "`programmes/ankr/attempts/2026-12-09-web-app-parameter-first-pass.md` section 5, where it was wrong and cost two",
        "hours on a question five greps settle.", "",
        "1. **The address book.** `grep -n 'configFromEnv\\|addresses\\|ADDRESSES'` over the shipped bundles. If every",
        "   contract or API address resolves from a per-environment constant map, then \"a link chooses the target\" is",
        "   dead before any route is read. Record: the file and the constant that holds the map.",
        "2. **The second argument of the lowest write call.** `grep -n 'sendTransaction\\|signTransaction\\|signTypedData'`",
        "   and read the argument that names the destination. Record: whether it comes from config or from a request.",
        "3. **The four sink greps.** `dangerouslySetInnerHTML`, `innerHTML`, `window.open`, `location.href =` over the",
        "   route bundle. Zero hits on all four closes reflected HTML injection for the routes that bundle carries, and",
        "   the four counts are the record.",
        "4. **The parameter list, from the route configs.** `grep -n 'useQueryParams\\|useSearchParams\\|searchParams.get'`",
        "   and read each route's `useParams`: that is the whole list of what a link can set. Browsing route by route is",
        "   not, and a client-rendered app punishes it - navigation times out at 30 s while the page is in fact loading.",
        "5. **Whether the control can move at all.** Before designing a probe, name the input a known-good value would",
        "   change. If the effect only appears after a sign-in or a wallet connection, the probe cannot measure it in a",
        "   disconnected browser, and the attempt is `UNMEASURED` with that reason written down - not a negative.",
        "6. **The vendor's own index.** Before a value is written by hand, find the index that names real ones - a",
        "   sitemap, a published spec, a docs list, the app's own manifest - and take the shapes from it. Record: which",
        "   index named the values, how many it named, and the date read. The invented-value negative above is what this",
        "   read prevents, and it is the cheapest read here: one GET.",
        "7. **The services the bundle names.** `grep -n '/api/\\|graphql\\|endpoint\\|https://'` over the shipped bundles,",
        "   plus the client config object. Record which services the client can reach without a session, and which need",
        "   one. `programmes/perlego/attempts/2026-12-09-reader-preview-anonymous.md` needed exactly this read, filed it",
        "   as library gap G7, and the same read answers the credential half of",
        "   `programmes/perlego/attempts/2026-12-09-publisher-surface.md`.", "",
        "The rule behind the order, in one line: **a client-side trust question is answered from the bundle, before the",
        "first page load, and a value question is answered from the vendor's own index, before the first invented value.**",
        "An attempt that opens with browsing has spent its budget on the slowest source first.", "",
    ]
    wq = ledger.get("work_queue") or []
    if wq:
        out += ["## The work queue the record states", "",
                "This is the order the programme's own `STATE.md` sets for the next lane. When it names a host,",
                "that host is the first request, ahead of the cell order below.", ""]
        cleaned, missing = [], []
        for t in wq:
            c, miss = unclaim_paths(t, prog_dir, root)
            cleaned.append(c)
            missing += miss
        out += [f"{i}. {t}" for i, t in enumerate(cleaned, 1)]
        if missing:
            out += ["", "**Paths in that list that are not in this tree:** " + ", ".join(sorted(set(missing)))
                    + ". The list is the programme's own wording quoted from `STATE.md`, so those are quoted rather "
                      "than checked. Resolve them, or correct the `STATE.md` line, before the first request."]
        out += [""]
    out += ["## Before you write a negative", "",
            "Three tests, and they apply to every cell above. All three are in `_shared/THINKING-MODEL.md` (2.4 and 2.5),",
            "and they are repeated here because this brief is what a lane reads: a rule that lives only in the model file",
            "is a rule nobody runs.", "",
            "- **A negative needs a control that could have shown the thing.** A negative counts only when the same",
            "  call, from the same identity, would have returned a row if the behaviour were there. When the object you",
            "  are reading holds nothing, a refusal and an empty answer are the same observation, and what you have",
            "  proved is that this tool reads nothing for this identity, not that the check holds. Name the control",
            "  before the test, the way you name the pair, and leave both runs in `evidence/`.",
            "- **A stated reason is a claim about the tool's own state, so read the state.** When a tool refuses with a",
            "  reason - not ready, expired, not a member, already deployed - that reason is a statement about its own",
            "  state, and the state is usually readable on the same screen. Where the two disagree, write an anomaly",
            ("  row in `programmes/" + str(ledger.get("programme") or "<slug>") + "/ANOMALIES.md` with what was seen and"
             if os.path.exists(os.path.join(prog_dir, "ANOMALIES.md")) else
             "  row in this programme's ANOMALIES.md, which this folder does not have yet - create it - with what was seen and"),
            "  where it was seen. The compiler refuses a row without both, and a sentence in a walk narrative is not a",
            "  row: nothing counts it, and the next lane never reads it.",
            "- **A successful read is a dated baseline.** Record the date with the read. A later refusal from the same",
            "  identity against the same object is an anomaly carrying both observations, not a fresh negative: an",
            "  identity that loses access it held is either a platform change or a boundary the walk never noticed, and",
            "  neither may be quietly recorded as a clean refusal. It is an integrity check on our own evidence, not a",
            "  vulnerability class, and it never by itself becomes a finding.", ""]
    out += ["## Next cells", "", "| # | Asset | Class | Cost | Score | Lead |", "| --- | --- | --- | --- | --- | --- |"]
    for i, cell in enumerate(ledger["ranked_open"][1:8], 2):
        out.append(f"| {i} | `{cell['asset_name']}` | {cell['class_label']} | {cell['effective_cost']} | "
                   f"{cell['score']} | {'yes' if cell.get('is_lead') else ''} |")
    out += ["", "## Do not re-walk", "",
            "Every row below already carries a verdict. Re-opening one needs a reason that is not in the record.", "",
            "| Asset | Class | Verdict | Evidence |", "| --- | --- | --- | --- |"]
    seen = set()
    for s in closed:
        key = (s["asset"], s["class"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f"| `{s['asset_name']}` | {CLASS_LABEL.get(s['class'], 'unclassified - the record does not name a class')} | "
                   f"{STATUS_LABEL.get(s['status'], s['status'])} | {s['source']} |")
    fresh = ledger.get("freshness") or []
    if fresh:
        out += ["", "## How current this is", ""]
        for f in fresh:
            when = (f"last read {f['read_at']}, limit {f['max_age_days']} days"
                    if f.get("read_at") else f.get("why", "no read date"))
            out.append(f"- {f['what']}: {when}")
        out.append("")
        out.append("The age and the verdict are computed by `python3 scripts/zt_gate.py --repo .` on the day it runs,")
        out.append("not written here: a number that moved at midnight would make this file disagree with its own")
        out.append("generator every night. A read past its limit is stale, and the gate names it.")
    oc = ledger.get("open_claims") or []
    if oc:
        out += ["", "## Open claims - a cell cannot be terminal while one is open", "",
                "| Claim | Cell | What it asserts | The observation that would settle it | Cost | Source |",
                "| --- | --- | --- | --- | --- | --- |"]
        for c in oc:
            out.append(f"| {c['id']} | `{c['asset']}` | {c['text']} | {c['falsifier']} | "
                       f"{c['cost'] or '-'} | {c['source']} |")
    dsp = ledger.get("disputes") or []
    if dsp:
        out += ["", "## Disputes", ""]
        for d in dsp:
            out.append(f"- **{d['cell']}**: {d['why']}")
            for c in d["claims"]:
                out.append(f"  - {c['id']} ({c['polarity']}, cost {c['cost'] or '-'}): {c['text']}")
    exc = ledger.get("excluded_claims") or []
    if exc:
        out += ["", f"## Claims excluded ({len(exc)})", "",
                "A claim with no falsifier cannot be settled, so it is not carried and cannot support a closure."]
        for c in exc:
            if "id" in c:  # a claim with no falsifier, excluded by the claim parser
                out.append(f"- {c['id']}: {c['text']} ({c['source']})")
            else:  # a scope verdict from SCOPE-VERDICTS.json: the row, the reason and where it was read
                out.append(f"- {c.get('name')}: {c.get('reason')} ({c.get('source')})")
    cons = ledger.get("constraints") or []
    if cons:
        out += ["", "## Constraints the record already states", ""]
        out += [f"- {c}" for c in cons]
    sc = ledger.get("state_constraints") or []
    if sc:
        out += ["", "## Rules the previous lane set", ""]
        out += [f"- {c}" for c in sc]
    oq = ledger.get("open_questions") or []
    if oq:
        out += ["", "## Decisions already written down and not settled", ""]
        out += [f"- {c}" for c in oq]
    dr = ledger.get("drift") or {}
    if any(dr.get(k) for k in ("candidates_not_in_state", "candidates_without_dupecheck", "unclassified_surfaces")):
        out += ["", "## Record drift - fix before the next lane starts", ""]
        if dr.get("candidates_not_in_state"):
            out.append(f"- Candidate folders with no row in `STATE.md`: "
                       + ", ".join(f"`{n}`" for n in dr["candidates_not_in_state"]))
        if dr.get("candidates_without_dupecheck"):
            out.append(f"- Candidate folders with no DUPECHECK.md: "
                       + ", ".join(f"`{n}`" for n in dr["candidates_without_dupecheck"]))
        if dr.get("unclassified_surfaces"):
            out.append(f"- {len(dr['unclassified_surfaces'])} closed surface(s) the record never names a class for: "
                       + "; ".join(dr["unclassified_surfaces"][:4]))
    cands = ledger.get("candidates_on_disk") or []
    if cands:
        out += ["", "## Candidates on disk", "", "| Candidate | DUPECHECK | Files in this snapshot |", "| --- | --- | --- |"]
        for c in cands:
            out.append(f"| `{c['name']}` | {'yes' if c['dupecheck'] else '**missing**'} | {len(c['files'])} |")
    out += ["", "## What every row in this brief owes", "",
            "- A **strength field** on every row: `strong`, or `weak: <the reason>`. A row that says neither is "
            "unfinished - `_knowledge/METHOD.md` puts a strength field on every row in the corpus.",
            "- **At least one entry-point idea**: a concrete way in that is not a class row - an account type, a "
            "route, a partner integration. A lane owes ideas, not only rows.", ""]
    out += ["", "## The record this was compiled from", ""]
    for i in ledger["inputs"]:
        out.append(f"- `{i['path']}` - sha256 `{i['sha256'][:16]}…`")
    out += ["", "A ledger whose input hashes no longer match the folder is stale. Re-run the compiler; do not",
            "edit the ledger.", ""]
    p = os.path.join(out_dir, "LANE-BRIEF.md")
    # One last pass over the whole brief. A path in backticks says the file is here, and a brief quotes the
    # programme's own record in several places, which may name a file that is not. The quote keeps its words and
    # loses the mark that claims existence, and the brief says which ones, once, at the end.
    text, unbackticked = unclaim_paths("\n".join(out) + "\n", prog_dir, root)
    # The owner's operating rules are named in every brief: a lane working two paths to the end and a lane opening
    # side paths look the same in a ledger, and the difference is the rule, not the row. Added after the unclaim
    # pass so the path keeps its backticks, and `scripts/operating-rules.py --strict` refuses a brief without it.
    head, sep, rest = text.partition("\n")
    text = (head + "\n\n> Generated by `python3 scripts/zt_harness.py` from the programme's own record. Do not "
            "edit by hand: re-run the compiler.\n\n**The rules this lane works under:** `_shared/OPERATING-RULES.md` at the root of this "
            "repository - how many paths a lane works, how deep it goes before moving, and what closes one, in "
            "the owner's own words. Read it before the first request." + sep + rest)
    if unbackticked:
        text += ("\n**Named above but not in this tree:** " + ", ".join(sorted(set(unbackticked)))
                 + ". Those are quoted from the programme's own record rather than checked against the folder, so they "
                   "are named here and not linked: resolve one before you rely on it, or correct the record.\n")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p



# ---------------------------------------------------------------- selftest
def selftest(keep: bool = False):
    """The three row cases, run against this compiler as a subprocess.

    Two must be red and must name the file and the line; the third is the model working as
    designed - a falsifier that is present and empty - and must stay green with the claim
    excluded. This lives in the harness because a parser change that quietly starts guessing
    again is exactly the defect it guards, and only a test notices that.
    """
    import shutil
    import subprocess
    import tempfile
    import time

    here = os.path.dirname(os.path.abspath(__file__))
    root = tempfile.mkdtemp(prefix="zt-selftest-")
    rec = os.path.join(root, "rec")
    prog = os.path.join(rec, "programmes", "probe")
    os.makedirs(prog, exist_ok=True)
    good = ("P-1 | probe.example | the check is missing | a request returned 200 | "
            "send the request again after logout | open | selftest\n")
    results = []

    def write(name, body):
        with open(os.path.join(prog, name), "w", encoding="utf-8") as fh:
            fh.write(body)

    def run():
        p = subprocess.run([sys.executable, os.path.join(here, "zt_harness.py"), "compile",
                            "--record", rec, "--slug", "probe", "--out", os.path.join(root, "out")],
                           capture_output=True, text=True)
        return p.returncode, (p.stderr or "") + (p.stdout or "")

    def check(name, ok, detail):
        results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")

    # 1. a falsifier that is present and empty: excluded, printed, run green
    write("CLAIMS.md", "# CLAIMS - probe\n\n" +
          "P-1 | probe.example | the check is missing | a request returned 200 |  | open | selftest\n")
    rc, out = run()
    bp = os.path.join(root, "out", "LANE-BRIEF.md")
    brief = read(bp) if os.path.isfile(bp) else ""
    ok = rc == 0 and "Claims excluded (1)" in brief
    check("falsifier present but empty", ok,
          f"exit {rc}, exclusion {'printed' if 'Claims excluded (1)' in brief else 'MISSING'}")

    # 2. the falsifier field deleted: 6 fields, every field after it shifts
    write("CLAIMS.md", "# CLAIMS - probe\n\n" +
          "P-1 | probe.example | the check is missing | a request returned 200 | open | selftest\n")
    rc, out = run()
    ok = rc != 0 and "CLAIMS.md:3" in out
    check("falsifier field deleted", ok,
          f"exit {rc}, " + (out.strip().splitlines()[0] if out.strip() else "no message"))

    # 3. an anomaly row with an empty Seen cell
    write("CLAIMS.md", "# CLAIMS - probe\n\n" + good)
    write("ANOMALIES.md",
          "# Anomalies - probe\n\n| Seen | Asset | Class | Status | Source |\n"
          "| --- | --- | --- | --- | --- |\n"
          "|  | probe.example | authz | untriaged | no observation named |\n")
    rc, out = run()
    ok = rc != 0 and "ANOMALIES.md:5" in out
    check("anomaly Seen empty", ok,
          f"exit {rc}, " + (out.strip().splitlines()[0] if out.strip() else "no message"))

    # 4. the same inputs compile to the same bytes, whatever the clock says. The stamp is a hash of
    # the input content; before that it was the newest input's mtime, so a fresh checkout restamped
    # identical content and a compile could move backwards and overwrite a newer lane's output.
    write("CLAIMS.md", "# CLAIMS - probe\n\n" + good)
    write("ANOMALIES.md",
          "# Anomalies - probe\n\n| Seen | Asset | Class | Status | Source |\n"
          "| --- | --- | --- | --- | --- |\n"
          "| 2026-12-07 | probe.example | authz | untriaged | no observation named |\n")
    rc, _ = run()
    lp = os.path.join(root, "out", "LEDGER.json")
    first = open(lp, "rb").read()
    stamp = json.loads(first.decode("utf-8")).get("compiled_at", "")
    old = time.mktime((2001, 1, 1, 0, 0, 0, 0, 0, -1))
    for name in ("CLAIMS.md", "ANOMALIES.md"):
        os.utime(os.path.join(prog, name), (old, old))
    rc2, _ = run()
    second = open(lp, "rb").read()
    ok = (rc == 0 and rc2 == 0 and first == second
          and re.match(r"^sha256:[0-9a-f]{16}$", stamp or "") is not None)
    check("content stamp, stable across mtimes", ok,
          f"stamp {stamp or '(none)'}, mtimes moved to 2001, ledger "
          + ("byte-identical" if first == second else "CHANGED"))

    # 5. a stamp that cannot be ordered must not replace one that can. `no inputs` was a literal
    # stamp once, and compared as a string it sorted after every timestamp - the guard looked
    # present and did nothing.
    probe = os.path.join(root, "out", "STAMP-PROBE.md")
    # the stamp has to sit where the reader looks for it: `Compiled <stamp>` in the prose files
    emit(probe, "Compiled sha256:0123456789abcdef by probe.\n", "sha256:0123456789abcdef")
    before = open(probe, encoding="utf-8").read()
    refused_bad = False
    try:
        emit(probe, "stamped by nothing\n", "no inputs")
    except StaleRegeneration:
        refused_bad = True
    after = open(probe, encoding="utf-8").read()
    check("unorderable stamp refused", refused_bad and before == after,
          "content-stamped file kept" if refused_bad and before == after else "OVERWRITTEN or not refused")

    # 6. a derived file with no stamp line at all: refuse, do not regenerate
    bare = os.path.join(root, "out", "NO-STAMP.md")
    with open(bare, "w", encoding="utf-8") as fh:
        fh.write("# a derived file somebody stripped the stamp from\n")
    refused_bare = False
    try:
        emit(bare, "regenerated\n", "sha256:0123456789abcdef")
    except StaleRegeneration:
        refused_bare = True
    check("unstamped file refused", refused_bare and open(bare, encoding="utf-8").read().startswith("# a derived"),
          "left alone" if refused_bare else "REGENERATED over a file with no stamp")

    # 7. a block the compiler does not generate survives the next compile, and the carry is printed.
    #    On 2026-12-09 a hand-written name_records block was deleted by a routine recompile and nothing said so.
    ldir = os.path.join(root, "out", "carry")
    os.makedirs(ldir, exist_ok=True)
    hand = os.path.join(ldir, "LEDGER.json")
    with open(hand, "w", encoding="utf-8") as fh:
        json.dump({"ledger_version": "zt-ledger/1", "compiled_at": "sha256:aaaaaaaaaaaaaaaa",
                   "name_records": [{"host": "seed.example", "kind": "related", "date": "2026-12-09",
                                     "evidence": "seeded"}]}, fh)
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        write_ledger({"ledger_version": "zt-ledger/1", "programme": "seed",
                      "compiled_at": "sha256:bbbbbbbbbbbbbbbb"}, ldir)
    after_carry = json.load(open(hand, encoding="utf-8"))
    check("a block the compiler does not generate survives the next compile",
          after_carry.get("name_records") == [{"host": "seed.example", "kind": "related", "date": "2026-12-09",
                                               "evidence": "seeded"}]
          and after_carry.get("programme") == "seed",
          "carried and printed" if "carried forward" in buf.getvalue() else "SILENTLY DELETED")
    check("the carry names the key it kept, so a reader sees it is old",
          "name_records" in buf.getvalue(), "named" if "name_records" in buf.getvalue() else "not named")

    if keep:
        print(f"kept {root}")
    else:
        shutil.rmtree(root, ignore_errors=True)
    # A programme pinned as `scope.json` with its own `read_on` and no prose page. Until 2026-12-16 the freshness
    # reader only ever looked at SCOPE.md/scope.md, so the programmes pinned as objects read as "no read date in the
    # file" and the chain's first link refused on them. The pinned object's field is the record; the plant removes it
    # and the same reader must say it has none.
    tmp = tempfile.mkdtemp()
    try:
        prog = os.path.join(tmp, "programmes", "demo")
        os.makedirs(prog)
        pinned = os.path.join(prog, "scope.json")
        with open(pinned, "w", encoding="utf-8") as fh:
            json.dump({"read_on": "2026-12-16", "hosts": ["app.demo.test"]}, fh)
        row = freshness(tmp, "demo", "", "")[0]
        check("a pinned scope object's own read_on is the read date, with no prose page in the tree",
              row.get("read_at") == "2026-12-16",
              f"read_at {row.get('read_at')!r}")
        with open(pinned, "w", encoding="utf-8") as fh:
            json.dump({"hosts": ["app.demo.test"]}, fh)
        row = freshness(tmp, "demo", "", "")[0]
        check("the same reader still refuses a pinned object that does not say when it was read",
              row.get("read_at") is None and row.get("why") == "no read date in the file",
              f"read_at {row.get('read_at')!r}, why {row.get('why')!r}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # The scope page is a view of the object, not a second source (main's ruling, 2026-12-16). One source, one
    # rendering: a page that a hand edited, and an object that moved under a page that was not regenerated, are both
    # differences the same comparison must name. The plant is each of those, and the round trip in between.
    tmp = tempfile.mkdtemp()
    try:
        import zt_scope as Z
        prog = os.path.join(tmp, "programmes", "demo")
        os.makedirs(prog)
        obj = {"slug": "demo", "programme": "Demo", "platform": "Bugcrowd",
               "authorisation_reference": "https://bugcrowd.com/demo", "read_on": "2026-12-16",
               "assets": [{"tier": "Tier 1", "covers": "app.demo.test", "band": "$100"}],
               "in_scope_hosts": ["app.demo.test"], "out_of_scope_hosts": ["old.demo.test"],
               "host_coverage": "hosts"}
        objp = os.path.join(prog, "scope.json")
        page = os.path.join(prog, "SCOPE.md")
        with open(objp, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True)
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(Z.render_page(obj, Z.object_sha(prog)))
        check("a page rendered from its object is not drift", Z.page_drift(prog) is None,
              Z.page_drift(prog) or "clean")
        back, missing = Z.parse(open(page, encoding="utf-8").read(), "demo")
        same = (not missing and Z.host_name_list(back.get("in_scope_hosts")) == obj["in_scope_hosts"]
                and Z.host_name_list(back.get("out_of_scope_hosts")) == obj["out_of_scope_hosts"]
                and [Z.asset_row(a) for a in back.get("assets") or []] == [Z.asset_row(a) for a in obj["assets"]]
                and back.get("platform") == obj["platform"]
                and back.get("authorisation_reference") == obj["authorisation_reference"]
                and back.get("read_on") == obj["read_on"])
        check("the rendering reads back into the object it came from", same,
              "same" if same else f"missing {missing}, hosts {back.get('in_scope_hosts')}")
        with open(page, "a", encoding="utf-8") as fh:
            fh.write("- a line a person added by hand\n")
        drift = Z.page_drift(prog) or ""
        check("a page a hand edited is refused, and the refusal names the line",
              "disagree" in drift, drift[:90] or "not refused")
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(Z.render_page(obj, Z.object_sha(prog)))
        obj2 = dict(obj)
        obj2["in_scope_hosts"] = sorted(set(obj["in_scope_hosts"]) | {"new.demo.test"})
        with open(objp, "w", encoding="utf-8") as fh:
            json.dump(obj2, fh, indent=2, sort_keys=True)
        drift = Z.page_drift(prog) or ""
        check("an object that moved under a page that was not regenerated is refused as a difference",
              "disagree" in drift or "changed since the page was rendered" in drift, drift[:90] or "not refused")
        # Two names for one page. A file that says it is a pointer is followed; the same two files without that
        # marker are two scopes, and two scopes are refused - which is the rule the pointer exists to keep.
        ptr = os.path.join(tmp, "programmes", "ptr")
        os.makedirs(ptr)
        with open(os.path.join(ptr, "scope.md"), "w", encoding="utf-8") as fh:
            fh.write("# Scope - Ptr" + "\n\n- Platform: Bugcrowd\n")
        with open(os.path.join(ptr, "SCOPE.md"), "w", encoding="utf-8") as fh:
            fh.write("**This is a pointer, not a record.** The record is `programmes/ptr/scope.md`.\n")
        path, note = Z.find_scope_file(ptr)
        check("a pointer file is followed rather than counted as a second scope",
              bool(path) and path.endswith("scope.md") and "pointer" in note, f"{path!r}, {note!r}")
        with open(os.path.join(ptr, "SCOPE.md"), "w", encoding="utf-8") as fh:
            fh.write("# Scope - Ptr" + "\n\nA second page, with no pointer in it.\n")
        path, note = Z.find_scope_file(ptr)
        check("the same two files without the pointer marker are still two scopes and are refused",
              path is None and note.startswith("two scope files"), f"{path!r}, {note!r}")
        # A folder that declares itself not a candidate is not one, and owes no duplicate check. The declaration
        # existed on 2026-12-16 in two programmes and nothing read it, so the gate asked two closed folders for a
        # DUPECHECK.md. The plant is the same folder with the declaration removed: then it is a candidate again.
        decl = os.path.join(tmp, "programmes", "demo", "findings")
        os.makedirs(os.path.join(decl, "declared-closed"))
        with open(os.path.join(decl, "declared-closed", "NOT-A-CANDIDATE.md"), "w", encoding="utf-8") as fh:
            fh.write("# NOT A CANDIDATE" + "\n\nClosed 2026-12-16, clean negative." + "\n")
        with open(os.path.join(tmp, "programmes", "demo", "STATE.md"), "w", encoding="utf-8") as fh:
            fh.write("# Demo - state" + "\n")
        with open(os.path.join(tmp, "programmes", "demo", "SCOPE.md"), "w", encoding="utf-8") as fh:
            fh.write("# Demo - scope" + "\n\n- Platform: Bugcrowd\n- Read: 2026-12-16\n\n"
                     "| Asset class | Covers | Band |\n| --- | --- | --- |\n| Tier 1 | app.demo.test | $100 |\n")
        led, _ = build(tmp, "demo")
        check("a folder that declares itself not a candidate is not counted as a candidate",
              [c["name"] for c in led["candidates_on_disk"]] == []
              and led.get("declared_not_candidates") == ["declared-closed"],
              f"candidates {[c['name'] for c in led['candidates_on_disk']]}, declared {led.get('declared_not_candidates')}")
        os.remove(os.path.join(decl, "declared-closed", "NOT-A-CANDIDATE.md"))
        led, _ = build(tmp, "demo")
        check("the same folder without the declaration is a candidate again, and owes a duplicate check",
              [c["name"] for c in led["candidates_on_disk"]] == ["declared-closed"]
              and not led["candidates_on_disk"][0]["dupecheck"],
              f"candidates {[c['name'] for c in led['candidates_on_disk']]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    bad = [r for r in results if not r[1]]
    print(f"selftest: {len(results) - len(bad)}/{len(results)} cases hold")
    return 0 if not bad else 1


# ---------------------------------------------------------------- cli
def main(argv):
    ap = argparse.ArgumentParser(prog="zt_harness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest", help="prove the parser refuses malformed rows and still excludes an empty falsifier")
    cp = sub.add_parser("compile", help="compile a programme folder into ledger, brief and exhaustion verdict")
    cp.add_argument("--record", required=True, help="root of the repo snapshot (holds programmes/<slug>/)")
    cp.add_argument("--slug", required=True)
    cp.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    if args.cmd == "selftest":
        return selftest()

    if args.cmd == "compile":
        try:
            ledger, root = build(args.record, args.slug)
        except StructError as e:
            print(f"STRUCTURE {e.path}:{e.line}: {e.message}", file=sys.stderr)
            return 2
        try:
            a = write_ledger(ledger, args.out)
            b = write_exhaustion(ledger, args.out)
            c = write_brief(ledger, args.out, root)
            d = write_flow_pairs(ledger, args.out)
        except StaleRegeneration as e:
            print(f"REFUSED {e}", file=sys.stderr)
            return 3
        print(f"assets {len(ledger['assets'])}  classes {len(ledger['classes'])}  "
              f"cells {ledger['coverage']['cells']}  terminal {ledger['coverage']['terminal']} "
              f"({ledger['coverage']['percent_terminal']}%)  verdict {ledger['exhaustion']['verdict']}")
        print(f"flows {len(ledger['flows'])}  pairs {len(ledger['flow_pairs'])}  "
              f"gapped {sum(1 for r in ledger['flow_pairs'] if r['gaps'])}")
        for p in (a, b, c, d):
            print("wrote", p)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
