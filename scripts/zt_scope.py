#!/usr/bin/env python3
"""Turn a programme's scope page into a validated object, and refuse to invent the rest.

SYNTHESIS.md change 1, taken from Decepticon (`authorization.py`, `roe_materialization.py`: the
rules of engagement are a validated object with one writer) and bbot (`scope_distance`, `abort_if`:
scope is a property carried to the request, and one place decides last).

The object is `programmes/<slug>/scope.json`. It carries the programme, the platform, the
authorisation reference, the date the policy was read, the asset rows, the in-scope and
out-of-scope hosts, and the sha256 of the file it came from so a later edit is detectable.

Two things this file refuses to do, because both are how a scope object becomes decoration:

  * it does not guess a missing field. A scope page without a platform, an authorisation
    reference or a date it was read produces a named failure, not a null in a schema.
  * it does not read a host as in scope because the page mentions it. The out-of-scope block is
    removed before the in-scope hosts are collected, and platform hosts are never assets.

Exit codes: 0 written or clean, 2 refused (named missing fields, or a prose file that is not a scope
page: an exclusion it does not read, or hosts with no asset table behind them), 3 nothing to do (no
scope file), 4 a check found an asset the scope does not cover.

  python3 scripts/zt_scope.py --repo . --slug superdrug
  python3 scripts/zt_scope.py --repo . --all --strict
  python3 scripts/zt_scope.py --repo . --slug aiven --check programmes/aiven/LEDGER.json
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import sys

# One reader for the shapes a scope page states its assets in. The ledger (zt_harness.parse_assets) and the
# scope object (table_rows below) used to read the same page with two different rules, so a page could state
# five hosts and come out with an empty asset list in both files for two different reasons.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zt_harness as H

SCHEMA = 1

# The platforms the estate is in. A URL on one of these hosts is an authorisation reference: it
# is the page whose rules bind us. Nothing else in a scope file can serve as one.
PLATFORMS = {
    "bugcrowd.com": "Bugcrowd",
    "hackerone.com": "HackerOne",
    "intigriti.com": "Intigriti",
    "yeswehack.com": "YesWeHack",
    "huntr.dev": "huntr",
    "huntr.com": "huntr",
    "immunefi.com": "Immunefi",
    "openbugbounty.org": "Open Bug Bounty",
    "synack.com": "Synack",
    "standoff365.com": "Standoff 365",
}

HOST_RE = re.compile(r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}")

# A file name is not a host. `config.ts`, `route-rules.ts` and `scope.md` all match HOST_RE, and a
# gate that reads them as hosts reports noise until nobody reads it. A host's last label is a TLD;
# a TLD outside this set is not read as a host, which is the predictable failure - add one when a
# programme uses it rather than widening the pattern until every file name passes.
SOURCE_EXT = set("""md ts rs js py json go php html css yml yaml sh txt toml lock cs rb java kt swift
sql ipynb map min c h cpp hpp""".split())

TLDS = set("""com net org io co dev cloud app ai uk de nl eu me sh tv xyz info biz us ca au in br es it
pl se no dk fi ch at be cz pt gr tr il ae eg za mx ar cl kr tw hk sg my id th vn ph nz ie lu is ee lv
lt sk si hr rs bg ro hu ua by kz ru cn jp gg ly so tech store online site one page blog shop wiki world
live network systems software tools email news media group agency digital studio design test example
invalid local global""".split())
URL_RE = re.compile(r"https?://[^\s)>\]`\"']+")
# The three shapes an authorisation reference may take, decided by the owner on 2026-12-09. None of them is a
# silent pass: the object carries which one it is, and the gate line counts them separately and names the pages
# whose binding rules are not published. A page that names an email channel instead of a platform is an address;
# a page that names neither is "not published", recorded as exactly that until someone publishes it.
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
EMAIL_CHANNEL_RE = re.compile(r"(?i)(report channel|submission is by email|email (a |the )?report|submit.*by email|"
                              r"run by email|reports? (are|is) (sent|submitted) (to|by) email)")
# A programme that runs its own programme is `none`, and the estate's word for it is the page's word. swisscom's
# scope of record says "self-managed, in-house triage, registration portal only", which is exactly that shape and was
# read as no platform at all until 2026-12-16: the programme was refused for a missing field it had stated.
NO_PLATFORM_RE = re.compile(r"(?i)(\bno platform\b|there is no platform|not a platform programme|"
                            r"\bself-managed\b|\bin-house triage\b)")
NOT_PUBLISHED = "not published"
NOT_STATED = "not-stated"
# Prose-only platform names. Deliberately NOT host entries: `github.com` is cited as an asset on several pages
# (okx names a github.com source-code asset under a HackerOne programme), so matching it as a host would mint a
# platform out of an asset. A page that says its submission route is GitHub Security Advisories names GitHub's
# advisory policy as the thing that binds it, which is what this field means.
PLATFORM_PROSE = {"github security advisories": "github-advisories", "ghsa": "github-advisories"}
# The four shapes, and the rule the owner set on 2026-12-09: `not-stated` and `not published` never count as
# verified, always appear by name in the gate line, and never disappear from it until someone publishes the
# missing fact. A bucket that can go quiet is a bucket that will be used to go quiet.
DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
READ_CUE = re.compile(r"(?i)\b(read|re-read|reread|fetched|live)\b")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
OUT_CUE = re.compile(r"(?i)^[\s>*_-]*(out[ -]of[ -]scope|out of scope)")
# A section that says a name is *not* on the programme's page is not scope, and it is not an
# exclusion either: it is a note. Before 2026-12-09 the prose harvest read those sections as
# in-scope hosts, so `account.hubstaff.com` entered the parsed scope from a paragraph saying the
# page does not name it. Skipped, not reclassified.
NOT_NAMED_CUE = re.compile(r"(?i)^[\s>*_-]*(not named|not in scope|does not name|not on the page|excluded from this file)")
PLATFORM_LINE = re.compile(r"(?im)^\s*[-*]\s*\**platform\**\s*:?\s*\**\s*(.+?)\s*$")
IN_HEAD = re.compile(r"(?i)^(in[ -]scope|scope|targets?|asset grid|assets)\b")


def slug_of(path: str) -> str:
    return os.path.basename(os.path.dirname(path.rstrip("/")))


def find_scope_file(prog_dir: str):
    """Return (path, note). A programme may spell it SCOPE.md or scope.md; both are the same file.

    If both spellings exist with different bytes, that is refused rather than resolved by
    preference: two scope files is two scopes.
    """
    if not os.path.isdir(prog_dir):
        return None, "no programme folder"
    hits = sorted(
        os.path.join(prog_dir, n)
        for n in os.listdir(prog_dir)
        if n.lower() == "scope.md" and os.path.isfile(os.path.join(prog_dir, n))
    )
    if not hits:
        # Six programmes have no scope file of their own (2026-12-12). One of them, reddit, keeps the same
        # reading in PROGRAMME.md: the page's asset rows, its rewards and its out-of-scope names, written once
        # for a reader. A second file holding the same page would be duplication, and duplication is how two
        # copies drift apart, so the reader falls back to the file that exists instead of asking for a copy.
        # A scope file still wins wherever there is one: this is a fallback, not a second source.
        fall = sorted(
            os.path.join(prog_dir, n)
            for n in os.listdir(prog_dir)
            if n.lower() == "programme.md" and os.path.isfile(os.path.join(prog_dir, n))
        )
        if len(fall) == 1:
            return fall[0], "fallback: PROGRAMME.md"
        if len(fall) > 1:
            return None, "two programme files: " + ", ".join(os.path.basename(p) for p in fall)
        return None, "no scope.md, SCOPE.md or PROGRAMME.md"
    # A file that says it is a pointer is not a second scope. cloudinary carries `SCOPE.md` whose whole text is
    # "This is a pointer, not a record" and a line naming `scope.md`: two names for one page, written because the
    # estate's debt row and the other programmes name SCOPE.md, and on 2026-12-15 a lane reading only that name
    # concluded the scope had never been read. The two-file refusal exists to stop two scopes drifting apart; a
    # pointer carries no scope, so it is followed rather than counted. The marker is required, so a page that merely
    # mentions another file is still a second page.
    def is_pointer(path):
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            return None
        if not re.search(r"(?i)\b(pointer, not a record|this is a pointer)\b", text):
            return None
        for m in re.finditer(r"`?(programmes/[\w.-]+/)?(SCOPE\.md|scope\.md|PROGRAMME\.md)`?", text):
            target = os.path.join(prog_dir, m.group(2))
            if os.path.isfile(target) and os.path.abspath(target) != os.path.abspath(path):
                return target
        return None

    followed = {h: is_pointer(h) for h in hits}
    if any(followed.values()):
        real = [h for h in hits if not followed[h]]
        targets = {followed[h] for h in hits if followed[h]}
        if len(real) == 1 and targets <= set(real):
            return real[0], "ok (pointer followed: %s)" % os.path.basename([h for h in hits if followed[h]][0])
        if not real and len(targets) == 1:
            return targets.pop(), "pointer"
    if len(hits) > 1:
        # Two scope files is two scopes, whether or not their bytes agree today. The rule used to refuse only a
        # pair that had already drifted, which is the wrong day: the day it fires is the day the two disagree, and
        # until then an identical twin was resolved silently by sort order to SCOPE.md - `programmes/doit/` carried
        # the same programme's scope written once for a reader and once for this parser. A programme has one scope
        # page, and the second file is refused the moment it appears.
        return None, "two scope files: " + ", ".join(os.path.basename(p) for p in hits)
    return hits[0], "ok"


INLINE_OUT_RE = re.compile(r"(?i)(?:^|(?<=[.!?;])\s)(out[ -]of[ -]scope)\b")


def split_out_of_scope(text: str):
    """Return (in_text, out_text, skipped). The out-of-scope block is a heading block or a bolded
    lead-in paragraph; either way it is removed before in-scope hosts are collected. `skipped`
    holds the third kind of block - one that says a name is *not* on the page - which is neither
    scope nor exclusion, and is kept only so the caller can tell a host the file disowns from a
    host the file forgot."""
    lines = text.splitlines()
    out, inl, skip = [], [], []
    mode = "in"
    out_level = 0
    kind = "heading"
    for i, line in enumerate(lines):
        h = HEADING_RE.match(line)
        if h and NOT_NAMED_CUE.match(h.group(2)):
            mode, out_level, kind = "skip", len(h.group(1)), "heading"
            skip.append(line)
            continue
        if h and OUT_CUE.match(h.group(2)):
            mode, out_level, kind = "out", len(h.group(1)), "heading"
            out.append(line)
            continue
        # A heading that names the exclusions anywhere in its title opens the block. swisscom's scope of record titles
        # its exclusions "### The 79 out-of-scope entries that override them, quoted from the programme's own list",
        # and the reader - which required the cue at the start of the heading - read all 79 as in-scope entries: the
        # programme came out with 226 in-scope hosts and none out, against the 133 and 79 the page itself states.
        if h and re.search(r"(?i)\bout[ -]of[ -]scope\b", h.group(2)) and not NOT_NAMED_CUE.match(h.group(2)):
            mode, out_level, kind = "out", len(h.group(1)), "heading"
            out.append(line)
            continue
        if h:
            if mode in ("out", "skip") and len(h.group(1)) <= out_level:
                mode = "in"
            if mode == "skip":
                skip.append(line)
                continue
            (inl if mode == "in" else out).append(line)
            continue
        # A paragraph cue opens a block only when it starts a paragraph. Until 2026-12-12 a wrapped
        # continuation line that happened to begin with the words opened one, and on shopify that
        # swallowed the bullet naming five in-scope wildcard rows: the object carried *.shopify.com
        # as both in and out of scope, and missed cdn, community, livechat and *.email entirely.
        starts_para = i == 0 or not lines[i - 1].strip()
        if mode == "in" and NOT_NAMED_CUE.match(line) and starts_para:
            mode, kind = "skip", "para"
            skip.append(line)
            continue
        if mode == "in" and OUT_CUE.match(line) and starts_para:
            mode, kind = "out", "para"
            out.append(line)
            continue
        if mode == "skip":
            skip.append(line)
            if not line.strip() and kind == "para":
                mode = "in"
            continue
        if mode == "in":
            # A sentence cue inside a paragraph. reddit's PROGRAMME.md says, at the end of a wrapped sentence, "(High),
            # `*.reddit.com` (wildcard, Critical). Out of scope: `memorable.io` and `reddit.secure.force.com`." The
            # reader only opened an exclusion block at the start of a paragraph, so both hosts came out in scope and
            # the fallback guard refused the rebuild on 2026-12-16. A cue that ends a sentence and is followed by a
            # name is an exclusion clause; the clause ends at the end of the paragraph, like a paragraph that opens
            # with the cue. A cue with no host after it ("anything not listed is out of scope") is prose and stays.
            m_inline = INLINE_OUT_RE.search(line)
            if m_inline and HOST_RE.search(line[m_inline.end():]):
                if line[:m_inline.start()].strip():
                    inl.append(line[:m_inline.start()])
                out.append(line[m_inline.start():])
                mode, kind = "out", "inline"
                continue
        if mode == "out":
            # a block opened by a heading runs to the next heading of the same or higher level,
            # blank lines and all; a paragraph that opened with "Out of scope" ends at its first
            # blank line.
            if not line.strip() and kind in ("para", "inline"):
                mode = "in"
                inl.append(line)
                continue
            out.append(line)
            continue
        inl.append(line)
    return "\n".join(inl), "\n".join(out), "\n".join(skip)


def table_rows(text: str):
    """Rows of the page's asset tables, read by the one reader the ledger uses too.

    Every row keeps the columns the rest of this module reads: what it covers, the tier it sits under and the
    band it pays. A table the reader cannot make sense of is named by the ledger builder, not swallowed here.
    """
    rows, _unreadable = H.asset_rows(text)
    return [{"covers": r["covers"], "tier": r["tier"], "band": r["band"]}
            for r in rows if r.get("covers")]


def bullets(text: str):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*[-*]\s+(.*\S)\s*$", line)
        if m and not m.group(1).lower().startswith("platform:"):
            out.append(m.group(1))
    return out


def hosts_in(text: str):
    """Hosts named in text. An address after '@' is an account domain, not an asset, and the
    estate's scope pages are full of `@bugcrowdninja.com` in verbatim programme rules."""
    out = set()
    for m in HOST_RE.finditer(text):
        if m.start() and (text[m.start() - 1].isalnum() or text[m.start() - 1] == "@"):
            continue
        # The mirror of the label-run guard below: a host that begins right after a dot is the suffix of a longer
        # name, not a name of its own. `programmes/eternal/findings/zomans.md` states four hosts as a prefix list -
        # "`build`, `cserver`, `rserver`, `eccdev` `.zomans.com`" - and the reader took `zomans.com` out of the
        # suffix, which is the apex the wildcard does not reach: the scope check then refused the programme for a
        # host its own record never named. A leading dot after a backtick or a space is a join, and the names on
        # either side of it are the prefixes and the suffix.
        if m.start() and text[m.start() - 1] == "." and (m.start() < 2 or text[m.start() - 2] in "` \t"):
            continue
        # A token that continues with a dot AND a label is a label run, not a name: `res.email.superdrug.com`
        # read from `res.email.` in a ledger line that lists subdomain prefixes with trailing dots is not a
        # host called res.email, it is the prefix of a longer name. Reading it as a host invents assets and
        # flags them on every run.
        # The label is the test, not the dot: on 2026-12-09 doctolib's scope page ended a sentence with
        # `*.doctolib.net.` and the guard threw the host away as a label run, so the object carried four of
        # the five wildcard families the page names and nothing said so. A dot followed by a space, a
        # newline or the end of the text is a full stop, not a continuation.
        if m.end() < len(text) and text[m.end()] == ".":
            nxt = text[m.end() + 1] if m.end() + 1 < len(text) else ""
            if nxt.isalnum() or nxt == "*":
                continue
        h = m.group(0).lower().rstrip(".")
        last = h.rsplit(".", 1)[-1]
        if last in SOURCE_EXT:
            continue
        # A two-letter last label that is not a source extension is a country code: `.fr`, `.de`, `.fm`.
        # On 2026-12-09 doctolib's page named `www.doctolib.(fr, de, it)` and the object carried the .de and
        # .it hosts and no .fr host at all, because `.fr` was not in TLDS - the same defect as
        # `*.soundon.global` before it, and the row still matched its own covers text so nothing looked
        # unread. A hand-kept allowlist of country codes will drop the next one too, so the rule is the
        # shape and not the list: two letters is a country code, and SOURCE_EXT is tested first so `res.md`,
        # `x.py` and `a.ts` stay out. Longer labels still need TLDS, which is what keeps an Android package
        # id (`com.zhiliaoapp.musically`) and a file name (`csv.csv`) from being read as a host.
        if len(last) == 2 and last.isalpha():
            out.add(h)
            continue
        if last not in TLDS:
            continue
        out.add(h)
    return out


def hosts_dropped(text: str):
    """The tokens `hosts_in` refuses, so a drop is a number on the build line rather than a silence.

    A drop is not always wrong - an Android package id is not a host - but it is never invisible: the
    doctolib object was wrong for as long as nobody could see that `.fr` had gone.
    """
    out = []
    for m in HOST_RE.finditer(text):
        if m.start() and (text[m.start() - 1].isalnum() or text[m.start() - 1] == "@"):
            continue
        if m.end() < len(text) and text[m.end()] == ".":
            continue
        h = m.group(0).lower().rstrip(".")
        last = h.rsplit(".", 1)[-1]
        if last in SOURCE_EXT or (len(last) == 2 and last.isalpha()) or last in TLDS:
            continue
        out.append(h)
    return sorted(set(out))


def platform_value(raw: str):
    """A `Platform:` field names a platform, not a sentence.

    Returns the platform name, "none" for a programme that runs its own, or None for a value the
    estate does not know - which is refused rather than stored. On 2026-12-09 the Hubstaff scope
    file's `- Platform: none - Hubstaff runs its own programme and takes reports by email at ...`
    was stored whole as the platform, and a field that takes a sentence is not a field.
    """
    v = (raw or "").strip().strip("*`").strip()
    v = re.split(r"\s+[-\u2014]\s+|\s*\(|\s*,", v)[0].strip().strip("*`").strip()
    if v.lower() in ("none", "no platform", "own programme", "email"):
        return "none"
    for name in set(PLATFORMS.values()):
        if v.lower() == name.lower():
            return name
    return None


SCOPE_HEAD = re.compile(r"(?i)(in[ -]?scope|scope|assets?|targets?)")
FIELD_LINE = re.compile(r"(?i)^\s*[-*]?\s*\**(programme|scope|targets?|assets?|platform|"
                        r"authorisation reference)\**\s*:")


def scope_bearing_text(text: str) -> str:
    """The parts of a scope file that can name an asset: table rows, bullet lists, field lines,
    and the prose under a heading about scope or assets. Everything else - fixtures, payout,
    disclosure, a compiler note about this parser - is about the programme, not about what is
    in scope."""
    parts = [json.dumps(table_rows(text)), "\n".join(bullets(text))]
    scoped = False
    for line in text.splitlines():
        h = HEADING_RE.match(line)
        if h:
            scoped = bool(SCOPE_HEAD.search(h.group(2)))
            parts.append(h.group(2))
            continue
        if scoped or FIELD_LINE.match(line):
            parts.append(line)
    return "\n".join(parts)


def parse(text: str, slug: str):
    """Return (obj, missing). `missing` is a list of (field, why) - never silently null."""
    in_text, out_text, disowned_text = split_out_of_scope(text)
    missing = []

    urls = [u.rstrip(".,;:)") for u in URL_RE.findall(text)]

    def platform_host(u):
        host = re.sub(r"^https?://(www\.)?", "", u).split("/")[0].lower()
        for ph, name in PLATFORMS.items():
            if host == ph or host.endswith("." + ph):
                return name
        return None

    # The platform comes from the file's own statement, never from a URL it happens to carry.
    # A scope file that merely links a platform page - a response-policy stub, a help article -
    # used to mint that platform and that URL as the authorisation reference, which is how a
    # programme with no engagement could be given an authorisation nobody granted.
    auth, platform = None, None
    m_plat = PLATFORM_LINE.search(text)
    if m_plat:
        platform = platform_value(m_plat.group(1))
        if platform is None:
            missing.append(("platform",
                            "the 'Platform:' line names %r, which is not one of the platforms the estate "
                            "is in and not none" % m_plat.group(1).strip()[:60]))
    if not platform and not m_plat:
        # A page can name its platform in prose without linking it ("Programme: Intigriti, public
        # and open"). That is a platform and not an authorisation reference, and the two are
        # refused separately so the failure names the gap that is actually there.
        low = text.lower()
        hits = []
        for name in set(PLATFORMS.values()):
            pat = r"\bhuntr\.(dev|com)\b" if name == "huntr" else r"\b" + re.escape(name.lower()) + r"\b"
            m = re.search(pat, low)
            if m:
                hits.append((m.start(), name))
        if hits:
            platform = sorted(hits)[0][1]
    if not platform and not m_plat:
        # Last evidence that a platform is real: a `Programme:` field that names the platform's
        # own page. A link anywhere else in the file is a mention, and a mention is not a
        # programme.
        for line in text.splitlines():
            if not re.match(r"(?i)^\s*[-*]?\s*\**programme\**\s*:", line):
                continue
            for u in URL_RE.findall(line):
                name = platform_host(u)
                if name:
                    platform = name
                    break
            if platform:
                break

    if not platform:
        low = text.lower()
        for phrase, name in PLATFORM_PROSE.items():
            if phrase in low:
                platform = name
                break
    email_ref = None
    for line in text.splitlines():
        if EMAIL_CHANNEL_RE.search(line):
            m_email = EMAIL_RE.search(line)
            if m_email:
                email_ref = m_email.group(0)
                break
    if not platform and NO_PLATFORM_RE.search(text):
        # `none` only where the page says there is no platform. A missing line is not a statement.
        platform = "none"
    if platform == "none":
        for u in urls:
            if not platform_host(u):
                auth = u
                break
        # no refusal here: resolved below into one of the three shapes
    elif platform:
        # A URL on a line that declares itself a field is the reference; one in a sentence is a
        # citation that is used only when the file declares its platform and nothing else names it.
        declared = []
        for line in text.splitlines():
            if FIELD_LINE.match(line):
                declared.extend(URL_RE.findall(line))
        for u in [u.rstrip(".,;:)") for u in declared] + urls:
            if platform_host(u) == platform:
                auth = u
                break
        # no refusal here: resolved below into one of the three shapes
    else:
        for u in urls:
            if platform_host(u):
                auth = u
                break
        # no refusal here: resolved below into one of the three shapes
    # The three shapes, in the owner's order of preference: an address when the page names an email channel
    # instead of a platform; a URL on a platform host; the literal "not published" when it names neither.
    auth_kind = None
    # A page that states its authorisation reference in a field is read from that field, verbatim. The rules below
    # infer the reference from the platform and the URLs the page carries, which is right for a page written by
    # hand and lossy for a page rendered from the object: the inference strips the scheme off a reference that does
    # not sit on the platform's own host (github's `https://bounty.github.com/scope.html` came back as
    # `bounty.github.com/scope.html`), and the object then disagreed with its own view. A field is a statement; the
    # inference stays for the pages that have no field.
    m_auth = re.search(r"(?im)^\s*[-*]?\s*\**authorisation reference\**\s*:\s*\**\s*(.+?)\s*$", text)
    if m_auth:
        declared = m_auth.group(1).strip().strip("*`").strip()
        if EMAIL_RE.fullmatch(declared):
            auth, auth_kind = declared, "address"
        elif declared in (NOT_PUBLISHED, NOT_STATED):
            auth, auth_kind = declared, declared
        else:
            auth, auth_kind = declared, "published"
    if auth_kind:
        pass
    elif email_ref:
        auth, auth_kind = email_ref, "address"
    elif auth:
        auth_kind = "published"
    elif platform != "none":
        # The page names where to send and not who binds us: recorded as exactly that, with the channel carried
        # as written, and never counted as verified. `none` is not written here - the page did not say there is
        # no platform, it said nothing.
        channel = None
        for line in text.splitlines():
            if FIELD_LINE.match(line) or re.match(r"(?i)^\s*[-*]?\s*\**route\**\s*:", line):
                m_chan = re.search(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?:/[^\s)`\"']*)?", line)
                if m_chan and not EMAIL_RE.search(m_chan.group(0)):
                    channel = m_chan.group(0).rstrip(".,;:)")
                    break
        if channel:
            auth, auth_kind = channel, NOT_STATED
        else:
            auth, auth_kind = NOT_PUBLISHED, NOT_PUBLISHED
    else:
        auth, auth_kind = NOT_PUBLISHED, NOT_PUBLISHED

    if not platform and auth_kind == NOT_STATED:
        # The page names where to send and says nothing about who binds us. Recorded as `not-stated` rather than
        # refused, and rather than `none`: the page did not say there is no platform.
        platform = NOT_STATED
    if not platform:
        missing.append(("platform", "no 'Platform:' line, no platform named in prose, and no "
                                    "'Programme:' field naming a platform page"))

    read_on = None
    for m in DATE_RE.finditer(text):
        lo, hi = max(0, m.start() - 140), min(len(text), m.end() + 140)
        if READ_CUE.search(text[lo:hi]):
            read_on = m.group(1)
            break
    if not read_on:
        missing.append(("read_on", "no ISO date within a sentence that says the scope was read"))

    h1 = next((HEADING_RE.match(l).group(2).strip() for l in text.splitlines()
               if HEADING_RE.match(l) and len(HEADING_RE.match(l).group(1)) == 1), "")
    programme = re.sub(r"(?i)^scope\b\s*[-—–:]*\s*", "", h1).strip()
    programme = re.sub(r"(?i)\s*[-—–]+\s*scope$", "", programme).strip()
    if not programme:
        programme = slug
        missing.append(("programme", "no H1 to take a programme name from; the folder name is used"))

    assets = table_rows(in_text)
    in_bullets = bullets(in_text)
    plat_hosts = set(PLATFORMS)
    in_hosts = hosts_in(in_text) - plat_hosts
    out_hosts = set()
    for h in hosts_in(out_text) - plat_hosts:
        # `aiven.io/contact` excludes a path, not the host, and the host is an in-scope row on the
        # same page. A host mention followed by a path is a path rule and is not an asset exclusion.
        if re.search(r"(?<![\w.-])" + re.escape(h) + r"/", out_text):
            continue
        out_hosts.add(h)
    if auth and platform != "none":
        # A platform's own host is never an asset. When the programme runs its own, the host of
        # its policy page is the programme's, and the asset grid naming it is the authority.
        in_hosts.discard(re.sub(r"^https?://(www\.)?", "", auth).split("/")[0].lower())

    # A host is an asset when a scope-bearing line names it. Prose does not mint one: on
    # 2026-12-09 the Hubstaff file's fixtures paragraph and its compiler note both named
    # `account.hubstaff.com`, and the file's own asset grid did not, while a section headed
    # "Not named on the page" said the page does not list it. The harvest read all three as
    # scope. Here a host survives prose only when no line of the file says it is out.
    bearing = hosts_in(scope_bearing_text(in_text))
    disowned = hosts_in(disowned_text)
    not_assets = sorted(h for h in in_hosts if h not in bearing and h in disowned)
    for h in not_assets:
        in_hosts.discard(h)
    if not assets and not in_bullets and not in_hosts:
        missing.append(("in_scope", "no asset table, no in-scope list and no host on the page"))

    # A page that states its host axis in fields is read from those fields. The table is what a person reads; the
    # field is what the estate acts on, and the two are checked against each other by the page's own renderer.
    d_in = declared_hosts(text, "in scope hosts")
    if d_in is not None:
        in_hosts = set(d_in) - plat_hosts
        out_hosts = set(declared_hosts(text, "out of scope hosts") or [])
        not_assets = []

    obj = {
        "schema": SCHEMA,
        "programme": programme,
        "slug": slug,
        "platform": platform,
        "authorisation_reference": auth,
        "authorisation_reference_kind": auth_kind,
        "read_on": read_on,
        "assets": assets,
        "in_scope_text": in_bullets,
        "in_scope_hosts": sorted(in_hosts),
        "out_of_scope_hosts": sorted(out_hosts),
        "host_coverage": "hosts" if in_hosts else "none",
    }
    return obj, missing


NAME_RECORD_FIELDS = ("host", "kind", "date", "evidence")
NAME_RECORD_KINDS = ("related", "excluded")


HOSTS_FIELD_RE = re.compile(r"(?im)^\s*[-*]?\s*\**(in scope hosts|out of scope hosts)\**\s*:\s*(.+?)\s*$")


def declared_hosts(text: str, label: str):
    """The hosts a page states in an explicit field, or None when it carries no such field.

    A field is a statement, and the estate has one shape of statement for the host axis: `- In scope hosts:`. A page
    rendered from a scope object carries one, because a table row is prose - `*.zomato.com, *.zomans.com,
    *.runnr.in, blinkit` is a cell a person reads, and reading it back as four assets put three hosts back in scope
    that the object had reviewed out. Where the field exists it decides; where it does not, the table and the prose
    are read exactly as before, so every hand-written page keeps the reading it was reviewed under.
    """
    for m in HOSTS_FIELD_RE.finditer(text):
        if m.group(1).strip().lower() != label:
            continue
        raw = m.group(2).strip().strip("`").strip()
        if raw.lower() in ("none", "none named", ""):
            return []
        # The field is a list of names, not a sentence, so it is split rather than scanned: a scan loses the
        # wildcard (`*.classdojo.com` came back as `classdojo.com`, a different grant) and drops a DNS record label
        # (`k1._domainkey.github.com`, which no host pattern accepts). What the field states is what it carries.
        out = []
        for tok in re.split(r"[,\s]+", raw.strip("`").strip()):
            tok = tok.strip().strip("`").strip()
            # A pattern may end in a wildcard label (`*test*.onlineaccount.*`), which the page states as one exclusion
            # and the object carries as one.
            if re.fullmatch(r"[a-z0-9*][a-z0-9._*-]*\.(?:[a-z]{2,24}|\*)", tok):
                out.append(tok)
        return sorted(set(out))
    return None


def structured_names(ledger):
    """The names a dated record says are not work targets, and the records that do not count.

    One implementation, because two copies of this rule would drift and the copy that drifts is the
    one somebody acts on. A record counts only with all four fields - host, kind, date, evidence -
    and a kind of `related` (a CNAME target, a tenant host, a certificate SAN: a fact about a
    target) or `excluded` (a host we decided not to probe). Anything less is not a record: the name
    stays judged, and the gate names the field that is missing. That is the difference between a
    record and a free-text escape hatch.
    """
    good, malformed = {}, []
    if not isinstance(ledger, dict):
        return good, malformed
    for r in ledger.get("name_records") or []:
        if not isinstance(r, dict):
            continue
        host = str(r.get("host") or "").strip()
        missing = [f for f in NAME_RECORD_FIELDS if not str(r.get(f) or "").strip()]
        if not missing and str(r.get("kind") or "").strip().lower() not in NAME_RECORD_KINDS:
            missing = ["kind (related or excluded)"]
        if missing:
            malformed.append((host or "(no host named)", missing))
            continue
        for h in (hosts_in(host) or {host.lower()}):
            good[h] = r
    return good, malformed


def object_stamp(path):
    """(sha256, age in hours) of a scope object file, so a reader can say how old its authority is.

    The scope link runs last in the chain and its objects are read by the first link and the join, so every
    consumer reads a previous run's object. Until 2026-12-15 no reader said how old the object it read was, and a
    stale object and a fresh one were the same input.
    """
    import hashlib
    import time
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        age = (time.time() - os.path.getmtime(path)) / 3600.0
        return hashlib.sha256(data).hexdigest()[:16], age
    except OSError:
        return "", -1.0


def covered(host: str, obj) -> bool:
    host = host.lower().strip().rstrip(".")
    for o in obj.get("out_of_scope_hosts", []):
        if match(host, o):
            return False
    return any(match(host, i) for i in obj.get("in_scope_hosts", []))


def match(host: str, pattern: str) -> bool:
    pattern = pattern.lower().strip()
    # A pattern with a wildcard anywhere but the leading `*.` is a glob over the name, which is how a programme writes
    # an exclusion it means to catch a family: Corporate Tools excludes `*test*.corporatetools.com`,
    # `*staging*.epik.com` and `*api-v3*.onlineaccount.*`. Reading those as literal names matched nothing, so every
    # host they exclude stayed in scope and the object claimed standing it did not have.
    if "*" in pattern[2:] or (pattern.startswith("*") and not pattern.startswith("*.")):
        rx = "^" + re.escape(pattern).replace(r"\*", "[^.]*") + "$"
        return bool(re.match(rx, host))
    if pattern.startswith("*."):
        # A wildcard does not reach the apex. `programmes/superdrug/SCOPE.md`: "The wildcard does
        # not reach the apex `superdrug.com` ... which are separate registrable domains with their
        # own rows." A scope that wants the apex lists it.
        return host.endswith("." + pattern[2:])
    return host == pattern


def hosts_from_artifact(path: str):
    """Hosts named by an artifact: a JSON document with asset/host keys, or a markdown sheet."""
    raw = open(path, encoding="utf-8", errors="replace").read()
    hosts = set()
    if path.endswith(".json"):
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            doc = None
        def walk(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in ("asset", "host", "hostname") and isinstance(v, str):
                        hosts.update(hosts_in(v))
                    else:
                        walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)
        if doc is not None:
            walk(doc)
            return sorted(hosts), True
    return sorted(hosts_in(raw) - set(PLATFORMS)), True


def apply_prose(prog_dir: str, obj):
    """Hosts the published page names in a sentence rather than a table row, from SCOPE-PROSE.json.

    The page is the authority, so a host it names in prose is in scope even when the table-derived object cannot
    represent it. Prose is never scraped: each entry is hand-written with the verbatim sentence, and an entry whose
    quote does not contain the host is refused, which is the whole guard (ruling by main, 2026-12-09).
    """
    path = os.path.join(prog_dir, "SCOPE-PROSE.json")
    if not os.path.isfile(path):
        return []
    data = json.load(open(path, encoding="utf-8"))
    entries = data.get("prose") if isinstance(data, dict) else data
    errors, kept = [], []
    for e in entries or []:
        host = str((e or {}).get("host") or "").strip().lower()
        quote = str((e or {}).get("quote") or "")
        source = str((e or {}).get("source") or "")
        if not host or not source:
            errors.append("SCOPE-PROSE entry needs host and source")
            continue
        kind = str((e or {}).get("kind") or "").strip()
        if kind not in ("stated", "implication"):
            errors.append(f"SCOPE-PROSE entry for {host!r} needs kind: stated or implication. A sentence that grants and "
                          f"a sentence that presupposes are not the same authorisation")
            continue
        if host not in quote.lower():
            errors.append(f"SCOPE-PROSE quote for {host!r} does not contain the host; a sentence that does not name "
                          f"it authorises nothing")
            continue
        kept.append({"host": host, "source": source, "quote": quote, "kind": kind})
    if errors:
        raise SystemExit("::error::" + "\n::error::".join(errors))
    hosts = list(obj.get("in_scope_hosts") or [])
    stated = [e for e in kept if e["kind"] == "stated"]
    implied = [e for e in kept if e["kind"] == "implication"]
    for e in stated:
        if e["host"] not in hosts:
            hosts.append(e["host"])
    obj["in_scope_hosts"] = hosts
    obj["in_scope_by_prose"] = sorted(stated, key=lambda x: x["host"])
    # An implication is not an authorisation: no host is tested on one, and it never enters the in-scope list. It stays
    # in the object so the question is visible rather than absent (ruling by main, 2026-12-09).
    obj["in_scope_by_implication"] = sorted(implied, key=lambda x: x["host"])
    return kept


def write_object(prog_dir: str, obj, source: str):
    obj = dict(obj)
    obj["source_file"] = os.path.relpath(source, prog_dir)
    obj["source_sha256"] = hashlib.sha256(open(source, "rb").read()).hexdigest()
    out = os.path.join(prog_dir, "scope.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return out


PAGE_MARK = "generated from scope.json by scripts/gen_scope_page.py"
PAGE_FIELDS = ("platform", "authorisation_reference", "read_on", "assets", "in_scope_hosts",
               "out_of_scope_hosts", "host_coverage")


def host_name(h):
    """The host a list entry names. A scope object may hold a bare string or a name-record - a dict carrying the
    host, why it is named and where that was read - and the page states the host either way. The record keeps its
    reasons; the view states the name."""
    if isinstance(h, dict):
        return str(h.get("host") or h.get("name") or "")
    return str(h)


def host_name_list(hosts):
    """The host names a list carries, in order, for comparisons between an object and its rendering."""
    return [host_name(h) for h in hosts or []]


def asset_row(a: dict):
    """(covers, tier, band) for an asset dict, whatever shape the object stores it in.

    The objects in the tree are not one shape: a page's row may carry `covers`/`tier`/`band`, or an `entity` and no
    tier, or an `asset` name with a `url` and a `kind`. The page has three columns, so the row is normalised once
    here rather than in two places that could disagree - the renderer writes these three, and the check that the
    page reads back into its object compares the same three.
    """
    covers = str(a.get("covers") or a.get("asset") or "")
    url = str(a.get("url") or "")
    if url and url not in covers:
        covers = "%s (%s)" % (covers, url) if covers else url
    tier = str(a.get("tier") or a.get("entity") or a.get("kind") or "")
    return covers, tier, str(a.get("band") or "")


def render_page(obj: dict, object_sha: str) -> str:
    """The prose page, written from the object. Every line below is a field of scope.json.

    One source, one view. The object is what the estate acts on; this page exists because a person reads a page,
    and because a second reader (the ledger's asset parser) reads a table. It carries the sha256 of the object it
    was rendered from, so a page edited by hand or left behind by a changed object is visible as a difference
    rather than as two records that disagree quietly.
    """
    rows = ["| Asset class | Covers | Band |", "| --- | --- | --- |"]
    for a in obj.get("assets") or []:
        covers, tier, band = asset_row(a)
        cells = [c.replace("|", "\\|") for c in (tier, covers, band)]
        rows.append("| " + " | ".join(cells) + " |")
    ins = ["- `%s`" % host_name(h) for h in obj.get("in_scope_hosts") or []]
    outs = ["- `%s`" % host_name(h) for h in obj.get("out_of_scope_hosts") or []]
    parts = [
        "# %s - scope" % (obj.get("programme") or obj.get("slug") or ""),
        "",
        "<!-- %s. Do not edit this file by hand: it is a view of `scope.json`, and the object is the source. "
        "A change made here is refused by `scripts/gen_scope_page.py --check` until the object says the same "
        "thing. -->" % PAGE_MARK,
        "",
        "- Programme: %s" % (obj.get("authorisation_reference") or "not published"),
        "- Platform: %s" % (obj.get("platform") or NOT_STATED),
        "- Authorisation reference: %s" % (obj.get("authorisation_reference") or NOT_PUBLISHED),
        "- Read: %s" % (obj.get("read_on") or "unknown"),
        "- Object: scope.json, sha256 %s" % object_sha,
        "",
        *rows,
        "",
        "## In scope",
        "",
        *(ins or ["- none named: this programme's scope states its assets as a class, not as hosts"]),
        "",
        "## Out of scope",
        "",
        *(outs or ["- none named"]),
        "",
        # The host axis, as a field rather than a sentence, and last: the out-of-scope heading above opens a block
        # that the reader treats as exclusions to the end of the file, so the two fields sit inside it and are read
        # from the whole text by name. A table row is prose; these two lines are what the estate acts on.
        "- In scope hosts: %s" % (", ".join("`%s`" % host_name(h) for h in obj.get("in_scope_hosts") or [])
                                   or "none"),
        "- Out of scope hosts: %s" % (", ".join("`%s`" % host_name(h) for h in obj.get("out_of_scope_hosts") or [])
                                      or "none"),
        "",
    ]
    return "\n".join(parts)


def page_drift(prog_dir: str, obj: dict = None):
    """None when the page on disk is exactly what the object renders; a sentence naming the difference otherwise.

    A programme with no page at all has no view to compare, and that is not drift: the object is the record and the
    page is generated on demand. A page that exists and differs is the case this exists for - the object moved, or
    a hand edited the view - and it is refused rather than resolved by preferring one of the two.
    """
    page = os.path.join(prog_dir, "SCOPE.md")
    if not os.path.isfile(page):
        return None
    text = open(page, encoding="utf-8", errors="replace").read()
    if PAGE_MARK not in text:
        # A hand-written page is a source, not a view: it is the thing the object was built from, and comparing it
        # to a rendering of its own output would refuse every reviewed page in the estate.
        return None
    if obj is None:
        try:
            obj = json.load(open(os.path.join(prog_dir, "scope.json"), encoding="utf-8"))
        except (OSError, ValueError):
            return "the page says it was generated from scope.json and there is no readable object to render"
    want = render_page(obj, object_sha(prog_dir))
    if text != want:
        # The sha line moves whenever the object moves, and it is the line a reader least needs quoted back. When
        # the only difference is that line, the page is stale rather than edited, and the sentence says which.
        strip = lambda t: "\n".join("" if ln.startswith("- Object:") else ln for ln in t.splitlines())
        if strip(text) == strip(want):
            have_sha = next((ln for ln in text.splitlines() if ln.startswith("- Object:")), "")
            return ("the object changed since the page was rendered: the page records %r and the object is now "
                    "sha256 %s - regenerate with `python3 scripts/gen_scope_page.py --repo . --slug %s --write`"
                    % (have_sha[10:].strip()[:80], object_sha(prog_dir), obj.get("slug") or ""))
        have_lines, want_lines = text.splitlines(), want.splitlines()
        # The Object line is a digest, not a fact about the scope: it differs whenever anything in the object does,
        # so reporting it first would name the same line every time and say nothing about what changed. The
        # semantic difference is reported, and the digest line only when nothing else differs.
        sem = lambda ls: [(i, ln) for i, ln in enumerate(ls, 1) if not ln.startswith("- Object:")]
        for (i, a), (_, b) in zip(sem(have_lines), sem(want_lines)):
            if a != b:
                return ("the page and the object disagree at line %d: the page says %r, the object renders %r - "
                        "regenerate with `python3 scripts/gen_scope_page.py --repo . --slug %s`"
                        % (i, a[:90], b[:90], obj.get("slug") or ""))
        return ("the page and the object disagree in length: the page has %d line(s), the object renders %d"
                % (len(have_lines), len(want_lines)))
    return None


def object_sha(prog_dir: str) -> str:
    p = os.path.join(prog_dir, "scope.json")
    try:
        return hashlib.sha256(open(p, "rb").read()).hexdigest()
    except OSError:
        return "none"


def judge(obj: dict, check):
    """Judge an artifact naming hosts against a scope object. The same rule for a page that was parsed and for
    an object read straight from the pinned file: a host is in scope or the artifact is refused."""
    hosts, _ = hosts_from_artifact(check)
    records, malformed = {}, []
    if str(check).endswith(".json"):
        try:
            doc = json.load(open(check, encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            doc = None
        records, malformed = structured_names(doc)
    for r in records.values():
        print(f"  check {check}: not judged ({r['kind']}, {r['date']}): {r['host']} - {r['evidence']}")
    for host, missing in malformed:
        print(f"  check {check}: NOTE name-record for {host} is missing {', '.join(missing)}; "
              f"the name is still judged")
    hosts = [h for h in hosts if h not in records]
    if not hosts:
        print(f"  check {check}: no host named, nothing to judge")
        return 0
    if obj["host_coverage"] == "none":
        print(f"  CHECK FAILED: {check} names hosts but this scope names none, so it cannot "
              f"judge them")
        return 4
    bad = [h for h in hosts if not covered(h, obj)]
    if bad:
        print(f"  CHECK FAILED: {len(bad)} host(s) not in scope: {', '.join(bad)}")
        return 4
    print(f"  check {check}: {len(hosts)} host(s), all in scope")


DRIFTED = []


def object_diff(prog_dir: str, obj: dict, limit: int = 40):
    """A unified diff between the object on disk and the one just parsed. Returns (changed, lines)."""
    import difflib
    path = os.path.join(prog_dir, "scope.json")
    want = json.dumps(obj, indent=2, sort_keys=True).splitlines()
    have = []
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as fh:
                have = json.dumps(json.load(fh), indent=2, sort_keys=True).splitlines()
        except (OSError, ValueError):
            have = ["<unreadable>"]
    if have == want:
        return False, []
    return True, list(difflib.unified_diff(have, want, fromfile="scope.json (on disk)",
                                           tofile="scope.json (as the page reads)", lineterm="", n=1))[:limit]


def one(repo: str, slug: str, check=None, write=True, announce=None, mode=None):
    """`announce` prints the parsed object on a run that writes nothing. Defaults to on for a
    plain run and off when a gate is asking with --check, so the gate's own output stays its own."""
    prog_dir = os.path.join(repo, "programmes", slug)
    src, note = find_scope_file(prog_dir)
    pinned = os.path.join(prog_dir, "scope.json")
    # The object is the source, and the page is a view of it, in two cases: a programme with no prose page at all
    # (its scope lives in the pinned object, which is a record and not a missing page), and a page this estate
    # generated from the object. Neither is re-parsed into a new object - rebuilding the object from its own
    # rendering would drop the fields the page has no column for and turn the view back into a source, which is the
    # drift the renderer exists to prevent. The page is compared to the object instead, and a difference is refused.
    generated = bool(src) and PAGE_MARK in open(src, encoding="utf-8", errors="replace").read()
    if not src or generated:
        if not os.path.isfile(pinned):
            print(f"REFUSED {slug}: {note}")
            return 3
        try:
            with open(pinned, encoding="utf-8") as fh:
                obj = json.load(fh)
        except (OSError, ValueError):
            print(f"REFUSED {slug}: scope.json is not readable JSON, so the pinned object is not a source")
            return 2
        if not isinstance(obj, dict) or not (obj.get("assets") or obj.get("in_scope_hosts")
                                             or obj.get("in_scope_text")):
            print(f"REFUSED {slug}: scope.json states no asset, no host and no in-scope list, so it is not a scope")
            return 2
        drift = page_drift(prog_dir, obj)
        if drift:
            print(f"REFUSED {slug}: {drift}")
            return 2
        print(f"OK {slug}: pinned object ({len(obj.get('assets') or [])} asset row(s), "
              f"{len(obj.get('in_scope_hosts') or [])} in-scope host(s), {len(obj.get('out_of_scope_hosts') or [])} "
              f"out); platform {obj.get('platform')!r}, reference {obj.get('authorisation_reference')!r}, "
              f"read {obj.get('read_on')}")
        return judge(obj, check) if check else 0
    obj, missing = parse(open(src, encoding="utf-8", errors="replace").read(), slug)
    prose = apply_prose(prog_dir, obj)

    # Every key this generator does not own survives a regeneration. Before 2026-12-12 it did not,
    # and on shopify a rebuild deleted scope_authority, review_note and known_disagreements: the
    # object kept working and the sentences saying the prose is the authority, and recording the
    # disagreement, were gone. A key a person wrote is not this script's to remove.
    existing = os.path.join(prog_dir, "scope.json")
    if os.path.isfile(existing):
        try:
            with open(existing, encoding="utf-8") as fh:
                prior = json.load(fh)
        except (OSError, ValueError):
            prior = {}
        for k, v in prior.items():
            if k not in obj:
                obj[k] = v
    # A digest is not a scope page (2026-12-12). `programmes/reddit/PROGRAMME.md` names its assets in sentences:
    # "Out of scope: `memorable.io` and `reddit.secure.force.com`" sits mid-paragraph where the exclusion reader
    # cannot see it, so both excluded hosts came out in scope, and `bugbountyreports.com` is a listing the file
    # cites, not an asset. Two contradictions are refused rather than written, and both are checks on what the
    # object ended up saying rather than on the shape of the file:
    #   1. a host the prose excludes by sentence that the object put in scope - whatever the file looks like,
    #      that object cannot be right;
    #   2. a fallback file that produced no asset rows at all, because with no table nothing distinguishes an
    #      asset from a citation, and the fallback exists for a scope reading, not for a digest.
    # Both checks are the fallback's alone. On a reviewed SCOPE.md the same sentence is often a qualification
    # rather than an exclusion - aiven, automattic, bitwarden, hookdeck and shopify all name a host beside "out
    # of scope" while the host stays in scope for the paths that are in it - so applying this to them would
    # refuse six pages that are right. A file with no scope-page shape gets the strict reading; a scope page
    # keeps the reading it was reviewed under.
    # A table row may mention the phrase without meaning it, so rows are not read as exclusion sentences.
    if note.startswith("fallback"):
        source_text = open(src, encoding="utf-8", errors="replace").read()
        lines = source_text.splitlines()
        for i, ln in enumerate(lines):
            line = ln.strip()
            if line.startswith("|"):
                continue
            m = re.search(r"(?i)out[ -]of[ -]scope", line)
            if not m:
                continue
            # Only the clause after the phrase is an exclusion. `*.reddit.com` sits before "Out of scope" on the
            # same line and is an asset; naming it as excluded would be the same mistake in the other direction.
            clause = line[m.end():]
            if not clause.strip(" :.-"):
                clause = lines[i + 1] if i + 1 < len(lines) else ""
            contradicted = sorted({h.lower().strip("*.") for h in HOST_RE.findall(clause.lower())}
                                  & {h.lower().strip("*.") for h in obj["in_scope_hosts"]})
            if contradicted:
                print(f"REFUSED {slug}: the prose excludes {', '.join(contradicted)} and the parse put it in "
                      f"scope: {line[:100]}")
                return 2
        if not obj["assets"] and obj["in_scope_hosts"]:
            print(f"REFUSED {slug}: no asset table read from {os.path.basename(src)}; "
                  f"{len(obj['in_scope_hosts'])} host(s) came from sentences, which cannot tell an asset from a "
                  f"citation: " + ", ".join(sorted(obj["in_scope_hosts"])[:8]))
            return 2
    if missing:
        print(f"REFUSED {slug}: {len(missing)} required field(s) missing")
        for field, why in missing:
            print(f"  - {field}: {why}")
        return 2
    if announce is None:
        announce = check is None
    # A dry run that prints nothing is a dry run nobody can disagree with: on 2026-12-09 the
    # `--no-write` run that minted a HackerOne authorisation for an email-only programme exited 0
    # in silence, and the lane only found the defect by opening the object the write had made.
    # A parser that silently drops a scope row makes the estate look cleaner than it is: `*.soundon.global` sat in
    # tiktok's published table while the object did not carry it, because `.global` was not in TLDS. The count of rows
    # against rows read as hosts is printed on every build so a drop is visible without anyone knowing to look for it.
    seen = {h.lower() for h in obj["in_scope_hosts"]} | {h.lower() for h in obj["out_of_scope_hosts"]}
    unread = [a.get("covers", "") for a in obj["assets"]
              if a.get("covers") and a["covers"].lower() not in seen
              and any(a["covers"].lower() == h or h.endswith("." + a["covers"].lower().lstrip("*."))
                      for h in seen) is False
              and "." in a.get("covers", "") and " " not in a.get("covers", "")]
    line = (f"OK {slug}: {len(obj['assets'])} asset row(s), {len(obj['in_scope_hosts'])} in-scope "
            f"host(s), {len(obj['out_of_scope_hosts'])} out; platform {obj['platform']!r}, "
            f"reference {obj['authorisation_reference']!r}, read {obj['read_on']}")
    # A check is a check. Until 2026-12-16 `--all` wrote every object it read, so the link named `scope` rewrote 42
    # objects and changed what 25 programmes claim about their own scope - a check that edits the record it is
    # checking. The default is now to read, validate and report; a rewrite takes `--apply`, and `--propose` prints
    # the diff and writes nothing, so what would move is visible before it moves.
    if mode is None:
        mode = "apply" if write else "check"
    changed, diff = object_diff(prog_dir, obj)
    if mode == "apply":
        out = write_object(prog_dir, obj, src)
        line += f"; wrote {os.path.relpath(out, repo)}"
    elif changed and mode == "propose":
        print(line + "; would change:")
        for ln in diff:
            print("    " + ln)
    elif changed:
        line += "; DIFFERS from the object on disk - `--propose` shows the difference, `--apply` writes it"
        DRIFTED.append(slug)
    if unread:
        line += (f"; {len(unread)} row(s) not read as hosts: {', '.join(sorted(unread)[:6])}"
                 + (" ..." if len(unread) > 6 else ""))
    dropped = hosts_dropped(open(src, encoding="utf-8", errors="replace").read())
    if dropped:
        line += (f"; {len(dropped)} token(s) dropped as not-a-TLD: {', '.join(dropped[:4])}"
                 + (" ..." if len(dropped) > 4 else ""))
    for e in prose or []:
        if e["kind"] == "stated":
            line += f"; in scope by prose: {e['host']} ({e['source']})"
        else:
            line += f"; in scope by implication only: {e['host']} ({e['source']})"
    if announce or write:
        print(line)
    if check:
        return judge(obj, check)
    return 0


PIN = os.path.join("gate", "pinned-scope.json")


def main(argv):
    ap = argparse.ArgumentParser(prog="zt_scope")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--slug")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--strict", action="store_true", help="fail if any programme has no scope object")
    ap.add_argument("--check", help="an artifact naming hosts that must be covered by the scope")
    ap.add_argument("--no-write", action="store_true", help="kept for the callers that pass it: the default is check-only")
    ap.add_argument("--apply", action="store_true",
                    help="write the objects the pages read (a rewrite; nothing is written without it)")
    ap.add_argument("--propose", action="store_true",
                    help="print the difference between each page and its object, and write nothing")
    a = ap.parse_args(argv)
    # Scope is the first link, so the pin it guards on has to stop the run here rather than at the first request. A missing
    # or moved pin is a refusal at link 1, not a NOT-MEASURED at link 7.
    pin = os.path.join(a.repo, PIN)
    if not os.path.isfile(pin):
        print("REFUSED: %s is missing - no work may run without the pinned scope object" % PIN)
        return 2

    if not a.slug and not a.all:
        ap.error("--slug or --all")
    if a.apply and a.propose:
        ap.error("--apply and --propose are different questions; ask one")
    mode = "apply" if a.apply else ("propose" if a.propose else "check")

    if a.slug:
        return one(a.repo, a.slug, a.check, a.apply, mode=mode)

    prog_root = os.path.join(a.repo, "programmes")
    if not os.path.isdir(prog_root):
        # Until 2026-12-15 this line was `os.listdir` and nothing else, so a checkout without programmes/ died
        # with a FileNotFoundError traceback and exit 1 - the one shape the estate refuses everywhere else, in the
        # gate whose whole subject is that a host is only a host the programme authorised. Every other gate in the
        # chain names this condition; this one now does too, with the same code zt_gate.py uses for it.
        print(f"::error::no programmes/ under {a.repo}: this checkout is not the estate, so there is no scope "
              f"page to read and nothing to write", file=sys.stderr)
        return 3
    # A folder is a programme when it holds a programme record, which is the same test zt_gate compiles by. Until
    # 2026-12-16 this listed every folder, so `candidates/` (a generated holding folder) and `indrive/` (a target that
    # SKIPPED.md says is skipped, not parked) were counted as programmes with no scope prose and made the link red for
    # a fact about neither. They are named in the summary instead of being scored.
    slugs, not_programmes = [], []
    for d in sorted(os.listdir(prog_root)):
        p = os.path.join(prog_root, d)
        if not os.path.isdir(p) or d.startswith("_"):
            continue
        (slugs if os.path.isfile(os.path.join(p, "STATE.md")) else not_programmes).append(d)
    tally = {0: 0, 2: 0, 3: 0}
    refused = []
    for slug in slugs:
        rc = one(a.repo, slug, None, a.apply, mode=mode)
        tally[rc] = tally.get(rc, 0) + 1
        if rc:
            refused.append(slug)
    verb = {"apply": "written", "propose": "parsed, difference printed", "check": "checked, nothing written"}[mode]
    print(f"\n{len(slugs)} programme(s): {tally.get(0,0)} {verb}, {tally.get(2,0)} refused for a "
          f"missing field, {tally.get(3,0)} with no scope prose (SCOPE.md, scope.md or PROGRAMME.md)")
    if not_programmes:
        print("not a programme folder (no STATE.md, so nothing here is compiled): " + ", ".join(not_programmes))
    if refused:
        print("not covered by a scope object: " + ", ".join(refused))
    # A run that wrote 8 objects and refused 5 is not a clean run, and until 2026-12-15 it exited 0: on the real
    # estate the 2026-12-10 log ends `not covered by a scope object: zoho` and the `scope` link was recorded PASS.
    # The refusal is named above, so the code now says it too, with `--strict` or without. `--strict` is kept for
    # the callers that pass it; it asks the same question and gets the same answer.
    # A check that writes nothing still produces a record of what it checked, or the link that runs it has no artefact
    # and reads EMPTY: on 2026-12-16 the `scope` link passed its check and the runner called it EMPTY because it touched
    # none of the objects it names. This is the check's own output - what it read, what it refused, what differs - and
    # it is not a scope object and never a claim about one.
    state = {"schema": 1, "mode": mode,
             "at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(timespec="seconds"),
             "programmes": len(slugs), "checked": tally.get(0, 0), "refused": refused,
             "not_programme_folders": not_programmes, "differ_from_their_page": DRIFTED,
             "objects": {}}
    for slug in slugs:
        p = os.path.join(prog_root, slug, "scope.json")
        if os.path.isfile(p):
            state["objects"][slug] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    with open(os.path.join(a.repo, "_shared", "SCOPE-STATE.json"), "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
        fh.write("\n")

    if DRIFTED:
        print(f"\n{mode}: {len(DRIFTED)} object(s) differ from the page they were built from and were not touched: "
              + ", ".join(DRIFTED) + " - `--propose` shows each difference, `--apply` writes them")
    if tally.get(2, 0) or tally.get(3, 0):
        print(f"\nnot clean: {tally.get(2, 0)} refused for a missing field and {tally.get(3, 0)} with no scope "
              f"prose, so {len(refused)} of {len(slugs)} programme(s) have no scope object and this run is not a "
              f"pass - the link that reads these objects cannot treat them as written")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
