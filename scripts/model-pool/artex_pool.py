"""
ARTEX free-model pool: no-card routes, automatic rotation, per-call attribution.

Built and measured 2026-12-15. Every route below answered tool_calls on the real
ARTEX payload (27 tool schemas, ~40,800-char situation block, 11.3K-14.5K input
tokens depending on the tokenizer) before it was admitted.

Contract with the ARTEX lane:
  pool = Pool()
  res  = pool.complete(payload)          # payload = OpenAI chat-completions body
  res["attribution"]                     # who actually answered THIS call
  res["response"]                        # the provider's raw JSON

Nothing stops because one route ran out: a 429, an exhausted quota, a 5xx, a
timeout, or a provider that silently swaps in a weaker model all move the call to
the next route. If every route is cooling down, the pool sleeps until the earliest
reset and tries again (bounded by max_wait).

Attribution is written per call to a JSONL file and returned on every result, so a
score can always be labelled with the provider and the model that produced it.
"""

import datetime, json, os, threading, time, urllib.error, urllib.request

VAULT = "/home/sandbox/.vault"
STATE_PATH = os.environ.get("ARTEX_POOL_STATE", "/tmp/artex_pool_state.json")
LEDGER_PATH = os.environ.get("ARTEX_POOL_LEDGER",
                             os.path.join(os.path.dirname(os.path.abspath(__file__)), "artex_pool_known.json"))
ATTRIB_PATH = os.environ.get("ARTEX_POOL_ATTR", "/tmp/artex_pool_attribution.jsonl")

# ---------------------------------------------------------------- routes
# rank      = preference order (lower runs first). Capability first: heavy
#             frontier-class models ahead of flash-lite, headroom second.
# rpm/rpd   = the provider's own published (or console-measured) free limits.
# req_model_match = refuse a reply whose `model` is not the one we asked for.
#             BlockRun answers with a different free model when the asked-for one
#             is busy, and the substitute sometimes never calls tools at all.
# min_maxtok= reasoning models spend the completion budget thinking; below this
#             they return finish_reason=length with zero tool calls.
def R(**kw):
    kw.setdefault("headers", {})
    kw.setdefault("req_model_match", False)
    kw.setdefault("min_maxtok", 2500)
    kw.setdefault("key", None)          # vault file path, or None for keyless
    kw.setdefault("enabled", True)
    return kw

GOOGLE = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
NVIDIA = "https://integrate.api.nvidia.com/v1/chat/completions"
OPENROUTER = "https://openrouter.ai/api/v1/chat/completions"
BLOCKRUN = "https://blockrun.ai/api/v1/chat/completions"
KILO = "https://api.kilo.ai/api/gateway/chat/completions"
ZAI = "https://api.z.ai/api/paas/v4/chat/completions"
TOKENHARBOR = "https://tokenharbor.ai/v1/chat/completions"

G1 = os.path.join(VAULT, "google-ai-studio-api-key-tawfiksoleman77-free-tier-748e0f/password")
G2 = os.path.join(VAULT, "google-ai-studio-api-key-kerollussoleman2-c4ed84/password")
NV = os.path.join(VAULT, "nvidia-nim-api-key-tawfiksoleman77-f0f943/password")
ORK = os.path.join(VAULT, "openrouter-api-key-tawfiksoleman77-a988aa/password")
ZAIK = os.path.join(VAULT, "z-ai-api-key-ddfae3/password")
THK = os.path.join(VAULT, "token-harbor-api-key-artex-deepseek-free-fcb17d/password")
AMDK = os.path.join(VAULT, "amd-token-lab-api-key-artex-rotated-14-dec-0c22cc/password")
ORH = {"HTTP-Referer": "https://artex.local", "X-Title": "ARTEX"}

ROUTES = [
    # ---- heavy, frontier-class open weights (the reason this pool exists)
    R(rank=10, id="nvidia-kimi-k3.1-pro", provider="NVIDIA NIM", model="moonshotai/kimi-k3.1-pro",
      url=NVIDIA, key=NV, rpm=40, rpd=10000, tier="heavy"),
    R(rank=11, id="nvidia-step-5-preview", provider="NVIDIA NIM", model="stepfun-ai/step-5-preview",
      url=NVIDIA, key=NV, rpm=40, rpd=10000, tier="heavy"),
    R(rank=12, id="nvidia-nemotron-3-ultra", provider="NVIDIA NIM", model="nvidia/nemotron-3-ultra-550b-a55b",
      url=NVIDIA, key=NV, rpm=40, rpd=10000, tier="heavy"),
    R(rank=13, id="nvidia-nemotron-3.5-super-vl", provider="NVIDIA NIM", model="nvidia/nemotron-3.5-super-vl-120b-a12b",
      url=NVIDIA, key=NV, rpm=40, rpd=10000, tier="heavy", alias_ok=["private/nvidia/nemotron-3.5-super-120b-a12b"]),
    R(rank=14, id="nvidia-minimax-m3.1-flash", provider="NVIDIA NIM", model="minimaxai/minimax-m3.1-flash",
      url=NVIDIA, key=NV, rpm=40, rpd=10000, tier="heavy"),
    R(rank=15, id="amd-deepseek-v4.1-flash", provider="AMD Token Lab", model="DeepSeek-V4.1-Flash",
      url="https://api.tokenlab.amd.com/v1/chat/completions", key=AMDK, rpm=20, rpd=None, tier="heavy"),
    R(rank=16, id="amd-deepseek-v4-flash", provider="AMD Token Lab", model="DeepSeek-V4-Flash",
      url="https://api.tokenlab.amd.com/v1/chat/completions", key=AMDK, rpm=20, rpd=None, tier="heavy"),
    R(rank=17, id="amd-qwen3.8-27b", provider="AMD Token Lab", model="Qwen3.8-27B",
      url="https://api.tokenlab.amd.com/v1/chat/completions", key=AMDK, rpm=20, rpd=None, tier="heavy"),
    R(rank=18, id="orcarouter-deepseek-v4.1-flash-free", provider="OrcaRouter",
      model="deepseek/deepseek-v4.1-flash-free", url="https://api.orcarouter.ai/v1/chat/completions",
      key=os.path.join(VAULT, "orcarouter-api-key-artex/password"), rpm=10, rpd=None, tier="heavy",
      enabled=False,
      note="free model id; blocked until an established GitHub account is linked to the account"),
    R(rank=20, id="blockrun-step-5", provider="BlockRun", model="stepfun/step-5-preview",
      url=BLOCKRUN, rpm=10, rpd=None, tier="heavy", req_model_match=True),
    R(rank=21, id="blockrun-nemotron-3-ultra", provider="BlockRun", model="nvidia/nemotron-3-ultra-550b",
      url=BLOCKRUN, rpm=10, rpd=None, tier="heavy", req_model_match=True),
    R(rank=22, id="blockrun-nemotron-3-super-120b", provider="BlockRun", model="nvidia/nemotron-3-super-120b",
      url=BLOCKRUN, rpm=10, rpd=None, tier="heavy", req_model_match=True),
    R(rank=30, id="openrouter-nemotron-3-ultra", provider="OpenRouter", model="nvidia/nemotron-3-ultra-550b-a55b:free",
      url=OPENROUTER, key=ORK, headers=ORH, rpm=20, rpd=50, tier="heavy"),
    R(rank=31, id="openrouter-nemotron-3.5-super-vl", provider="OpenRouter", model="nvidia/nemotron-3.5-super-vl:free",
      url=OPENROUTER, key=ORK, headers=ORH, rpm=20, rpd=50, tier="heavy"),
    R(rank=32, id="openrouter-muse-ember-1.1", provider="OpenRouter", model="meta/muse-ember-1.1:free",
      url=OPENROUTER, key=ORK, headers=ORH, rpm=20, rpd=50, tier="heavy"),
    R(rank=33, id="openrouter-nemotron-3.5-lightning", provider="OpenRouter", model="nvidia/nemotron-3.5-lightning:free",
      url=OPENROUTER, key=ORK, headers=ORH, rpm=20, rpd=50, tier="heavy"),
    R(rank=40, id="google-3.5-flash", provider="Google AI Studio", model="gemini-3.5-flash",
      url=GOOGLE, key=G1, rpm=5, rpd=20, tier="heavy"),
    R(rank=41, id="google-3.6-flash", provider="Google AI Studio", model="gemini-3.6-flash",
      url=GOOGLE, key=G1, rpm=5, rpd=20, tier="heavy"),
    R(rank=42, id="google-3-flash-preview", provider="Google AI Studio", model="gemini-3-flash-preview",
      url=GOOGLE, key=G1, rpm=5, rpd=20, tier="heavy"),

    # ---- standard: still tool-capable, plenty of headroom
    R(rank=50, id="google-3.1-flash-lite", provider="Google AI Studio", model="gemini-3.1-flash-lite",
      url=GOOGLE, key=G1, rpm=15, rpd=500, tpm=250000, tier="standard"),
    R(rank=51, id="google-3.1-flash-lite-b", provider="Google AI Studio", model="gemini-3.1-flash-lite",
      url=GOOGLE, key=G2, rpm=15, rpd=500, tpm=250000, tier="standard"),
    R(rank=52, id="google-3.5-flash-lite", provider="Google AI Studio", model="gemini-3.5-flash-lite",
      url=GOOGLE, key=G1, rpm=15, rpd=500, tpm=250000, tier="standard"),
    R(rank=53, id="google-3.5-flash-lite-b", provider="Google AI Studio", model="gemini-3.5-flash-lite",
      url=GOOGLE, key=G2, rpm=15, rpd=500, tpm=250000, tier="standard"),
    R(rank=54, id="google-2.5-flash", provider="Google AI Studio", model="gemini-2.5-flash",
      url=GOOGLE, key=G1, rpm=15, rpd=500, tpm=250000, tier="standard"),
    R(rank=60, id="kilo-auto", provider="Kilo Code", model="kilo-auto/free",
      url=KILO, rpm=3, rpd=None, tier="standard"),
    R(rank=61, id="openrouter-auto", provider="OpenRouter", model="openrouter/free",
      url=OPENROUTER, key=ORK, headers=ORH, rpm=20, rpd=50, tier="standard"),

    # ---- overflow: last resort, low headroom or flaky
    R(rank=70, id="zai-glm-4.7-flash", provider="Z.ai", model="glm-4.7-flash",
      url=ZAI, key=ZAIK, rpm=4, rpd=None, tier="overflow"),
    R(rank=71, id="tokenharbor-deepseek-v4.1-flash", provider="Token Harbor", model="deepseek-v4.1-flash:free",
      url=TOKENHARBOR, key=THK, rpm=60, rpd=None, tier="overflow",
      disabled_until="2026-12-19T01:03:00+00:00"),
]


_ORDER = [  # final order after the double run (2 consecutive calls, same payload)
    "amd-deepseek-v4-flash", "amd-deepseek-v4.1-flash",
    "nvidia-nemotron-3.5-super-vl", "nvidia-nemotron-3-ultra", "nvidia-step-5-preview",
    "nvidia-minimax-m3.1-flash", "amd-qwen3.8-27b", "nvidia-kimi-k3.1-pro",
    "blockrun-step-5", "openrouter-nemotron-3-ultra", "openrouter-nemotron-3.5-super-vl",
    "openrouter-muse-ember-1.1", "openrouter-nemotron-3.5-lightning",
    "google-3.5-flash", "google-3.6-flash", "google-3-flash-preview",
    "google-3.1-flash-lite", "google-3.1-flash-lite-b", "google-3.5-flash-lite", "google-3.5-flash-lite-b",
    "kilo-auto", "openrouter-auto", "blockrun-nemotron-3-super-120b", "blockrun-nemotron-3-ultra",
    "google-2.5-flash", "zai-glm-4.7-flash", "tokenharbor-deepseek-v4.1-flash",
]
for _i, _rid in enumerate(_ORDER, 1):
    for _r in ROUTES:
        if _r["id"] == _rid:
            _r["rank"] = _i


# ---------------------------------------------------------------- known-facts ledger
# A route that already answered the real payload with tool_calls AND has a recorded
# limit is a known fact: probing it again spends a daily cap to re-learn what we know.
# The ledger records those facts so the probe can spend its calls on untested routes.
def load_ledger(path=None):
    try:
        with open(path or LEDGER_PATH) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"routes": {}}


def save_ledger(ledger, path=None):
    with open(path or LEDGER_PATH, "w") as fh:
        json.dump(ledger, fh, indent=1)


def ledger_status(route_id, ledger=None, max_age_days=7):
    """(state, why) where state is proven / untested / failed / no-limit / stale."""
    ledger = ledger if ledger is not None else load_ledger()
    entry = (ledger.get("routes") or {}).get(route_id)
    if not entry:
        return "untested", "no recorded probe"
    lp = entry.get("last_probe") or {}
    try:
        age = (datetime.datetime.now(datetime.timezone.utc)
               - datetime.datetime.fromisoformat(lp["ts"])).days
    except Exception:
        age = 999
    if lp.get("status") != 200 or not lp.get("tool_calls"):
        return "failed", "last probe: status %s, %s tool calls" % (lp.get("status"), lp.get("tool_calls") or 0)
    if not entry.get("limits"):
        return "no-limit", "proven %s but no recorded limit" % (lp.get("ts", "")[:10])
    if age > max_age_days:
        return "stale", "proven %d days ago" % age
    return "proven", "%s, %d tool calls, limit %s" % (lp.get("ts", "")[:10], lp.get("tool_calls"),
                                                      json.dumps(entry.get("limits")))


def record_probe(route_id, result, ledger=None, path=None):
    ledger = ledger if ledger is not None else load_ledger()
    routes = ledger.setdefault("routes", {})
    e = routes.setdefault(route_id, {})
    prev_ok = (e.get("last_probe") or {}).get("status") == 200 and (e.get("last_probe") or {}).get("tool_calls")
    e["last_probe"] = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                       "status": result.get("status"), "tool_calls": result.get("tool_calls") or 0,
                       "latency_ms": int((result.get("secs") or 0) * 1000)}
    e["ok2"] = bool(prev_ok and result.get("status") == 200 and (result.get("tool_calls") or 0) > 0)
    save_ledger(ledger, path)
    return ledger


# ARTEX_POOL_EXCLUDE=google,openrouter turns routes off by provider or id substring,
# e.g. while the benchmark holds the Google free-tier quota.
_excl = [x.strip().lower() for x in os.environ.get("ARTEX_POOL_EXCLUDE", "").split(",") if x.strip()]
if _excl:
    for _r in ROUTES:
        if any(_x in _r["provider"].lower() or _x in _r["id"].lower() for _x in _excl):
            _r["enabled"] = False


class PoolExhausted(RuntimeError):
    pass


def _now():
    return time.time()


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _read_key(path):
    if not path:
        return None
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def _model_matches(requested, returned, alias_ok=()):
    if not returned:
        return True                      # provider did not say; trust the request
    r, q = returned.strip().lower(), requested.strip().lower()
    if r == q:
        return True
    if r in [a.lower() for a in alias_ok]:
        return True
    # provider prefixes ("private/", "models/") are cosmetic
    strip = lambda s: s.split("/", 1)[1] if s.startswith(("private/", "models/")) else s
    return strip(r) == strip(q)


class Route:
    def __init__(self, cfg):
        self.cfg = dict(cfg)
        self.id = cfg["id"]
        self.cool_until = 0.0
        self.next_slot = 0.0
        self.day = None
        self.day_count = 0
        self.fail_streak = 0
        self.last_error = None
        if cfg.get("disabled_until"):
            self.cool_until = self._parse_iso(cfg["disabled_until"])
        if cfg.get("disabled_until") and self.cool_until > _now():
            self.last_error = "quota window opens %s" % cfg["disabled_until"]

    @staticmethod
    def _parse_iso(s):
        try:
            import calendar
            return calendar.timegm(time.strptime(s.replace("+00:00", "").rstrip("Z"), "%Y-%m-%dT%H:%M:%S"))
        except Exception:
            return 0.0

    # ---- pacing and quota bookkeeping
    def ready(self, now):
        if not self.cfg.get("enabled", True):
            return False, "disabled"
        if now < self.cool_until:
            return False, "cooling down until %s" % _iso(self.cool_until)
        if now < self.next_slot:
            return False, "pacing %.1fs" % (self.next_slot - now)
        if self.cfg.get("key") and not _read_key(self.cfg["key"]):
            return False, "no key file"
        rpd = self.cfg.get("rpd")
        if rpd and self._today(now) == self.day and self.day_count >= rpd:
            return False, "daily cap %d reached" % rpd
        return True, ""

    def _today(self, now):
        return time.strftime("%Y-%m-%d", time.gmtime(now))

    def snapshot(self):
        return {"day": self.day, "day_count": self.day_count, "cool_until": self.cool_until,
                "last_error": self.last_error}

    def restore(self, st):
        self.day = st.get("day")
        self.day_count = st.get("day_count") or 0
        self.cool_until = max(self.cool_until, float(st.get("cool_until") or 0))
        self.last_error = st.get("last_error") or self.last_error

    def note_call(self, now):
        if self._today(now) != self.day:
            self.day, self.day_count = self._today(now), 0
        self.day_count += 1
        rpm = self.cfg.get("rpm") or 60
        self.next_slot = now + 60.0 / rpm

    def cool(self, seconds, why):
        self.cool_until = max(self.cool_until, _now() + seconds)
        self.last_error = why


class Pool:
    def __init__(self, routes=None, attribution_path=ATTRIB_PATH, state_path=STATE_PATH,
                 sleeper=time.sleep, log=None):
        self.routes = [Route(c) for c in (routes or ROUTES)]
        self.routes.sort(key=lambda r: r.cfg["rank"])
        self.attribution_path = attribution_path
        self.state_path = state_path
        self.sleeper = sleeper
        self.lock = threading.Lock()
        self.call_seq = 0
        self.log = log or (lambda *a: None)
        self._load_state()

    # ---- public API
    def complete(self, payload, max_wait=3600, require_tool_calls=True, timeout=180):
        """Send one chat-completions payload. Rotates until some route answers."""
        deadline = _now() + max_wait
        trail = []
        while True:
            with self.lock:
                now = _now()
                ready = []
                for r in self.routes:
                    ok, why = r.ready(now)
                    if ok:
                        ready.append(r)
                    else:
                        trail.append({"route": r.id, "skipped": why})
                if not ready:
                    wait = min([r.cool_until for r in self.routes if r.cool_until > now] or [now + 60]) - now
                    wait = max(5.0, min(wait, 300.0))
                    if now + wait > deadline:
                        raise PoolExhausted("every route is cooling down; next window %s" % _iso(now + wait))
                    self.log("all routes busy; sleeping %.0fs" % wait)
                    self.sleeper(wait)
                    continue
                route = ready[0]
                route.note_call(now)
                self._save_state()
            res = self._call(route, payload, timeout=timeout)
            att = self._attribute(route, res, trail)
            self._write_attribution(att)
            if att["ok"] and (not require_tool_calls or att["tool_calls"] > 0):
                return {"response": res["json"], "attribution": att}
            if att["ok"]:
                # answered, but with text instead of tool calls: ARTEX cannot use it
                route.cool(90, "no tool_calls (finish=%s)" % att.get("finish"))
                trail.append({"route": route.id, "failed": "no tool_calls"})
            if _now() > deadline:
                raise PoolExhausted("no route produced tool_calls before the deadline; trail=%s" % json.dumps(trail[-12:]))
            self.log("%s failed (%s); rotating" % (route.id, att.get("failure") or att.get("status")))

    def attribution(self):
        """Read back the per-call attribution log."""
        out = []
        try:
            with open(self.attribution_path) as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        out.append(json.loads(line))
        except OSError:
            pass
        return out

    # ---- state persistence: daily counters and cooldowns survive a restart
    def _load_state(self):
        try:
            with open(self.state_path) as fh:
                st = json.load(fh)
        except (OSError, ValueError):
            return
        for r in self.routes:
            if r.id in st:
                r.restore(st[r.id])

    def _save_state(self):
        try:
            with open(self.state_path, "w") as fh:
                json.dump({r.id: r.snapshot() for r in self.routes}, fh)
        except OSError:
            pass

    # ---- internals
    def _call(self, route, payload, timeout):
        body = dict(payload)
        model = route.cfg["model"]
        body["model"] = model
        if int(body.get("max_tokens") or 0) < route.cfg["min_maxtok"]:
            body["max_tokens"] = route.cfg["min_maxtok"]
        data = json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "artex-pool/1.0"}
        headers.update(route.cfg.get("headers") or {})
        key = _read_key(route.cfg.get("key"))
        if key:
            headers["Authorization"] = "Bearer " + key
        t0 = _now()
        try:
            resp = urllib.request.urlopen(urllib.request.Request(route.cfg["url"], data=data, headers=headers),
                                          timeout=timeout)
            raw, status, hdrs = resp.read().decode(), resp.status, dict(resp.headers)
        except urllib.error.HTTPError as exc:
            raw, status, hdrs = exc.read().decode(errors="replace"), exc.code, dict(exc.headers)
        except Exception as exc:                       # timeouts, DNS, resets
            return {"status": "ERR", "raw": "%s: %s" % (type(exc).__name__, exc),
                    "latency_ms": int((_now() - t0) * 1000)}
        out = {"status": status, "latency_ms": int((_now() - t0) * 1000),
               "retry_after": hdrs.get("Retry-After") or hdrs.get("retry-after")}
        try:
            out["json"] = json.loads(raw)
        except Exception:
            out["json"] = None
            out["raw"] = raw[:400]
        return out

    def _attribute(self, route, res, trail):
        js = res.get("json") or {}
        choice = ((js.get("choices") or [{}])[0]) or {}
        msg = choice.get("message") or {}
        calls = msg.get("tool_calls") or []
        usage = js.get("usage") or {}
        returned = js.get("model") or res.get("model_returned")
        status = res.get("status")
        failure = None
        ok = status == 200 and bool(js)
        if not ok:
            body = json.dumps(js.get("error") if js else res.get("raw"))[:300]
            failure = "http_%s %s" % (status, body)
            self._classify(route, status, body, res.get("retry_after"))
        elif route.cfg.get("req_model_match") and not _model_matches(route.cfg["model"], returned, route.cfg.get("alias_ok", ())):
            ok = False
            failure = "model_substituted:%s" % returned
            route.cool(120, failure)
        self.call_seq += 1
        att = {
            "call_id": "artex-%s-%05d" % (time.strftime("%Y%m%dT%H%M%S", time.gmtime()), self.call_seq),
            "ts": _iso(_now()),
            "route": route.id,
            "provider": route.cfg["provider"],
            "model_requested": route.cfg["model"],
            "model": returned or route.cfg["model"],       # what actually answered
            "tier": route.cfg.get("tier"),
            "ok": ok,
            "failure": failure,
            "status": status,
            "latency_ms": res.get("latency_ms"),
            "finish": choice.get("finish_reason"),
            "tool_calls": len(calls),
            "first_tool": ((calls[0].get("function") or {}).get("name") if calls else None),
            "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "rotated_from": [t.get("route") for t in trail if t.get("failed")][-3:],
        }
        if ok:
            route.fail_streak = 0
        self._save_state()
        return att

    def _classify(self, route, status, body, retry_after):
        low = (body or "").lower()
        if status == 429 or "rate limit" in low or "too many requests" in low:
            if "free allowance" in low or "insufficient balance" in low or "resource package" in low:
                route.cool(3600, "free allowance spent")
            elif "per minute" in low or "tpm" in low or "requests per minute" in low:
                route.cool(60, "per-minute limit")
            else:
                try:
                    route.cool(float(retry_after), "429 retry-after")
                except (TypeError, ValueError):
                    route.cool(60, "429")
        elif status in (401, 403):
            route.cool(86400, "auth rejected")
        elif status == 413 or "too large" in low:
            route.cool(3600, "payload above the route's token ceiling")
        elif isinstance(status, int) and status >= 500:
            route.cool(45, "upstream %s" % status)
        else:
            route.cool(60, "error %s" % status)

    def _write_attribution(self, att):
        try:
            with open(self.attribution_path, "a") as fh:
                fh.write(json.dumps(att) + "\n")
        except OSError:
            pass


def health(pool=None, ledger=None):
    """One line per route: live, cooling, out of daily calls, or missing its key."""
    pool = pool or Pool()
    ledger = ledger if ledger is not None else load_ledger()
    now = _now()
    rows = []
    for r in pool.routes:
        ok, why = r.ready(now)
        if ok:
            state, reset = "live", "-"
        elif why.startswith("no key file"):
            state, reset = "NO KEY", "run: tools vault write-file"
        elif why.startswith("daily cap"):
            state, reset = "daily cap", _iso(now - (now % 86400) + 86400)
        elif why.startswith("disabled"):
            state, reset = "OFF", "ARTEX_POOL_EXCLUDE"
        elif why.startswith("cooling"):
            state, reset = "cooling", _iso(r.cool_until) if r.cool_until else "-"
        else:
            state, reset = "busy", "-"
        lst, lwhy = ledger_status(r.id, ledger)
        rows.append((r.cfg["rank"], r.id, r.cfg["provider"], state, reset,
                     "%d/%s" % (r.day_count, r.cfg.get("rpd") or "-"),
                     (r.last_error or "")[:40], lst if lst != "proven" else "proven: skip probe"))
    w = max(len(x[1]) for x in rows)
    def line(*cells):
        widths = (4, w, 18, 9, 21, 12, 40, 24)
        return "  ".join(c.ljust(widths[i]) for i, c in enumerate(cells))
    print(line("rank", "route", "provider", "state", "next reset", "calls today", "last error", "ledger"))
    for x in sorted(rows):
        print(line(str(x[0]), x[1], x[2], x[3], x[4], x[5], x[6], x[7]))
    live = sum(1 for x in rows if x[3] == "live")
    known = sum(1 for x in rows if x[7] == "proven: skip probe" and x[3] != "OFF")
    print("\n%d of %d routes live now. Probe would skip %d as already proven." % (live, len(rows), known))


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    if "--health" in sys.argv:
        health()
        raise SystemExit(0)
    from artex_pool_probe import payload
    pool = Pool(log=lambda m: print("[pool]", m))
    res = pool.complete(payload())
    a = res["attribution"]
    print(json.dumps({k: a[k] for k in ("call_id", "provider", "model", "tier", "latency_ms", "tool_calls", "finish")}, indent=1))
