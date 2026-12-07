#!/usr/bin/env python3
"""DNS activity per device, from AdGuard Home query logs.

Run every few minutes (lan-dns.timer). For each configured AdGuard Home (adguard.env):
  pull     page back through /control/querylog from the newest record to the last one already seen
           (plus a short overlap; duplicates are dropped by (time, client, name, type)).
  resolve  match the client IP to the MAC that held that address AT THE QUERY'S TIME, from presence.py's
           per-MAC address intervals. Never "whoever has the IP now": DHCP reuses addresses within minutes.
           An IP nobody held yet goes to a pending list and is retried for PENDING_SECONDS.
  store    per MAC, per local day: queries, blocked, 24 hourly buckets, registrable domains, blocked names
           (with the matching list), threat-list hits, domains this MAC never used before.
  alert    a threat-list hit sends one alert per MAC + name per day through notify.py; a source failing for 30 min
           sends one email (and one more when it recovers).

Clients that can't be a device: loopback, IPv6, the default gateway (a router forwarding for others) and any
network in DNS_NOT_ATTRIBUTABLE. They are counted per reason, never per device.

Storage: the working copy lives in state/ram/dns (a tmpfs on the reference box) and is copied to state/dns on
disk every DNS_FLUSH_SECONDS together with its pull cursor. After a reboot the disk copy is loaded and the pull
resumes from its cursor, so nothing is counted twice or lost while the AdGuard log still holds it.

adguard.env (git-ignored):
  MAIN_AGH_URL / MAIN_AGH_USER / MAIN_AGH_PASS    one source per <NAME>_AGH_URL; NAME lower-cased is its tag
  DNS_NOT_ATTRIBUTABLE=10.9.0.0/24              extra networks to exclude (comma-separated)
  DNS_THREAT_LISTS=main:123,spare:456           filter list ids that mean "known malicious"; lists whose name
                                                says threat/malware/phishing are found automatically too
"""
import base64
import datetime
import gzip
import ipaddress
import json
import os
import re
import shutil
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.environ.get("DNS_ENV_FILE") or os.path.join(ROOT, "adguard.env")
DISK = os.environ.get("DNS_STATE_DIR") or os.path.join(ROOT, "state", "dns")
_RAM = os.path.join(ROOT, "state", "ram")
WORK = os.environ.get("DNS_WORK_DIR") or (os.path.join(_RAM, "dns") if os.path.isdir(_RAM) else DISK)
PRESENCE = os.environ.get("DNS_PRESENCE") or os.path.join(ROOT, "state", "presence.json")
PSL = os.path.join(ROOT, "data", "public_suffix_list.dat")

PAGE = 500
MAX_PAGES = int(os.environ.get("DNS_MAX_PAGES", "400"))      # 200k records per source per run
TIMEOUT = 10                                                  # per HTTP request
RUN_BUDGET = 150                                              # seconds for one source's pull
BACKFILL_HOURS = 48                                           # first run reaches back this far
OVERLAP_NS = 180 * 10**9                                      # re-read this much before the cursor (late writes)
PRE_SLACK = 120                                               # a query this long before an address was first seen still matches
POST_SLACK = int(os.environ.get("ONLINE_MINUTES", "10")) * 60  # ... and this long after it was last seen
PENDING_SECONDS = 1800                                        # retry an unmatched IP this long
FLUSH_SECONDS = int(os.environ.get("DNS_FLUSH_SECONDS", "3600"))
KEEP_DAYS = 90
RAW_KEEP_DAYS = 14
NEW_DOMAIN_DAYS = 30                                          # "first seen" = not used by this MAC in this many days
BASELINE_DAYS = 2                                             # no "first seen" flags until a MAC has this much history
MAX_DOMAINS = 3000                                            # per MAC per day; the rest is counted as "(other)"
FAIL_ALERT_SECONDS = 1800
THREAT_NAME = re.compile(r"threat|malware|phishing|scam", re.I)
PTR_GROUP = "(reverse lookups)"


# ---------------------------------------------------------------------------------------------- config
def env():
    out = {}
    try:
        for line in open(ENV_FILE):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    for k, v in os.environ.items():
        if k.endswith("_AGH_URL") or k.endswith("_AGH_USER") or k.endswith("_AGH_PASS") or k.startswith("DNS_"):
            out.setdefault(k, v)
    return out


def sources(cfg=None):
    cfg = env() if cfg is None else cfg
    out = {}
    for k, url in cfg.items():
        if k.endswith("_AGH_URL") and url:
            p = k[:-len("_AGH_URL")]
            out[p.lower()] = {"url": url.rstrip("/"), "user": cfg.get(p + "_AGH_USER", ""),
                              "pass": cfg.get(p + "_AGH_PASS", "")}
    return out


def threat_ids(cfg=None):
    """{source: set(list ids)} from DNS_THREAT_LISTS."""
    cfg = env() if cfg is None else cfg
    out = {}
    for item in (cfg.get("DNS_THREAT_LISTS") or "").split(","):
        if ":" in item:
            s, i = item.split(":", 1)
            try:
                out.setdefault(s.strip().lower(), set()).add(int(i))
            except ValueError:
                pass
    return out


# ---------------------------------------------------------------------------------------------- helpers
_TS = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:?\d\d)$")


def to_ns(s):
    """RFC 3339 with up to nanoseconds, any offset -> int nanoseconds since the epoch."""
    m = _TS.match(s or "")
    if not m:
        raise ValueError("bad time %r" % s)
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    sec = int(datetime.datetime.fromisoformat(m.group(1) + tz).timestamp())
    return sec * 10**9 + int(((m.group(2) or "") + "000000000")[:9])


def ns_iso(ns):
    return datetime.datetime.fromtimestamp(ns / 1e9, datetime.timezone.utc).isoformat(timespec="seconds")


def local_day(t):
    return time.strftime("%Y-%m-%d", time.localtime(t))


def jload(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def jsave(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, separators=(",", ":"))
    os.replace(tmp, path)


def log(ev, **kw):
    try:
        import lan_log
        lan_log.event("dns", ev, **kw)
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------- domains
_psl = None
# fallback when data/public_suffix_list.dat is missing (fetch_data.sh downloads it)
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob", "nic", "mil"}


def _load_psl():
    global _psl
    if _psl is None:
        rules, exc, wild = set(), set(), set()
        try:
            with open(PSL, encoding="utf-8") as f:
                lines = f.read().splitlines()
            for line in lines:
                line = line.strip()
                if "BEGIN PRIVATE DOMAINS" in line:
                    break  # ICANN suffixes only: s3.amazonaws.com or github.io names group under their company
                if not line or line.startswith("//"):
                    continue
                line = line.split()[0].lower()
                if line.startswith("!"):
                    exc.add(line[1:])
                elif line.startswith("*."):
                    wild.add(line[2:])
                else:
                    rules.add(line)
        except OSError:
            pass
        _psl = (rules, exc, wild)
    return _psl


def registrable(name):
    """'a.b.example.co.uk' -> 'example.co.uk'. PTR lookups are grouped; bare labels kept as they are."""
    name = (name or "").lower().rstrip(".")
    if name.endswith(".in-addr.arpa") or name.endswith(".ip6.arpa"):
        return PTR_GROUP
    labels = name.split(".")
    if len(labels) <= 2:
        return name
    rules, exc, wild = _load_psl()
    if rules:
        start = len(labels) - 1  # no rule matched: the TLD alone is the public suffix
        for i in range(len(labels)):  # leftmost match = longest suffix
            cand = ".".join(labels[i:])
            if cand in exc:
                start = i + 1
                break
            if cand in rules or (i + 1 < len(labels) and ".".join(labels[i + 1:]) in wild):
                start = i
                break
        return name if start == 0 else ".".join(labels[start - 1:])
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# ---------------------------------------------------------------------------------------------- attribution
def not_attributable(ip, extra_nets=(), gateway=None, lan=None):
    """Reason string if this client IP can't be one device, else None."""
    if not ip:
        return "empty"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "not_an_ip"
    if a.version == 6:
        return "loopback" if a.is_loopback else "ipv6"
    if a.is_loopback:
        return "loopback"
    if gateway and ip == gateway:
        return "gateway"
    for n in extra_nets:
        if a in n:
            return "excluded"
    if lan is not None and a not in lan:
        return "off_lan"
    return None


def default_gateway():
    try:
        for line in open("/proc/net/route"):
            f = line.split()
            if len(f) > 3 and f[1] == "00000000" and int(f[3], 16) & 2:
                return socket.inet_ntoa(int(f[2], 16).to_bytes(4, "little"))
    except (OSError, ValueError):
        pass
    return None


def lan_net():
    try:
        import netinfo
        return ipaddress.ip_network(netinfo.subnet(), strict=False)
    except Exception:
        return None


def _epoch(iso):
    if not iso:
        return None
    try:
        return datetime.datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class Resolver:
    """IP + time -> MAC, from presence.json. Each MAC holds its current address from `ip_since` (when presence saw
    it move there) to `last_seen`; earlier addresses carry `since`/`last` in ip_history (a missing `since` falls back
    to when the move before it was noticed). History entries written before `last` existed have no reliable end (their `until` is when the move was noticed, which can be days
    after the device left), so they are not used."""

    def __init__(self, presence):
        self.by_ip = {}
        for mac, r in presence.items():
            if not isinstance(r, dict):
                continue
            hist = r.get("ip_history") or []
            if r.get("ip"):
                start = _epoch(r.get("ip_since")) or _epoch(hist[0].get("until") if hist else None) or _epoch(r.get("first_seen"))
                end = _epoch(r.get("last_seen"))
                if start and end:
                    self.by_ip.setdefault(r["ip"], []).append((start, end, mac))
            for i, h in enumerate(hist):
                older = hist[i + 1].get("until") if i + 1 < len(hist) else r.get("first_seen")
                s, e = _epoch(h.get("since") or older), _epoch(h.get("last"))
                if h.get("ip") and s and e:
                    self.by_ip.setdefault(h["ip"], []).append((s, e, mac))

    def mac_at(self, ip, t):
        """(mac, None) or (None, 'none'|'ambiguous')."""
        cands = [(s, e, m) for s, e, m in self.by_ip.get(ip, ()) if s - PRE_SLACK <= t <= e + POST_SLACK]
        if not cands:
            return None, "none"
        macs = {m for _, _, m in cands}
        if len(macs) == 1:
            return macs.pop(), None
        inside = {m for s, e, m in cands if s <= t <= e}
        if len(inside) == 1:
            return inside.pop(), None
        if not inside:  # only slack matches: the nearest interval wins if clearly nearer
            d = sorted((min(abs(t - s), abs(t - e)), m) for s, e, m in cands)
            if d[0][0] * 2 < d[1][0]:
                return d[0][1], None
        return None, "ambiguous"


# ---------------------------------------------------------------------------------------------- AdGuard API
def _get(src, path, params=None):
    url = src["url"] + path + ("?" + urllib.parse.urlencode(params) if params else "")
    req = urllib.request.Request(url)
    if src.get("user"):
        tok = base64.b64encode(("%s:%s" % (src["user"], src["pass"])).encode()).decode()
        req.add_header("Authorization", "Basic " + tok)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.load(r)


def _post(src, path, body):
    req = urllib.request.Request(src["url"] + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    if src.get("user"):
        tok = base64.b64encode(("%s:%s" % (src["user"], src["pass"])).encode()).decode()
        req.add_header("Authorization", "Basic " + tok)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.status


# ---------------------------------------------------------------------------------------------- blocking on/off
def protection(get=_get):
    """{source: {enabled, resumes_in (s, while a timed pause runs), error}} for every configured AdGuard Home."""
    out = {}
    for name, src in sorted(sources().items()):
        try:
            st = get(src, "/control/status", None)
            left = st.get("protection_disabled_duration") or 0
            out[name] = {"enabled": bool(st.get("protection_enabled")), "resumes_in": round(left / 1000) if left else None}
        except Exception as exc:  # noqa: BLE001
            out[name] = {"enabled": None, "error": str(exc)[:200]}
    return out


def set_protection(enabled, minutes=None, only=None, user=None, remote=None, post=_post, get=_get):
    """Turn filtering on, or off (for `minutes`, or until turned on when None), on every source (or `only` those).
    AdGuard's own timed pause turns it back on by itself, even if this machine is down."""
    results = {}
    for name, src in sorted(sources().items()):
        if only and name not in only:
            continue
        body = {"enabled": bool(enabled)}
        if not enabled and minutes:
            body["duration"] = int(minutes * 60 * 1000)
        try:
            post(src, "/control/protection", body)
            results[name] = "ok"
        except Exception as exc:  # noqa: BLE001
            results[name] = "error: %s" % str(exc)[:200]
    log("protection", enabled=bool(enabled), minutes=None if enabled else minutes, results=results, user=user, remote=remote)
    return {"results": results, "state": protection(get)}


def compact(r, src):
    q = r.get("question") or {}
    return {"t": to_ns(r["time"]), "s": src, "c": r.get("client") or "",
            "q": (q.get("name") or "").lower().rstrip("."), "y": q.get("type") or "",
            "b": str(r.get("reason") or "").startswith("Filtered"), "k": bool(r.get("cached")),
            "l": sorted({x.get("filter_list_id") for x in (r.get("rules") or []) if x.get("filter_list_id") is not None})}


def key(c):
    return "%d|%s|%s|%s" % (c["t"], c["c"], c["q"], c["y"])


def fetch_new(src_name, src, cur, now, get=_get):
    """Records newer than the cursor (minus the overlap), not seen before. Returns (records, stats, new_cursor).
    Raises on any HTTP/parse error so the cursor is never advanced past a gap."""
    hw = cur.get("hw_ns") or int((now - BACKFILL_HOURS * 3600) * 1e9)
    floor = hw - OVERLAP_NS
    seen = set(cur.get("keys") or [])
    out, stats, older, pages, top = [], {"pulled": 0, "dedup": 0, "pages": 0, "truncated": False}, None, 0, hw
    started = time.time()
    while True:
        params = {"limit": PAGE}
        if older:
            params["older_than"] = older
        j = get(src, "/control/querylog", params)
        data = j.get("data") or []
        pages += 1
        reached = False
        for r in data:
            c = compact(r, src_name)
            if c["t"] < floor:
                reached = True
                continue
            stats["pulled"] += 1
            top = max(top, c["t"])
            k = key(c)
            if k in seen:
                stats["dedup"] += 1
                continue
            seen.add(k)
            out.append(c)
        older = j.get("oldest")
        if reached or not data or not older:
            break
        if pages >= MAX_PAGES or time.time() - started > RUN_BUDGET:
            stats["truncated"] = True  # the log holds more than we read: a gap before the oldest record read
            break
    stats["pages"] = pages
    keep_from = top - OVERLAP_NS
    keys = [k for k in seen if int(k.split("|", 1)[0]) >= keep_from]
    return out, stats, {"hw_ns": top, "keys": keys}


def fetch_threat_ids(src):
    try:
        j = _get(src, "/control/filtering/status")
    except Exception:
        return set()
    return {f.get("id") for f in (j.get("filters") or []) if THREAT_NAME.search(f.get("name") or "")}


# ---------------------------------------------------------------------------------------------- store
class Store:
    """Working copy in WORK, flushed to DISK. Day files: days/YYYY-MM-DD.json; known.json; alerts.json; cursor.json."""

    def __init__(self, work=None, disk=None):
        self.work, self.disk = work or WORK, disk or DISK
        self.days = {}
        self.dirty = set()
        wc = jload(os.path.join(self.work, "cursor.json"), None)
        dc = jload(os.path.join(self.disk, "cursor.json"), None)
        if self.work != self.disk and dc and (not wc or dc.get("saved", 0) > wc.get("saved", 0)):
            self._restore_from_disk()
            wc = dc
        self.cursor = wc or {"v": 1, "sources": {}, "pending": [], "counters": {}, "flushed": 0}
        self.known = jload(os.path.join(self.work, "known.json"), {"since": {}, "macs": {}})
        self.alerts = jload(os.path.join(self.work, "alerts.json"), {})
        self.raw = []

    def _restore_from_disk(self):
        """RAM copy lost (reboot) or older than disk: start from disk, raw lines included."""
        if os.path.isdir(self.work):
            shutil.rmtree(self.work)
        os.makedirs(os.path.join(self.work, "days"), exist_ok=True)
        for name in ("cursor.json", "known.json", "alerts.json"):
            p = os.path.join(self.disk, name)
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(self.work, name))
        today = time.time()
        for back in range(3):
            d = local_day(today - back * 86400)
            p = os.path.join(self.disk, "days", d + ".json")
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(self.work, "days", d + ".json"))

    def day(self, d):
        if d not in self.days:
            self.days[d] = load_day(d, self.work, self.disk) or {"v": 1, "date": d, "macs": {}, "na": {}, "unresolved": 0}
        return self.days[d]

    def add(self, c, mac, threat_lists, now):
        t = c["t"] / 1e9
        d = local_day(t)
        day = self.day(d)
        self.dirty.add(d)
        self.raw.append(dict(c, m=mac))
        rec = day["macs"].setdefault(mac, {"q": 0, "blocked": 0, "hours": [0] * 24, "hb": [0] * 24, "src": {},
                                           "dom": {}, "blk": {}, "thr": {}, "new": {}, "first": c["t"], "last": c["t"]})
        h = time.localtime(t).tm_hour
        rec["q"] += 1
        rec["hours"][h] += 1
        rec["src"][c["s"]] = rec["src"].get(c["s"], 0) + 1
        rec["first"], rec["last"] = min(rec["first"], c["t"]), max(rec["last"], c["t"])
        reg = registrable(c["q"])
        if reg in rec["dom"] or len(rec["dom"]) < MAX_DOMAINS:
            rec["dom"][reg] = rec["dom"].get(reg, 0) + 1
        else:
            rec["dom"]["(other)"] = rec["dom"].get("(other)", 0) + 1
        if not c["b"]:  # answered: from AdGuard's cache, or fetched from an upstream (tracked since 2026-12-02)
            f = "hc" if c.get("k") else "hu"
            rec.setdefault(f, [0] * 24)[h] += 1
        hit = None
        if c["b"]:
            rec["blocked"] += 1
            rec["hb"][h] += 1
            b = rec["blk"].setdefault(c["q"], [0, c["l"][0] if c["l"] else None])
            b[0] += 1
            hit = next((i for i in c["l"] if i in threat_lists), None)
        if hit is not None:
            th = rec["thr"].setdefault(c["q"], {"n": 0, "list": hit, "src": c["s"], "first": c["t"], "last": c["t"]})
            th["n"] += 1
            th["first"], th["last"] = min(th["first"], c["t"]), max(th["last"], c["t"])
        # first-seen domains
        if reg != PTR_GROUP:
            since = self.known["since"].setdefault(mac, d)
            km = self.known["macs"].setdefault(mac, {})
            if reg not in km and since <= local_day(t - BASELINE_DAYS * 86400) and reg not in rec["new"]:
                rec["new"][reg] = c["t"]
            if km.get(reg, "") < d:
                km[reg] = d
        return hit is not None

    def count_na(self, c, reason):
        d = local_day(c["t"] / 1e9)
        day = self.day(d)
        self.dirty.add(d)
        day["na"][reason] = day["na"].get(reason, 0) + 1
        if reason != "loopback":  # the DNS server's own lookups (thousands an hour of client-name PTRs): counted, not kept
            self.raw.append(dict(c, m=None, na=reason))

    def count_unresolved(self, c, why):
        d = local_day(c["t"] / 1e9)
        day = self.day(d)
        self.dirty.add(d)
        day["unresolved"] += 1
        day.setdefault("unresolved_why", {})[why] = day.get("unresolved_why", {}).get(why, 0) + 1
        ips = day.setdefault("unresolved_ips", {})
        if c["c"] in ips or len(ips) < 200:
            ips[c["c"]] = ips.get(c["c"], 0) + 1
        self.raw.append(dict(c, m=None, na="unresolved"))

    def save(self, now, force_flush=False):
        self.cursor["saved"] = now
        for d in self.dirty:
            jsave(os.path.join(self.work, "days", d + ".json"), self.days[d])
        if self.raw:
            os.makedirs(os.path.join(self.work, "raw"), exist_ok=True)
            by = {}
            for r in self.raw:
                by.setdefault(local_day(r["t"] / 1e9), []).append(r)
            for d, rows in by.items():
                with open(os.path.join(self.work, "raw", d + ".jsonl"), "a") as f:
                    for r in rows:
                        f.write(json.dumps(r, separators=(",", ":")) + "\n")
        self.raw = []
        flush = self.work == self.disk or force_flush or now - self.cursor.get("flushed", 0) >= FLUSH_SECONDS \
            or local_day(now) != local_day(self.cursor.get("flushed", 0) or now)
        if flush:
            self.cursor["flushed"] = now
        jsave(os.path.join(self.work, "known.json"), self.known)
        jsave(os.path.join(self.work, "alerts.json"), self.alerts)
        jsave(os.path.join(self.work, "cursor.json"), self.cursor)
        self.dirty = set()
        if flush:
            self.flush(now)
        return flush

    def flush(self, now):
        """Copy the working set to disk: day files, raw (gzip-appended), then the cursor last."""
        if self.work != self.disk:
            os.makedirs(os.path.join(self.disk, "days"), exist_ok=True)
            for name in os.listdir(os.path.join(self.work, "days")):
                if name.endswith(".json"):
                    shutil.copy2(os.path.join(self.work, "days", name), os.path.join(self.disk, "days", name + ".tmp"))
                    os.replace(os.path.join(self.disk, "days", name + ".tmp"), os.path.join(self.disk, "days", name))
            rawdir = os.path.join(self.work, "raw")
            if os.path.isdir(rawdir):
                os.makedirs(os.path.join(self.disk, "raw"), exist_ok=True)
                for name in os.listdir(rawdir):
                    if name.endswith(".jsonl"):
                        src = os.path.join(rawdir, name)
                        with open(src, "rb") as f, gzip.open(os.path.join(self.disk, "raw", name + ".gz"), "ab") as g:
                            shutil.copyfileobj(f, g)
                        os.remove(src)
            for name in ("known.json", "alerts.json", "cursor.json"):
                shutil.copy2(os.path.join(self.work, name), os.path.join(self.disk, name + ".tmp"))
                os.replace(os.path.join(self.disk, name + ".tmp"), os.path.join(self.disk, name))
            # the RAM copy only needs the last few days
            for name in os.listdir(os.path.join(self.work, "days")):
                if name[:10] < local_day(now - 3 * 86400):
                    os.remove(os.path.join(self.work, "days", name))
        else:
            rawdir = os.path.join(self.disk, "raw")
            for name in (os.listdir(rawdir) if os.path.isdir(rawdir) else []):
                if name.endswith(".jsonl"):
                    src = os.path.join(rawdir, name)
                    with open(src, "rb") as f, gzip.open(src + ".gz", "ab") as g:
                        shutil.copyfileobj(f, g)
                    os.remove(src)
        prune(now, self.disk, self.known, self.alerts)


def prune(now, disk, known=None, alerts=None):
    for sub, keep in (("days", KEEP_DAYS), ("raw", RAW_KEEP_DAYS)):
        p = os.path.join(disk, sub)
        cut = local_day(now - keep * 86400)
        for name in (os.listdir(p) if os.path.isdir(p) else []):
            if name[:10] < cut:
                os.remove(os.path.join(p, name))
    if known:
        cut = local_day(now - NEW_DOMAIN_DAYS * 86400)
        for mac, km in known["macs"].items():
            for reg in [r for r, d in km.items() if d < cut]:
                del km[reg]
    if alerts is not None:
        cut = local_day(now - 7 * 86400)
        for k in [k for k in alerts if k[:10] < cut]:
            del alerts[k]


def load_day(d, work=None, disk=None):
    for base in (work or WORK, disk or DISK):
        j = jload(os.path.join(base, "days", d + ".json"), None)
        if j:
            return j
    return None


# ---------------------------------------------------------------------------------------------- one pull
def process(store, records, resolver, now, threat, extra_nets=(), gateway=None, lan=None):
    """Attribute and store records (new ones plus pending retries). Returns (counts, threat hits, still pending)."""
    n = {"attributed": 0, "not_attributable": 0, "unresolved": 0, "pending": 0}
    hits, pending = [], []
    for c in records:
        why = not_attributable(c["c"], extra_nets, gateway, lan)
        if why:
            store.count_na(c, why)
            n["not_attributable"] += 1
            continue
        mac, miss = resolver.mac_at(c["c"], c["t"] / 1e9)
        if mac:
            if store.add(c, mac, threat.get(c["s"], set()), now):
                hits.append((mac, c))
            n["attributed"] += 1
        elif miss == "none" and now - c["t"] / 1e9 < PENDING_SECONDS:
            pending.append(c)
            n["pending"] += 1
        else:
            store.count_unresolved(c, miss)
            n["unresolved"] += 1
    return n, hits, pending


def device_names():
    try:
        data = jload(os.path.join(ROOT, "web", "data.json"), {})
        return {d["mac"]: d.get("name") or d.get("vendor") or d["mac"] for d in data.get("devices", []) if d.get("mac")}
    except Exception:
        return {}


def send_threat_alerts(store, hits, now):
    fresh = []
    for mac, c in hits:
        k = "%s|%s|%s" % (local_day(c["t"] / 1e9), mac, c["q"])
        if k not in store.alerts:
            store.alerts[k] = {"at": now, "sent": False, "src": c["s"], "list": next(iter(c["l"]), None),
                               "when": c["t"]}
            fresh.append(k)
    todo = [k for k, v in store.alerts.items() if not v.get("sent") and v.get("tries", 0) < 5]
    if not todo:
        return 0
    names = device_names()
    lines = []
    for k in todo:
        d, mac, q = k.split("|", 2)
        v = store.alerts[k]
        lines.append("%s (%s) looked up %s at %s, matched threat list %s on %s" % (
            names.get(mac, mac), mac, q, time.strftime("%Y-%m-%d %H:%M", time.localtime(v["when"] / 1e9)),
            v.get("list"), v.get("src")))
    subject = "DNS threat hit: %s" % (names.get(todo[0].split("|")[1], todo[0].split("|")[1])
                                      + (" and %d more" % (len(todo) - 1) if len(todo) > 1 else ""))
    body = "A device on your network looked up a domain on a threat-intelligence blocklist. The lookup was blocked.\n\n" \
           + "\n".join(lines) + "\n\nOne alert per device and domain per day. Details: the device's DNS section on the Devices page."
    try:
        import notify
        res = notify.notify(subject, body, speech="DNS threat alert. %s looked up a known malicious domain." %
                            names.get(todo[0].split("|")[1], "A device"))
    except Exception as e:  # never break the pull
        res = {"error": False}
        print("threat alert: %s: %s" % (type(e).__name__, str(e)[:200]))
    ok = any(v is True for v in res.values()) or (res and all(v is None for v in res.values()))
    for k in todo:
        store.alerts[k]["tries"] = store.alerts[k].get("tries", 0) + 1
        if ok:
            store.alerts[k]["sent"] = now
    log("threat_alert", count=len(todo), delivered=res)
    return len(todo)


def fail_mail(name, src, subject, body):
    """Email only (no voice) about a source that stopped / started answering. True if sent or email isn't set up."""
    try:
        import notify
        ok = notify.send_email(subject, body)
    except Exception as e:  # never break the pull
        print("dns: fail mail: %s: %s" % (type(e).__name__, str(e)[:200]))
        return False
    log("fail_mail", source=name, subject=subject, sent=ok)
    return ok is not False


def pull(now=None, get=_get):
    now = now or time.time()
    cfg = env()
    srcs = sources(cfg)
    if not srcs:
        print("dns: no sources configured (adguard.env)")
        return 1
    extra = []
    for n in (cfg.get("DNS_NOT_ATTRIBUTABLE") or "").split(","):
        if n.strip():
            try:
                extra.append(ipaddress.ip_network(n.strip(), strict=False))
            except ValueError:
                print("dns: ignoring bad network %r" % n)
    gateway, lan = default_gateway(), lan_net()
    store = Store()
    resolver = Resolver(jload(PRESENCE, {}))
    threat = threat_ids(cfg)
    cnt = store.cursor.setdefault("counters", {})
    records, run = list(store.cursor.get("pending") or []), {}
    for name, src in srcs.items():
        cur = store.cursor["sources"].setdefault(name, {})
        c = cnt.setdefault(name, {"pulled": 0, "new": 0, "dedup": 0, "errors": 0, "truncated": 0})
        cur["last_try"] = now
        try:
            ids = threat.setdefault(name, set())
            ids |= fetch_threat_ids(src) if get is _get else set()
            got, st, nc = fetch_new(name, src, cur, now, get)
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            err = "%s: %s" % (type(e).__name__, str(getattr(e, "reason", e))[:200])
            c["errors"] += 1
            first = not cur.get("err_since")
            cur.setdefault("err_since", now)
            cur["last_err"] = err
            if first or now - cur.get("err_logged", 0) >= FAIL_ALERT_SECONDS:
                log("pull_failed", source=name, error=err, failing_for=round(now - cur["err_since"]))
                cur["err_logged"] = now
            if now - cur["err_since"] >= FAIL_ALERT_SECONDS and not cur.get("fail_mailed"):
                if fail_mail(name, src, "DNS log pull from %s failing" % name,
                             "lan-inventory has not been able to read the AdGuard Home query log at %s since %s (%d min).\n\n"
                             "Last error: %s\n\nNothing is lost while AdGuard still keeps the records: the pull resumes from "
                             "where it stopped. You'll get one more email when it works again." % (
                                 src["url"], time.strftime("%H:%M", time.localtime(cur["err_since"])),
                                 (now - cur["err_since"]) // 60, err)):
                    cur["fail_mailed"] = now
            run[name] = {"error": err}
            continue
        if cur.get("err_since"):
            log("pull_recovered", source=name, failed_for=round(now - cur["err_since"]))
            if cur.get("fail_mailed"):
                fail_mail(name, src, "DNS log pull from %s working again" % name,
                          "The AdGuard Home query log at %s is readable again after %d min. The pull caught up from where it "
                          "stopped." % (src["url"], (now - cur["err_since"]) // 60))
        for k in ("err_since", "last_err", "err_logged", "fail_mailed"):
            cur.pop(k, None)
        cur.update(nc, last_ok=now, threat_lists=sorted(threat.get(name, ())))
        c["pulled"] += st["pulled"]
        c["new"] += len(got)
        c["dedup"] += st["dedup"]
        if st["truncated"]:
            c["truncated"] += 1
            log("pull_truncated", source=name, pages=st["pages"])
        run[name] = dict(st, new=len(got))
        records += got
    n, hits, pending = process(store, records, resolver, now, threat, extra, gateway, lan)
    store.cursor["pending"] = pending
    tot = cnt.setdefault("all", {})
    for k, v in n.items():
        if k != "pending":
            tot[k] = tot.get(k, 0) + v
    store.cursor["last_run"] = dict(n, at=now, sources=run)
    store.cursor["last_pull"] = now
    alerted = send_threat_alerts(store, hits, now) if hits or any(not v.get("sent") for v in store.alerts.values()) else 0
    flushed = store.save(now)
    print("dns: %s | attributed %d, not attributable %d, unresolved %d, pending %d, threat alerts %d%s" % (
        ", ".join("%s %s" % (k, ("ERROR " + v["error"]) if "error" in v else "%d new/%d dup" % (v["new"], v["dedup"]))
                  for k, v in run.items()),
        n["attributed"], n["not_attributable"], n["unresolved"], n["pending"], alerted, ", flushed to disk" if flushed else ""))
    return 0


# ---------------------------------------------------------------------------------------------- readers
def _sum_24h(now, macs=None):
    """{mac: {q, blocked, threats}} over the last 24 hours, from hourly buckets."""
    today, yday = local_day(now), local_day(now - 86400)
    h = time.localtime(now).tm_hour
    out = {}
    for d, hours in ((today, range(0, h + 1)), (yday, range(h + 1, 24))):
        day = load_day(d) or {}
        for mac, r in (day.get("macs") or {}).items():
            if macs is not None and mac not in macs:
                continue
            o = out.setdefault(mac, {"q": 0, "blocked": 0, "threats": 0, "cache": 0, "upstream": 0})
            o["q"] += sum(r["hours"][i] for i in hours)
            o["blocked"] += sum(r["hb"][i] for i in hours)
            o["cache"] += sum((r.get("hc") or [0] * 24)[i] for i in hours)
            o["upstream"] += sum((r.get("hu") or [0] * 24)[i] for i in hours)
            o["threats"] += sum(1 for t in r["thr"].values() if t["last"] / 1e9 >= now - 86400)
    return out


def last_24h(now=None):
    return _sum_24h(now or time.time())


def device(mac, days=7, now=None):
    """Everything the device detail section shows."""
    now = now or time.time()
    mac = mac.lower()
    days = max(1, min(int(days), KEEP_DAYS))
    per, dom, blk, thr, new = [], {}, {}, [], []
    src = {}
    for back in range(days - 1, -1, -1):
        d = local_day(now - back * 86400)
        r = ((load_day(d) or {}).get("macs") or {}).get(mac)
        if not r:
            per.append({"date": d, "q": 0, "blocked": 0})
            continue
        per.append({"date": d, "q": r["q"], "blocked": r["blocked"], "hours": r["hours"], "hb": r["hb"],
                    "domains": len(r["dom"]), "cache": sum(r.get("hc") or []), "upstream": sum(r.get("hu") or [])})
        for k, v in r["dom"].items():
            dom[k] = dom.get(k, 0) + v
        for k, (v, lst) in r["blk"].items():
            b = blk.setdefault(k, [0, lst])
            b[0] += v
        for k, t in r["thr"].items():
            thr.append(dict(t, name=k, first=ns_iso(t["first"]), last=ns_iso(t["last"])))
        for k, t in r["new"].items():
            new.append({"domain": k, "at": ns_iso(t)})
        for k, v in r["src"].items():
            src[k] = src.get(k, 0) + v
    h24 = _sum_24h(now, {mac}).get(mac, {"q": 0, "blocked": 0, "threats": 0, "cache": 0, "upstream": 0})
    # 24 hourly buckets ending with the current hour
    today, yday = per[-1], (per[-2] if len(per) > 1 else {})
    hnow = time.localtime(now).tm_hour
    hourly = []
    for i in range(23 - hnow, 0, -1):
        hourly.append([(yday.get("hours") or [0] * 24)[24 - i], (yday.get("hb") or [0] * 24)[24 - i]])
    for i in range(hnow + 1):
        hourly.append([(today.get("hours") or [0] * 24)[i], (today.get("hb") or [0] * 24)[i]])
    return {"mac": mac, "days": per, "h24": h24, "hourly": hourly, "hour_now": hnow,
            "total": {"q": sum(p["q"] for p in per), "blocked": sum(p["blocked"] for p in per),
                      "cache": sum(p.get("cache", 0) for p in per), "upstream": sum(p.get("upstream", 0) for p in per)},
            "top": sorted(dom.items(), key=lambda kv: -kv[1])[:20],
            "unique_domains": len(dom),
            "blocked": sorted(([k, v[0], v[1]] for k, v in blk.items()), key=lambda x: -x[1])[:20],
            "threats": sorted(thr, key=lambda t: t["last"], reverse=True),
            "new": sorted(new, key=lambda x: x["at"], reverse=True)[:30],
            "sources": src, "status": status(now)}


def status(now=None):
    """Counters and health for the Logs page, /api/dns/status and the MCP summary."""
    now = now or time.time()
    cur = jload(os.path.join(WORK, "cursor.json"), None) or jload(os.path.join(DISK, "cursor.json"), {}) or {}
    configured = sorted(sources())
    out = {"configured": configured, "last_pull": cur.get("last_pull"), "last_run": cur.get("last_run"),
           "flushed": cur.get("flushed"), "pending": len(cur.get("pending") or []),
           "counters": cur.get("counters") or {}, "sources": {}}
    for name, s in (cur.get("sources") or {}).items():
        if name not in configured:           # removed from adguard.env: its cursor stays (a re-add resumes) but it isn't shown
            continue
        failing = now - s["err_since"] if s.get("err_since") else 0
        out["sources"][name] = {"last_ok": s.get("last_ok"), "last_try": s.get("last_try"),
                                "newest_record": ns_iso(s["hw_ns"]) if s.get("hw_ns") else None,
                                "error": s.get("last_err"), "failing_for": round(failing) if failing else 0,
                                "alarm": failing >= FAIL_ALERT_SECONDS, "threat_lists": s.get("threat_lists")}
    day = load_day(local_day(now)) or {}
    out["today"] = {"devices": len(day.get("macs") or {}),
                    "queries": sum(r["q"] for r in (day.get("macs") or {}).values()),
                    "blocked": sum(r["blocked"] for r in (day.get("macs") or {}).values()),
                    "not_attributable": day.get("na") or {}, "unresolved": day.get("unresolved", 0),
                    "unresolved_ips": dict(sorted((day.get("unresolved_ips") or {}).items(), key=lambda kv: -kv[1])[:10])}
    return out


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "status":
        print(json.dumps(status(), indent=1))
    elif len(sys.argv) > 2 and sys.argv[1] == "device":
        print(json.dumps(device(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 7), indent=1))
    else:
        rc = pull()
        try:   # the Activity page's category lists (watch.py): a download at most once a day, never fails the pull
            import watch
            watch.refresh_lists()
            watch.prune_cache()
        except Exception as exc:  # noqa: BLE001
            print("dns: category list refresh failed: %s" % exc)
        try:   # ...and its email for a device reaching an adult / P2P / VPN service it hasn't used in 30 days
            import watch
            watch.check_alerts()
        except Exception as exc:  # noqa: BLE001
            print("dns: activity alert check failed: %s" % exc)
        sys.exit(rc)
