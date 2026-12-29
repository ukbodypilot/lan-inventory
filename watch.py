"""Activity: which devices used which kinds of services, and how much data each one moved, over a time range.

Joins two things lan-inventory already stores, both keyed by MAC (never by IP):
  data moved   router_history.usage()            Deco client speeds every 5 min, kept 30 days
  lookups      dns_activity raw + day files      AdGuard Home query log; every lookup 14 days, per-day totals 90 days
and sorts each looked-up name into a category (social media, adult, P2P, VPN/proxy, ...).

Where the categories come from (downloaded into state/watch/lists/, refreshed daily from lan-dns.service by
refresh_lists(); nothing is committed to the repo):
  AdGuard Home's own blocked-services catalogue (/control/blocked_services/all): named services in groups
      (TikTok, Instagram, Snapchat... social_network, messenger, dating, gambling, privacy, streaming, gaming)
  HaGeZi domain-only lists: NSFW (adult), Gambling mini, DoH/VPN/Proxy bypass
  P2P_DOMAINS / P2P_NAME below (torrent clients, trackers, indexes)
Nothing here blocks anything. It only labels lookups that already happened.

A lookup is a hint, not proof: apps embed other companies' SDKs (a game may look up a TikTok analytics name).
"Active time" counts 10-minute slots with at least one lookup in that category, a rough measure of when,
not an exact screen time. Lookups that skip AdGuard Home (the Deco's secondary DNS, encrypted DNS, VPNs)
are invisible here; the "dark" flag points at devices that move a lot of data while asking for very little.
"""
import datetime
import hashlib
import json
import os
import re
import time
import urllib.request

import dns_activity as da
import dns_explore as de

ROOT = os.path.dirname(os.path.abspath(__file__))
STATE = os.environ.get("WATCH_STATE_DIR") or os.path.join(ROOT, "state", "watch")
LISTS = os.path.join(STATE, "lists")
SLOT = 600                     # s; "active time" resolution
CACHE_V = 4                    # bump when the per-day summary format changes
MAX_DAYS = 30                  # the bandwidth history's retention
LIST_REFRESH = 86400
LIST_TIMEOUT = 25
LIST_MAX_BYTES = 40 * 2**20
NIGHT = (0, 5)
UPLOADERS = {"Camera", "NAS", "Server"}    # device types that upload by design: no "heavy upload" flag
NIGHT_CATS = {"adult", "p2p", "gambling", "dating", "social", "messaging", "streaming", "gaming"}
ACTIVE_NAMES = 3               # distinct names in one slot = someone using it (see _active_names)
UN_TOP = 8                     # uncategorised domains kept per device per slot (the rest is summed as "")
NO_SPLIT = {"threat"}
# uncategorised domains grouped under the company that runs them, so "other" data reads as apps, not hostnames.
# Plain CDNs (Akamai, Fastly, CloudFront...) serve anyone's app: they stay a "CDN" group, never a company.
ORGS = {
    "Apple": "apple.com icloud.com icloud-content.com aaplimg.com apple-dns.net mzstatic.com cdn-apple.com apple-cloudkit.com "
             "apple.news me.com push-apple.com.akadns.net",
    "Microsoft": "microsoft.com msn.com bing.com live.com windows.com windowsupdate.com office.com office365.com office.net "
                 "microsoftonline.com msedge.net azureedge.net trafficmanager.net azure.com xboxlive.com xbox.com "
                 "skype.com sharepoint.com onedrive.com microsoft.us office365.us microsoftonline.us gfx.ms s-microsoft.com",
    "Google": "google.com googleapis.com gstatic.com googleusercontent.com gvt1.com gvt2.com googlevideo.com "
              "doubleclick.net google-analytics.com googlesyndication.com 1e100.net app-measurement.com crashlytics.com",
    "Amazon / Ring": "amazon.com amazon.dev amazonaws.com ring.com amazonvideo.com a2z.com media-amazon.com ssl-images-amazon.com "
                     "amazonalexa.com",
    "Sony PlayStation": "playstation.com playstation.net sonyentertainmentnetwork.com sony.com",
    "Meta": "facebook.com fbcdn.net instagram.com cdninstagram.com whatsapp.net whatsapp.com",
    "Samsung": "samsung.com samsungcloud.com samsungqbe.com samsungosp.com",
    "Roku": "roku.com",
    "Tesla": "tesla.com tesla.services teslamotors.com",
    "Mozilla": "mozilla.org mozilla.com mozilla.net firefox.com mozaws.net",
    "Anthropic / Claude": "anthropic.com claude.ai claudeusercontent.com claude.com",
    "GitHub": "github.com githubusercontent.com githubassets.com",
    "CDN (any app)": "akamai.net akamaiedge.net akamaized.net akamaihd.net edgesuite.net edgekey.net fastly.net "
                     "fastly-edge.com cloudfront.net cloudflare.com cloudflare.net gcdn.co llnwd.net edgecastcdn.net "
                     "footprint.net",
}
ORG_OF = {d: org for org, ds in ORGS.items() for d in ds.split()}          # blocked threat lookups carry no traffic: never given a share of the data
DARK_HOUR_BYTES = 20e6         # an hour moving at least this much...
DARK_MIN_HOURS = 3             # ...with no lookups, this many times...
DARK_MIN_SHARE = 0.25          # ...and carrying this share of the device's data = "data without lookups"                 # local hours [start, end) that count as "late night"

# id, label, level, description. level: concern (red) / watch (amber) / people (petrol) / info (grey).
CATEGORIES = [
    ("threat", "Threat lists", "concern", "Blocked by a threat-intelligence list: malware, phishing, scam sites"),
    ("adult", "Adult", "concern", "Porn and other adult sites (HaGeZi NSFW list), and OnlyFans"),
    ("p2p", "P2P / torrents", "concern", "BitTorrent and other file-sharing clients, trackers and torrent index sites"),
    ("vpn", "VPN · proxy · Tor", "concern",
     "VPN apps, proxies and Tor. While a device is connected through one, what it does is hidden from this page"),
    ("gambling", "Gambling", "watch", "Betting, casino and lottery sites"),
    ("dating", "Dating", "watch", "Dating and hook-up apps"),
    ("social", "Social media", "people", "TikTok, Instagram, Snapchat, Facebook, Reddit, Discord, X..."),
    ("messaging", "Messaging", "people", "WhatsApp, Telegram, Signal, Messenger-style chat apps"),
    ("streaming", "Video & music", "info", "YouTube, Netflix, Twitch, Spotify and the like"),
    ("gaming", "Gaming", "info", "Game stores, consoles and online games"),
    ("hidden", "Private Relay · encrypted DNS", "hidden",
     "iCloud Private Relay, Chrome's IP protection and encrypted-DNS servers (DoH/DoT). A device set up to use them "
     "sends some of its lookups past AdGuard Home, so part of what it does (Safari browsing, for Private Relay) never shows here. "
     "Often on by default, so a hint about visibility, not a concern by itself"),
]
CAT_IDS = [c[0] for c in CATEGORIES]
PRIORITY = {c: i for i, c in enumerate(CAT_IDS)}      # a name on two lists goes to the earlier category
LEVEL_WEIGHT = {"concern": 100, "watch": 30, "people": 10, "info": 1, "hidden": 0.2}
CAT_LEVEL = {c[0]: c[2] for c in CATEGORIES}

AGH_GROUPS = {"social_network": "social", "messenger": "messaging", "dating": "dating", "gambling": "gambling",
              "privacy": "vpn", "streaming": "streaming", "gaming": "gaming"}
AGH_OVERRIDE = {"onlyfans": "adult", "icloud_private_relay": "hidden"}
# Catalogue domains too general to say which service is in use (App Store / iTunes Store lookups under "Apple Streaming")
AGH_SKIP = {"itunes.apple.com", "itunes.com", "itunes.g.aaplimg.com"}

HAGEZI = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/%s-onlydomains.txt"
REMOTE_LISTS = {"adult": HAGEZI % "nsfw", "gambling": HAGEZI % "gambling.mini", "bypass": HAGEZI % "doh-vpn-proxy-bypass"}
LIST_CAT = {"adult": "adult", "gambling": "gambling", "bypass": "vpn"}
# Entries of the bypass list that are encrypted DNS / relays rather than VPNs or proxies
HIDDEN_NAME = re.compile(r"(^|[.-])(doh|dot|dns\d*|dnscrypt|odoh|resolver\d*)([.-]|$)|^mask[a-z0-9-]*\.icloud\.com$|googlezip\.net$"
                         r"|^use-application-dns\.net$|^one\.one\.one\.one$|^cloudflare-dns\.com$|^dns\.google$")

# Our own short P2P list: clients (update checks, DHT bootstrap), public trackers, index sites.
P2P_DOMAINS = {
    "BitTorrent / uTorrent": ["bittorrent.com", "utorrent.com", "bittorrent.org"],
    "qBittorrent": ["qbittorrent.org"], "Transmission": ["transmissionbt.com"], "Deluge": ["deluge-torrent.org"],
    "Vuze / BiglyBT": ["vuze.com", "biglybt.com", "aelitis.com"], "Tixati": ["tixati.com"], "FrostWire": ["frostwire.com"],
    "WebTorrent": ["webtorrent.io", "instant.io"], "libtorrent DHT": ["libtorrent.org"], "Popcorn Time": ["popcorntime.app", "popcorn-time.to"],
    "Soulseek": ["slsknet.org"], "eMule": ["emule-project.net", "emule-project.com"],
    "Public trackers": ["opentrackr.org", "openbittorrent.com", "publicbt.com", "leechers-paradise.org", "coppersurfer.tk",
                        "demonii.com", "torrent.eu.org", "explodie.org", "stealth.si", "opentracker.i2p.rocks", "tracker.gg"],
    "Torrent sites": ["thepiratebay.org", "piratebay.party", "1337x.to", "1337x.st", "1337xx.to", "x1337x.ws", "yts.mx", "yts.am",
                      "yts.lt", "yts.rs", "eztv.re", "eztvx.to", "eztv.wf", "nyaa.si", "torrentgalaxy.to", "tgx.rs",
                      "limetorrents.lol", "limetorrents.info", "rutracker.org", "rutor.info", "kickasstorrents.to",
                      "magnetdl.com", "torlock.com", "torrentdownloads.pro", "solidtorrents.to", "bitsearch.to", "btdig.com",
                      "torrentz2.nz", "fitgirl-repacks.site", "dodi-repacks.site", "rarbg.to", "zooqle.com", "glodls.to",
                      "isohunt.to", "torrentfunk.com", "knaben.eu", "snowfl.com", "extratorrent.st", "showrss.info"],
}
# Tracker and DHT names on any domain: tracker.example.xyz, tracker2.x.org, announce.x.net, dht.x.com
P2P_NAME = re.compile(r"^(?:[a-z0-9-]+\.)?(?:tracker\d*|open-?tracker|announce|retracker)\.[a-z0-9.-]+$|^dht\.[a-z0-9-]+\.[a-z]{2,}$")

# Friendly names for list entries that carry none (matched against the full looked-up name)
FRIENDLY = [(re.compile(p), n) for p, n in [
    (r"^mask[a-z0-9-]*\.icloud\.com$", "iCloud Private Relay"), (r"(^|\.)dns\.apple\.com$|doh-dns-apple", "Apple encrypted DNS"),
    (r"googlezip\.net$", "Chrome IP protection / proxy"), (r"(^|\.)dns\.google$|dns\.google\.com$", "Google DNS over HTTPS"),
    (r"cloudflare-dns\.com$|^one\.one\.one\.one$", "Cloudflare DNS over HTTPS"), (r"quad9\.net$", "Quad9 DNS over HTTPS"),
    (r"(^|\.)(protonvpn\.(net|com|ch)|vpn-api\.proton\.me)$", "Proton VPN"), (r"tailscale\.(com|io)$", "Tailscale"),
    (r"nordvpn|nordcdn", "NordVPN"), (r"expressvpn|xvservice|expressapisv2", "ExpressVPN"), (r"surfshark", "Surfshark"),
    (r"mullvad\.net$", "Mullvad VPN"), (r"windscribe", "Windscribe"), (r"torproject\.org$", "Tor"), (r"psiphon", "Psiphon"),
    (r"(^|\.)hola\.org$|holavpn", "Hola VPN"), (r"(^|\.)cyberghostvpn\.com$", "CyberGhost"), (r"privateinternetaccess", "Private Internet Access"),
    (r"pornhub\.com$|phncdn\.com", "Pornhub"), (r"xvideos", "XVideos"), (r"xhamster", "xHamster"),
]]

_DOMAIN = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$")


def jload(p, default):
    return da.jload(p, default)


def jsave(p, obj):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    da.jsave(p, obj)


# ---------------------------------------------------------------------------------------------- lists
def _rule_domain(rule):
    """'||tiktok.com^' -> 'tiktok.com'. Rules with wildcards or $modifiers are skipped."""
    if "$" in rule or "*" in rule:
        return None
    d = rule.lstrip("|").rstrip("^").lower().strip(".")
    return d if _DOMAIN.match(d) else None


def _parse_domains(text):
    out = []
    for line in text.splitlines():
        line = line.strip().lower()
        if line and not line.startswith(("#", "!")) and _DOMAIN.match(line):
            out.append(line)
    return out


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "lan-inventory"})
    with urllib.request.urlopen(req, timeout=LIST_TIMEOUT) as r:
        body = r.read(LIST_MAX_BYTES + 1)
    if len(body) > LIST_MAX_BYTES:
        raise ValueError("list larger than %d bytes" % LIST_MAX_BYTES)
    return body.decode("utf-8", "replace")


def refresh_lists(force=False, now=None, fetch=_fetch, agh=None):
    """Download the category lists that are older than LIST_REFRESH (or missing). A failed download keeps the
    previous copy. Returns the status dict saved in lists/status.json."""
    now = now or time.time()
    st_path = os.path.join(LISTS, "status.json")
    status = jload(st_path, {}) or {}
    os.makedirs(LISTS, exist_ok=True)

    def due(name):
        s = status.get(name) or {}
        return force or not os.path.exists(os.path.join(LISTS, name + (".json" if name == "agh_services" else ".txt"))) \
            or now - (s.get("tried") or 0) >= LIST_REFRESH

    for name, url in REMOTE_LISTS.items():
        if not due(name):
            continue
        s = status.setdefault(name, {})
        s["tried"] = now
        try:
            doms = _parse_domains(fetch(url))
            if len(doms) < 500:
                raise ValueError("only %d domains, keeping the old copy" % len(doms))
            tmp = os.path.join(LISTS, name + ".txt.tmp")
            with open(tmp, "w") as f:
                f.write("\n".join(doms) + "\n")
            os.replace(tmp, os.path.join(LISTS, name + ".txt"))
            s.update(ok=True, at=now, n=len(doms), error=None, url=url)
        except Exception as exc:  # noqa: BLE001
            s.update(ok=False, error=str(exc)[:200], url=url)
    if due("agh_services"):
        s = status.setdefault("agh_services", {})
        s["tried"] = now
        try:
            if agh is None:
                srcs = list(da.sources().items())
                if not srcs:
                    raise ValueError("no AdGuard Home configured (adguard.env)")
                j = da._get(srcs[0][1], "/control/blocked_services/all")
            else:
                j = agh()
            svcs = [{"id": x["id"], "name": x.get("name") or x["id"], "group": x.get("group_id"), "rules": x.get("rules") or []}
                    for x in (j.get("blocked_services") or []) if x.get("id")]
            if len(svcs) < 20:
                raise ValueError("only %d services" % len(svcs))
            jsave(os.path.join(LISTS, "agh_services.json"), svcs)
            s.update(ok=True, at=now, n=len(svcs), error=None)
        except Exception as exc:  # noqa: BLE001
            s.update(ok=False, error=str(exc)[:200])
    jsave(st_path, status)
    return status


_IDX = {"sig": None, "idx": None, "ver": None}


def _list_files():
    return [os.path.join(LISTS, n + ".txt") for n in REMOTE_LISTS] + [os.path.join(LISTS, "agh_services.json")]


def build_index(lists_dir=None):
    """{domain: [category, service name or None]} from the downloaded lists plus the built-in P2P list."""
    lists_dir = lists_dir or LISTS
    entries = []   # (priority, domain, cat, svc)
    for name in REMOTE_LISTS:
        p = os.path.join(lists_dir, name + ".txt")
        if os.path.exists(p):
            cat = LIST_CAT[name]
            with open(p) as f:
                for d in f.read().split():
                    c = "hidden" if cat == "vpn" and HIDDEN_NAME.search(d) else cat
                    entries.append((PRIORITY[c], d, c, None))
    for s in jload(os.path.join(lists_dir, "agh_services.json"), []) or []:
        cat = AGH_OVERRIDE.get(s["id"]) or AGH_GROUPS.get(s.get("group"))
        if not cat:
            continue
        for r in s["rules"]:
            d = _rule_domain(r)
            if d and d not in AGH_SKIP:
                # a named service beats an unnamed list entry of the same category
                entries.append((PRIORITY[cat] - 0.5, d, cat, s["name"]))
    for svc, doms in P2P_DOMAINS.items():
        entries.extend((PRIORITY["p2p"] - 0.5, d, "p2p", svc) for d in doms)
    idx = {}
    for _pri, d, cat, svc in sorted(entries, key=lambda e: -e[0]):   # lowest priority first, overwritten by higher
        idx[d] = [cat, svc]
    return idx


def index():
    """The current index, rebuilt when a list file changes. Also returns a version string for the day cache."""
    sig = tuple((p, int(os.path.getmtime(p)), os.path.getsize(p)) for p in _list_files() if os.path.exists(p))
    if _IDX["sig"] != sig:
        _IDX["idx"] = build_index()
        _IDX["sig"] = sig
        h = hashlib.sha1(json.dumps([sig, P2P_DOMAINS, P2P_NAME.pattern, AGH_GROUPS, AGH_OVERRIDE, sorted(AGH_SKIP), HIDDEN_NAME.pattern, CAT_IDS, [f[0].pattern + f[1] for f in FRIENDLY]]).encode()).hexdigest()[:12]
        _IDX["ver"] = "%d:%s" % (CACHE_V, h)
    return _IDX["idx"], _IDX["ver"]


def classify(name, idx):
    """A looked-up name -> [category, service or None], or None. Walks the name's suffixes, longest first, down to
    two labels, so 'v16m.tiktokcdn.com' matches 'tiktokcdn.com' but a list entry 'x.amazonaws.com' never makes
    every amazonaws.com name match."""
    name = (name or "").lower().rstrip(".")
    if P2P_NAME.match(name):
        return ["p2p", "Torrent tracker"]
    parts = name.split(".")
    for i in range(len(parts) - 1):
        suffix = ".".join(parts[i:])
        hit = idx.get(suffix)
        if hit:
            if hit[1]:
                return hit
            # an unnamed list entry is shown by a friendly name, else as the entry itself ("x.icloud.com", not "icloud.com")
            return [hit[0], next((n for r, n in FRIENDLY if r.search(name)), suffix)]
    return None


# ---------------------------------------------------------------------------------------------- per-day summary
def _day_start(d):
    y, m, dd = (int(x) for x in d.split("-"))
    return int(time.mktime((y, m, dd, 0, 0, 0, 0, 0, -1)))


def day_summary(d, idx, ver, thr=None, now=None, use_cache=True):
    """One local day, from the raw lookups when they are still kept (with 10-minute slots), else from the day file
    (whole-day counts only). Cached in state/watch/days/ until the raw files or the lists change.
      ev:  {mac: [[slot or -1, cat, svc, reg, lookups, blocked, distinct names], ...]}   categorised lookups
      tot: {mac: [[slot or -1, lookups], ...]}                           every lookup, for the "dark" check
      un:  {mac: [[slot, reg, distinct names], ...]}   uncategorised lookups, top UN_TOP domains a slot, rest as ""
                                                       (raw days only: they split the "other" data by domain)"""
    files = de._raw_files(d)
    sig = [[os.path.basename(p), os.path.getsize(p), int(os.path.getmtime(p))] for p in files]
    cpath = os.path.join(STATE, "days", d + ".json")
    if use_cache:
        c = jload(cpath, None)
        if c and c.get("ver") == ver and c.get("sig") == sig:
            return c
    thr = de.threat_ids() if thr is None else thr
    start = _day_start(d)
    ev, tot, un = {}, {}, {}
    if files:
        cls_cache = {}
        for c in de._raw_lines(d):
            m = c.get("m")
            if not m:
                continue
            slot = max(0, int((c["t"] / 1e9 - start) // SLOT))
            t = tot.setdefault(m, {})
            t[slot] = t.get(slot, 0) + 1
            q = c.get("q") or ""
            blocked = bool(c.get("b"))
            if blocked and any(i in thr for i in c.get("l") or ()):
                hit = ["threat", None]
            else:
                hit = cls_cache.get(q, 0)
                if hit == 0:
                    hit = cls_cache[q] = classify(q, idx)
            if not hit:
                un.setdefault(m, {}).setdefault((slot, da.registrable(q)), set()).add(q)
                continue
            k = (slot, hit[0], hit[1], da.registrable(q))
            e = ev.setdefault(m, {}).setdefault(k, [0, 0, set()])
            e[0] += 1
            e[1] += blocked
            e[2].add(q)
        src = "raw"
    else:
        day = da.load_day(d) or {}
        for m, r in (day.get("macs") or {}).items():
            tot[m] = {-1: r.get("q", 0)}
            for reg, n in (r.get("dom") or {}).items():
                hit = classify(reg, idx) if reg != "(other)" else None
                if hit:
                    ev.setdefault(m, {})[(-1, hit[0], hit[1], reg)] = [n, 0, 0]
            for qn, t in (r.get("thr") or {}).items():
                ev.setdefault(m, {})[(-1, "threat", None, da.registrable(qn))] = [t.get("n", 1), t.get("n", 1), 1]
        src = "day" if day else "none"
    out = {"v": CACHE_V, "ver": ver, "sig": sig, "date": d, "start": start, "src": src,
           "ev": {m: [list(k) + v[:2] + [len(v[2]) if isinstance(v[2], set) else v[2]] for k, v in es.items()] for m, es in ev.items()},
           "tot": {m: sorted([s, n] for s, n in t.items()) for m, t in tot.items()},
           "un": {m: _top_un(u) for m, u in un.items()}}
    if use_cache and src != "none":
        try:
            jsave(cpath, out)
        except OSError:
            pass
    return out


def _top_un(u):
    by = {}
    for (slot, reg), qs in u.items():
        by.setdefault(slot, []).append([reg, len(qs)])
    out = []
    for slot, regs in sorted(by.items()):
        regs.sort(key=lambda x: -x[1])
        out += [[slot, r, n] for r, n in regs[:UN_TOP]]
        rest = sum(n for _, n in regs[UN_TOP:])
        if rest:
            out.append([slot, "", rest])
    return out


def prune_cache(now=None):
    now = now or time.time()
    p = os.path.join(STATE, "days")
    if not os.path.isdir(p):
        return
    cut = da.local_day(now - (da.KEEP_DAYS + 1) * 86400)
    for n in os.listdir(p):
        if n[:10] < cut:
            os.remove(os.path.join(p, n))


# ---------------------------------------------------------------------------------------------- report
def _flags(dev, info, since, bytes_dn, bytes_up, q, cats, dark_hours=0, dark_bytes=0):
    f = []
    if info.get("first_seen"):
        try:
            fs = datetime.datetime.fromisoformat(info["first_seen"].replace("Z", "+00:00")).timestamp()
            if fs >= since:
                f.append(["new", "First seen " + time.strftime("%b %d %H:%M", time.localtime(fs)),
                          "Joined the network during this range"])
        except ValueError:
            pass
    if not info:
        f.append(["unknown", "Not in the inventory", "Moved data or looked names up but is not in the device list"])
    elif not info.get("curated"):
        f.append(["unlabelled", "Not labelled", "You have not labelled this device by hand"])
    if info.get("randomized_mac"):
        f.append(["private", "Private MAC",
                  "Uses a randomised (private Wi-Fi) address, as phones, tablets and laptops do by default"])
    total = bytes_dn + bytes_up
    if dark_hours >= DARK_MIN_HOURS and dark_bytes >= DARK_MIN_SHARE * total:
        f.append(["dark", "Data without lookups",
                  "%d hours moved data (%s, %d%% of its total) without a single lookup through AdGuard Home. It may use its own "
                  "or encrypted DNS, a VPN, or the Deco's second DNS server, so what it did then is invisible here. "
                  "One long download (a game, an update) can also do this"
                  % (dark_hours, _fmt_bytes(dark_bytes), round(100 * dark_bytes / total))])
    if bytes_up >= 1e9 and bytes_up > 0.5 * bytes_dn and info.get("type") not in UPLOADERS:
        f.append(["upload", "Heavy upload", "Sent %s, more than half of what it received: P2P, backups, "
                  "cameras or hosting" % _fmt_bytes(bytes_up)])
    # a VPN left connected overnight, or a blocked threat lookup, is not someone up using the device
    night = sum(c["night"] for k, c in cats.items() if k in NIGHT_CATS)
    if night >= 3:
        f.append(["night", "Late-night use", "About %s of social / flagged activity between %02d:00 and %02d:00"
                  % (_fmt_mins(night * SLOT // 60), NIGHT[0], NIGHT[1])])
    return f


def _fmt_bytes(b):
    for unit, n in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
        if b >= n:
            return "%.1f %s" % (b / n, unit)
    return "%d B" % b


def _fmt_mins(m):
    return "%dh %02dm" % (m // 60, m % 60) if m >= 60 else "%d min" % m


def excluded():
    """MACs left out of the Activity page entirely: ACTIVITY_EXCLUDE=<mac>,<mac> in router.env."""
    import router_config
    raw = router_config.load().get("ACTIVITY_EXCLUDE") or ""
    return {m.strip().lower().replace("-", ":") for m in raw.split(",") if m.strip()}


def report(days=1, mac=None, now=None, usage=None, info=None, exclude=None):
    """Every device with data or lookups in the last `days` days (1..30). With mac: that device only, plus hourly
    data, active time per hour of day and per day, sessions and every categorised domain."""
    import router_history
    now = int(now or time.time())
    days = max(1, min(int(days), MAX_DAYS))
    since = now - days * 86400
    skip = excluded() if exclude is None else set(exclude)
    if mac and mac in skip:
        mac = "-"          # an excluded device is never reported, not even when asked for by MAC
    idx, ver = index()
    thr = de.threat_ids()
    info = de.device_info() if info is None else info
    full = _inventory()
    raw_from = da.local_day(now - da.RAW_KEEP_DAYS * 86400)
    dates = de.day_range(days + 1, None, now)
    dates = [d for d in dates if d >= da.local_day(since)]

    devs = {}

    def dev(m):
        o = devs.get(m)
        if o is None:
            o = devs[m] = {"q": 0, "qh": {}, "cats": {}, "qs": {}, "cq": {}, "sv": {}, "un": {}}
        return o

    detail = mac is not None
    timed_from = None
    for d in dates:
        s = day_summary(d, idx, ver, thr, now)
        if s["src"] == "raw" and (timed_from is None or d < timed_from):
            timed_from = d
        start = s["start"]

        def inside(slot):
            if slot < 0:
                return True
            t = start + slot * SLOT
            return t + SLOT > since and t <= now

        for m, rows in s["tot"].items():
            if (mac and m != mac) or m in skip:
                continue
            o = dev(m)
            for slot, n in rows:
                if inside(slot):
                    o["q"] += n
                    if slot >= 0:
                        t = start + slot * SLOT
                        h = t // 3600 * 3600
                        o["qh"][h] = o["qh"].get(h, 0) + n
                        o["qs"][t] = o["qs"].get(t, 0) + n
        for m, rows in (s.get("un") or {}).items():
            if (mac and m != mac) or m in skip:
                continue
            o = dev(m)
            for slot, reg, names in rows:
                if inside(slot):
                    u = o["un"].setdefault(start + slot * SLOT, {})
                    u[reg] = u.get(reg, 0) + names
        for m, rows in s["ev"].items():
            if (mac and m != mac) or m in skip:
                continue
            o = dev(m)
            for slot, cat, svc, reg, n, b, names in rows:
                if not inside(slot):
                    continue
                c = o["cats"].get(cat)
                if c is None:
                    c = o["cats"][cat] = {"q": 0, "b": 0, "slots": {}, "svc": {}, "dom": {}, "untimed": 0,
                                          "first": None, "last": None}
                c["q"] += n
                c["b"] += b
                name = svc or reg
                sv = c["svc"].setdefault(name, [0, {}])
                sv[0] += n
                c["dom"][reg] = c["dom"].get(reg, 0) + n
                if slot >= 0:
                    t = start + slot * SLOT
                    c["slots"][t] = c["slots"].get(t, 0) + names
                    sv[1][t] = sv[1].get(t, 0) + names
                    o["cq"][t] = o["cq"].get(t, 0) + n
                    if n > b:          # at least one lookup got through: traffic could follow
                        ss = o["sv"].setdefault(t, {}).setdefault(cat, {})
                        ss[name] = ss.get(name, 0) + names
                    c["first"] = t if c["first"] is None else min(c["first"], t)
                    c["last"] = t if c["last"] is None else max(c["last"], t)
                else:
                    c["untimed"] += n

    bucket = 3600 if days <= 2 else 86400
    # 10-minute data (the lookups' slot size) for the split by category; hourly and daily are regrouped from it
    use10 = (usage or router_history.usage)(days * 86400 + SLOT, SLOT, mac, now=now)
    if mac:
        use10 = {mac: use10.get(mac, [])}
    for m in skip:
        use10.pop(m, None)
    use = {m: _regroup(rows, 3600) for m, rows in use10.items()}
    tz = -time.altzone if time.localtime(now).tm_isdst > 0 else -time.timezone
    out_devs = []
    for m in set(devs) | set(use):
        o = devs.get(m) or {"q": 0, "qh": {}, "cats": {}}
        hourly = [r for r in use.get(m, []) if r[0] + 3600 > since]
        dn, up = sum(r[1] for r in hourly), sum(r[2] for r in hourly)
        if bucket == 3600:
            rows = hourly
        else:
            g = {}
            for r in hourly:
                b = (r[0] + tz) // 86400 * 86400 - tz
                x = g.setdefault(b, [b, 0, 0])
                x[1] += r[1]
                x[2] += r[2]
            rows = sorted(g.values())
        # "dark": hours that moved data with not one lookup through AdGuard (only where raw lookups are kept)
        timed_since = _day_start(timed_from) if timed_from else now
        dark = [r for r in hourly if r[0] >= timed_since and r[1] + r[2] >= DARK_HOUR_BYTES and not o["qh"].get(r[0])]
        dark_bytes = sum(r[1] + r[2] for r in dark)
        if not (dn or up or o["q"]):
            continue
        for k in ("qs", "cq", "sv", "un"):
            o.setdefault(k, {})
        split = _split(o, [r for r in use10.get(m, []) if r[0] + SLOT > since], _day_start(timed_from) if timed_from else now)
        cats = {}
        score = 0
        for cat, c in o["cats"].items():
            need = _active_names(cat)
            active = {t for t, n in c["slots"].items() if n >= need}
            mins = len(active) * SLOT // 60
            night = sum(1 for t in active if NIGHT[0] <= time.localtime(t).tm_hour < NIGHT[1])
            svcs = sorted(([k, v[0], sum(1 for n in v[1].values() if n >= need) * SLOT // 60] for k, v in c["svc"].items()),
                          key=lambda x: (-x[2], -x[1]))
            for sv in svcs:
                sv.append(round(sum(split["svc"].get((cat, sv[0]), (0, 0)))))
            cats[cat] = {"q": c["q"], "b": c["b"], "mins": mins, "seen_mins": len(c["slots"]) * SLOT // 60,
                         "data": [round(x) for x in split["cats"].get(cat, (0, 0))],
                         "night": night, "untimed": c["untimed"],
                         "svc": svcs if detail else svcs[:6], "n_svc": len(svcs),
                         "first": c["first"], "last": c["last"] + SLOT if c["last"] else None}
            if detail:
                cats[cat]["dom"] = sorted(([k, v] for k, v in c["dom"].items()), key=lambda x: -x[1])[:100]
                hours = [0] * 24
                for t in active:
                    hours[time.localtime(t).tm_hour] += SLOT // 60
                cats[cat]["hours"] = hours
                cats[cat]["sessions"] = _sessions(active)
            score += LEVEL_WEIGHT[CAT_LEVEL[cat]] * (1 + mins + min(c["q"], 50) / 10)
        i = info.get(m) or {}
        inv = full.get(m) or {}
        flags = _flags(m, inv, since, dn, up, o["q"], cats, len(dark), dark_bytes)
        score += sum({"dark": 300, "new": 200, "unknown": 200, "night": 100, "upload": 50, "unlabelled": 20, "private": 20}.get(f[0], 0)
                     for f in flags)
        d = {"mac": m, "name": i.get("name") or m, "vendor": i.get("vendor"), "type": i.get("type"), "ip": i.get("ip"),
             "online": bool(i.get("online")), "owner": i.get("owner"), "first_seen": inv.get("first_seen"),
             "last_seen": inv.get("last_seen"), "curated": bool(inv.get("curated")), "private_mac": bool(inv.get("randomized_mac")),
             "down": dn, "up": up, "q": o["q"], "cats": cats, "flags": flags, "score": round(score),
             "split": dict({k: [round(x) for x in split[k]] for k in ("other", "none", "untimed")},
                          dom=_by_org(split["dom"], 30 if detail else 5)),
             "series": [[r[0], r[1], r[2]] for r in rows]}
        out_devs.append(d)
    out_devs.sort(key=lambda x: (-x["score"], -(x["down"] + x["up"])))
    res = {"range": {"since": since, "until": now, "days": days, "bucket": bucket,
                     "timed_from": timed_from, "raw_keep_days": da.RAW_KEEP_DAYS},
           "categories": [{"id": c[0], "label": c[1], "level": c[2], "desc": c[3]} for c in CATEGORIES],
           "devices": out_devs, "excluded": len(skip), "unit_bytes": router_history.SPEED_UNIT_BYTES, "lists": list_status(), "slot": SLOT}
    if detail:
        res["hourly"] = [[r[0], r[1], r[2]] for r in use.get(mac, []) if r[0] + 3600 > since]
        o = devs.get(mac) or {"qh": {}}
        res["lookups_hourly"] = sorted([h, n] for h, n in o["qh"].items())
    return res


TIMELINE_BUCKETS = (300, 600, 900, 1800, 3600, 7200, 10800, 21600)
TIMELINE_POINTS = 340          # at most this many buckets across the graph


def timeline(since, until, now=None, rates=None, info=None, exclude=None):
    """Data moved by every device over one stretch of time, for the page's timeline graph. The finest bucket that
    keeps the graph under TIMELINE_POINTS, so zooming in shows more detail (down to the 5-minute samples)."""
    import router_history
    now = int(now or time.time())
    until = max(min(int(until), now), now - MAX_DAYS * 86400 + 1800)
    since = max(min(int(since), until - 1800), now - MAX_DAYS * 86400)
    bucket = next((b for b in TIMELINE_BUCKETS if (until - since) / b <= TIMELINE_POINTS), TIMELINE_BUCKETS[-1])
    skip = excluded() if exclude is None else set(exclude)
    info = de.device_info() if info is None else info
    start = since // bucket * bucket
    out = []
    for m, rows in (rates or router_history.rates)(since, until, bucket, now=now).items():
        if m in skip:
            continue
        i = info.get(m) or {}
        out.append({"mac": m, "name": i.get("name") or m, "ip": i.get("ip"), "online": bool(i.get("online")),
                    "down": sum(r[1] for r in rows), "up": sum(r[2] for r in rows),
                    "rows": [[(r[0] - start) // bucket, r[1], r[2], r[3]] for r in rows]})
    out.sort(key=lambda d: -(d["down"] + d["up"]))
    return {"start": start, "since": since, "until": until, "bucket": bucket, "now": now,
            "oldest": now - MAX_DAYS * 86400, "devices": out}


def _by_org(dom, limit):
    """{reg: [dn, up]} -> [[company or domain, dn, up, [[domain, bytes], ...]], ...] biggest first, 1 MB+ only."""
    g = {}
    for reg, (dn, up) in dom.items():
        k = ORG_OF.get(reg, reg)
        x = g.setdefault(k, [k, 0.0, 0.0, []])
        x[1] += dn
        x[2] += up
        x[3].append([reg, round(dn + up)])
    out = []
    for k, dn, up, regs in sorted(g.values(), key=lambda x: -(x[1] + x[2]))[:limit]:
        if dn + up >= 1e6:
            out.append([k, round(dn), round(up), sorted(regs, key=lambda r: -r[1])[:8]])
    return out


def _regroup(rows, bucket):
    """[[start, down, up, covered], ...] at a finer bucket -> the same at `bucket` (UTC-aligned: hours)."""
    g = {}
    for r in rows:
        b = r[0] // bucket * bucket
        x = g.setdefault(b, [b, 0.0, 0.0, 0])
        x[1] += r[1]
        x[2] += r[2]
        x[3] += r[3] if len(r) > 3 else 0
    return sorted(g.values())


def _split(o, rows, timed_since):
    """Estimate where a device's data went: each 10-minute slot's bytes are shared among the categories in active
    use in that slot (by distinct names looked up, the same "active" rule as the active time), and inside a
    category among its services the same way. Lookups nobody categorised compete as "other", shared among
    their domains by distinct names (the top UN_TOP a slot; the rest as "(other)"). Data in a slot with no lookups at all is "none"; data from before the timed lookups
    (raw lookups are kept 14 days, data 30) is "untimed". An estimate: a lookup carries no byte count, and one
    video stream may need very few names.
    Returns {"cats": {cat: [dn, up]}, "svc": {(cat, svc): [dn, up]}, "other"/"none"/"untimed": [dn, up]}."""
    out = {"cats": {}, "svc": {}, "dom": {}, "other": [0.0, 0.0], "none": [0.0, 0.0], "untimed": [0.0, 0.0]}

    def add(acc, dn, up):
        acc[0] += dn
        acc[1] += up
    for r in rows:
        t, dn, up = r[0], r[1], r[2]
        if not (dn or up):
            continue
        if t < timed_since:
            add(out["untimed"], dn, up)
            continue
        w = {}
        for cat, svcs in o["sv"].get(t, {}).items():
            c = o["cats"].get(cat)
            if cat in NO_SPLIT or not c or c["slots"].get(t, 0) < _active_names(cat):
                continue
            w[cat] = sum(svcs.values())
        un = o["un"].get(t, {})
        other = sum(un.values())

        def to_other(f):
            add(out["other"], dn * f, up * f)
            if other:
                for reg, n in un.items():
                    g = f * n / other
                    add(out["dom"].setdefault(reg or "(other)", [0.0, 0.0]), dn * g, up * g)
            else:
                add(out["dom"].setdefault("(other)", [0.0, 0.0]), dn * f, up * f)
        if not w:
            if o["qs"].get(t):
                to_other(1.0)
            else:
                add(out["none"], dn, up)
            continue
        if other >= ACTIVE_NAMES:
            w[None] = other
        tot = sum(w.values())
        for cat, x in w.items():
            f = x / tot
            if cat is None:
                to_other(f)
                continue
            add(out["cats"].setdefault(cat, [0.0, 0.0]), dn * f, up * f)
            svcs = o["sv"][t][cat]
            st = sum(svcs.values())
            for name, n in svcs.items():
                g = f * n / st
                add(out["svc"].setdefault((cat, name), [0.0, 0.0]), dn * g, up * g)
    return out


def _active_names(cat):
    """Distinct names a 10-minute slot needs before it counts as active. Apps check in quietly in the background
    (a WhatsApp or Spotify keep-alive is 1-2 names per slot); someone using one pulls many CDN/API names (3 to 50+).
    Any hit counts for the concern / watch categories, where one visit is the point."""
    return 1 if CAT_LEVEL.get(cat) in ("concern", "watch") else ACTIVE_NAMES


def _sessions(slots, gap=2):
    """Runs of active slots (gaps up to `gap` empty slots joined), newest first: [[start, end, active minutes]]."""
    out = []
    for t in sorted(slots):
        if out and t - out[-1][1] <= gap * SLOT:
            out[-1][1] = t + SLOT
            out[-1][2] += SLOT // 60
        else:
            out.append([t, t + SLOT, SLOT // 60])
    return out[::-1][:200]


def _inventory():
    try:
        data = jload(os.path.join(ROOT, "web", "data.json"), {}) or {}
    except Exception:  # noqa: BLE001
        return {}
    return {d["mac"].lower(): d for d in data.get("devices", []) if d.get("mac")}


# ---------------------------------------------------------------------------------------------- alerts
ALERT_STATE = "alerts.json"
ALERT_NEW_DAYS = 30            # a service counts as new for a device it hasn't reached in this many days
ALERT_OVERLAP = 1800           # re-read this far back each run (lookups are attributed up to 30 min late)
ALERT_DEFAULT_CATS = "adult,p2p,vpn"   # threat-list hits already have their own alert in dns_activity.py
ALERT_MAX_TRIES = 5


def alert_cats():
    import router_config
    raw = router_config.load().get("ACTIVITY_ALERT_CATS")
    raw = ALERT_DEFAULT_CATS if raw is None else raw
    return [c.strip() for c in raw.split(",") if c.strip() in CAT_IDS]


def _key(mac, cat, svc):
    return "%s|%s|%s" % (mac, cat, svc)


def check_alerts(now=None, send=None, names=None, cats=None, exclude=None):
    """Email when a device reaches a service in an alert category (default adult, P2P, VPN) that it hasn't reached in
    ALERT_NEW_DAYS days. Email only: a voice announcement of these would be heard by the whole house.
    The first run only learns what devices already use (the last RAW_KEEP_DAYS days) and sends nothing.
    State in state/watch/alerts.json: seen {mac|cat|service: last time}, pending [hits not yet delivered], cursor."""
    now = now or time.time()
    cats = set(alert_cats() if cats is None else cats)
    skip = excluded() if exclude is None else set(exclude)
    path = os.path.join(STATE, ALERT_STATE)
    st = jload(path, None)
    seeding = st is None
    if seeding:
        st = {"v": 1, "seen": {}, "pending": [], "cursor": now - da.RAW_KEEP_DAYS * 86400}
    if not cats:
        st["cursor"] = now
        jsave(path, st)
        return {"new": 0, "sent": 0, "seeded": seeding}
    idx, _ver = index()
    since = st["cursor"] - ALERT_OVERLAP
    lo = int(since * 1e9)
    newest = st["cursor"]
    fresh = []
    d0 = datetime.date.fromisoformat(da.local_day(since))
    d1 = datetime.date.fromisoformat(da.local_day(now))
    cls_cache = {}
    d = d0
    while d <= d1:
        for c in de._raw_lines(d.isoformat()):
            m = c.get("m")
            if not m or m in skip or c["t"] < lo:
                continue
            q = c.get("q") or ""
            hit = cls_cache.get(q, 0)
            if hit == 0:
                hit = cls_cache[q] = classify(q, idx)
            if not hit or hit[0] not in cats:
                continue
            t = c["t"] / 1e9
            newest = max(newest, t)
            k = _key(m, hit[0], hit[1])
            last = st["seen"].get(k)
            if last is None or t - last > ALERT_NEW_DAYS * 86400:
                if not seeding and not any(p["k"] == k for p in st["pending"]):
                    fresh.append({"k": k, "mac": m, "cat": hit[0], "svc": hit[1], "q": q, "t": t,
                                  "blocked": bool(c.get("b")), "tries": 0})
            if last is None or t > last:
                st["seen"][k] = t
        d += datetime.timedelta(days=1)
    st["cursor"] = max(st["cursor"], min(newest, now)) if not seeding else now
    cut = now - (ALERT_NEW_DAYS + 5) * 86400
    st["seen"] = {k: v for k, v in st["seen"].items() if v >= cut}
    st["pending"] = [p for p in st["pending"] if p["tries"] < ALERT_MAX_TRIES] + fresh
    sent = 0
    if st["pending"]:
        ok = _send_alert(st["pending"], names, send)
        for p in st["pending"]:
            p["tries"] += 1
        if ok:
            sent = len(st["pending"])
            st["pending"] = []
        da.log("concern_alert", count=len(fresh), pending=len(st["pending"]), sent=sent, delivered=ok)
    jsave(path, st)
    return {"new": len(fresh), "sent": sent, "seeded": seeding}


def _send_alert(hits, names=None, send=None):
    if names is None:
        names = {m: i.get("name") or m for m, i in de.device_info().items()}
    url = os.environ.get("ALERT_URL")
    if not url:
        try:
            import netinfo
            url = "http://%s:%s/" % (netinfo.ip(), os.environ.get("LAN_PORT", "8480"))
        except Exception:  # noqa: BLE001
            url = ""
    label = {c[0]: c[1] for c in CATEGORIES}
    hits = sorted(hits, key=lambda p: (PRIORITY[p["cat"]], p["t"]))
    lines = []
    for p in hits:
        lines.append("%s  %s (%s)\n  %s: %s  (looked up %s%s)\n  %s" % (
            time.strftime("%a %b %d %H:%M", time.localtime(p["t"])), names.get(p["mac"], p["mac"]), p["mac"],
            label.get(p["cat"], p["cat"]), p["svc"], p["q"], ", blocked" if p["blocked"] else "",
            url + "activity.html?days=1&mac=" + p["mac"] if url else ""))
    devs = []
    for p in hits:
        n = names.get(p["mac"], p["mac"])
        if n not in devs:
            devs.append(n)
    cats = []
    for p in hits:
        if label[p["cat"]] not in cats:
            cats.append(label[p["cat"]])
    subject = "Activity alert: %s – %s" % (", ".join(devs[:2]) + (" +%d" % (len(devs) - 2) if len(devs) > 2 else ""),
                                          ", ".join(cats))
    body = ("A device reached a service in a category you asked to hear about, for the first time in %d days.\n\n"
            % ALERT_NEW_DAYS + "\n\n".join(lines) +
            "\n\nA lookup shows the device reached the service (an ad, a link preview or an app's code can do that too), "
            "not who was using it. One alert per device and service until it goes %d days unused. "
            "Categories: ACTIVITY_ALERT_CATS in router.env." % ALERT_NEW_DAYS)
    try:
        if send is None:
            import notify
            send = notify.send_email
        return send(subject, body) is not False
    except Exception as exc:  # noqa: BLE001  never break the DNS pull
        print("activity alert: %s: %s" % (type(exc).__name__, str(exc)[:200]))
        return False


def list_status():
    st = jload(os.path.join(LISTS, "status.json"), {}) or {}
    return {k: {"ok": v.get("ok"), "at": v.get("at"), "n": v.get("n"), "error": v.get("error")} for k, v in st.items()}


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "report"
    if cmd == "refresh":
        print(json.dumps(refresh_lists(force="--force" in sys.argv), indent=1))
    elif cmd == "classify":
        idx, _ = index()
        for n in sys.argv[2:]:
            print(n, classify(n, idx))
    else:
        r = report(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
        for d in r["devices"][:25]:
            print("%-28s %9s down %8s up %6d q  %s  %s" % (d["name"][:28], _fmt_bytes(d["down"]), _fmt_bytes(d["up"]), d["q"],
                  " ".join("%s:%dm" % (k, v["mins"]) for k, v in sorted(d["cats"].items(), key=lambda kv: PRIORITY[kv[0]])),
                  ",".join(f[0] for f in d["flags"])))
