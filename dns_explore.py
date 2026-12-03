"""Readers for the DNS explorer page (web/dns.html). Everything here is read-only over what dns_activity.py stores:

  days/YYYY-MM-DD.json   per-MAC aggregates, kept KEEP_DAYS (90)      -> overview(), domains(), domain()
  raw/YYYY-MM-DD.jsonl   every lookup, RAM copy until the hourly flush -> lookups(), domain() subdomains
  raw/YYYY-MM-DD.jsonl.gz  ... and on disk, kept RAW_KEEP_DAYS (14)

All keyed by MAC (the device that held the address at the moment of the lookup), never by IP.
"""
import datetime
import gzip
import json
import os
import time

import dns_activity as da

MAX_LOOKUPS = 5000      # rows one lookups() call returns
MAX_GROUPS = 500        # entries per facet (domains, devices) in lookups()
MAX_DOMAIN_ROWS = 5000  # rows one domains() call returns


# ---------------------------------------------------------------------------------------------- helpers
def device_info():
    """{mac: {name, vendor, type, ip, online, owner}} from the inventory snapshot (web/data.json)."""
    try:
        data = da.jload(os.path.join(da.ROOT, "web", "data.json"), {}) or {}
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    for d in data.get("devices", []):
        if not d.get("mac"):
            continue
        out[d["mac"].lower()] = {"name": d.get("name") or d.get("vendor") or d["mac"], "vendor": d.get("vendor"),
                                 "type": d.get("type"), "ip": d.get("ip"), "online": bool(d.get("online_now")),
                                 "owner": d.get("owner")}
    return out


def parse_day(s):
    """'YYYY-MM-DD' -> the same string, or ValueError."""
    return datetime.date.fromisoformat(s).isoformat()


def day_range(days, end=None, now=None):
    """The `days` calendar days ending with `end` (default today), oldest first."""
    now = now or time.time()
    e = datetime.date.fromisoformat(end) if end else datetime.date.fromisoformat(da.local_day(now))
    days = max(1, min(int(days), da.KEEP_DAYS))
    return [(e - datetime.timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]


def threat_ids():
    cur = da.jload(os.path.join(da.WORK, "cursor.json"), None) or da.jload(os.path.join(da.DISK, "cursor.json"), {}) or {}
    ids = set()
    for s in (cur.get("sources") or {}).values():
        ids.update(s.get("threat_lists") or [])
    return ids


def _raw_files(d):
    """Every file holding raw lines for day d: the unflushed RAM copy and the flushed disk copy (never both copies of a line)."""
    seen, out = set(), []
    for base in (da.WORK, da.DISK):
        for name in (d + ".jsonl", d + ".jsonl.gz"):
            p = os.path.realpath(os.path.join(base, "raw", name))
            if p not in seen and os.path.exists(p):
                seen.add(p)
                out.append(p)
    return out


def _raw_lines(d):
    for p in _raw_files(d):
        try:
            f = gzip.open(p, "rt") if p.endswith(".gz") else open(p)
            with f:
                for line in f:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue   # a half-written last line (gzip append interrupted)
        except (OSError, EOFError):
            continue


# ---------------------------------------------------------------------------------------------- overview
def overview(days=7, end=None, now=None, silent=True):
    """Per device over the range: totals, per-day and per-hour series. `silent` adds online devices with no lookups."""
    now = now or time.time()
    dates = day_range(days, end, now)
    info = device_info()
    devs = {}
    tot = {"q": 0, "blocked": 0, "cache": 0, "upstream": 0, "na": {}, "unresolved": 0, "daily": [], "hours": [0] * 24, "hb": [0] * 24}
    all_domains = set()
    for i, d in enumerate(dates):
        day = da.load_day(d) or {}
        dq = db = 0
        for mac, r in (day.get("macs") or {}).items():
            o = devs.get(mac)
            if o is None:
                o = devs[mac] = {"mac": mac, "q": 0, "blocked": 0, "cache": 0, "upstream": 0, "dom": set(), "threats": 0, "new": 0, "first": None,
                                 "last": None, "src": {}, "daily": [0] * len(dates), "daily_b": [0] * len(dates),
                                 "hours": [0] * 24, "hb": [0] * 24}
            o["q"] += r["q"]
            o["blocked"] += r["blocked"]
            # answered lookups: AdGuard cache hit vs upstream fetch (days before 2026-12-02 have neither)
            hc, hu = sum(r.get("hc") or ()), sum(r.get("hu") or ())
            o["cache"] += hc
            o["upstream"] += hu
            tot["cache"] += hc
            tot["upstream"] += hu
            o["dom"].update(k for k in r["dom"] if k != "(other)")
            o["threats"] += len(r.get("thr") or {})
            o["new"] += len(r.get("new") or {})
            o["first"] = r["first"] if o["first"] is None else min(o["first"], r["first"])
            o["last"] = r["last"] if o["last"] is None else max(o["last"], r["last"])
            for k, v in (r.get("src") or {}).items():
                o["src"][k] = o["src"].get(k, 0) + v
            o["daily"][i] += r["q"]
            o["daily_b"][i] += r["blocked"]
            for h in range(24):
                o["hours"][h] += r["hours"][h]
                o["hb"][h] += r["hb"][h]
                tot["hours"][h] += r["hours"][h]
                tot["hb"][h] += r["hb"][h]
            dq += r["q"]
            db += r["blocked"]
        for k, v in (day.get("na") or {}).items():
            tot["na"][k] = tot["na"].get(k, 0) + v
        tot["unresolved"] += day.get("unresolved", 0)
        tot["daily"].append({"date": d, "q": dq, "blocked": db, "devices": len(day.get("macs") or {})})
        tot["q"] += dq
        tot["blocked"] += db
    out = []
    for mac, o in devs.items():
        all_domains |= o["dom"]
        o["domains"] = len(o.pop("dom"))
        o["first"] = da.ns_iso(o["first"]) if o["first"] else None
        o["last"] = da.ns_iso(o["last"]) if o["last"] else None
        o.update(info.get(mac) or {"name": mac, "online": False})
        out.append(o)
    if silent:
        for mac, i in info.items():
            if i.get("online") and mac not in devs:
                out.append(dict(i, mac=mac, q=0, blocked=0, cache=0, upstream=0, domains=0, threats=0, new=0, first=None, last=None, src={},
                                daily=[0] * len(dates), daily_b=[0] * len(dates), hours=[0] * 24, hb=[0] * 24, silent=True))
    out.sort(key=lambda o: -o["q"])
    tot["devices"] = len(devs)
    tot["domains"] = len(all_domains)
    return {"range": {"start": dates[0], "end": dates[-1], "days": len(dates), "dates": dates,
                      "today": da.local_day(now), "hour_now": time.localtime(now).tm_hour},
            "devices": out, "totals": tot, "raw_keep_days": da.RAW_KEEP_DAYS, "keep_days": da.KEEP_DAYS}


# ---------------------------------------------------------------------------------------------- domains
def domains(days=7, end=None, mac=None, now=None, limit=MAX_DOMAIN_ROWS):
    """Every registrable domain seen in the range: queries, blocked, threat hits, which devices, first/last day,
    and new = [[mac, first-use time, name]] for devices that had not used it in NEW_DOMAIN_DAYS."""
    dates = day_range(days, end, now)
    info = device_info()
    agg = {}
    for d in dates:
        for m, r in ((da.load_day(d) or {}).get("macs") or {}).items():
            if mac and m != mac:
                continue
            for k, v in r["dom"].items():
                a = agg.get(k)
                if a is None:
                    a = agg[k] = {"d": k, "q": 0, "b": 0, "thr": 0, "devs": {}, "first": d, "last": d, "new": [], "days": set()}
                a["q"] += v
                a["devs"][m] = a["devs"].get(m, 0) + v
                a["last"] = d
                a["days"].add(d)
            for qn, (v, _lst) in (r.get("blk") or {}).items():
                a = agg.get(da.registrable(qn))
                if a is not None:
                    a["b"] += v
            for qn, t in (r.get("thr") or {}).items():
                a = agg.get(da.registrable(qn))
                if a is not None:
                    a["thr"] += t["n"]
            for k, t in (r.get("new") or {}).items():
                if k in agg and all(x[0] != m for x in agg[k]["new"]):
                    agg[k]["new"].append([m, da.ns_iso(t), (info.get(m) or {}).get("name") or m])
    rows = []
    for a in agg.values():
        devs = sorted(a.pop("devs").items(), key=lambda kv: -kv[1])
        a["n_dev"] = len(devs)
        a["devs"] = [[m, v, (info.get(m) or {}).get("name") or m] for m, v in devs[:12]]
        a["n_days"] = len(a.pop("days"))
        rows.append(a)
    rows.sort(key=lambda a: -a["q"])
    return {"range": {"start": dates[0], "end": dates[-1], "days": len(dates)}, "mac": mac,
            "count": len(rows), "domains": rows[:max(1, min(int(limit), MAX_DOMAIN_ROWS))]}


def domain(name, days=7, end=None, now=None):
    """One registrable domain: per device per day, plus subdomains / record types / blocking from the raw lookups."""
    now = now or time.time()
    name = name.lower().strip(".")
    dates = day_range(days, end, now)
    info = device_info()
    per = {}
    for i, d in enumerate(dates):
        for m, r in ((da.load_day(d) or {}).get("macs") or {}).items():
            v = r["dom"].get(name)
            if v:
                p = per.setdefault(m, {"mac": m, "name": (info.get(m) or {}).get("name") or m, "q": 0, "daily": [0] * len(dates)})
                p["q"] += v
                p["daily"][i] += v
    raw_dates = [d for d in dates if d >= da.local_day(now - da.RAW_KEEP_DAYS * 86400)]
    sub, types, blocked, srcs = {}, {}, {}, {}
    n = 0
    for d in raw_dates:
        for c in _raw_lines(d):
            if c.get("m") is None or da.registrable(c["q"]) != name:
                continue
            n += 1
            s = sub.setdefault(c["q"], [0, 0])
            s[0] += 1
            if c.get("b"):
                s[1] += 1
                for l in c.get("l") or []:
                    blocked[str(l)] = blocked.get(str(l), 0) + 1
            types[c["y"]] = types.get(c["y"], 0) + 1
            srcs[c["s"]] = srcs.get(c["s"], 0) + 1
    return {"domain": name, "range": {"start": dates[0], "end": dates[-1], "days": len(dates), "dates": dates},
            "devices": sorted(per.values(), key=lambda p: -p["q"]),
            "raw": {"days": len(raw_dates), "lookups": n,
                    "subdomains": sorted(([k, v[0], v[1]] for k, v in sub.items()), key=lambda x: -x[1])[:200],
                    "types": types, "blocked_by_list": blocked, "sources": srcs}}


# ---------------------------------------------------------------------------------------------- lookups
def lookups(since, until=None, mac=None, q=None, status=None, src=None, unattributed=False,
            reg=None, limit=500, now=None):
    """Individual lookups between since and until (epoch seconds), newest first, with facets over ALL matches
    (not only the returned rows): per device, per registrable domain, per hour.
    status: None | allowed | blocked | threat.   unattributed: also return lookups no device could be matched to."""
    now = now or time.time()
    until = until or now
    since = max(since, now - da.RAW_KEEP_DAYS * 86400 - 86400)
    limit = max(1, min(int(limit), MAX_LOOKUPS))
    q = (q or "").lower().strip() or None
    lo, hi = int(since * 1e9), int(until * 1e9)
    thr = threat_ids()
    info = device_info()
    rows, matched = [], 0
    by_mac, by_reg, by_hour, by_status = {}, {}, {}, {"allowed": 0, "blocked": 0, "threat": 0}
    d0 = datetime.date.fromisoformat(da.local_day(since))
    d1 = datetime.date.fromisoformat(da.local_day(until))
    d = d1
    while d >= d0:
        for c in _raw_lines(d.isoformat()):
            t = c["t"]
            if t < lo or t > hi:
                continue
            m = c.get("m")
            if m is None and not unattributed:
                continue
            if mac and m != mac:
                continue
            if src and c["s"] != src:
                continue
            is_thr = bool(c.get("b")) and any(i in thr for i in c.get("l") or [])
            st = "threat" if is_thr else "blocked" if c.get("b") else "allowed"
            if status and not (status == st or (status == "blocked" and st == "threat")):
                continue
            r = da.registrable(c["q"])
            if reg and r != reg:
                continue
            if q and q not in c["q"] and q != c["c"]:
                continue
            matched += 1
            by_status[st] += 1
            k = m or ("(" + (c.get("na") or "unattributed") + ")")
            by_mac[k] = by_mac.get(k, 0) + 1
            by_reg[r] = by_reg.get(r, 0) + 1
            hb = t // 3600_000_000_000 * 3600
            h = by_hour.setdefault(hb, [0, 0])
            h[0] += 1
            if c.get("b"):
                h[1] += 1
            rows.append(c)
            if len(rows) > limit * 4:
                rows.sort(key=lambda x: -x["t"])
                del rows[limit:]
        d -= datetime.timedelta(days=1)
    rows.sort(key=lambda x: -x["t"])
    rows = rows[:limit]
    out_rows = []
    for c in rows:
        is_thr = bool(c.get("b")) and any(i in thr for i in c.get("l") or [])
        out_rows.append({"t": da.ns_iso(c["t"]), "ts": c["t"] / 1e9, "mac": c.get("m"), "ip": c["c"], "q": c["q"], "type": c["y"],
                         "src": c["s"], "blocked": bool(c.get("b")), "threat": is_thr, "lists": c.get("l") or [],
                         "na": c.get("na")})

    def named(k):
        return (info.get(k) or {}).get("name") or k

    return {"since": since, "until": until, "matched": matched, "returned": len(out_rows), "limit": limit,
            "rows": out_rows, "names": {m: named(m) for m in {r["mac"] for r in out_rows if r["mac"]} | set(by_mac)},
            "facets": {"status": by_status,
                       "devices": sorted(([k, v] for k, v in by_mac.items()), key=lambda x: -x[1])[:MAX_GROUPS],
                       "domains": sorted(([k, v] for k, v in by_reg.items()), key=lambda x: -x[1])[:MAX_GROUPS],
                       "n_devices": len(by_mac), "n_domains": len(by_reg),
                       "hours": sorted([k, v[0], v[1]] for k, v in by_hour.items())},
            "raw_keep_days": da.RAW_KEEP_DAYS}


if __name__ == "__main__":
    import sys
    cmd = sys.argv[1] if len(sys.argv) > 1 else "overview"
    if cmd == "overview":
        r = overview(int(sys.argv[2]) if len(sys.argv) > 2 else 7)
        print(json.dumps({"range": r["range"], "totals": {k: v for k, v in r["totals"].items() if k != "daily"},
                          "devices": len(r["devices"])}, indent=1))
    elif cmd == "domains":
        r = domains(int(sys.argv[2]) if len(sys.argv) > 2 else 7)
        print(json.dumps(r["domains"][:15], indent=1))
    elif cmd == "lookups":
        r = lookups(time.time() - float(sys.argv[2] if len(sys.argv) > 2 else 3600), limit=10)
        print(json.dumps({k: r[k] for k in ("matched", "returned")} | {"rows": r["rows"][:5]}, indent=1))
