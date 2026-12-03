#!/usr/bin/env python3
"""DNS performance of each AdGuard Home source, read live from its API (read-only).

For a window of `minutes` it pages back through /control/querylog and reports:
  - who answered (cache, blocked, each upstream) with share and server-side time percentiles
  - the cache hit rate, and for repeat lookups of the same name+type whether the cache served them,
    missed while the previous answer was still valid, or missed because that answer had expired
  - slow uncached lookups (>1 s) by hour and by name, and the cache hit rate by hour
plus the cache settings (/control/dns_info), the block lists (/control/filtering/status) and
AdGuard's own counters (/control/stats).

Times are AdGuard's elapsedMs: from the question arriving to the answer leaving. A device also
waits for the LAN round trip (about 1 ms wired, more on Wi-Fi), which AdGuard cannot see.

  python3 dns_perf.py [minutes]
"""
from __future__ import annotations

import json
import statistics
import sys
import time
from collections import Counter, defaultdict

import dns_activity as da

PAGE = 1000
MAX_PAGES = 100            # 100k records per source
RUN_BUDGET = 60            # seconds of paging per source
MAX_MINUTES = 7 * 1440
SLOW_MS = 1000


def _pct(sorted_vals, q):
    return round(sorted_vals[min(len(sorted_vals) - 1, int(len(sorted_vals) * q))], 2) if sorted_vals else None


def _timing(vals):
    v = sorted(vals)
    if not v:
        return {"n": 0}
    return {"n": len(v), "median_ms": round(statistics.median(v), 2), "p95_ms": _pct(v, .95),
            "p99_ms": _pct(v, .99), "max_ms": round(v[-1], 1), "mean_ms": round(statistics.fmean(v), 2)}


def _upstream_name(u):
    u = u or ""
    for p in ("https://", "tls://", "quic://", "h3://", "udp://", "tcp://"):
        if u.startswith(p):
            u = u[len(p):]
    return u.split("/", 1)[0]


def _ms(r):
    try:
        return float(r.get("elapsedMs") or 0)
    except (TypeError, ValueError):
        return 0.0


def _min_ttl(r):
    ttls = [a.get("ttl") for a in (r.get("answer") or []) if isinstance(a.get("ttl"), (int, float))]
    return min(ttls) if ttls else None


def fetch_window(src, since_ns, get=da._get, max_pages=MAX_PAGES, budget=RUN_BUDGET):
    """Querylog records at or after since_ns, oldest first, and whether the read stopped early."""
    out, older, pages, started = [], None, 0, time.time()
    truncated = False
    while True:
        params = {"limit": PAGE}
        if older:
            params["older_than"] = older
        j = get(src, "/control/querylog", params)
        data = j.get("data") or []
        pages += 1
        reached = False
        for r in data:
            if da.to_ns(r["time"]) < since_ns:
                reached = True
                break
            out.append(r)
        older = j.get("oldest")
        if reached or not data or not older:
            break
        if pages >= max_pages or time.time() - started > budget:
            truncated = True
            break
    out.sort(key=lambda r: da.to_ns(r["time"]))
    return out, truncated


def analyse(recs):
    """The numbers for one source's records (oldest first). Pure: no I/O."""
    n = len(recs)
    by = defaultdict(list)
    for r in recs:
        if str(r.get("reason") or "").startswith("Filtered"):
            k = "blocked"
        elif r.get("cached"):
            k = "cache"
        elif r.get("upstream"):
            k = "upstream " + _upstream_name(r["upstream"])
        else:
            k = "local (" + str(r.get("reason") or "?") + ")"
        by[k].append(_ms(r))
    answered_by = {k: dict(_timing(v), share_pct=round(100 * len(v) / n, 1))
                   for k, v in sorted(by.items(), key=lambda kv: -len(kv[1]))}

    nb = [r for r in recs if not str(r.get("reason") or "").startswith("Filtered")]
    hits = sum(1 for r in nb if r.get("cached"))

    last = {}  # (name, type) -> (t_s, min ttl of the last upstream answer)
    rep = {"total": 0, "from_cache": 0, "missed_while_valid": 0, "missed_after_expiry": 0}
    valid_miss = Counter()
    ttls = []
    hourly = defaultdict(lambda: [0, 0])
    slow_hour, slow_name = Counter(), Counter()
    for r in nb:
        q = r.get("question") or {}
        key = ((q.get("name") or "").lower().rstrip("."), q.get("type") or "")
        t = da.to_ns(r["time"]) / 1e9
        hour = time.strftime("%Y-%m-%d %H:00", time.localtime(t))
        hourly[hour][0] += 1
        cached = bool(r.get("cached"))
        hourly[hour][1] += cached
        if key in last:
            rep["total"] += 1
            if cached:
                rep["from_cache"] += 1
            else:
                pt, pttl = last[key]
                if pttl is not None and t - pt < pttl:
                    rep["missed_while_valid"] += 1
                    valid_miss[key[0]] += 1
                else:
                    rep["missed_after_expiry"] += 1
        if not cached:
            ttl = _min_ttl(r)
            if ttl is not None:
                ttls.append(ttl)
            last[key] = (t, ttl)
            if _ms(r) > SLOW_MS:
                slow_hour[hour] += 1
                slow_name[key[0]] += 1
        elif key not in last:
            last[key] = (t, None)
    rep["from_cache_pct"] = round(100 * rep["from_cache"] / rep["total"], 1) if rep["total"] else None
    rep["top_missed_while_valid"] = valid_miss.most_common(8)
    ttls.sort()
    return {
        "lookups": n,
        "first": recs[0]["time"] if recs else None, "last": recs[-1]["time"] if recs else None,
        "server_time_all": _timing([_ms(r) for r in recs]),
        "answered_by": answered_by,
        "cache_hit_pct_unblocked": round(100 * hits / len(nb), 1) if nb else None,
        "repeats": rep,
        "upstream_answer_ttl_s": {"median": statistics.median(ttls) if ttls else None, "p25": _pct(ttls, .25),
                                  "share_le_60s_pct": round(100 * sum(x <= 60 for x in ttls) / len(ttls), 1) if ttls else None},
        "slow_uncached": {"threshold_ms": SLOW_MS, "count": sum(slow_name.values()),
                          "by_hour": dict(sorted(slow_hour.items())), "top_names": slow_name.most_common(8)},
        "cache_hit_by_hour": {h: {"lookups": v[0], "hit_pct": round(100 * v[1] / v[0], 1)} for h, v in sorted(hourly.items())},
    }


def _settings(src, get):
    out = {}
    try:
        d = get(src, "/control/dns_info", None)
        out["cache"] = {k: d.get(k) for k in ("cache_enabled", "cache_size", "cache_ttl_min", "cache_ttl_max",
                                              "cache_optimistic")}
        out["upstreams"] = d.get("upstream_dns")
        out["upstream_mode"] = d.get("upstream_mode")
    except Exception as exc:  # noqa: BLE001
        out["settings_error"] = str(exc)[:200]
    try:
        f = get(src, "/control/filtering/status", None)
        out["lists"] = [{"id": x.get("id"), "name": x.get("name"), "enabled": x.get("enabled"),
                         "rules": x.get("rules_count"), "updated": x.get("last_updated"),
                         "threat": bool(da.THREAT_NAME.search(x.get("name") or ""))} for x in f.get("filters") or []]
        out["custom_rules"] = len(f.get("user_rules") or [])
        out["list_update_hours"] = f.get("interval")
    except Exception as exc:  # noqa: BLE001
        out["lists_error"] = str(exc)[:200]
    try:
        s = get(src, "/control/stats", None)
        out["adguard_stats"] = {
            "period": s.get("time_units"), "queries": s.get("num_dns_queries"),
            "blocked": s.get("num_blocked_filtering"),
            "avg_processing_ms": round((s.get("avg_processing_time") or 0) * 1000, 2),
            "upstream_avg_ms": {k: round(v * 1000, 1) for d in s.get("top_upstreams_avg_time") or [] for k, v in d.items()},
        }
    except Exception as exc:  # noqa: BLE001
        out["stats_error"] = str(exc)[:200]
    return out


def performance(minutes=60, now=None, get=da._get):
    """{source: report} for every configured AdGuard Home."""
    minutes = max(1, min(int(minutes), MAX_MINUTES))
    now = now or time.time()
    since_ns = int((now - minutes * 60) * 1e9)
    out = {"window_minutes": minutes,
           "note": "Times are AdGuard server time (question in -> answer out). Devices also wait for the LAN "
                   "round trip: about 1 ms wired, more on Wi-Fi.",
           "sources": {}}
    for name, src in sorted(da.sources().items()):
        rep = {}
        try:
            recs, truncated = fetch_window(src, since_ns, get)
            rep = analyse(recs)
            rep["truncated"] = truncated
        except Exception as exc:  # noqa: BLE001
            rep["error"] = str(exc)[:200]
        rep.update(_settings(src, get))
        out["sources"][name] = rep
    return out


if __name__ == "__main__":
    print(json.dumps(performance(int(sys.argv[1]) if len(sys.argv) > 1 else 60), indent=1))
