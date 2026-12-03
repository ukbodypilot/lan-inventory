"""dns_activity: paging/dedupe, MAC-at-time attribution, exclusions, day store, flush/restore. Invented data only."""
import datetime
import gzip
import ipaddress
import json
import os
import tempfile
import unittest

import dns_activity as da

A, B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
LAN = ipaddress.ip_network("10.20.30.0/24")
T0 = 1_900_000_000  # a fixed epoch second


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def rec(t, client, name, reason="NotFilteredNotFound", lists=(), ns=0):
    frac = "%09d" % ns
    return {"time": datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + frac + "Z",
            "client": client, "question": {"class": "IN", "name": name, "type": "A"}, "reason": reason,
            "rules": [{"filter_list_id": i, "text": "||x^"} for i in lists]}


class FakeLog:
    """AdGuard querylog: newest first, paged by older_than=<oldest of previous page>."""

    def __init__(self, records, page=3):
        self.records = sorted(records, key=lambda r: da.to_ns(r["time"]), reverse=True)
        self.page = page
        self.calls = 0

    def __call__(self, src, path, params):
        self.calls += 1
        rs = self.records
        if params.get("older_than"):
            lim = da.to_ns(params["older_than"])
            rs = [r for r in rs if da.to_ns(r["time"]) < lim]
        rs = rs[:min(params["limit"], self.page)]
        return {"data": rs, "oldest": rs[-1]["time"] if rs else ""}


class TimeTest(unittest.TestCase):
    def test_nanoseconds_and_offsets(self):
        self.assertEqual(da.to_ns("2026-01-01T00:00:00.000000001Z") % 10**9, 1)
        self.assertEqual(da.to_ns("2026-01-01T00:00:00.5-08:00") - da.to_ns("2026-01-01T08:00:00Z"), 5 * 10**8)
        self.assertEqual(da.to_ns("2026-01-01T00:00:00Z") % 10**9, 0)


class DomainTest(unittest.TestCase):
    def test_fallback_and_ptr(self):
        da._psl = (set(), set(), set())  # no PSL file: built-in fallback
        try:
            self.assertEqual(da.registrable("a.b.example.com"), "example.com")
            self.assertEqual(da.registrable("www.shop.example.co.uk."), "example.co.uk")
            self.assertEqual(da.registrable("12.30.20.10.in-addr.arpa"), da.PTR_GROUP)
            self.assertEqual(da.registrable("printer"), "printer")
        finally:
            da._psl = None

    def test_psl_rules(self):
        da._psl = ({"com", "uk", "co.uk", "jp", "kawasaki.jp"}, {"city.kawasaki.jp"}, {"kawasaki.jp"})
        try:
            self.assertEqual(da.registrable("x.y.example.co.uk"), "example.co.uk")
            self.assertEqual(da.registrable("a.b.foo.kawasaki.jp"), "b.foo.kawasaki.jp")
            self.assertEqual(da.registrable("www.city.kawasaki.jp"), "city.kawasaki.jp")
            self.assertEqual(da.registrable("cdn.example.com"), "example.com")
        finally:
            da._psl = None


class AttributionTest(unittest.TestCase):
    def test_excluded_clients(self):
        nets = [ipaddress.ip_network("10.99.0.0/24")]
        f = lambda ip: da.not_attributable(ip, nets, "10.20.30.1", LAN)
        self.assertEqual(f("127.0.0.1"), "loopback")
        self.assertEqual(f("::1"), "loopback")
        self.assertEqual(f("fd00::5"), "ipv6")
        self.assertEqual(f("10.20.30.1"), "gateway")
        self.assertEqual(f("10.99.0.7"), "excluded")
        self.assertEqual(f("172.16.0.9"), "off_lan")
        self.assertIsNone(f("10.20.30.40"))

    def test_ip_reused_by_another_mac(self):
        # A held .40 until it left at T0+600; B got .40 at T0+1800 (A has since moved to .41)
        pres = {
            A: {"ip": "10.20.30.41", "ip_since": iso(T0 + 5000), "first_seen": iso(T0 - 86400), "last_seen": iso(T0 + 9000),
                "ip_history": [{"ip": "10.20.30.40", "until": iso(T0 + 5000), "since": iso(T0 - 3600), "last": iso(T0 + 600)}]},
            B: {"ip": "10.20.30.40", "ip_since": iso(T0 + 1800), "first_seen": iso(T0 + 1800), "last_seen": iso(T0 + 9000)},
        }
        r = da.Resolver(pres)
        self.assertEqual(r.mac_at("10.20.30.40", T0 + 300), (A, None))
        self.assertEqual(r.mac_at("10.20.30.40", T0 + 3000), (B, None))
        self.assertEqual(r.mac_at("10.20.30.41", T0 + 6000), (A, None))
        self.assertEqual(r.mac_at("10.20.30.40", T0 - 7200), (None, "none"))  # nobody held it then

    def test_old_history_without_last_is_ignored(self):
        # an entry from before `last` existed: its `until` is when the move was noticed, maybe days later
        pres = {A: {"ip": "10.20.30.41", "first_seen": iso(T0 - 86400), "last_seen": iso(T0 + 9000),
                    "ip_history": [{"ip": "10.20.30.40", "until": iso(T0 + 5000)}]},
                B: {"ip": "10.20.30.40", "ip_since": iso(T0 + 1800), "first_seen": iso(T0 + 1800), "last_seen": iso(T0 + 9000)}}
        self.assertEqual(da.Resolver(pres).mac_at("10.20.30.40", T0 + 3000), (B, None))


class PullTest(unittest.TestCase):
    def test_pages_until_cursor_and_dedupes(self):
        now = T0 + 1000
        log = FakeLog([rec(T0 + i * 10, "10.20.30.40", "n%d.example.com" % i) for i in range(10)])
        got, st, cur = da.fetch_new("main", {}, {}, now, log)
        self.assertEqual(len(got), 10)
        self.assertGreater(log.calls, 3)  # paged
        # nothing new: everything in the overlap is a duplicate
        got2, st2, cur2 = da.fetch_new("main", {}, cur, now + 60, log)
        self.assertEqual(got2, [])
        self.assertEqual(st2["dedup"], 10)
        # two new records, one with the very same second as the cursor (nanoseconds differ)
        log.records = FakeLog(log.records + [rec(T0 + 90, "10.20.30.40", "same.example.com", ns=7),
                                             rec(T0 + 200, "10.20.30.41", "late.example.com")]).records
        got3, _, cur3 = da.fetch_new("main", {}, cur2, now + 120, log)
        self.assertEqual(sorted(c["q"] for c in got3), ["late.example.com", "same.example.com"])
        self.assertEqual(cur3["hw_ns"], da.to_ns(rec(T0 + 200, "", "")["time"]))

    def test_stops_at_floor_not_whole_log(self):
        old = [rec(T0 - 7200 + i, "10.20.30.40", "old.example.com") for i in range(30)]
        log = FakeLog(old + [rec(T0 + 5, "10.20.30.40", "new.example.com")], page=2)
        cur = {"hw_ns": T0 * 10**9, "keys": []}
        got, st, _ = da.fetch_new("main", {}, cur, T0 + 10, log)
        self.assertEqual([c["q"] for c in got], ["new.example.com"])
        self.assertLessEqual(log.calls, 2)


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = os.path.join(self.tmp.name, "ram")
        self.disk = os.path.join(self.tmp.name, "disk")
        self.saved = (da.WORK, da.DISK)
        da.WORK, da.DISK = self.work, self.disk

    def tearDown(self):
        da.WORK, da.DISK = self.saved
        self.tmp.cleanup()

    def pres(self):
        return {A: {"ip": "10.20.30.40", "ip_since": iso(T0 - 3600), "first_seen": iso(T0 - 86400 * 5), "last_seen": iso(T0 + 3600),
                    "ip_history": [{"ip": "10.20.30.50", "until": iso(T0 - 3600), "since": iso(T0 - 7200), "last": iso(T0 - 3700)}]}}

    def test_one_device_across_an_address_change(self):
        st = da.Store(self.work, self.disk)
        recs = [da.compact(rec(T0 - 5000, "10.20.30.50", "a.example.com"), "main"),
                da.compact(rec(T0 + 10, "10.20.30.40", "b.example.com"), "main"),
                da.compact(rec(T0 + 20, "10.20.30.40", "ads.example.net", "FilteredBlackList", [1]), "main"),
                da.compact(rec(T0 + 30, "10.20.30.40", "bad.example.org", "FilteredBlackList", [777]), "spare"),
                da.compact(rec(T0 + 40, "10.20.30.1", "fwd.example.com"), "main"),
                da.compact(rec(T0 + 50, "10.20.30.77", "who.example.com"), "main")]
        n, hits, pending = da.process(st, recs, da.Resolver(self.pres()), T0 + 60, {"spare": {777}}, (), "10.20.30.1", LAN)
        self.assertEqual(n["attributed"], 4)
        self.assertEqual(n["not_attributable"], 1)
        self.assertEqual(len(pending), 1)  # .77: nobody yet, retried
        self.assertEqual([(m, c["q"]) for m, c in hits], [(A, "bad.example.org")])
        st.save(T0 + 60)
        out = da.device(A, 2, now=T0 + 60)
        self.assertEqual(out["total"], {"q": 4, "blocked": 2, "cache": 0, "upstream": 2})
        self.assertEqual(out["threats"][0]["name"], "bad.example.org")
        self.assertEqual(out["threats"][0]["list"], 777)
        self.assertEqual(len(out["hourly"]), 24)
        self.assertEqual(sum(h[0] for h in out["hourly"]), 4)  # all four fall inside the last 24 hours
        # after the window, the unmatched IP is counted as unresolved, not kept forever
        n2, _, p2 = da.process(st, pending, da.Resolver(self.pres()), T0 + 60 + da.PENDING_SECONDS + 1, {}, (), "10.20.30.1", LAN)
        self.assertEqual((n2["unresolved"], p2), (1, []))

    def test_cache_hits_vs_upstream(self):
        st = da.Store(self.work, self.disk)
        cached = dict(rec(T0 + 10, "10.20.30.40", "b.example.com"), cached=True)
        recs = [da.compact(cached, "main"),
                da.compact(dict(rec(T0 + 11, "10.20.30.40", "b.example.com"), cached=True), "main"),
                da.compact(rec(T0 + 12, "10.20.30.40", "c.example.com"), "main"),
                da.compact(dict(rec(T0 + 13, "10.20.30.40", "ads.example.net", "FilteredBlackList", [1]), cached=True), "main")]
        self.assertTrue(recs[0]["k"])
        self.assertFalse(recs[2]["k"])
        da.process(st, recs, da.Resolver(self.pres()), T0 + 60, {}, (), "10.20.30.1", LAN)
        st.save(T0 + 60)
        out = da.device(A, 1, now=T0 + 60)
        # blocked lookups are neither: only answered ones split into cache vs upstream
        self.assertEqual((out["h24"]["cache"], out["h24"]["upstream"]), (2, 1))
        self.assertEqual((out["days"][-1]["cache"], out["days"][-1]["upstream"]), (2, 1))
        self.assertEqual(out["total"]["cache"], 2)

    def test_day_recorded_before_cache_tracking(self):
        st = da.Store(self.work, self.disk)
        da.process(st, [da.compact(rec(T0 + 10, "10.20.30.40", "b.example.com"), "main")], da.Resolver(self.pres()),
                   T0 + 60, {}, (), "10.20.30.1", LAN)
        r = st.day(da.local_day(T0 + 10))["macs"][A]
        r.pop("hc", None), r.pop("hu", None)  # as a day file written by an older version
        st.dirty.add(da.local_day(T0 + 10))
        st.save(T0 + 60)
        out = da.device(A, 1, now=T0 + 60)
        self.assertEqual((out["h24"]["cache"], out["h24"]["upstream"]), (0, 0))
        self.assertEqual(out["days"][-1]["cache"], 0)

    def test_first_seen_domains_after_baseline(self):
        st = da.Store(self.work, self.disk)
        st.known["since"][A] = da.local_day(T0 - 10 * 86400)
        st.known["macs"][A] = {"example.com": da.local_day(T0 - 86400)}
        for q in ("x.old.example.com", "brand-new.example.net"):
            st.add(da.compact(rec(T0, "10.20.30.40", q), "main"), A, set(), T0)
        day = st.day(da.local_day(T0))
        self.assertEqual(list(day["macs"][A]["new"]), ["example.net"])
        # a MAC with no baseline yet flags nothing
        st.add(da.compact(rec(T0, "10.20.30.41", "z.example.org"), "main"), B, set(), T0)
        self.assertEqual(day["macs"][B]["new"], {})

    def test_flush_and_restore_after_reboot(self):
        da.FLUSH_SECONDS, saved = 3600, da.FLUSH_SECONDS
        try:
            st = da.Store(self.work, self.disk)
            st.cursor["sources"]["main"] = {"hw_ns": 5}
            st.add(da.compact(rec(T0, "10.20.30.40", "a.example.com"), "main"), A, set(), T0)
            self.assertTrue(st.save(T0))  # first save flushes (never flushed before)
            st.cursor["sources"]["main"] = {"hw_ns": 9}
            st.add(da.compact(rec(T0 + 60, "10.20.30.40", "b.example.com"), "main"), A, set(), T0 + 60)
            self.assertFalse(st.save(T0 + 60))  # within the hour: RAM only
            self.assertEqual(json.load(open(os.path.join(self.disk, "cursor.json")))["sources"]["main"]["hw_ns"], 5)
            # reboot: RAM gone. The disk copy (cursor 5, one record) is the truth; the pull redoes the rest.
            import shutil
            shutil.rmtree(self.work)
            st2 = da.Store(self.work, self.disk)
            self.assertEqual(st2.cursor["sources"]["main"]["hw_ns"], 5)
            self.assertEqual(st2.day(da.local_day(T0))["macs"][A]["q"], 1)
            with gzip.open(os.path.join(self.disk, "raw", da.local_day(T0) + ".jsonl.gz"), "rt") as f:
                self.assertEqual(len(f.read().splitlines()), 1)
        finally:
            da.FLUSH_SECONDS = saved


if __name__ == "__main__":
    unittest.main()


class FailMailTest(unittest.TestCase):
    def test_one_mail_after_30_min_and_one_on_recovery(self):
        import urllib.error
        import lan_log
        import notify
        tmp = tempfile.TemporaryDirectory()
        env = os.path.join(tmp.name, "a.env")
        with open(env, "w") as f:
            f.write("MAIN_AGH_URL=http://10.20.30.53:3000\n")
        saved = (da.WORK, da.DISK, da.ENV_FILE, da.PRESENCE, lan_log.LOG_DIR, notify.send_email)
        sent = []
        da.WORK = da.DISK = os.path.join(tmp.name, "dns")
        da.ENV_FILE, da.PRESENCE, lan_log.LOG_DIR = env, os.path.join(tmp.name, "none.json"), os.path.join(tmp.name, "logs")
        notify.send_email = lambda subject, body, cfg=None: sent.append(subject) or True

        def down(src, path, params):
            raise urllib.error.URLError("timed out")
        try:
            for i in range(12):  # every 3 min for 36 min
                da.pull(now=T0 + i * 180, get=down)
            self.assertEqual(len(sent), 1)
            self.assertIn("failing", sent[0])
            da.pull(now=T0 + 12 * 180, get=FakeLog([rec(T0 + 12 * 180 - 5, "10.20.30.40", "a.example.com")]))
            self.assertEqual(len(sent), 2)
            self.assertIn("working again", sent[1])
            da.pull(now=T0 + 13 * 180, get=FakeLog([]))
            self.assertEqual(len(sent), 2)
        finally:
            da.WORK, da.DISK, da.ENV_FILE, da.PRESENCE, lan_log.LOG_DIR, notify.send_email = saved
            tmp.cleanup()
