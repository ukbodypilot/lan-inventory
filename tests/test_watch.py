"""watch: categories, active-time rules, flags and the report, over invented lists, MACs (02:00:...) and names."""
import json
import os
import tempfile
import unittest
from unittest import mock

import dns_activity as da
import watch
try:
    from test_dns import A, B, T0, rec            # python3 -m unittest discover tests
except ImportError:
    from tests.test_dns import A, B, T0, rec

SERVICES = [
    {"id": "clipapp", "name": "ClipApp", "group": "social_network", "rules": ["||clipapp.example^", "||clipcdn.example^", "||x-*.clip.example^"]},
    {"id": "fanpage", "name": "FanPage", "group": "social_network", "rules": ["||fanpage.example^"]},
    {"id": "chatty", "name": "Chatty", "group": "messenger", "rules": ["||chatty.example^"]},
    {"id": "shop", "name": "Shop", "group": "shopping", "rules": ["||shop.example^"]},
    {"id": "store", "name": "Store", "group": "streaming", "rules": ["||itunes.apple.com^", "||tv.example^", "||cdn.example^$dnstype=~CNAME"]},
]


class WatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (watch.STATE, watch.LISTS, da.WORK, da.DISK)
        watch.STATE = os.path.join(self.tmp.name, "watch")
        watch.LISTS = os.path.join(watch.STATE, "lists")
        os.makedirs(watch.LISTS)
        with open(os.path.join(watch.LISTS, "adult.txt"), "w") as f:
            f.write("adultsite.example\nfanpage.example\n")
        with open(os.path.join(watch.LISTS, "bypass.txt"), "w") as f:
            f.write("vpnco.example\ndns.resolverco.example\nnode1.cloudhost.example\n")
        with open(os.path.join(watch.LISTS, "agh_services.json"), "w") as f:
            json.dump(SERVICES, f)
        watch._IDX.update(sig=None, idx=None, ver=None)
        self.idx = watch.build_index()
        da.WORK, da.DISK = os.path.join(self.tmp.name, "ram"), os.path.join(self.tmp.name, "disk")

    def tearDown(self):
        watch.STATE, watch.LISTS, da.WORK, da.DISK = self.saved
        watch._IDX.update(sig=None, idx=None, ver=None)
        self.tmp.cleanup()

    # ------------------------------------------------------------------ classify
    def test_classify_suffixes_and_services(self):
        c = lambda n: watch.classify(n, self.idx)  # noqa: E731
        self.assertEqual(c("v16.clipcdn.example"), ["social", "ClipApp"])
        self.assertEqual(c("Chatty.Example."), ["messaging", "Chatty"])
        self.assertIsNone(c("www.shop.example"))                 # group not watched
        self.assertIsNone(c("x-1.clip.example"))                 # wildcard rule skipped
        self.assertIsNone(c("www.itunes.apple.com"))             # AGH_SKIP: too general
        self.assertEqual(c("tv.example"), ["streaming", "Store"])
        self.assertIsNone(c("cdn.example"))                      # $modifier rule skipped
        self.assertEqual(c("www.adultsite.example"), ["adult", "adultsite.example"])

    def test_priority_adult_beats_social(self):
        self.assertEqual(watch.classify("fanpage.example", self.idx)[0], "adult")

    def test_bypass_split_into_vpn_and_hidden(self):
        self.assertEqual(watch.classify("api.vpnco.example", self.idx), ["vpn", "vpnco.example"])
        self.assertEqual(watch.classify("dns.resolverco.example", self.idx)[0], "hidden")

    def test_list_entry_does_not_widen_to_its_parent(self):
        self.assertEqual(watch.classify("node1.cloudhost.example", self.idx)[0], "vpn")
        self.assertIsNone(watch.classify("node2.cloudhost.example", self.idx))
        self.assertIsNone(watch.classify("cloudhost.example", self.idx))

    def test_p2p_names(self):
        for n in ("tracker.opentrackr.org", "tracker2.anything.example", "announce.foo.example", "dht.transmissionbt.com",
                  "www.qbittorrent.org"):
            self.assertEqual(watch.classify(n, self.idx)[0], "p2p", n)
        for n in ("bt.com", "www.bt.com", "trackers-r-us.example", "packagetracker.example"):
            self.assertIsNone(watch.classify(n, self.idx), n)

    # ------------------------------------------------------------------ lists
    def test_refresh_keeps_old_copy_on_bad_download(self):
        good = "\n".join("site%d.example" % i for i in range(600))
        st = watch.refresh_lists(force=True, now=T0, fetch=lambda url: good, agh=lambda: {"blocked_services": [
            {"id": "s%d" % i, "name": "S", "group_id": "gaming", "rules": [], "icon_svg": "x"} for i in range(30)]})
        self.assertTrue(all(v["ok"] for v in st.values()))
        st = watch.refresh_lists(force=True, now=T0 + 10, fetch=lambda url: "# empty\n", agh=lambda: {})
        self.assertFalse(st["adult"]["ok"])
        with open(os.path.join(watch.LISTS, "adult.txt")) as f:
            self.assertEqual(len(f.read().split()), 600)
        st = watch.refresh_lists(now=T0 + 20, fetch=lambda url: 1 / 0)      # not due yet: nothing fetched
        self.assertEqual(st["adult"]["tried"], T0 + 10)
        self.assertNotIn("icon_svg", json.load(open(os.path.join(watch.LISTS, "agh_services.json")))[0])

    # ------------------------------------------------------------------ report
    def _store(self):
        st = da.Store(da.WORK, da.DISK)
        add = lambda t, q, mac: st.add(da.compact(rec(t, "10.20.30.40", q), "main"), mac, set(), T0)  # noqa: E731
        base = (T0 // 600) * 600
        for i in range(6):                      # A: 6 slots of one keep-alive name = background only
            add(base + i * 600, "chat.chatty.example", A)
        for k in range(4):                      # A: one slot with 4 ClipApp names = active
            add(base + 30 + k, "v%d.clipcdn.example" % k, A)
        add(base + 60, "www.adultsite.example", A)   # one hit counts for a concern category
        add(base + 70, "www.example.com", B)
        st.save(base + 3000, force_flush=True)
        return base

    def test_report_active_time_and_background(self):
        base = self._store()
        usage = lambda since, bucket, key=None, now=None: {B: [[base // 3600 * 3600, 300e6, 1e6, 3600]]}  # noqa: E731
        with mock.patch.object(watch.de, "device_info", return_value={A: {"name": "Tablet A"}}), \
                mock.patch.object(watch.de, "threat_ids", return_value=set()), \
                mock.patch.object(watch, "_inventory", return_value={A: {"curated": True}, B: {"first_seen": "2000-01-01T00:00:00Z"}}):
            r = watch.report(1, now=base + 3600, usage=usage)
            by = {d["mac"]: d for d in r["devices"]}
            a = by[A]["cats"]
            self.assertEqual(a["messaging"]["mins"], 0)                 # keep-alive only
            self.assertEqual(a["messaging"]["seen_mins"], 60)
            self.assertEqual(a["social"]["mins"], 10)
            self.assertEqual(a["social"]["svc"][0][:2], ["ClipApp", 4])
            self.assertEqual(a["adult"]["mins"], 10)
            self.assertEqual(by[A]["flags"], [])                        # labelled, nothing odd
            self.assertEqual(by[B]["down"], 300e6)
            self.assertEqual([f[0] for f in by[B]["flags"]], ["unlabelled"])
            self.assertEqual(r["devices"][0]["mac"], A)                 # adult hit ranks first
            d = watch.report(1, mac=A, now=base + 3600, usage=usage)
            self.assertEqual(len(d["devices"]), 1)
            self.assertEqual(sum(d["devices"][0]["cats"]["social"]["hours"]), 10)
            self.assertEqual(len(d["devices"][0]["cats"]["social"]["sessions"]), 1)
            self.assertTrue(os.listdir(os.path.join(watch.STATE, "days")))   # finished days are cached

    def test_split_shares_each_slot_among_what_was_in_use(self):
        t, t2, t3, t4, old = 6000, 6600, 7200, 7800, 600
        o = {"cats": {"social": {"slots": {t: 4}}, "messaging": {"slots": {t: 1, t2: 1}}},
             "sv": {t: {"social": {"ClipApp": 4}, "messaging": {"Chat": 1}}, t2: {"messaging": {"Chat": 1}}},
             "qs": {t: 20, t2: 2, t3: 6}, "cq": {t: 10, t2: 2},
             "un": {t: {"apple.com": 4}, t3: {"icloud.com": 3, "foo.example": 3}}}
        rows = [[t, 100e6, 0, 600], [t2, 50e6, 0, 600], [t3, 60e6, 0, 600], [t4, 10e6, 0, 600], [old, 5e6, 1e6, 600]]
        sp = watch._split(o, rows, timed_since=3000)
        self.assertAlmostEqual(sp["cats"]["social"][0], 50e6)          # 4 ClipApp names vs 4 uncategorised
        self.assertNotIn("messaging", sp["cats"])                       # a keep-alive gets no share
        self.assertAlmostEqual(sp["svc"][("social", "ClipApp")][0], 50e6)
        self.assertAlmostEqual(sp["dom"]["(other)"][0], 50e6)           # background-only slot: other, no domain
        self.assertAlmostEqual(sp["dom"]["foo.example"][0], 30e6)
        self.assertEqual(sp["none"], [10e6, 0])
        self.assertEqual(sp["untimed"], [5e6, 1e6])
        total = sum(v[0] for v in sp["cats"].values()) + sp["other"][0] + sp["none"][0] + sp["untimed"][0]
        self.assertAlmostEqual(total, 225e6)                            # nothing lost or double-counted
        orgs = {x[0]: x for x in watch._by_org(sp["dom"], 10)}
        self.assertAlmostEqual(orgs["Apple"][1], 80e6, delta=1)         # apple.com + icloud.com
        self.assertEqual(sorted(r[0] for r in orgs["Apple"][3]), ["apple.com", "icloud.com"])

    def test_excluded_device_never_reported(self):
        base = self._store()
        usage = lambda since, bucket, key=None, now=None: {A: [[base // 3600 * 3600, 5e6, 1e6, 3600]]}  # noqa: E731
        with mock.patch.object(watch.de, "device_info", return_value={}), \
                mock.patch.object(watch.de, "threat_ids", return_value=set()), \
                mock.patch.object(watch, "_inventory", return_value={}):
            r = watch.report(1, now=base + 3600, usage=usage, exclude=[A])
            self.assertEqual([d["mac"] for d in r["devices"]], [B])
            self.assertEqual(watch.report(1, mac=A, now=base + 3600, usage=usage, exclude=[A])["devices"], [])

    def test_timeline_bucket_follows_the_span_and_leaves_excluded_out(self):
        now, seen = 1_800_000_000, []

        def rates(since, until, bucket, now=None):
            seen.append(bucket)
            b = since // bucket * bucket
            return {A: [[b, 10, 5, bucket]], B: [[b + bucket, 100, 0, bucket]]}
        r = watch.timeline(now - 86400, now + 999, now=now, rates=rates, info={B: {"name": "Tablet"}}, exclude=[A])
        self.assertEqual([(d["mac"], d["name"], d["rows"]) for d in r["devices"]], [(B, "Tablet", [[1, 100, 0, 300]])])
        self.assertEqual(r["until"], now)
        watch.timeline(now - 7 * 86400, now, now=now, rates=rates, info={}, exclude=[])
        far = watch.timeline(0, now, now=now, rates=rates, info={}, exclude=[])
        self.assertEqual(seen, [300, 1800, 10800])
        self.assertEqual(far["since"], now - watch.MAX_DAYS * 86400)

    def test_alerts_seed_silently_then_mail_new_hits_once(self):
        st = da.Store(da.WORK, da.DISK)
        add = lambda t, q, mac: st.add(da.compact(rec(t, "10.20.30.40", q), "main"), mac, set(), T0)  # noqa: E731
        add(T0 - 3600, "www.adultsite.example", A)            # already in use before the first run
        st.save(T0, force_flush=True)
        mails = []
        send = lambda s, b: mails.append((s, b)) or True  # noqa: E731
        kw = dict(send=send, names={A: "Tablet A", B: "Phone B"}, cats=["adult", "vpn"], exclude=[])
        r = watch.check_alerts(now=T0 + 10, **kw)
        self.assertTrue(r["seeded"])
        self.assertEqual(mails, [])
        add(T0 + 100, "img.adultsite.example", A)              # same device + service: not new
        add(T0 + 110, "api.vpnco.example", B)                  # new for B
        add(T0 + 120, "v1.clipcdn.example", B)                 # social: not an alert category
        st.save(T0 + 130)
        r = watch.check_alerts(now=T0 + 200, **kw)
        self.assertEqual((r["new"], r["sent"]), (1, 1))
        self.assertIn("Phone B", mails[0][0])
        self.assertIn("vpnco.example", mails[0][1])
        self.assertIn("02:00:00:00:00:0b", mails[0][1])
        r = watch.check_alerts(now=T0 + 300, **kw)             # re-read overlap: no repeat
        self.assertEqual(r["new"], 0)
        self.assertEqual(len(mails), 1)

    def test_alert_retries_until_delivered_and_skips_excluded(self):
        watch.check_alerts(now=T0, send=lambda s, b: True, names={}, cats=["adult"], exclude=[])
        st = da.Store(da.WORK, da.DISK)
        st.add(da.compact(rec(T0 + 50, "10.20.30.40", "www.adultsite.example"), "main"), A, set(), T0)
        st.add(da.compact(rec(T0 + 60, "10.20.30.41", "www.adultsite.example"), "main"), B, set(), T0)
        st.save(T0 + 70)
        r = watch.check_alerts(now=T0 + 100, send=lambda s, b: False, names={}, cats=["adult"], exclude=[B])
        self.assertEqual((r["new"], r["sent"]), (1, 0))
        mails = []
        r = watch.check_alerts(now=T0 + 200, send=lambda s, b: mails.append(b) or True, names={}, cats=["adult"], exclude=[B])
        self.assertEqual(r["sent"], 1)
        self.assertNotIn("02:00:00:00:00:0b", mails[0])

    def test_dark_flag_needs_hours_without_lookups(self):
        base = self._store()
        h0 = base // 3600 * 3600
        rows = [[h0 + i * 3600, 50e6, 1e6, 3600] for i in range(1, 6)]     # 5 later hours, no lookups at all
        usage = lambda since, bucket, key=None, now=None: {B: rows}  # noqa: E731
        with mock.patch.object(watch.de, "device_info", return_value={}), \
                mock.patch.object(watch.de, "threat_ids", return_value=set()), \
                mock.patch.object(watch, "_inventory", return_value={B: {"curated": True}}):
            r = watch.report(1, now=h0 + 6 * 3600, usage=usage)
        b = next(d for d in r["devices"] if d["mac"] == B)
        self.assertIn("dark", [f[0] for f in b["flags"]])


if __name__ == "__main__":
    unittest.main()
