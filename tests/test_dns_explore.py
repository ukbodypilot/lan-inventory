"""dns_explore: the DNS explorer readers over a store built from invented records (MACs 02:00:..., 10.20.30.x, example names)."""
import json
import os
import tempfile
import unittest
from unittest import mock

import dns_activity as da
import dns_explore as dx
try:
    from test_dns import A, B, T0, rec            # python3 -m unittest discover tests
except ImportError:
    from tests.test_dns import A, B, T0, rec

C = "02:00:00:00:00:0c"   # online, never looked anything up


class ExploreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = os.path.join(self.tmp.name, "ram")
        self.disk = os.path.join(self.tmp.name, "disk")
        self.saved = (da.WORK, da.DISK)
        da.WORK, da.DISK = self.work, self.disk
        st = da.Store(self.work, self.disk)
        st.cursor["sources"]["main"] = {"threat_lists": [777]}
        st.known["since"][A] = da.local_day(T0 - 10 * 86400)      # A has a baseline, so new names count
        add = lambda t, ip, q, mac, reason="NotFilteredNotFound", lists=(): st.add(  # noqa: E731
            da.compact(rec(t, ip, q, reason, lists), "main"), mac, {777}, T0)
        add(T0 - 86400, "10.20.30.40", "www.example.com", A)                       # yesterday
        add(T0, "10.20.30.40", "www.example.com", A)
        add(T0 + 10, "10.20.30.40", "img.example.com", A)
        add(T0 + 20, "10.20.30.40", "ads.example.net", A, "FilteredBlackList", [1])
        add(T0 + 30, "10.20.30.40", "bad.example.org", A, "FilteredBlackList", [777])
        add(T0 + 40, "10.20.30.41", "www.example.com", B)
        st.count_na(da.compact(rec(T0 + 50, "10.20.30.1", "fwd.example.com"), "main"), "excluded")
        st.save(T0 + 60, force_flush=True)       # raw goes to disk .gz
        add(T0 + 70, "10.20.30.41", "late.example.com", B)
        st.save(T0 + 80)                         # this one stays in the RAM .jsonl
        self.info = {A: {"name": "Laptop A", "online": True}, B: {"name": "Phone B", "online": False},
                     C: {"name": "Quiet C", "online": True}}
        self.p = mock.patch.object(dx, "device_info", return_value=self.info)
        self.p.start()

    def tearDown(self):
        self.p.stop()
        da.WORK, da.DISK = self.saved
        self.tmp.cleanup()

    def test_overview_per_device_and_silent(self):
        o = dx.overview(2, now=T0 + 100)
        by = {d["mac"]: d for d in o["devices"]}
        self.assertEqual(by[A]["q"], 5)
        self.assertEqual(by[A]["blocked"], 2)
        self.assertEqual(by[A]["threats"], 1)
        self.assertEqual(by[A]["daily"], [1, 4])
        self.assertEqual(by[A]["domains"], 3)              # example.com, example.net, example.org
        self.assertEqual(by[A]["name"], "Laptop A")
        self.assertEqual(by[B]["q"], 2)
        self.assertTrue(by[C]["silent"])                   # online with no lookups is listed...
        self.assertNotIn(C, {d["mac"] for d in dx.overview(2, now=T0 + 100, silent=False)["devices"]})  # ...unless asked not to
        self.assertEqual(o["totals"]["q"], 7)
        self.assertEqual(o["totals"]["na"], {"excluded": 1})
        self.assertEqual(sum(o["totals"]["hours"]), 7)     # hour-of-day profile summed over both days
        # one-day range ending yesterday
        y = dx.overview(1, end=da.local_day(T0 - 86400), now=T0 + 100)
        self.assertEqual(y["totals"]["q"], 1)

    def test_domains_registrable_blocked_threat_new(self):
        d = dx.domains(2, now=T0 + 100)
        by = {x["d"]: x for x in d["domains"]}
        self.assertEqual(by["example.com"]["q"], 5)        # www (x3) + img + late, two devices
        self.assertEqual(by["example.com"]["n_dev"], 2)
        self.assertEqual(by["example.com"]["n_days"], 2)
        self.assertEqual(by["example.net"]["b"], 1)
        self.assertEqual(by["example.org"]["thr"], 1)
        self.assertEqual([n[0] for n in by["example.net"]["new"]], [A])
        self.assertEqual([n[0] for n in by["example.com"]["new"]], [A])   # A's first use (yesterday) is in range; B has no baseline
        self.assertEqual(dx.domains(1, now=T0 + 100)["domains"][0]["new"], [])   # today alone: A already knew it
        only_b = dx.domains(2, mac=B, now=T0 + 100)
        self.assertEqual([x["d"] for x in only_b["domains"]], ["example.com"])

    def test_domain_detail_reads_ram_and_disk_raw(self):
        r = dx.domain("example.com", 2, now=T0 + 100)
        self.assertEqual({p["mac"]: p["q"] for p in r["devices"]}, {A: 3, B: 2})
        subs = {s[0]: s[1] for s in r["raw"]["subdomains"]}
        self.assertEqual(subs, {"www.example.com": 3, "img.example.com": 1, "late.example.com": 1})  # late = RAM, rest = .gz
        self.assertEqual(r["raw"]["types"], {"A": 5})

    def test_lookups_filters_and_facets(self):
        since = T0 - 2 * 86400
        r = dx.lookups(since, now=T0 + 100)
        self.assertEqual(r["matched"], 7)                  # the unattributed one is left out by default
        self.assertEqual(r["rows"][0]["q"], "late.example.com")   # newest first
        self.assertEqual(r["facets"]["status"], {"allowed": 5, "blocked": 1, "threat": 1})
        self.assertEqual(dict(r["facets"]["devices"]), {A: 5, B: 2})
        self.assertEqual(dx.lookups(since, now=T0 + 100, unattributed=True)["matched"], 8)
        self.assertEqual(dx.lookups(since, now=T0 + 100, mac=B)["matched"], 2)
        self.assertEqual(dx.lookups(since, now=T0 + 100, status="blocked")["matched"], 2)   # blocked includes threat
        thr = dx.lookups(since, now=T0 + 100, status="threat")
        self.assertEqual([x["q"] for x in thr["rows"]], ["bad.example.org"])
        self.assertTrue(thr["rows"][0]["threat"])
        self.assertEqual(dx.lookups(since, now=T0 + 100, q="img")["matched"], 1)
        self.assertEqual(dx.lookups(since, now=T0 + 100, q="10.20.30.41")["matched"], 2)  # exact client IP
        self.assertEqual(dx.lookups(since, now=T0 + 100, reg="example.com")["matched"], 5)
        self.assertEqual(dx.lookups(T0 + 5, T0 + 35, now=T0 + 100)["matched"], 3)          # time window
        lim = dx.lookups(since, now=T0 + 100, limit=2)
        self.assertEqual((lim["returned"], lim["matched"]), (2, 7))   # facets still count everything

    def test_lookups_survive_a_torn_raw_line(self):
        with open(os.path.join(self.work, "raw", da.local_day(T0) + ".jsonl"), "a") as f:
            f.write('{"t": 1, "half-writ')
        self.assertEqual(dx.lookups(T0 - 1000, now=T0 + 100)["matched"], 6)

    def test_day_range(self):
        self.assertEqual(dx.day_range(3, "2030-03-01"), ["2030-02-27", "2030-02-28", "2030-03-01"])
        self.assertEqual(len(dx.day_range(500, "2030-03-01")), da.KEEP_DAYS)
        with self.assertRaises(ValueError):
            dx.parse_day("2030-13-01")


class ProtectionTest(unittest.TestCase):
    """Blocking on/off: the request each AdGuard server gets, partial failure, timed pause countdown."""

    def setUp(self):
        self.p = mock.patch.object(da, "sources", return_value={"one": {"url": "http://10.20.30.53:3000"},
                                                                "two": {"url": "http://10.20.30.54:3000"}})
        self.p.start()
        self.lg = mock.patch.object(da, "log")
        self.log = self.lg.start()
        self.state = {"one": {"protection_enabled": True}, "two": {"protection_enabled": True}}

    def tearDown(self):
        self.p.stop()
        self.lg.stop()

    def get(self, src, path, params):
        name = "one" if src["url"].endswith("53:3000") else "two"
        if self.state[name] is None:
            raise OSError("timed out")
        return self.state[name]

    def test_timed_pause_on_every_server(self):
        sent = []

        def post(src, path, body):
            sent.append((src["url"], path, body))
            name = "one" if src["url"].endswith("53:3000") else "two"
            self.state[name] = {"protection_enabled": body["enabled"], "protection_disabled_duration": body.get("duration", 0)}
            return 200
        r = da.set_protection(False, 10, user="tester", post=post, get=self.get)
        self.assertEqual([b for _, _, b in sent], [{"enabled": False, "duration": 600000}] * 2)
        self.assertEqual({p for _, p, _ in sent}, {"/control/protection"})
        self.assertEqual(r["state"]["one"], {"enabled": False, "resumes_in": 600})
        self.assertEqual(self.log.call_args.kwargs["user"], "tester")
        da.set_protection(False, None, post=post, get=self.get)            # until turned back on: no duration
        self.assertEqual(sent[-1][2], {"enabled": False})
        r = da.set_protection(True, 10, post=post, get=self.get)           # turning on ignores minutes
        self.assertEqual(sent[-1][2], {"enabled": True})
        self.assertEqual(r["state"]["two"], {"enabled": True, "resumes_in": None})

    def test_one_server_down(self):
        def post(src, path, body):
            if src["url"].endswith("54:3000"):
                raise OSError("timed out")
            return 200
        self.state["two"] = None
        r = da.set_protection(False, 1, post=post, get=self.get)
        self.assertEqual(r["results"]["one"], "ok")
        self.assertTrue(r["results"]["two"].startswith("error"))
        self.assertIsNone(r["state"]["two"]["enabled"])


if __name__ == "__main__":
    unittest.main()
