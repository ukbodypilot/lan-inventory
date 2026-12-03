"""dns_perf: answer sources, timings, cache hits and the repeat split. Invented data only."""
import datetime
import unittest

import dns_perf as dp

T0 = 1_900_000_000


def r(t, name, ms, cached=False, upstream="https://dns.example:443/dns-query", reason="NotFilteredNotFound", ttl=60):
    return {"time": datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "question": {"name": name, "type": "A"}, "reason": reason, "elapsedMs": str(ms), "cached": cached,
            "upstream": "" if cached or reason.startswith("Filtered") else upstream,
            "answer": [] if reason.startswith("Filtered") else [{"type": "A", "value": "192.0.2.1", "ttl": ttl}]}


class AnalyseTest(unittest.TestCase):
    def test_sources_and_repeats(self):
        recs = [r(T0, "a.example", 20),                       # first: upstream
                r(T0 + 10, "a.example", 0.1, cached=True),    # repeat inside TTL, from cache
                r(T0 + 20, "a.example", 25),                  # repeat inside TTL, missed
                r(T0 + 200, "a.example", 22),                 # repeat after the 60 s TTL
                r(T0 + 201, "ads.example", 0.05, reason="FilteredBlackList"),
                r(T0 + 300, "slow.example", 1500)]
        out = dp.analyse(recs)
        self.assertEqual(out["lookups"], 6)
        self.assertEqual(out["answered_by"]["cache"]["n"], 1)
        self.assertEqual(out["answered_by"]["blocked"]["n"], 1)
        self.assertEqual(out["answered_by"]["upstream dns.example:443"]["n"], 4)
        self.assertEqual(out["cache_hit_pct_unblocked"], 20.0)
        rep = out["repeats"]
        self.assertEqual((rep["total"], rep["from_cache"], rep["missed_while_valid"], rep["missed_after_expiry"]), (3, 1, 1, 1))
        self.assertEqual(out["slow_uncached"]["count"], 1)
        self.assertEqual(out["slow_uncached"]["top_names"], [("slow.example", 1)])

    def test_empty(self):
        out = dp.analyse([])
        self.assertEqual(out["lookups"], 0)
        self.assertIsNone(out["cache_hit_pct_unblocked"])

    def test_fetch_window_stops_at_since(self):
        recs = sorted([r(T0 + i * 10, "n%d.example" % i, 1) for i in range(10)], key=lambda x: x["time"], reverse=True)

        def get(src, path, params):
            start = 0
            if params.get("older_than"):
                start = next(i for i, x in enumerate(recs) if x["time"] == params["older_than"]) + 1
            page = recs[start:start + 3]
            return {"data": page, "oldest": page[-1]["time"] if page else ""}

        got, truncated = dp.fetch_window({}, int((T0 + 45) * 1e9), get)
        self.assertEqual([x["question"]["name"] for x in got], ["n5.example", "n6.example", "n7.example", "n8.example", "n9.example"])
        self.assertFalse(truncated)


if __name__ == "__main__":
    unittest.main()
