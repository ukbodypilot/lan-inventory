import unittest
from unittest import mock

import deco_web
import router_history

# invented MACs/IPs: this repo is public
MAIN, SAT, GONE = "AA-00-00-00-00-01", "AA-00-00-00-00-02", "AA-00-00-00-00-03"


class NodeLocalTest(unittest.TestCase):
    def test_reshape(self):
        out = deco_web.node_local(perf={"cpu_usage": 0.994, "mem_usage": 0.612}, mode={"workmode": "RE"},
                                  internet={"link_status": "unplugged"},
                                  clients=[{"mac": "BB-00-00-00-00-01", "name": "cHJpbnRlcg==", "wire_type": "wireless",
                                            "connection_type": "band5", "client_type": "pc", "online": True, "ip": ""},
                                           {"mac": "BB-00-00-00-00-02", "online": False}])
        self.assertEqual(out["cpu_usage"], 99)
        self.assertEqual(out["mem_usage"], 61.2)
        self.assertEqual(out["workmode"], "RE")
        self.assertEqual(out["wan_link"], "unplugged")
        self.assertEqual([c["mac"] for c in out["clients"]], ["BB-00-00-00-00-01"])
        self.assertNotIn("ip", out["clients"][0])

    def test_failed_parts_are_absent(self):
        self.assertEqual(deco_web.node_local(), {})
        self.assertEqual(set(deco_web.node_local(mode={"workmode": "FAP"})), {"workmode"})

    def test_missing_from_main(self):
        nodes = [{"mac": SAT, "clients": [{"mac": "bb-00-00-00-00-01"}, {"mac": "BB-00-00-00-00-09", "name": "x"}]}]
        out = deco_web.missing_from_main(nodes, [{"mac": "BB-00-00-00-00-01"}])
        self.assertEqual([(c["mac"], c["node_mac"]) for c in out], [("BB-00-00-00-00-09", SAT)])


class FakeWeb:
    def __init__(self, ip, password, timeout=8.0):
        self.ip, self._stok = ip, None

    def login(self):
        if self.ip == "10.0.0.9":
            raise deco_web.DecoWebError("login: timed out")
        self._stok = "s"
        return self

    def read(self, path, params=None):
        if "performance" in path:
            return {"cpu_usage": 0.25, "mem_usage": 0.48}
        if "mode" in path:
            return {"workmode": "RE"}
        if "internet" in path:
            raise deco_web.DecoWebError("admin/network?form=internet: error_code 1")
        return {"client_list": []}

    def logout(self):
        self._stok = None


class NodeResourcesTest(unittest.TestCase):
    DEVS = [{"mac": MAIN, "ip": "10.0.0.1", "role": "master", "group_status": "connected"},
            {"mac": SAT, "ip": "10.0.0.2", "role": "slave", "group_status": "connected"},
            {"mac": GONE, "ip": "10.0.0.3", "role": "slave", "group_status": "disconnected"},
            {"mac": "AA-00-00-00-00-04", "ip": "10.0.0.9", "role": "slave", "group_status": "connected"}]

    def test_reads_each_satellite_not_the_main(self):
        with mock.patch.object(deco_web, "DecoWeb", FakeWeb):
            r = deco_web.node_resources(self.DEVS, "pw", master_perf={"cpu_usage": 0.12, "mem_usage": 0.6}, gap=0)
        nodes = {n["mac"]: n for n in r["result"]["nodes"]}
        self.assertEqual(nodes[MAIN]["cpu_usage"], 12)                    # from the snapshot's own read
        self.assertEqual(nodes[SAT]["cpu_usage"], 25)
        self.assertEqual(nodes[SAT]["workmode"], "RE")
        self.assertNotIn("wan_link", nodes[SAT])                          # that read failed...
        self.assertIn("internet", nodes[SAT]["error"])                    # ...and says so
        self.assertEqual(nodes[GONE]["error"], "offline")
        self.assertIn("login", nodes["AA-00-00-00-00-04"]["error"])

    def test_history_rows(self):
        reads = {"node_resources": {"ok": True, "result": {"nodes": [
            {"mac": MAIN, "cpu_usage": 12, "mem_usage": 60.0}, {"mac": SAT, "cpu_usage": 25, "mem_usage": 48.0},
            {"mac": GONE, "error": "offline"}]}}}
        rows = [r for r in router_history.rows_from_snapshot(reads, 100) if r[1] in ("node_cpu", "node_mem")]
        self.assertIn((100, "node_cpu", "aa:00:00:00:00:02", 25), rows)
        self.assertIn((100, "node_mem", "aa:00:00:00:00:01", 60.0), rows)
        self.assertFalse([r for r in rows if r[2] == "aa:00:00:00:00:03"])


if __name__ == "__main__":
    unittest.main()
