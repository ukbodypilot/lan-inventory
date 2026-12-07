"""Read-only client for the Deco's local web interface (HTTP :80), the fallback when the TMP
control port (20001, deco_tmp.py) refuses connections.

Why this exists: on 2026-10-25 the Deco's TMP service stayed down for 45+ min after a node
reboot from the app (refused for every host on the LAN, not just this one) while the admin web
page on :80 kept working. The web interface carries a smaller set of data, but it includes the
node list (with each node's upstream MAC), the client list, WAN and CPU/memory -- enough for the
Overview/Mesh/Clients pages.

Protocol (the LuCI-style login TP-Link's own web UI uses, as described below and checked against an
X55; first learned from the tplinkrouterc6u project, whose code is not used here):
  1. POST /cgi-bin/luci/;stok=/login?form=keys&operation=read  -> RSA key (n, e) for the password
  2. POST /cgi-bin/luci/;stok=/login?form=auth&operation=read  -> RSA key (n, e) for signing + seq
  3. POST /cgi-bin/luci/;stok=/login?form=login   sign=..&data=..
       data = base64(AES-128-CBC(json)), key/iv = 16 random hex chars each, PKCS#7 padding
       json = {"params": {"password": hex(RSA-PKCS1v15(password))}, "operation": "login"}
       sign = hex(RSA-PKCS1v15(chunk)) for each 53-char chunk of
              "k=<key>&i=<iv>&h=<md5(admin+password)>&s=<seq + len(data)>"
     -> encrypted {"error_code":0,"result":{"stok":...}} plus a sysauth cookie
  4. POST /cgi-bin/luci/;stok=<stok>/<path>  same encryption; sign drops the k=&i= part
Only "read" operations are sent from here. Writes stay on TMP, where they're tiered and verified.

Sessions are reused across runs (state/deco_web_session.json, mode 600: stok, sysauth cookie, AES
key/iv, seq, signing key) and a fresh login happens only when the router rejects them. Logging in is the
slow step on a busy gateway (RSA on its CPU; one timed out at 10 s), and every login may also sign a
browser out of the admin page.

  deco_web.py            prints a snapshot summary (reuses the saved session)
"""
import base64
import concurrent.futures
import contextlib
import hashlib
import http.cookiejar
import json
import os
import secrets
import time
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


ROOT = os.path.dirname(os.path.abspath(__file__))
SESSION = os.path.join(ROOT, "state", "deco_web_session.json")
NODE_MAP = os.path.join(ROOT, "state", "deco_web_nodes.json")
NODE_MAP_MIN_AGE = 600  # s; a client missing from the map forces a rebuild only if the map is older than this


class DecoWebError(RuntimeError):
    pass


class SessionExpired(DecoWebError):
    pass


LAST = {}  # how the last session() got in: {"login": "reused" | "new" | "new (saved one rejected)"}, for the collector log


def _rsa_hex(data: str, n_hex: str, e_hex: str) -> str:
    key = rsa.RSAPublicNumbers(int(e_hex, 16), int(n_hex, 16)).public_key()
    return key.encrypt(data.encode(), padding.PKCS1v15()).hex()


class DecoWeb:
    def __init__(self, host: str, password: str, username: str = "admin", timeout: float = 20.0):
        self.base = f"http://{host}/cgi-bin/luci/;stok="
        self.password, self.username, self.timeout = password, username, timeout
        self._key = secrets.token_hex(8).encode()  # 16 ASCII chars, used directly as the AES key
        self._iv = secrets.token_hex(8).encode()
        self._hash = hashlib.md5((username + password).encode()).hexdigest()
        self._jar = http.cookiejar.CookieJar()
        self._open = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self._jar)).open
        self._stok = None
        self._seq = None
        self._sign_key = None

    def __enter__(self):
        self.login()
        return self

    def __exit__(self, *exc):
        self.logout()

    # ---------------------------------------------------------------- crypto
    def _aes(self, raw: str) -> str:
        b = raw.encode()
        pad = 16 - len(b) % 16
        enc = Cipher(algorithms.AES(self._key), modes.CBC(self._iv)).encryptor()
        return base64.b64encode(enc.update(b + bytes([pad]) * pad) + enc.finalize()).decode()

    def _unaes(self, data: str) -> dict:
        dec = Cipher(algorithms.AES(self._key), modes.CBC(self._iv)).decryptor()
        out = dec.update(base64.b64decode(data)) + dec.finalize()
        out = out[:-out[-1]] if out else out
        return json.loads(out.decode("utf-8", "ignore"))

    def _sign(self, data_len: int, login: bool) -> str:
        s = (f"k={self._key.decode()}&i={self._iv.decode()}&" if login else "") + f"h={self._hash}&s={self._seq + data_len}"
        return "".join(_rsa_hex(s[i:i + 53], *self._sign_key) for i in range(0, len(s), 53))

    # ---------------------------------------------------------------- http
    def _post(self, url: str, form: dict | None = None) -> dict:
        body = urllib.parse.urlencode(form).encode() if form is not None else b""
        req = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json"})
        try:
            with self._open(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8", "ignore"))
        except OSError as exc:
            raise DecoWebError(f"{url.split(';stok=')[-1].split('?')[0] or 'login'}: {exc}") from exc

    def _encrypted(self, path: str, payload: dict, login: bool = False) -> dict:
        data = self._aes(json.dumps(payload))
        resp = self._post(self.base + (self._stok or "") + "/" + path, {"sign": self._sign(len(data), login), "data": data})
        if "data" not in resp:
            if not login and resp.get("error_code") not in (None, 0):
                raise SessionExpired(f"{path}: session rejected ({resp.get('error_code')})")
            raise DecoWebError(f"{path}: unencrypted reply {str(resp)[:200]}")
        try:
            out = self._unaes(resp["data"])
        except (ValueError, IndexError) as exc:  # wrong key/iv: the router dropped our session
            raise SessionExpired(f"{path}: reply not decryptable with this session") from exc
        if out.get("error_code") in (-40401, -40403, -40402) or out.get("errorcode") in (-40401,):
            raise SessionExpired(f"{path}: session rejected ({out.get('error_code')})")
        if out.get("error_code") != 0:
            raise DecoWebError(f"{path}: error_code {out.get('error_code')} {str(out)[:200]}")
        return out.get("result") or {}

    # ---------------------------------------------------------------- session
    def login(self):
        keys = self._post(self.base + "/login?form=keys&operation=read").get("result") or {}
        auth = self._post(self.base + "/login?form=auth&operation=read").get("result") or {}
        try:
            pwd_key = keys["password"]
            self._sign_key = auth["key"]
            self._seq = int(auth["seq"])
        except (KeyError, TypeError, ValueError) as exc:
            raise DecoWebError(f"login: unexpected key exchange {keys} {auth}") from exc
        res = self._encrypted("login?form=login",
                              {"params": {"password": _rsa_hex(self.password, *pwd_key)}, "operation": "login"},
                              login=True)
        self._stok = res.get("stok")
        if not self._stok:
            raise DecoWebError("login: no stok in reply (wrong password?)")
        return self

    def logout(self):
        if self._stok:
            try:
                self._encrypted("admin/system?form=logout", {"operation": "logout"})
            except DecoWebError:
                pass
            self._stok = None

    def read(self, path: str, params: dict | None = None) -> dict:
        payload = {"operation": "read"}
        if params:
            payload["params"] = params
        return self._encrypted(path, payload)

    # ---------------------------------------------------------------- saved session
    def save(self, path=SESSION):
        sysauth = next((c.value for c in self._jar if c.name == "sysauth"), None)
        if not (self._stok and sysauth):
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"stok": self._stok, "sysauth": sysauth, "key": self._key.decode(), "iv": self._iv.decode(),
                       "seq": self._seq, "sign_key": self._sign_key, "hash": self._hash}, f)
        os.replace(tmp, path)

    def restore(self, path=SESSION) -> bool:
        try:
            with open(path) as f:
                s = json.load(f)
        except (OSError, ValueError):
            return False
        if s.get("hash") != self._hash:  # password changed since
            return False
        self._stok, self._seq, self._sign_key = s["stok"], s["seq"], s["sign_key"]
        self._key, self._iv = s["key"].encode(), s["iv"].encode()
        host = urllib.parse.urlparse(self.base.split("/cgi-bin")[0]).hostname
        self._jar.set_cookie(http.cookiejar.Cookie(0, "sysauth", s["sysauth"], None, False, host, False, False, "/",
                                                   True, False, None, False, None, None, {}))
        return True


    # ---------------------------------------------------------------- reads
    def devices(self):
        return self.read("admin/device?form=device_list").get("device_list", [])

    def clients(self):
        return self.read("admin/client?form=client_list", {"device_mac": "default"}).get("client_list", [])

    def wan(self):
        return self.read("admin/network?form=wan_ipv4")

    def performance(self):
        return self.read("admin/network?form=performance")


@contextlib.contextmanager
def session(host: str, password: str):
    """A logged-in DecoWeb, reusing the saved session when the router still accepts it."""
    web = DecoWeb(host, password)
    if web.restore():
        try:
            web.read("admin/network?form=performance")  # cheap check that the session is alive
            LAST["login"] = "reused"
        except DecoWebError:  # expired, or answered with an HTTP error: start over
            web = DecoWeb(host, password).login()
            LAST["login"] = "new (saved one rejected)"
    else:
        web.login()
        LAST["login"] = "new"
    try:
        yield web
    finally:
        web.save()


def _ok(result):
    return {"ok": True, "result": result, "_at": time.monotonic()}


def _err(exc):
    return {"ok": False, "error": f"web fallback: {exc}", "_at": time.monotonic()}


def _load_node_map():
    try:
        with open(NODE_MAP) as f:
            m = json.load(f)
        return m["at"], m["node_of"], set(m.get("seen", [])), m.get("cursor", 0)
    except (OSError, ValueError, KeyError):
        return 0, {}, set(), 0


# Extra web reads standing in for TMP-only sections, run on full-read runs only (hourly) when TMP is down.
# TMP read name -> (web path, params or None, transform(result) -> what the TMP read would have returned).
# Only endpoints confirmed by deco_web_discover.py probe (state/deco_web_catalog.json) belong here, and a
# transform must produce the TMP read's shape, because the pages read that shape.
SECRET_FIELDS = ("password", "psk")  # same marker as deco_tmp.redact, so the pages treat both alike


def _scrub(obj):
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if k in SECRET_FIELDS else _scrub(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub(v) for v in obj]
    return obj


def _wlan_to_bands(w):
    """admin/wireless?form=wlan -> the TMP wifi_bands_info shape (per band: host, radio, backhaul, guest, iot).
    The web read puts the IoT network once at the top with enable_2g/enable_5g; TMP repeats it per band."""
    iot = (w.get("iot") or {}).get("host") or {}
    out = {}
    for band, v in w.items():
        if not band.startswith("band") or not isinstance(v, dict):
            continue
        host = dict(v.get("host") or {})
        radio = {"enable": host.get("enable"), "channel": str(host.pop("channel", "")),
                 "hwmode": host.pop("mode", None), "htmode": host.pop("channel_width", None)}
        b = {"host": host, "radio": radio, "backhaul": v.get("backhaul") or {}, "guest": v.get("guest") or {}}
        if iot:
            b["iot"] = dict(iot, enable=bool(iot.get("enable") and iot.get("enable_2g" if band == "band2_4" else "enable_5g")))
            b["iot"].pop("enable_2g", None)
            b["iot"].pop("enable_5g", None)
        out[band] = b
    return out


EXTRA_READS = {
    # confirmed 2026-11-24 on an X55, firmware 1.11.1 (deco_web_discover.py probe)
    "ipv6": ("admin/network?form=ipv6", {"device_mac": "default"}, lambda r: {"enable_ipv6": r.get("enable_ipv6")}),
    "wifi_bands_info": ("admin/wireless?form=wlan", None, _wlan_to_bands),
}


def _pct(v):
    """The web API's 0-1 fractions as percentages (an int for CPU, one decimal for memory)."""
    return round(v * 100, 1) if isinstance(v, (int, float)) and v <= 1 else v


def node_local(perf=None, mode=None, internet=None, clients=None):
    """One node's own view, reshaped (pure; unit-tested). Any part may be None (that read failed)."""
    out = {}
    if perf is not None:
        cpu = _pct(perf.get("cpu_usage"))
        out["cpu_usage"] = round(cpu) if isinstance(cpu, (int, float)) else cpu
        out["mem_usage"] = _pct(perf.get("mem_usage"))
    if mode is not None:
        out["workmode"] = mode.get("workmode")  # FAP = the main Deco, RE = a satellite
    if internet is not None:
        out["wan_link"] = internet.get("link_status")  # plugged / unplugged: the node's own WAN port
    if clients is not None:
        out["clients"] = [{"mac": c.get("mac"), "name": c.get("name"), "wire_type": c.get("wire_type"),
                           "connection_type": c.get("connection_type"), "client_type": c.get("client_type")}
                          for c in clients if c.get("online", True)]
    return out


def missing_from_main(node_list, main_clients):
    """Clients a satellite says are attached to it that the main Deco's client list doesn't have (pure; unit-tested).
    Seen 2026-12-06: a printer on a satellite that the main list never showed."""
    known = {(c.get("mac") or "").upper() for c in main_clients or []}
    out = []
    for n in node_list or []:
        for c in n.get("clients") or []:
            if (c.get("mac") or "").upper() not in known:
                out.append(dict(c, node_mac=n.get("mac")))
    return out


def node_resources(devs, password, master_perf=None, gap=0.5, timeout=8.0):
    """Each satellite's own view, read from its own web interface (http://<node ip>/, same admin password).
    The main Deco's pages (and the Deco app) only report the main unit's CPU; every satellite answers for itself:
    CPU/memory, work mode, its WAN port, and the clients attached to it. Satellite reads are cheap (~0.3 s each,
    against 3-4 s on the main), one login + logout per node per run. The main unit's CPU comes from the
    snapshot's own performance read (master_perf), so the main gets no extra request."""
    def one(d):
        mac, ip = d.get("mac"), d.get("ip") or d.get("device_ip")
        entry = {"mac": mac, "ip": ip, "role": d.get("role")}
        if d.get("role") == "master":
            entry.update(node_local(perf=master_perf) if master_perf else {})
            return entry
        if d.get("group_status") not in (None, "connected") or not ip:
            entry["error"] = "offline"
            return entry
        web, errors, parts = DecoWeb(ip, password, timeout=timeout), {}, {}
        try:
            web.login()
            for key, path, params in (("perf", "admin/network?form=performance", None),
                                      ("mode", "admin/device?form=mode", None),
                                      ("internet", "admin/network?form=internet", None),
                                      ("clients", "admin/client?form=client_list", {"device_mac": "default"})):
                try:
                    r = web.read(path, params)
                    parts[key] = r.get("client_list", []) if key == "clients" else r
                except DecoWebError as exc:
                    errors[key] = str(exc)[:160]
                if gap:
                    time.sleep(gap)
        except (DecoWebError, OSError) as exc:
            errors["login"] = str(exc)[:160]
        finally:
            if web._stok:
                try:
                    web.logout()
                except Exception:  # noqa: BLE001 - logout is a courtesy
                    pass
        entry.update(node_local(**parts))
        if errors:
            entry["error"] = "; ".join(f"{k}: {v}" for k, v in errors.items())
        return entry

    # satellites are separate boxes: one thread each (a login alone takes ~10 s; 4 in a row added 40 s a run)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(8, len(devs)))) as pool:
        out = list(pool.map(one, devs))
    return _ok({"nodes": out})


def snapshot(host: str, password: str, gap: float = 1.5, node_ttl: float = 21600, probes: int = 2,
             extra: bool = False, node_reads: bool = True) -> dict:
    """Read what the web interface offers and reshape it into the TMP read names the pages and
    router_history already understand (device_list, client_list, client_list_speed,
    wan_lan_status, device_resource_info). Each read is recorded separately, like deco_tmp."""
    reads = {}
    started = time.monotonic()
    first = [True]

    def pace():
        """Pause between requests: the router answers slowly and 11 back-to-back ones pushed its CPU to 85-90%."""
        if not first[0] and gap:
            time.sleep(gap)
        first[0] = False

    with session(host, password) as web:
        try:
            pace()
            devs = web.devices()
            by_mac = {d.get("mac"): d for d in devs}
            # the web list gives the master no device_id, but its children name it as their parent
            parents = [d.get("parent_device_id") for d in devs if d.get("role") != "master" and d.get("parent_device_id")]
            for d in devs:
                if d.get("role") == "master" and not d.get("device_id"):
                    d["device_id"] = max(set(parents), key=parents.count) if parents else d.get("mac")
            for d in devs:
                d.setdefault("ip", d.get("device_ip", ""))
                if d.get("role") == "master":
                    d.setdefault("parent_device_id", d.get("device_id"))
                elif "parent_device_id" not in d and d.get("previous") in by_mac:
                    d["parent_device_id"] = by_mac[d["previous"]].get("device_id")
            reads["device_list"] = _ok({"device_list": devs})
        except DecoWebError as exc:
            reads["device_list"] = _err(exc)
        try:
            pace()
            cl = web.clients()
            # The full list doesn't say which node a client is on; asking per node does
            # (device_mac=<node mac>; the per-node lists add up to the full one).
            # The per-node lists cost one request per node, so the client->node map lives in NODE_MAP.
            # Each run re-asks only `probes` nodes, rotating (6 nodes, 2 a run = every node every ~15 min,
            # which is how late a roam can show); a client no map entry knows, or an old map, rebuilds all.
            at, node_of, seen, cursor = _load_node_map()
            age = time.time() - at
            unknown = any(c.get("mac") not in seen for c in cl)  # "seen", not node_of: a client no node list names must not force a rebuild every run
            nodes = [d for d in (reads.get("device_list", {}).get("result") or {}).get("device_list", [])
                     if d.get("group_status") in (None, "connected")]
            rebuild = age > node_ttl or (unknown and age > NODE_MAP_MIN_AGE)
            if rebuild:
                node_of, picked, cursor = {}, nodes, 0
            elif nodes and probes:
                picked = [nodes[(cursor + i) % len(nodes)] for i in range(min(probes, len(nodes)))]
                cursor = (cursor + len(picked)) % len(nodes)
            else:
                picked = []
            ok = True
            for d in picked:
                try:
                    pace()
                    for c in web.read("admin/client?form=client_list", {"device_mac": d.get("mac")}).get("client_list", []):
                        node_of[c.get("mac")] = d.get("device_id")
                except DecoWebError:
                    ok = False
            if picked and (ok or not rebuild):
                os.makedirs(os.path.dirname(NODE_MAP), exist_ok=True)
                with open(NODE_MAP, "w") as f:
                    json.dump({"at": time.time() if rebuild else at, "node_of": node_of, "cursor": cursor,
                               "seen": [c.get("mac") for c in cl]}, f)
            speeds = []
            for c in cl:
                band = c.get("connection_type")
                if isinstance(band, str):  # web gives one band as a string; TMP gives linked_device_info
                    c.setdefault("linked_device_info", {"connection_type": [band] if band and band != "wired" else ["wired"]})
                if c.get("mac") in node_of:
                    c.setdefault("linked_device_info", {})["device_id"] = node_of[c["mac"]]
                speeds.append({"mac": c.get("mac"), "down_speed": c.get("down_speed"), "up_speed": c.get("up_speed")})
            reads["client_list"] = _ok({"client_list": cl})
            reads["client_list_speed"] = _ok({"client_list_speed": speeds})
        except DecoWebError as exc:
            reads["client_list"] = _err(exc)
        try:
            pace()
            reads["wan_lan_status"] = _ok(web.wan())
        except DecoWebError as exc:
            reads["wan_lan_status"] = _err(exc)
        try:
            pace()
            p = web.performance()
            master = next((d.get("device_id") for d in (reads.get("device_list", {}).get("result") or {}).get("device_list", [])
                           if d.get("role") == "master"), None)
            mem = p.get("mem_usage")
            mem_pct = round(mem * 100, 1) if isinstance(mem, (int, float)) and mem <= 1 else mem
            cpu = p.get("cpu_usage")
            cpu_pct = round(cpu * 100) if isinstance(cpu, (int, float)) and cpu <= 1 else cpu
            # percentages only (no MB); memory_total 100 keeps router_history's pct maths right
            reads["device_resource_info"] = _ok({"device_list": [{"device_id": master, "cpu_usage": cpu_pct,
                                                                  "memory_usage": mem_pct, "memory_total": 100,
                                                                  "percent_only": True}], "raw": p})
        except DecoWebError as exc:
            reads["device_resource_info"] = _err(exc)
        for name, (path, params, fn) in (EXTRA_READS.items() if extra else ()):
            try:
                pace()
                reads[name] = _ok(_scrub(fn(web.read(path, params))))
                reads[name]["source"] = "web"
            except DecoWebError as exc:
                reads[name] = _err(exc)
            except Exception as exc:  # noqa: BLE001 - a transform that meets an unexpected shape
                reads[name] = _err(f"{path}: transform: {exc}")
    if node_reads and (reads.get("device_list") or {}).get("ok"):
        master_perf = (reads.get("device_resource_info") or {}).get("result", {}).get("raw")
        reads["node_resources"] = node_resources(reads["device_list"]["result"]["device_list"], password,
                                                 master_perf=master_perf)
    # each read's time = since the one before (the first includes the login), like deco_tmp's "ms"
    prev = started
    for v in sorted(reads.values(), key=lambda v: v["_at"]):
        at = v.pop("_at")
        v["ms"] = round((at - prev) * 1000)
        prev = at
    return reads


if __name__ == "__main__":
    import router_config
    cfg = router_config.load()
    r = snapshot(cfg["DECO_HOST"], os.environ.get("DECO_WEBPW") or cfg.get("DECO_WEBPW") or cfg["DECO_ACCTPW"])
    for name, v in r.items():
        print(name, "ok" if v["ok"] else v["error"])
    for d in (r.get("device_list", {}).get("result") or {}).get("device_list", []):
        print(" ", d.get("nickname"), d.get("custom_nickname"), d.get("ip"), d.get("role"), "upstream", d.get("previous"),
              d.get("group_status"), d.get("connection_type"))
