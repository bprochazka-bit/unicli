"""The web interface of TP-Link Easy Smart switches (TL-SG105E/108E/1016DE/
1024DE, ...): plain HTTP, a login form, and pages that carry their data in
JavaScript variables.  Changes are GET requests to .cgi URLs.

Pages and requests (as the open-source clients for these switches use them):
  POST /logon.cgi  username, password, cpassword, logon=Login
                   -> var logonInfo = new Array(code, ...), 0 = success
  /SystemInfoRpm.htm       info_ds: descriStr, macStr, ipStr, netmaskStr,
                           gatewayStr, firmwareStr, hardwareStr
  /PortSettingRpm.htm      all_info: state, spd_cfg, spd_act, fc_cfg, fc_act;
                           max_port_num
  /PortStatisticsRpm.htm   all_info.pkts: 4 per port (tx good, tx bad,
                           rx good, rx bad); all_info.link_status
  /Vlan8021QRpm.htm        qvlan_ds: state, portNum, count, maxVids, vids,
                           names, tagMbrs, untagMbrs (bit port-1 per port)
  /Vlan8021QPvidRpm.htm    pvid_ds: pvids (one per port)
  /qvlanSet.cgi            qvlan_en=1&qvlan_mode=Apply (enable 802.1Q)
                           vid, vname, selType_N (0 untagged, 1 tagged,
                           2 not a member), qvlan_add=Add/Modify
                           selVlans=N&qvlan_del=Delete
  /vlanPvidSet.cgi         pbm (port bitmask), pvid
  POST /reboot.cgi         reboot_op=reboot, save_op=false
  /Logout.htm

The switch keeps few admin sessions, so the driver logs out after each
poll and each change.  Writes answer nothing useful (and the web server
sometimes drops the connection): the driver reads back instead.
"""

from __future__ import annotations

import http.client
import http.cookiejar
import re
import urllib.error
import urllib.parse
import urllib.request

LOGIN_ERRORS = {1: "wrong user name or password", 2: "this user may not log in",
                3: "too many users are logged in", 4: "too many users are logged in (16)",
                5: "session timed out"}

# spd_act / link_status codes -> (Mbps, full duplex)
SPEEDS = {0: (0, False), 2: (10, False), 3: (10, True), 4: (100, False), 5: (100, True), 6: (1000, True)}


class EasySmartError(Exception):
    pass


# ----------------------------------------------------------------------
# JavaScript literals
# ----------------------------------------------------------------------
class _JS:
    """Parses the literal assigned to a JavaScript variable: objects (keys
    quoted or not), arrays, `new Array(...)`, numbers, strings, booleans."""

    def __init__(self, text: str, pos: int):
        self.t, self.i = text, pos

    def ws(self):
        while self.i < len(self.t):
            c = self.t[self.i]
            if c.isspace():
                self.i += 1
            elif self.t.startswith("//", self.i):
                end = self.t.find("\n", self.i)
                self.i = len(self.t) if end < 0 else end
            elif self.t.startswith("/*", self.i):
                end = self.t.find("*/", self.i)
                self.i = len(self.t) if end < 0 else end + 2
            else:
                break

    def value(self):
        self.ws()
        t, i = self.t, self.i
        if i >= len(t):
            raise ValueError("unexpected end")
        c = t[i]
        if c == "{":
            return self.obj()
        if c == "[":
            self.i += 1
            return self.seq("]")
        if t.startswith("new Array", i):
            self.i += len("new Array")
            self.ws()
            if t[self.i] != "(":
                raise ValueError("expected (")
            self.i += 1
            return self.seq(")")
        if c in "\"'":
            return self.string()
        m = re.compile(r"-?(0x[0-9a-fA-F]+|\d+(\.\d+)?)").match(t, i)
        if m:
            self.i = m.end()
            s = m.group(0)
            return int(s, 16) if "x" in s.lower() else (float(s) if "." in s else int(s))
        for word, val in (("true", True), ("false", False), ("null", None), ("undefined", None)):
            if t.startswith(word, i):
                self.i += len(word)
                return val
        raise ValueError(f"unexpected {t[i:i + 20]!r}")

    def string(self):
        q = self.t[self.i]
        self.i += 1
        out = []
        while self.t[self.i] != q:
            if self.t[self.i] == "\\":
                self.i += 1
            out.append(self.t[self.i])
            self.i += 1
        self.i += 1
        return "".join(out)

    def seq(self, close: str) -> list:
        out = []
        while True:
            self.ws()
            if self.t[self.i] == close:
                self.i += 1
                return out
            out.append(self.value())
            self.ws()
            if self.t[self.i] == ",":
                self.i += 1

    def obj(self) -> dict:
        self.i += 1
        out = {}
        while True:
            self.ws()
            if self.t[self.i] == "}":
                self.i += 1
                return out
            if self.t[self.i] in "\"'":
                key = self.string()
            else:
                m = re.compile(r"[A-Za-z_$][\w$]*").match(self.t, self.i)
                if not m:
                    raise ValueError(f"bad key at {self.t[self.i:self.i + 20]!r}")
                key = m.group(0)
                self.i = m.end()
            self.ws()
            if self.t[self.i] != ":":
                raise ValueError("expected :")
            self.i += 1
            out[key] = self.value()
            self.ws()
            if self.t[self.i] == ",":
                self.i += 1


def js_var(html: str, name: str):
    """The value of `var name = ...` (or `name = ...`) in a page; None if absent."""
    m = re.search(r"(?:\bvar\s+)?\b" + re.escape(name) + r"\s*=\s*", html)
    if not m:
        return None
    try:
        return _JS(html, m.end()).value()
    except (ValueError, IndexError) as e:
        raise EasySmartError(f"cannot read {name}: {e}") from None


def port_mask(ports) -> int:
    m = 0
    for p in ports:
        m |= 1 << (int(p) - 1)
    return m


def mask_ports(mask: int, n: int) -> list[int]:
    return [p for p in range(1, n + 1) if int(mask) & (1 << (p - 1))]


# ----------------------------------------------------------------------
# the client
# ----------------------------------------------------------------------
class EasySmart:
    def __init__(self, host: str, username: str, password: str, timeout: float = 10):
        self.host, self.username, self.password, self.timeout = host, username, password, timeout
        self.base = f"http://{host}"
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar),
                                                  urllib.request.ProxyHandler({}))  # password is sent in clear
        self.logged_in = False

    def _req(self, path: str, form: dict | None = None, query: dict | None = None, tolerate_drop=False) -> str:
        url = self.base + path + ("?" + urllib.parse.urlencode(query) if query else "")
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        req = urllib.request.Request(url, data=data, headers={"Referer": self.base + "/"})
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            if e.code != 401:  # older firmware serves its login page with 401
                raise EasySmartError(f"{path}: HTTP {e.code}") from None
            raw = e.read()
        except (http.client.RemoteDisconnected, ConnectionResetError) as e:
            if tolerate_drop:
                return ""
            raise EasySmartError(f"{self.host}: {e}") from None
        except (urllib.error.URLError, OSError) as e:
            raise EasySmartError(f"{self.host}: {getattr(e, 'reason', e)}") from None
        for enc in ("utf-8", "gb18030"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("latin-1")

    def login(self) -> None:
        """One attempt only: these switches lock out after failed logins."""
        html = self._req("/logon.cgi", form={"username": self.username, "password": self.password,
                                              "cpassword": "", "logon": "Login"})
        info = js_var(html, "logonInfo")
        code = info[0] if isinstance(info, list) and info else info
        if code is None:
            raise EasySmartError("no login answer: not an Easy Smart switch, or a web interface this driver "
                                 "does not know")
        if int(code) != 0:
            raise EasySmartError("login refused: " + LOGIN_ERRORS.get(int(code), f"code {code}"))
        self.logged_in = True

    def logout(self) -> None:
        if self.logged_in:
            try:
                self._req("/Logout.htm", tolerate_drop=True)
            except EasySmartError:
                pass
        self.logged_in = False
        self.jar.clear()

    def page(self, name: str, *names: str) -> dict:
        if not self.logged_in:
            self.login()
        html = self._req("/" + name)
        if not all(re.search(r"\b" + n + r"\s*=", html) for n in names) and \
                ("logon.cgi" in html or 'name="password"' in html):
            self.login()  # session expired
            html = self._req("/" + name)
        out = {}
        for n in names:
            v = js_var(html, n)
            if v is None:
                raise EasySmartError(f"{name} has no {n}: this switch's web interface is not one this driver "
                                     f"knows")
            out[n] = v
        return out

    def get(self, path: str, query: dict) -> None:
        if not self.logged_in:
            self.login()
        html = self._req(path, query=query, tolerate_drop=True)
        if "logon.cgi" in html and "logonInfo" in html:
            self.login()  # the request was not processed: a login page came back
            self._req(path, query=query, tolerate_drop=True)

    def backup(self) -> bytes:
        """The switch's configuration file (System Tools > Backup and Restore:
        config.cfg, which its web page restores)."""
        if not self.logged_in:
            self.login()
        req = urllib.request.Request(self.base + "/config_back.cgi?btnBackup=Backup",
                                     headers={"Referer": self.base + "/"})
        try:
            with self.opener.open(req, timeout=max(self.timeout, 20)) as r:
                kind, raw = r.headers.get("Content-Type", ""), r.read()
        except (urllib.error.URLError, OSError) as e:
            raise EasySmartError(f"config.cfg: {getattr(e, 'reason', e)}") from None
        if "octet-stream" not in kind or len(raw) < 64:
            raise EasySmartError("config.cfg: the switch answered with a page, not the file (session expired?)")
        return raw

    # -- reads ---------------------------------------------------------------
    def sysinfo(self) -> dict:
        d = self.page("SystemInfoRpm.htm", "info_ds")["info_ds"]
        return {k: (v[0] if isinstance(v, list) and v else v) for k, v in d.items()}

    def port_settings(self) -> dict:
        p = self.page("PortSettingRpm.htm", "all_info", "max_port_num")
        return {**p["all_info"], "max_port_num": p["max_port_num"]}

    def port_stats(self) -> dict:
        return self.page("PortStatisticsRpm.htm", "all_info")["all_info"]

    def vlans(self) -> dict:
        return self.page("Vlan8021QRpm.htm", "qvlan_ds")["qvlan_ds"]

    def pvids(self) -> dict:
        return self.page("Vlan8021QPvidRpm.htm", "pvid_ds")["pvid_ds"]

    def ip_settings(self) -> dict:
        """{"state": 1 if DHCP, "ipStr", "netmaskStr", "gatewayStr"}"""
        d = self.page("IpSettingRpm.htm", "ip_ds")["ip_ds"]
        return {k: (v[0] if isinstance(v, list) and v else v) for k, v in d.items()}

    # -- writes --------------------------------------------------------------
    def ip_set(self, dhcp: bool, ip: str = "", netmask: str = "", gateway: str = "") -> None:
        """The switch moves at once; the answer may never come."""
        q = {"dhcpSetting": "enable"} if dhcp else {"dhcpSetting": "disable", "ip_address": ip,
                                                    "ip_netmask": netmask, "ip_gateway": gateway}
        if not self.logged_in:
            self.login()
        try:
            self._req("/ip_setting.cgi", query=q, tolerate_drop=True)
        except EasySmartError:
            pass  # timed out: the switch already left the old address
        self.logged_in = False
        self.jar.clear()

    def vlan_enable(self) -> None:
        self.get("/qvlanSet.cgi", {"qvlan_en": 1, "qvlan_mode": "Apply"})

    def vlan_set(self, vid: int, name: str, types: dict[int, int], nports: int) -> None:
        """types: port -> 0 untagged, 1 tagged; other ports are not members."""
        q = {"vid": vid, "vname": name}
        for p in range(1, nports + 1):
            q[f"selType_{p}"] = types.get(p, 2)
        q["qvlan_add"] = "Add/Modify"
        self.get("/qvlanSet.cgi", q)

    def vlan_delete(self, vid: int) -> None:
        self.get("/qvlanSet.cgi", {"selVlans": vid, "qvlan_del": "Delete"})

    def pvid_set(self, ports, vid: int) -> None:
        self.get("/vlanPvidSet.cgi", {"pbm": port_mask(ports), "pvid": vid})

    def reboot(self) -> None:
        if not self.logged_in:
            self.login()
        self._req("/reboot.cgi", form={"reboot_op": "reboot", "save_op": "false"}, tolerate_drop=True)
        self.logged_in = False
