import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import unittest
import unittest.mock
from types import SimpleNamespace
import threading
import time

from unicli import devcfg
from unicli.drivers.unifi import discovery, inform, syscfg
from unicli.sshutil import sha512_crypt


class InformTest(unittest.TestCase):
    def roundtrip(self, gcm, comp):
        key = os.urandom(16)
        payload = json.dumps({"_type": "noop", "interval": 10, "x": "y" * 500}).encode()
        raw = inform.encode("ac:8b:a9:00:00:01", payload, key, gcm=gcm, compression=comp)
        pkt = inform.decode(raw, key)
        self.assertEqual(pkt.payload, payload)
        self.assertEqual(pkt.mac, "ac:8b:a9:00:00:01")
        with self.assertRaises(inform.InformError):
            inform.decode(raw, inform.DEFAULT_KEY)

    def test_cbc_zlib(self):
        self.roundtrip(False, inform.F_ZLIB)

    def test_gcm_zlib(self):
        self.roundtrip(True, inform.F_ZLIB)

    def test_gcm_snappy(self):
        self.roundtrip(True, inform.F_SNAPPY)

    def test_snappy_copies(self):
        # literal "abcd" then copy-1 (len 8, offset 4), hand-assembled
        data = bytes([12, 3 << 2]) + b"abcd" + bytes([((8 - 4) << 2) | 1, 4])
        self.assertEqual(inform.snappy_decompress(data), b"abcdabcdabcd")

    def test_bad_magic(self):
        with self.assertRaises(inform.InformError):
            inform.parse_header(b"XXXX" + bytes(60))


class DiscoveryTest(unittest.TestCase):
    def test_parse_v2(self):
        tlvs = [(0x02, bytes.fromhex("ac8ba96d1807c0a80114")), (0x0B, b"USW-Lite-8-PoE"),
                (0x0C, b"USL8LPB"), (0x16, b"7.1.26.15869"), (0x17, b"\x01")]
        body = b"".join(bytes([t]) + len(v).to_bytes(2, "big") + v for t, v in tlvs)
        info = discovery.parse(bytes([2, 6]) + len(body).to_bytes(2, "big") + body, "10.0.0.5")
        self.assertEqual(info["mac"], "ac:8b:a9:6d:18:07")
        self.assertEqual(info["ip"], "10.0.0.5")
        self.assertIn("192.168.1.20", info["ips"])
        self.assertEqual(info["hostname"], "USW-Lite-8-PoE")
        self.assertTrue(info["is_default"])

    def test_ignores_probe(self):
        self.assertIsNone(discovery.parse(discovery.PROBE))


def default_cfg(inf):
    """A device's default configuration, built from a UniFi inform."""
    ports = [{"port": p["port_idx"], "poe_capable": p.get("port_poe")} for p in inf["port_table"]]
    return devcfg.default_config(inf.get("hostname"), ports)


class ConfigTest(unittest.TestCase):
    INFORM = {"hostname": "sw1", "port_table": [{"port_idx": i, "port_poe": i <= 4} for i in range(1, 9)]}

    def test_default_render(self):
        cfg = default_cfg(self.INFORM)
        text = syscfg.render_system_cfg(cfg, None, "admin", "$6$x$y")
        self.assertIn("switch.port.1.poe=auto", text)
        self.assertNotIn("switch.port.5.poe", text)
        self.assertIn("switch.vlan.1.id=1", text)
        self.assertIn("switch.vlan.1.port.8.mode=untagged", text)
        self.assertIn("users.1.name=admin", text)
        self.assertIn("dhcpc.1.status=enabled", text)
        self.assertNotIn("mgmt.is_default", text)
        # keys the firmware requires before it will accept a system_cfg
        for k in ("users.1.status=", "netconf.1.status=", "sshd.status="):
            self.assertIn("\n" + k, "\n" + text)

    def test_vlans(self):
        cfg = default_cfg(self.INFORM)
        cfg["vlans"]["20"] = {"name": "iot"}
        cfg["ports"]["3"].update(native_vlan=20, tagged="none")
        cfg["ports"]["8"].update(tagged=[20])
        text = syscfg.render_system_cfg(cfg, None, "admin", "h")
        # VLAN 20 is list entry 2
        self.assertIn("switch.vlan.2.id=20", text)
        self.assertIn("switch.vlan.2.port.3.mode=untagged", text)
        self.assertNotIn("switch.vlan.1.port.3.mode", text)
        self.assertIn("switch.port.3.pvid=20", text)
        self.assertIn("switch.vlan.2.port.8.mode=tagged", text)
        self.assertIn("switch.vlan.2.port.1.mode=tagged", text)  # "all"

    def test_poe_spelling(self):
        cfg = default_cfg(self.INFORM)
        cfg["ports"]["2"]["poe"] = "off"
        text = syscfg.render_system_cfg(cfg, None, "admin", "h")
        self.assertIn("switch.port.2.poe=shutdown", text)

    def test_validation(self):
        cfg = default_cfg(self.INFORM)
        cfg["ports"]["1"]["native_vlan"] = 99
        with self.assertRaises(devcfg.ConfigError):
            devcfg.validate(cfg)

    def test_version_stable(self):
        cfg = default_cfg(self.INFORM)
        a = syscfg.render_system_cfg(cfg, None, "u", "h")
        self.assertEqual(syscfg.cfg_version(a, cfg), syscfg.cfg_version(syscfg.render_system_cfg(cfg, None, "u", "h"), cfg))


class SwitchFeatureTest(unittest.TestCase):
    """Rendering verified against the firmware's own translator (ubntconf) on
    a USW-Lite-8-PoE running 7.6.11; see tools/ubntconf_dryrun.py."""

    def cfg(self, **kw):
        c = default_cfg(ConfigTest.INFORM)
        c["vlans"]["20"] = {"name": "iot"}
        c.update(kw)
        return c

    def render(self, c):
        return syscfg.render_system_cfg(c, None, "u", "h").splitlines()

    def test_defaults_are_dhcp_and_off(self):
        out = self.render(self.cfg())
        self.assertIn("dhcpc.1.status=enabled", out)
        self.assertIn("switch.dot1x.status=disabled", out)
        self.assertFalse([l for l in out if ".lag" in l or "mirror" in l or "switch.acl." in l])
        self.assertIn("switch.port.2.opmode=switch", out)

    def test_static_network(self):
        out = self.render(self.cfg(network={"mode": "static", "ip": "10.0.0.5/24",
                                            "gateway": "10.0.0.1", "dns": "10.0.0.1,9.9.9.9"}))
        for line in ("netconf.1.ip=10.0.0.5", "netconf.1.netmask=255.255.255.0", "dhcpc.1.status=disabled",
                     "route.1.gateway=10.0.0.1", "resolv.nameserver.2.ip=9.9.9.9"):
            self.assertIn(line, out)
        self.assertEqual(sum(l.startswith("dhcpc.status=") for l in out), 1)

    def test_static_network_validation(self):
        for net in ({"mode": "static", "ip": "10.0.0.5/24", "gateway": "10.1.0.1"},
                    {"mode": "static", "ip": "10.0.0.5/24"},
                    {"mode": "static", "ip": "10.0.0.0/24", "gateway": "10.0.0.1"},
                    {"mode": "static", "ip": "10.0.0.5", "gateway": "10.0.0.1"},
                    {"mode": "pppoe"}):
            with self.assertRaises(devcfg.ConfigError, msg=net):
                devcfg.validate(self.cfg(network=net))

    def test_lag_and_mirror(self):
        out = self.render(self.cfg(lags={"1": {"ports": [3, 2]}}, mirror={"source": 4, "destination": 6}))
        for line in ("switch.port.2.opmode=aggregate", "switch.port.2.lag=1", "switch.port.3.lag=1",
                     "switch.lag.1.lacp=active", "switch.port.6.opmode=mirror", "switch.port.6.mirror_port=4"):
            self.assertIn(line, out)
        bad = [{"lags": {"5": {"ports": [2, 3]}}}, {"lags": {"1": {"ports": [2]}}},
               {"lags": {"1": {"ports": [2, 3]}, "2": {"ports": [3, 4]}}},
               {"lags": {"1": {"ports": [2, 3]}}, "mirror": {"source": 2, "destination": 6}},
               {"mirror": {"source": 6, "destination": 6}}, {"mirror": {"source": 1, "destination": 99}}]
        for b in bad:
            with self.assertRaises(devcfg.ConfigError, msg=b):
                devcfg.validate(self.cfg(**b))
        c = self.cfg(lags={"1": {"ports": [2, 3]}})
        c["ports"]["3"]["native_vlan"] = 20
        with self.assertRaises(devcfg.ConfigError):
            devcfg.validate(c)

    def test_dot1x_never_leaves_ports_on_firmware_default(self):
        c = self.cfg(dot1x={"enabled": True, "radius": [{"ip": "10.0.0.2", "secret": "s"}], "guest_vlan": 20})
        c["ports"]["5"]["dot1x"] = "mac_based"
        out = self.render(c)
        # the firmware treats a port without a mode as "auto", locking out the uplink
        for p in c["ports"]:
            self.assertTrue([l for l in out if l.startswith(f"switch.port.{p}.dot1x.mode=")], p)
        self.assertIn("switch.port.1.dot1x.mode=force_authorized", out)
        self.assertIn("switch.port.5.dot1x.mode=mac_based", out)
        self.assertIn("switch.radius.auth.1.secret=s", out)
        self.assertIn("switch.dot1x.guest_vlan=20", out)
        with self.assertRaises(devcfg.ConfigError):
            devcfg.validate(self.cfg(dot1x={"enabled": True}))
        with self.assertRaises(devcfg.ConfigError):
            devcfg.validate(self.cfg(dot1x={"enabled": True, "radius": [{"ip": "10.0.0.2", "secret": "a\nb"}]}))
        # a RADIUS profile instead of servers, but not both
        self.assertEqual(devcfg.validate(self.cfg(dot1x={"enabled": True, "profile": "local"}))["dot1x"]["profile"],
                         "local")
        for bad in ({"enabled": True, "profile": "local", "radius": [{"ip": "10.0.0.2", "secret": "s"}]},
                    {"enabled": True, "profile": "bad name"}):
            with self.assertRaises(devcfg.ConfigError, msg=bad):
                devcfg.validate(self.cfg(dot1x=bad))
        # separate accounting server
        c = self.cfg(dot1x={"enabled": True, "radius": [{"ip": "10.0.0.2", "secret": "s"}]})
        c = devcfg.validate(c)
        c["dot1x"]["radius"][0].update(acct_ip="10.0.0.3", acct_secret="t")
        out = syscfg.render_system_cfg(c, None, "admin", "$6$h").splitlines()
        self.assertIn("switch.radius.acct.1.ip=10.0.0.3", out)
        self.assertIn("switch.radius.acct.1.secret=t", out)

    def test_acl(self):
        out = self.render(self.cfg(acl={
            "ip": [{"action": "deny", "proto": "tcp", "dst": "10.0.0.0/24", "dst_port": "22"},
                   {"action": "permit", "proto": "udp", "src_port": "1000-2000"},
                   {"action": "deny", "src": "10.9.0.0/16"}],
            "mac": [{"action": "deny", "src": "00-11-22-33-44-55", "ethertype": "0x86DD", "vlan": 20}]}))
        for line in ("switch.acl.ip.1.name=rule1", "switch.acl.ip.1.dst.ip=10.0.0.0/24",
                     # tcp/udp rules need both ports or ubntconf fails ("wrong port format")
                     "switch.acl.ip.1.src.port_range=1-65535", "switch.acl.ip.1.dst.port=22",
                     "switch.acl.ip.2.src.port_range=1000-2000", "switch.acl.ip.2.dst.port_range=1-65535",
                     "switch.acl.ip.3.type=ip", "switch.acl.mac.1.src.mac=00:11:22:33:44:55",
                     "switch.acl.mac.1.src.mask=ff:ff:ff:ff:ff:ff", "switch.acl.mac.1.ethertype=0x86dd"):
            self.assertIn(line, out)
        self.assertFalse([l for l in out if l.startswith("switch.acl.ip.3.") and "port" in l])
        for bad in ({"ip": [{"action": "drop"}]}, {"ip": [{"action": "deny", "dst_port": "22"}]},
                    {"ip": [{"action": "deny", "proto": "tcp", "dst_port": "70000"}]},
                    {"ip": [{"action": "deny", "src": "10.0.0.300"}]},
                    {"mac": [{"action": "deny", "src": "00:11"}]}):
            with self.assertRaises(devcfg.ConfigError, msg=bad):
                devcfg.validate(self.cfg(acl=bad))


class CliTest(unittest.TestCase):
    def test_bad_values_are_usage_errors(self):
        from unicli import cli
        ap = cli.build_parser()
        for argv in (["port", "d", "1", "--native-vlan", "abc"], ["port", "d", "1", "--tagged", "1,x"],
                     ["lag", "add", "d", "1", "--ports", "3-1"], ["stats", "d", "--since", "soon"],
                     ["dot1x", "d", "--radius", ",secret=x"]):
            with self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
                ap.parse_args(argv)
            self.assertEqual(e.exception.code, 2, argv)
        a = ap.parse_args(["port", "d", "1", "--tagged", "10,20", "--native-vlan", "none"])
        self.assertEqual((a.tagged, a.native_vlan), ("10,20", "none"))

    def test_no_subcommand_overrides_global_options(self):
        # a subcommand argument with the same dest as a global option silently
        # replaces it (this once sent "network ... static" to on-demand mode)
        import argparse
        from unicli.cli import build_parser
        ap = build_parser()
        glob = {a.dest for a in ap._actions} - {"help"}
        sub = next(a for a in ap._actions if isinstance(a, argparse._SubParsersAction))
        for name, sp in sub.choices.items():
            self.assertFalse({a.dest for a in sp._actions} & glob, name)


class TuiTest(unittest.TestCase):
    def test_rates_from_successive_informs(self):
        from unicli.tui import Model
        m = Model()
        m.ingest_ports("x", 100.0, [{"port": 1, "rx_bytes": 1000, "tx_bytes": 0}])
        m.ingest_ports("x", 100.0, [{"port": 1, "rx_bytes": 9999, "tx_bytes": 9}])  # same inform again
        self.assertEqual(m.rates, {})
        m.ingest_ports("x", 110.0, [{"port": 1, "rx_bytes": 11000, "tx_bytes": 1250}])
        self.assertEqual(m.rates[("x", 1)], (8000.0, 1000.0))  # bits per second
        m.ingest_ports("x", 120.0, [{"port": 1, "rx_bytes": 0, "tx_bytes": 0}])  # counters cleared
        self.assertEqual(len(m.history[("x", 1)]), 1)

    def test_sparkline_and_rates(self):
        from unicli.tui import fmt_rate, sparkline
        self.assertEqual(sparkline([0, 1, 2, 4], 4), "▁▃▅█")
        self.assertEqual(len(sparkline(list(range(50)), 10)), 10)
        self.assertEqual(sparkline([], 5), "")
        self.assertEqual((fmt_rate(None), fmt_rate(950), fmt_rate(2500), fmt_rate(1.5e9)), ("-", "950", "2.5k", "1.5G"))


class TuiTabsTest(unittest.TestCase):
    def test_order_and_start(self):
        from types import SimpleNamespace
        from unicli.tui.app import TUI
        from unicli.tui.model import Model
        be = SimpleNamespace(mode="service", call=lambda *a, **k: [])
        m = Model()
        import unicli.tui.app as appmod
        with unittest.mock.patch.object(appmod, "Screen", lambda win: None):
            t = TUI(None, be, None, m, None)
            self.assertEqual([v.name for v in t.views], ["Devices", "Map", "Clients", "Networks", "Templates",
                                                         "Events", "Backups", "Ports", "VLANs", "Device", "Security",
                                                         "Stats"])
            self.assertEqual(t.view.name, "Devices")                   # the whole network first
            self.assertEqual(t.views[t.device_tabs].name, "Ports")
            m.mac = "aa:bb:cc:00:00:01"                                # the poller picked a device: still Devices
            self.assertEqual(TUI(None, be, None, m, None).view.name, "Devices")
            self.assertEqual(TUI(None, be, None, m, None, on_device=True).view.name, "Ports")   # unicli tui DEVICE
            # narrow windows: the active tab is always in the bar, within it
            labels = [f" {v.name} " for v in t.views]
            x0 = len(" ◆ UniCLI ")
            for w in range(80, 161):
                for badge in (0, len(" ! 2 alerts · A ")):
                    end = w - badge
                    for tab in range(len(labels)):
                        t.tab = tab
                        first = t._first_tab(labels, x0, end)
                        shown, more = t._tab_layout(labels, x0, end, first)
                        hit = [tx for i, tx, _ in shown if i == tab]
                        self.assertTrue(hit, (w, badge, tab))
                        last_i, last_x, _ = shown[-1]
                        self.assertLessEqual(last_x + len(labels[last_i]) + (2 if more else 0), end, (w, tab))
            # A opens the alerts from any tab
            t.tab = 9
            t.show_alerts()
            self.assertEqual(t.view.name, "Events")
            self.assertTrue(t.view.alerts_mode)


class TuiEditorTest(unittest.TestCase):
    def test_port_vlan_changes(self):
        from unicli.tui.ports import port_vlan_changes
        vids = [1, 20, 30]
        self.assertEqual(port_vlan_changes({"v1": "untagged", "v20": "tagged", "v30": "excluded"}, vids),
                         {"native_vlan": 1, "tagged": [20]})
        self.assertEqual(port_vlan_changes({"tag_all": True, "v1": "untagged"}, vids),
                         {"native_vlan": 1, "tagged": "all"})
        self.assertEqual(port_vlan_changes({"v1": "excluded", "v20": "tagged", "v30": "tagged"}, vids),
                         {"native_vlan": None, "tagged": [20, 30]})
        self.assertEqual(port_vlan_changes({"v1": "untagged"}, vids), {"native_vlan": 1, "tagged": "none"})
        with self.assertRaises(ValueError):
            port_vlan_changes({"v1": "untagged", "v20": "untagged"}, vids)

    def test_vlan_rows_changed(self):
        from unicli.tui.ports import vlan_rows_changed
        v = {"tag_all": False, "v1": "untagged", "v20": "untagged"}
        vlan_rows_changed(v, "v20", [1, 20])
        self.assertEqual((v["v1"], v["v20"]), ("excluded", "untagged"))
        v = {"tag_all": True, "v1": "excluded", "v20": "untagged"}
        vlan_rows_changed(v, "tag_all", [1, 20])
        self.assertEqual(v["v1"], "tagged")

    def test_ports_text(self):
        from unicli.tui.common import parse_ports, ports_text
        self.assertEqual(ports_text([1, 2, 3, 5, 7, 8]), "1-3,5,7-8")
        self.assertEqual(parse_ports("1-3, 5"), [1, 2, 3, 5])
        with self.assertRaises(ValueError):
            parse_ports("x")

    def test_stats_summary(self):
        from unicli.tui.views import summarize_port_stats
        rows = [{"port": 1, "ts": t, "up": 1, "rx_bytes": b, "tx_bytes": 2 * b, "rx_errors": 0, "tx_errors": e}
                for t, b, e in ((0, 0, 0), (10, 1000, 1), (20, 500, 1), (30, 1500, 3))]
        s = summarize_port_stats(rows)[1]
        self.assertEqual(s["rx_max"], 800)          # 1000 bytes in 10 s; the cleared interval is skipped
        self.assertEqual(s["errors"], 3)
        self.assertEqual(s["up"], 100)

    def test_form_wraps_info_and_submits(self):
        from unicli.tui.forms import ENTER, Field, Form, info
        got = {}
        f = Form("t", [info("word " * 30), Field("n", "name", "a"), Field("b", "flag", False, "bool")],
                 lambda v: got.update(v) or None, width=40)
        self.assertGreater(sum(1 for x in f.fields if x.kind == "info"), 1)
        for ch in ("x", ENTER[0]):
            f.key(ch)
        self.assertTrue(f.closed)
        self.assertEqual(got, {"n": "ax", "b": False})

    def test_template_helpers(self):
        from unicli.tui.templates import config_changes, template_summary
        t = {"description": "office", "model": "USW-Lite-8-PoE", "name": "sw-{n}", "pending": [],
             "config": {"vlans": {"1": {"name": "default"}, "20": {"name": "iot"}}, "stp": {"priority": 4096},
                        "ports": {"8": {"name": "uplink"}, "*": {"native_vlan": 1, "tagged": [20]},
                                  "1-4": {"poe": "auto"}}}}
        rows = template_summary(t)
        self.assertEqual([r[0] for r in rows], ["description", "saved from", "names", "VLANs", "stp",
                                                "every port", "ports 1-4", "port 8"])
        self.assertEqual(dict(rows)["VLANs"], "1 default, 20 iot")
        before = {"vlans": {"1": {"name": "default"}}, "stp": {"priority": 32768},
                  "ports": {str(p): {"native_vlan": 1, "tagged": "all", "poe": "auto"} for p in range(1, 5)}}
        after = {"vlans": {"1": {"name": "default"}, "20": {"name": "iot"}}, "stp": {"priority": 4096},
                 "ports": {str(p): {"native_vlan": 1, "tagged": [20] if p < 4 else "all", "poe": "auto"}
                           for p in range(1, 5)}}
        self.assertEqual(config_changes(before, after), [
            "add VLAN 20 iot", "stp.priority: 32768 → 4096", 'ports 1-3: tagged all → [20]'])
        self.assertEqual(config_changes(before, before), [])

    def test_enter_on_device_does_not_hang(self):
        # key() holds the model lock while the tab handles the key; Enter on an
        # adopted device selects it, which takes the lock again
        import threading
        from types import SimpleNamespace
        from unicli.tui import Model
        from unicli.tui.app import TUI
        from unicli.tui.views import DevicesView
        ui = TUI.__new__(TUI)
        ui.m, ui.overlay, ui.tab, ui.roles = Model(), None, 0, {}
        ui.poller = SimpleNamespace(wake=threading.Event())
        ui.views = [DevicesView(ui)]
        ui.m.all_devices = [{"mac": "02:00:00:00:fa:01", "state": "adopted"}]
        t = threading.Thread(target=ui.key, args=(10,), daemon=True)
        t.start()
        t.join(2)
        self.assertFalse(t.is_alive(), "Enter on a device deadlocked the TUI")
        self.assertEqual(ui.m.mac, "02:00:00:00:fa:01")

    def test_clients_view(self):
        import threading
        from types import SimpleNamespace
        from unicli.tui.clients import ClientsView, HostDetails
        from unicli.tui.forms import Confirm, Form
        calls = []
        hosts = [
            {"mac": "02:00:00:00:fa:02", "ip": "192.168.1.20", "name": "printer", "vendor": "Acme", "vlan": "0",
             "network": "lan", "link": "wired", "where": "sw port 3", "at": "sw", "port": 3, "online": True,
             "managed": None,
             "reserved": "192.168.1.20", "mac_auth": None, "dhcp": "fixed", "last_seen": time.time(),
             "seen_by": ["sw"], "random": False, "ssid": None, "band": None, "signal": None},
            {"mac": "02:00:00:00:fa:01", "ip": "192.168.1.9", "name": "phone", "vendor": None, "vlan": "0",
             "network": "lan", "link": "wifi", "where": "ap", "at": "ap", "port": None, "online": False,
             "managed": None,
             "reserved": None, "mac_auth": "vlan 20", "dhcp": "dynamic", "last_seen": time.time() - 9000,
             "seen_by": ["ap"], "random": True, "ssid": "home", "band": "5g", "signal": -60}]

        class App:
            overlay = None
            said = ""
            poller = SimpleNamespace(wake=threading.Event())

            def call(self, method, **p):
                calls.append((method, p))
                if method == "host_reserve":
                    return {"mac": p["mac"], "ip": p["ip"], "network": "0", "name": p["name"]}
                if method == "host_mac_auth":
                    return {"mac": p["mac"], "name": p["name"], "vlan": p["vlan"], "added": True}
                if method == "host_history":
                    return [{"ts": 1797500000, "kind": "moved", "old": "ap1", "new": "ap", "mac": p["mac"]}]
                if method == "host_label":
                    return {"mac": p["mac"], "label": p["label"] or None, "old": None, "acked": 0}
                if method == "alerts":
                    return [{"id": 1, "kind": "new-host", "mac": "02:00:00:00:fa:03", "message": "new device x"}]
                if method == "alert_ack":
                    return {"acked": 1, "open": 0}
                return {}

            def say(self, text, attr=0, sticky=False):
                self.said = text
        app = App()
        app.s = SimpleNamespace(size=(40, 120))
        v = ClientsView(app)
        v.hosts, v.loaded_at = hosts, time.time()
        self.assertEqual([h["name"] for h in v.rows()], ["phone", "printer"])  # by IP
        v.key("s")                                                              # by name
        self.assertEqual([h["name"] for h in v.rows()], ["phone", "printer"])
        v.key("S")
        self.assertEqual([h["name"] for h in v.rows()], ["printer", "phone"])
        v.key("o")                                                              # online only
        self.assertEqual([h["name"] for h in v.rows()], ["printer"])
        v.key("o")
        v.key("w")                                                              # Wi-Fi only
        self.assertEqual([h["name"] for h in v.rows()], ["phone"])
        v.key("w"), v.key("w")
        v.filter = "acme"
        self.assertEqual([h["name"] for h in v.rows()], ["printer"])
        v.filter = ""
        v.sel = 1                                                               # phone (reversed name sort)
        v.key(10)
        self.assertIsInstance(app.overlay, HostDetails)
        app.overlay.key("d")                                                    # from the details: reserve
        self.assertIsInstance(app.overlay, Form)
        app.overlay.values["ip"] = "192.168.1.50"
        self.assertIsNone(app.overlay.submit_fn(app.overlay.values))
        acts = lambda: [c for c in calls if c[0] not in ("hosts", "hosts_new", "alerts")]  # noqa: E731 -- reloads
        self.assertEqual(acts()[-1], ("host_reserve", {"mac": "02:00:00:00:fa:01", "ip": "192.168.1.50",
                                                      "name": "phone", "network": "untagged"}))
        v.key("D")                                                              # phone has no reservation
        self.assertIn("no DHCP reservation", app.said)
        app.overlay = None
        v.key("m")
        self.assertEqual(app.overlay.values["vlan"], "20")                      # its current VLAN
        app.overlay.values["vlan"] = ""
        app.overlay.submit_fn(app.overlay.values)
        self.assertEqual(acts()[-1][1]["vlan"], None)
        v.key("M")
        self.assertIsInstance(app.overlay, Confirm)
        app.overlay.key("y")
        self.assertEqual(acts()[-1], ("host_mac_auth_remove", {"mac": "02:00:00:00:fa:01"}))
        # explicit "where": pick the device (most hosts first), then for a switch with several ports a port
        import curses
        from unicli.tui.clients import Picker
        hosts.append({**hosts[0], "mac": "02:00:00:00:fa:03", "ip": "192.168.1.30", "name": "nas", "port": 4,
                      "where": "sw port 4"})
        v.sel, app.overlay = 0, None
        v.key("a")
        self.assertIsInstance(app.overlay, Picker)
        self.assertEqual([x[0] for x in app.overlay.items], ["sw", "ap"])
        app.overlay.key(10)                                                    # sw
        self.assertEqual([x[0] for x in app.overlay.items], [None, 3, 4])      # all ports, 3, 4
        app.overlay.key(curses.KEY_DOWN)
        app.overlay.key(curses.KEY_DOWN)
        app.overlay.key(10)                                                    # port 4
        self.assertEqual([h["name"] for h in v.rows()], ["nas"])
        v.key("a")                                                             # again: clears it
        self.assertEqual(len(v.rows()), 3)
        app.overlay = None
        v.key("a")
        app.overlay.key(curses.KEY_DOWN)
        app.overlay.key(10)                                                    # ap: Wi-Fi, no port step
        self.assertEqual([h["name"] for h in v.rows()], ["phone"])
        v.key("h")
        self.assertIn("moved", app.overlay.lines[0][0])
        self.assertIn("ap1 → ap", app.overlay.lines[0][0])
        v.new_macs = {"02:00:00:00:fa:03"}
        v.key("a")
        v.key("n")
        self.assertEqual([h["name"] for h in v.rows()], ["nas"])
        v.key("n")
        # alerts: ! filter, k acknowledges; e sets a friendly name
        v.load_alerts()
        self.assertEqual(v.open_alerts, 1)
        v.key("!")
        self.assertEqual([h["name"] for h in v.rows()], ["nas"])
        app.overlay = None
        v.key("x")
        self.assertEqual(acts()[-1], ("alert_ack", {"mac": "02:00:00:00:fa:03"}))
        v.key("e")
        self.assertIsInstance(app.overlay, Form)
        app.overlay.values["label"] = "NAS in closet"
        app.overlay.submit_fn(app.overlay.values)
        self.assertEqual(acts()[-1], ("host_label", {"mac": "02:00:00:00:fa:03", "label": "NAS in closet"}))

    def test_templates_view(self):
        from unicli.tui.forms import Confirm, Form
        from unicli.tui.templates import TemplatesView
        calls = []
        tpl = {"description": "d", "config": {"vlans": {"1": {"name": "default"}, "20": {"name": "iot"}},
                                              "ports": {"*": {"tagged": [20]}}}, "pending": []}
        cur = {"vlans": {"1": {"name": "default"}}, "ports": {"1": {"tagged": "all"}}}

        class App:
            roles = {"unifi": "switch", "omada-eap": "ap"}
            overlay = None
            said = ""

            def call(self, method, **p):
                calls.append((method, p))
                if method == "templates":
                    return {"office": tpl}
                if method == "get_config":
                    return cur
                if method == "template_apply":
                    return {"mac": "m1", "config": {"vlans": tpl["config"]["vlans"], "ports": {"1": {"tagged": [20]}}},
                            "warnings": []}
                return {}

            def change(self, label, method, **p):
                calls.append((method, p))

            def say(self, text, attr=0, sticky=False):
                self.said = text

        class Scr:
            size = (30, 100)
            lines = []

            def put(self, y, x, s, attr=0, maxw=None):
                self.lines.append(s)
                return x + len(s)
        app = App()
        app.s = Scr()
        app.m = type("M", (), {"device": {"mac": "m1", "name": "sw1", "driver": "unifi"}, "adopted": True})()
        v = TemplatesView(app)
        v.templates = app.call("templates")
        v.loaded_at = time.time()
        v.draw(2, 25, 100)
        self.assertTrue(any("office" in ln for ln in app.s.lines))
        self.assertTrue(any("tagged [20]" in ln for ln in app.s.lines))
        v.key(10)  # Enter: preview, then confirm
        self.assertIsInstance(app.overlay, Confirm)
        self.assertIn("  add VLAN 20 iot", app.overlay.lines)
        app.overlay.key("y")
        self.assertEqual(calls[-1], ("template_apply", {"name": "office", "device": "m1"}))
        v.key("s")
        self.assertIsInstance(app.overlay, Form)
        app.m.device = {"mac": "m2", "name": "ap", "driver": "omada-eap"}
        app.overlay = None
        v.key("a")  # not a switch
        self.assertIsNone(app.overlay)
        self.assertIn("templates are for switches", app.said)


class ShellTest(unittest.TestCase):
    class FakeBackend:
        mode = "service"
        dev = {"mac": "aa:bb:cc:00:00:01", "name": "core", "model": "US8P60", "ip": "10.0.0.2",
               "state": "adopted"}

        def call(self, method, **p):
            if method == "devices":
                return [self.dev, {"mac": "aa:bb:cc:00:00:02", "name": "", "model": "US8", "ip": "10.0.0.3",
                                   "state": "pending"}]
            if method == "device":
                return self.dev
            if method == "ports":
                return [{"port": n, "name": f"Port {n}", "up": n == 1, "speed": 1000} for n in (1, 2, 3)]
            if method == "get_config":
                return {"name": "core", "stp": {"priority": 32768}, "vlans": {"1": {"name": "default"},
                        "20": {"name": "iot"}}, "lags": {"1": {"ports": [2, 3]}},
                        "acl": {"ip": [{"action": "deny", "proto": "ip", "src": "any", "dst": "10.0.0.9"}],
                                "mac": []}}
            raise AssertionError(method)

        def close(self):
            pass

    def shell(self):
        from unicli import cli
        from unicli.shell import Shell
        a = cli.build_parser().parse_args([])
        return Shell(cli.App(a, self.FakeBackend(), None))

    def test_completion(self):
        sh = self.shell()
        c = sh.candidates
        self.assertIn("ports", c("", "po"))
        self.assertEqual(sorted(c("", "stat")), ["stats", "status"])
        self.assertEqual(c("", "tu"), ["tui "])
        self.assertEqual(c("-j ", "dev"), ["devices "])
        self.assertIn("core", c("port ", ""))
        self.assertEqual(c("adopt ", "")[0], "aa:bb:cc:00:00:02")  # pending device first
        self.assertEqual(c("port core ", ""), ["1", "2", "3"])
        self.assertEqual(c("port core 2 --poe ", "o"), ["off "])
        self.assertEqual(c("port core 2 --tagged ", "1,"), ["1,20"])
        self.assertEqual(c("port core 2 ", "--native-vlan="),
                         ["--native-vlan=none", "--native-vlan=1", "--native-vlan=20"])
        self.assertEqual(c("port core 2 ", "--t"), ["--tagged "])
        self.assertEqual(c("vlan remove core ", ""), ["1", "20"])
        self.assertEqual(c("lag remove core ", ""), ["1 "])
        self.assertEqual(c("acl remove core ip ", ""), ["1 "])
        self.assertEqual(c("config set core ", "stp."), ["stp.priority="])
        self.assertEqual(c("help ", "rebo"), ["reboot "])
        # a free-text value: nothing to insert, but the syntax is shown
        self.assertEqual(len(c("port core 2 --name ", "")), 2)
        self.assertIn("--name", sh.hint)

    def test_execute(self):
        sh = self.shell()
        self.assertIsNone(sh.execute("exit"))
        self.assertEqual(sh.execute("frobnicate"), 2)
        self.assertEqual(sh.execute("port core 2 --tagged x"), 2)
        self.assertEqual(sh.execute("'unterminated"), 2)


class UpgradeWaitTest(unittest.TestCase):
    """unicli upgrade waits until the device runs again, not just until it has the image."""
    MAC = "02:00:00:00:fa:01"

    class Backend:
        mode = "service"

        def __init__(self, versions, restart_at=None):
            self.versions, self.restart_at, self.calls = list(versions), restart_at, 0

        def call(self, method, **kw):
            if method == "device":
                self.calls += 1
                v = self.versions.pop(0) if len(self.versions) > 1 else self.versions[0]
                return {"mac": UpgradeWaitTest.MAC, "version": v, "online": True}
            if method == "upgrade":
                return {"mac": UpgradeWaitTest.MAC}
            if method == "firmware_config":
                return {"fetch": "controller", "keep": 5, "cache": []}
            if method == "firmware_fetch":
                return {"name": "0123456789abcdef-fw.bin", "size": 1 << 20, "sha256": "ab" * 32, "cached": False}
            if method == "wait":
                return {"ok": True, "status": "in sync"}
            if method == "events":
                ts = 1e12 if self.restart_at is not None and self.calls >= self.restart_at else 0
                return [{"kind": "restarted", "ts": ts}]
            raise AssertionError(method)

    def run_cli(self, be):
        import io
        from contextlib import redirect_stderr
        from unicli import cli
        a = cli.build_parser().parse_args(["upgrade", self.MAC, "--url", "http://x/fw.bin"])
        app = cli.App(a, be, None)
        err = io.StringIO()
        with redirect_stderr(err):
            cli.cmd_upgrade(app)
        return app.rc, err.getvalue()

    def test_waits_for_new_version(self):
        # before, then still old twice while it flashes, then the new version
        rc, out = self.run_cli(self.Backend(["1.0", "1.0", "1.0", "1.1"]))
        self.assertEqual(rc, 0)
        self.assertIn("now running 1.1", out)
        self.assertNotIn("upgrade: done\n", out.replace("now running", ""))

    def test_several_devices_one_fetch(self):
        import io
        from contextlib import redirect_stderr
        from unicli import cli
        calls = []

        class Be:
            mode = "service"
            ver: dict = {}

            def call(self, method, **kw):
                calls.append((method, kw))
                if method == "device":
                    mac = {"ap1": "02:00:00:00:fa:01", "ap2": "02:00:00:00:fa:02"}.get(kw["device"], kw["device"])
                    n = Be.ver[mac] = Be.ver.get(mac, 0) + 1
                    return {"mac": mac, "name": kw["device"], "version": "1.0" if n < 3 else "1.1", "online": True}
                if method == "firmware_config":
                    return {"fetch": "controller"}
                if method == "firmware_fetch":
                    return {"name": "x-fw.bin", "size": 1 << 20, "sha256": "ab" * 32, "cached": False}
                if method == "upgrade":
                    return {"mac": kw["device"]}
                if method == "wait":
                    return {"ok": True, "status": "in sync"}
                if method == "events":
                    return []
                raise AssertionError(method)
        a = cli.build_parser().parse_args(["upgrade", "ap1", "ap2", "--url", "http://x/fw.bin"])
        app = cli.App(a, Be(), None)
        with redirect_stderr(io.StringIO()):
            cli.cmd_upgrade(app)
        self.assertEqual(app.rc, 0)
        self.assertEqual([m for m, _ in calls].count("firmware_fetch"), 1)
        ups = [kw for m, kw in calls if m == "upgrade"]
        self.assertEqual([u["device"] for u in ups], ["02:00:00:00:fa:01", "02:00:00:00:fa:02"])
        self.assertTrue(all(u["fetch"] == "controller" for u in ups))
        with self.assertRaises(SystemExit):
            with redirect_stderr(io.StringIO()):
                cli.build_parser().parse_args(["upgrade", "ap1", "--url", "u", "--fetch", "nobody"])

    def test_restart_without_new_version(self):
        rc, out = self.run_cli(self.Backend(["1.0"], restart_at=3))
        self.assertEqual(rc, 3)
        self.assertIn("still reports 1.0", out)


class SiteKeyTest(unittest.TestCase):
    MAC = "ac:8b:a9:00:00:42"

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def key(self, name="site.key"):
        from unicli import sitekey
        path = os.path.join(self.tmp.name, name)
        sitekey.generate(path)
        return path

    def controller(self, name, key_path=None, site_adopt=True):
        from unicli.controller import Controller
        from unicli.settings import Settings
        from unicli.store import Store
        d = os.path.join(self.tmp.name, name)
        os.makedirs(d)
        st = Settings(state_dir=d, inform_host="10.0.0.1", site_key_file=key_path or "", site_adopt=site_adopt)
        store = Store(st.db_path)
        self.addCleanup(store.close)
        return Controller(st, store)

    def inform(self, ctl, key: bytes, cfgversion="0" * 16):
        payload = {"mac": self.MAC, "model": "US8P60", "model_display": "USW-Lite-8-PoE", "ip": "10.0.0.5",
                   "hostname": "sw", "version": "7.6.11", "cfgversion": cfgversion, "uptime": 100,
                   "port_table": [{"port_idx": 1, "up": True, "speed": 1000, "name": "Port 1"}]}
        raw = inform.encode(self.MAC, json.dumps(payload).encode(), key, gcm=True)
        resp = ctl.drivers["unifi"].handle_inform(raw, "10.0.0.5")
        return None if resp is None else json.loads(inform.decode(resp, key).payload)

    def test_derivation(self):
        from unicli import sitekey
        path = self.key()
        a, b = sitekey.SiteKey.load(path), sitekey.SiteKey.load(path)
        self.assertEqual(a.authkey(self.MAC), b.authkey(self.MAC.upper()))
        self.assertEqual(len(a.authkey(self.MAC)), 32)
        self.assertNotEqual(a.authkey(self.MAC), a.authkey("ac:8b:a9:00:00:43"))
        self.assertEqual(a.ssh_creds(), b.ssh_creds())
        self.assertEqual(a.fingerprint, b.fingerprint)
        other = sitekey.SiteKey.load(self.key("other.key"))
        self.assertNotEqual(a.authkey(self.MAC), other.authkey(self.MAC))
        os.chmod(path, 0o644)
        with self.assertRaises(sitekey.SiteKeyError):
            sitekey.SiteKey.load(path)
        with self.assertRaises(sitekey.SiteKeyError):
            sitekey.generate(path)  # never overwrites by accident

    def test_other_pod_takes_over(self):
        from unicli import sitekey
        path = self.key()
        derived = bytes.fromhex(sitekey.SiteKey.load(path).authkey(self.MAC))
        pod_b = self.controller("b", path)
        resp = self.inform(pod_b, derived)  # adopted by pod A, now plugged into pod B
        dev = pod_b.store.get_device(self.MAC)
        self.assertEqual(dev["state"], "adopted")
        self.assertEqual(bytes.fromhex(dev["authkey"]), derived)
        # and it gets pod B's configuration straight away
        self.assertEqual(resp["_type"], "setparam")
        self.assertIn("system_cfg", resp)
        self.assertIn("users.1.password=" + pod_b.device_creds()["hash"], resp["system_cfg"])
        # without takeover the device waits as pending
        pod_c = self.controller("c", path, site_adopt=False)
        self.inform(pod_c, derived)
        self.assertEqual(pod_c.store.get_device(self.MAC)["state"], "pending")
        # a controller without the key cannot read it at all
        self.assertIsNone(self.inform(self.controller("d"), derived))

    def test_existing_device_is_rekeyed(self):
        from unicli import sitekey
        path = self.key()
        ctl = self.controller("a", path)
        old = os.urandom(16)
        ctl.store.upsert_device(self.MAC, state="adopted", authkey=old.hex(), adopted_at=1)
        resp = self.inform(ctl, old)
        self.assertEqual(resp["_type"], "setparam")
        new = sitekey.SiteKey.load(path).authkey(self.MAC)
        self.assertIn(f"authkey={new}", resp["mgmt_cfg"])
        self.assertNotIn("system_cfg", resp)
        self.inform(ctl, bytes.fromhex(new))  # the device switched keys
        self.assertEqual(ctl.store.get_device(self.MAC)["authkey"], new)
        self.assertIn("rekeyed", [e["kind"] for e in ctl.store.events(10, self.MAC)])

    def test_no_site_key_keeps_random_keys(self):
        ctl = self.controller("a")
        self.assertIsNone(ctl.site)
        self.assertNotEqual(ctl.drivers["unifi"].new_authkey(self.MAC), ctl.drivers["unifi"].new_authkey(self.MAC))


class DriverTest(unittest.TestCase):
    """The core with a controller-initiated driver (the shape of an SSH/SNMP
    managed switch), and the UniFi driver's handling of neutral commands."""

    MAC = "00:5f:67:00:00:01"

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def controller(self, drivers=("unifi",)):
        from unicli.controller import Controller
        from unicli.settings import Settings
        from unicli.store import Store
        st = Settings(state_dir=self.tmp.name, inform_host="10.0.0.1", drivers=list(drivers))
        store = Store(st.db_path)
        self.addCleanup(store.close)
        return Controller(st, store)

    def fake_driver(self):
        from unicli import drivers
        from unicli.drivers.base import Driver, port_status

        class Fake(Driver):
            name, title = "fake", "Fake"
            capabilities = frozenset({"reboot", "vlans", "poe", "clear_counters"})
            poe_modes = ("auto", "off")
            applied: dict = {}
            ran: list = []

            def discover(self, timeout):
                self.ctl.on_discovery({"mac": DriverTest.MAC, "ip": "10.0.0.9", "seen": __import__("time").time(),
                                       "model": "SW8", "model_display": "Fake 8", "version": "1.0"}, self.name)

            def adopt(self, dev, host, username, password):
                with self.ctl.lock:
                    self.store.upsert_device(dev["mac"], state="adopted", adopted_at=1)
                self.poll(dev["mac"])
                return {"mac": dev["mac"]}

            def poll(self, mac):
                with self.ctl.lock:
                    raw = {"ports": [[1, True, 1000, True], [2, False, 0, False]], "cfg": self.applied.get(mac),
                           "uptime": getattr(self, "uptime", 5)}
                    self.ctl.observe(mac, raw, hostname="fake-sw", cfgversion=self.applied.get(mac))

            def ports(self, dev):
                return [port_status(port=i, up=up, speed=sp, poe_capable=poe, rx_bytes=10 * i,
                                    macs=[{"mac": "aa:bb:cc:00:00:0%d" % i, "vlan": 1}] if up else [])
                        for i, up, sp, poe in self.raw(dev).get("ports", [])]

            def info(self, dev):
                return {"hostname": "fake-sw", "uptime": self.raw(dev).get("uptime", 5), "cpu": 3}

            def desired_version(self, dev):
                text = json.dumps(self.ctl.cfg(dev), sort_keys=True)
                return __import__("hashlib").sha256(text.encode()).hexdigest()[:16]

            def changed(self, mac):  # push: apply right away
                with self.ctl.lock:
                    for cmd in self.store.pending_commands(mac):
                        self.ran.append(json.loads(cmd["payload"]))
                        self.store.mark_sent(cmd["id"])
                    self.applied[mac] = self.desired_version(self.store.get_device(mac))
                self.poll(mac)

        drivers.REGISTRY["fake"] = Fake
        self.addCleanup(drivers.REGISTRY.pop, "fake")
        return Fake

    def test_restart_detected(self):
        """A device whose uptime went back restarted, even if it was never
        seen offline."""
        self.fake_driver()
        ctl = self.controller(("unifi", "fake"))
        ctl.drivers["unifi"].discover = lambda timeout: None
        ctl.api_discover(0.1)
        ctl.api_adopt(self.MAC)
        drv = ctl.drivers["fake"]
        for up in (1000, 1060, 12, 70, 50):   # 50 after 70: jitter, not a restart
            drv.uptime = up
            drv.poll(self.MAC)
        evs = [e for e in ctl.api_events(device=self.MAC) if e["kind"] == "restarted"]
        self.assertEqual([e["message"] for e in evs], ["device restarted (up 0m12s; it had been up 17m40s)"])

    def test_controller_initiated_driver(self):
        from unicli.controller import APIError
        Fake = self.fake_driver()
        ctl = self.controller(("unifi", "fake"))
        ctl.drivers["unifi"].discover = lambda timeout: None  # no real devices on the test's network
        found = ctl.api_discover(0.1)
        self.assertEqual([(d["mac"], d["driver"], d["state"]) for d in found], [(self.MAC, "fake", "pending")])
        ctl.api_adopt(self.MAC)
        dev = ctl.api_device(self.MAC)
        self.assertEqual((dev["driver"], dev["name"], dev["cpu"], dev["ports"]), ("fake", "fake-sw", 3, 2))
        self.assertEqual(dev["capabilities"], ["clear_counters", "poe", "reboot", "vlans"])
        # the default configuration comes from the driver's port list
        cfg = ctl.api_get_config(self.MAC)
        self.assertEqual((cfg["ports"]["1"]["poe"], cfg["ports"]["2"]["poe"]), ("auto", None))
        ctl.api_set_vlan(self.MAC, 20, "iot")
        ctl.api_set_port(self.MAC, 1, {"native_vlan": 20, "tagged": "none"})
        self.assertEqual(ctl.api_wait(self.MAC, timeout=1)["status"], "in sync")
        ports = ctl.api_ports(self.MAC)
        self.assertEqual((ports[0]["up"], ports[0]["vlans"], ports[1]["vlans"]),
                         (True, {"20": "untagged"}, {"1": "untagged", "20": "tagged"}))
        self.assertEqual([c["mac"] for c in ctl.api_clients(self.MAC)], ["aa:bb:cc:00:00:01"])
        # capabilities are enforced before anything is queued or stored
        ctl.api_reboot(self.MAC)
        ctl.api_clear_counters(self.MAC)
        self.assertEqual(Fake.ran, [{"action": "reboot"}, {"action": "clear_counters", "port": None}])
        for call in (lambda: ctl.api_locate(self.MAC), lambda: ctl.api_power_cycle(self.MAC, 1),
                     lambda: ctl.api_set_section(self.MAC, "mirror", {"source": 1, "destination": 2}),
                     lambda: ctl.api_set_port(self.MAC, 1, {"poe": "pasv24"})):
            with self.assertRaises(APIError):
                call()
        # forgetting without a reset capability just removes it
        self.assertTrue(ctl.api_forget(self.MAC)["removed"])

    def test_unknown_driver(self):
        with self.assertRaises(ValueError):
            self.controller(("unifi", "nosuch"))

    def test_disabled_driver_device(self):
        from unicli.controller import APIError
        ctl = self.controller()
        ctl.store.upsert_device(self.MAC, driver="gone", state="adopted")
        self.assertEqual(ctl.api_devices()[0]["driver"], "gone")  # still listed
        with self.assertRaises(APIError):
            ctl.api_device(self.MAC)

    def test_unifi_command_messages(self):
        from unicli.drivers.unifi import UniFiDriver
        m = UniFiDriver.message
        self.assertEqual(m({"action": "locate", "on": False}), {"_type": "cmd", "cmd": "unset-locate"})
        self.assertEqual(m({"action": "power_cycle", "port": 3}), {"_type": "cmd", "cmd": "power-cycle", "port": 3})
        self.assertEqual(m({"action": "reset"}), {"_type": "setdefault"})
        self.assertEqual(m({"action": "upgrade", "url": "u", "md5sum": None}), {"_type": "upgrade", "url": "u"})
        self.assertEqual(m({"_type": "reboot", "reboot_type": "soft"}), {"_type": "reboot", "reboot_type": "soft"})
        from unicli.drivers.base import describe
        self.assertEqual([describe(c) for c in ({"action": "locate", "on": False}, {"action": "power_cycle", "port": 3},
                                                {"_type": "cmd", "cmd": "set-locate"})],
                         ["locate off", "power-cycle port 3", "set-locate"])
        ctl = self.controller()
        mac = "ac:8b:a9:00:00:42"
        ctl.store.upsert_device(mac, state="adopted", last_inform=json.dumps(
            {"port_table": [{"port_idx": 1}, {"port_idx": 2}]}))
        ctl.api_clear_counters(mac)  # firmware cannot clear all at once: one per port
        self.assertEqual([json.loads(c["payload"]) for c in ctl.store.pending_commands(mac)],
                         [{"action": "clear_counters", "port": 1}, {"action": "clear_counters", "port": 2}])

    def test_old_database_gets_driver_column(self):
        import sqlite3
        from unicli.store import Store
        path = os.path.join(self.tmp.name, "old.db")
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE devices (mac TEXT PRIMARY KEY, name TEXT, state TEXT)")
        db.execute("INSERT INTO devices VALUES ('ac:8b:a9:00:00:01', 'sw', 'adopted')")
        db.commit()
        db.close()
        st = Store(path)
        self.addCleanup(st.close)
        self.assertEqual(st.get_device("ac:8b:a9:00:00:01")["driver"], "unifi")


class FakeEAP:
    """Just enough of an EAP670 in standalone mode."""

    def __init__(self):
        self.rows = {r: [self.row(1, "home", "secret-1"), self.row(2, "home-iot", "secret-2")] for r in (0, 1)}
        self.vlan = {}
        self.writes = []

    @staticmethod
    def row(key, name, pw):
        return {"key": key, "ssidname": name, "vlanid": 0, "ssidbcast": 1, "guest": 0, "portal": 0,
                "securityMode": 3, "psk_version": 2, "psk_cipher": 3, "psk_key": pw, "psk_key_update": 0,
                "limit": False}

    def device(self):
        return {"deviceName": "EAP670-X", "deviceModel": "EAP670", "firmwareVersion": "1.0.9", "mac": "F0-A7-31-00-00-01",
                "uptime": "1 days 01:00:00", "cpu": 5, "memory": 50,
                "lan_port_list": [{"status": "2500Mbps - FD", "name": "LAN Port"}]}

    def ssids(self, r):
        return [dict(x) for x in self.rows[r]]

    def radios(self):
        return {0: {"status": "on", "channel": 0, "txpower": 25}, 1: {"status": "on", "channel": 0, "txpower": 28}}

    def clients(self):
        return [{"MAC": "AA-BB-CC-00-00-01", "IP": "10.99.0.100", "SSID": "unicli-test", "Radio": 1}]

    def read(self, name, **kw):
        return {"rx_bytes": 10, "tx_bytes": 20}

    def load(self, name, **kw):
        assert name == "wireless.vlan"
        return [{"ssidname": s["ssidname"], "band": r, "vlan": int(bool(self.vlan.get((s["ssidname"], r)))),
                 "vlan_id": self.vlan.get((s["ssidname"], r), 0)} for r in (0, 1) for s in self.rows[r]]

    def ssid_insert(self, r, row, index=0):
        self.writes.append(("insert", r, row["ssidname"]))
        self.rows[r].append({**row, "key": max(x["key"] for x in self.rows[r]) + 1})

    def ssid_update(self, r, old, row, index):
        self.writes.append(("update", r, row["ssidname"]))
        self.rows[r][index] = row

    def ssid_remove(self, r, key, index):
        self.writes.append(("remove", r, key))
        self.rows[r] = [x for x in self.rows[r] if x["key"] != key]

    def call(self, name, operation, **kw):
        assert (name, operation) == ("wireless.vlan", "save")
        self.writes.append(("vlans",))
        names, bands = kw["ssidName"].split("\n"), kw["band"].split("\n")
        for n, b, v, vid in zip(names, bands, kw["vlan"].split("\n"), kw["vlan_id"].split("\n")):
            self.vlan[(n, int(b))] = int(vid) if v == "1" else 0
        return {"success": True}

    def logout(self):
        pass

    def firmware_upgrade(self, image, filename):
        self.writes.append(("firmware", filename, len(image)))

    def reboot(self):
        self.writes.append(("reboot",))


class FakeOPNsense:
    """Just enough of the OPNsense API and the assignment helper."""

    def __init__(self):
        self.vlans, self.assigned, self.ranges, self.rules = [], {}, [], []
        self.nat, self.ndp = [], []
        self.listen = ["lan"]
        self.calls = []
        self.fdb = []
        self.lan_bridge = False   # igc1 (opt1) a member of bridge0 = lan 192.168.1.1/24
        self.hosts = []
        self.kea = {"enabled": "0", "interfaces": [], "subnets": [], "reservations": []}
        self.kea_installed = True
        self.n = 0
        self.leases = {"dnsmasq": [], "kea": []}
        self.logs = {"dnsmasq": [], "kea": []}
        self.clock = None   # "Thu Dec 17 11:54:59 UTC 2026"

    def bridge_fdb(self):
        return self.fdb

    def call(self, path, data=None):
        if path == "interfaces/overview/interfacesInfo":
            return {"rows": [{"device": "igc1", "is_physical": True, "status": "up", "media": "2500Base-T <full-duplex>",
                              "identifier": "opt1", "description": "WLAN", "ipv4": []}] + [
                {"device": dev, "identifier": n, "ipv4": [{"ipaddr": f"{a['ipaddr']}/{a['subnet']}"}]}
                for n, a in self.assigned.items() for dev in [a["device"]]] + (
                [{"device": "bridge0", "identifier": "lan", "ipv4": [{"ipaddr": "192.168.1.1/24"}]}]
                if self.lan_bridge else [])}
        if path == "interfaces/bridge_settings/searchItem":
            return {"rows": [{"bridgeif": "bridge0", "members": "opt1,opt2"}] if self.lan_bridge else []}
        if path == "interfaces/vlan_settings/searchItem":
            return {"rows": [dict(v) for v in self.vlans]}
        if path == "dnsmasq/settings/get":
            return {"dnsmasq": {"interface": {k: {"selected": 1} for k in self.listen}}}
        if path == "dnsmasq/settings/searchRange":
            return {"rows": [dict(r) for r in self.ranges]}
        if path == "dnsmasq/settings/searchHost":
            return {"rows": [dict(h) for h in self.hosts]}
        if path == "dnsmasq/leases/search":
            return {"rows": [dict(r) for r in self.leases["dnsmasq"]]}
        if path == "kea/leases4/search" and self.kea_installed:
            return {"rows": [dict(r) for r in self.leases["kea"]]}
        if path.startswith("diagnostics/log/core/"):
            q = (data or {}).get("searchPhrase", "")
            rows = [r for r in self.logs[path.split("/")[-1]] if q.lower() in r["line"].lower()]
            return {"rows": rows[::-1][:int((data or {}).get("rowCount", 100))], "total": len(rows)}
        if path == "diagnostics/system/systemTime" and self.clock:
            return {"datetime": self.clock}
        if path == "dnsmasq/service/status":
            return {"status": "running"}
        if path.startswith("kea/") and not self.kea_installed:
            from unicli.drivers.opnsense.client import OPNsenseError
            raise OPNsenseError(f"{path}: HTTP 404", 404)
        if path == "kea/dhcpv4/get":
            return {"dhcpv4": {"general": {"enabled": self.kea["enabled"], "interfaces": {
                k: {"value": k, "selected": int(k in self.kea["interfaces"])} for k in
                ["lan", "opt1"] + list(self.assigned)}}}}
        if path == "kea/service/status":
            return {"status": "running" if self.kea["enabled"] == "1" else "disabled"}
        if path.startswith("kea/dhcpv4/getSubnet/"):
            x = next(x for x in self.kea["subnets"] if x["uuid"] == path.split("/")[-1])
            od = x.get("option_data") or {}
            return {"subnet4": {"ping_check": x.get("ping_check", "0"), "option_data": {
                k: {v: {"value": v, "selected": 1}} if v else {"": {"value": "", "selected": 0}}
                for k, v in (("routers", od.get("routers")), ("domain_name_servers", od.get("domain_name_servers")))}}}
        if path == "kea/dhcpv4/searchSubnet":
            return {"rows": [dict(x) for x in self.kea["subnets"]]}
        if path == "kea/dhcpv4/searchReservation":
            return {"rows": [dict(x) for x in self.kea["reservations"]]}
        if path == "firewall/filter/searchRule":
            return {"rows": [dict(r) for r in self.rules]}
        if path == "firewall/d_nat/searchRule":
            return {"rows": [dict(r) for r in self.nat]}
        if path == "diagnostics/interface/getNdp":
            return [dict(x) for x in self.ndp]
        if path == "diagnostics/system/systemInformation":
            return {"name": "fw", "versions": ["OPNsense 25.7"]}
        if path in ("diagnostics/system/systemTime", "diagnostics/system/systemResources",
                    "diagnostics/traffic/interface"):
            return {}
        if path == "diagnostics/interface/get_interface_statistics":
            return {"statistics": {"[WLAN] (igc1) / x": {"name": "igc1", "network": "<Link#4>",
                                                          "received-packets": 10, "sent-packets": 20,
                                                          "received-bytes": 1000, "sent-bytes": 2000}}}
        if path == "diagnostics/interface/getArp":
            return [dict(a) for a in getattr(self, "arp", [])]
        raise AssertionError(path)

    def rows(self, path):
        return self.call(path)["rows"]

    def change(self, path, data=None):
        self.calls.append(path.split("/")[-1] if "/del" not in path else path.split("/")[-2])
        if path.endswith("/service/reconfigure"):
            self.calls.append("applied " + path.split("/")[0])
        if path == "interfaces/vlan_settings/addItem":
            v = data["vlan"]
            self.vlans.append({"uuid": f"v{v['tag']}", "if": v["if"], "tag": v["tag"], "descr": v["descr"],
                               "vlanif": f"vlan0{len(self.vlans) + 1}"})
        elif path.startswith("interfaces/vlan_settings/delItem/"):
            self.vlans = [v for v in self.vlans if v["uuid"] != path.split("/")[-1]]
        elif path == "dnsmasq/settings/set":
            self.listen = data["dnsmasq"]["interface"].split(",")
        elif path == "dnsmasq/settings/addRange":
            self.ranges.append({**data["range"], "uuid": f"r{len(self.ranges)}"})
        elif path.startswith("dnsmasq/settings/delRange/"):
            self.ranges = [r for r in self.ranges if r["uuid"] != path.split("/")[-1]]
        elif path.startswith("dnsmasq/settings/setRange/"):
            r = next(r for r in self.ranges if r["uuid"] == path.split("/")[-1])
            r.update(data["range"])
        elif path == "dnsmasq/settings/addHost":
            self.n += 1
            self.hosts.append({**data["host"], "uuid": f"h{self.n}"})
        elif path.startswith("dnsmasq/settings/delHost/"):
            self.hosts = [h for h in self.hosts if h["uuid"] != path.split("/")[-1]]
        elif path.startswith("kea/dhcpv4/") and self.kea.get("reject"):
            from unicli.drivers.opnsense.client import OPNsenseError
            raise OPNsenseError(f"{path}: validation failed")
        elif path == "kea/dhcpv4/set":
            g = data["dhcpv4"]["general"]
            self.kea["enabled"] = g["enabled"]
            self.kea["interfaces"] = [x for x in g["interfaces"].split(",") if x]
        elif path == "kea/dhcpv4/addSubnet":
            if data["subnet4"].get("interface"):   # as OPNsense 26.7: needs a match code then
                from unicli.drivers.opnsense.client import OPNsenseError
                raise OPNsenseError("subnet4.match_code: Match code is required")
            self.n += 1
            self.kea["subnets"].append({**data["subnet4"], "uuid": f"k{self.n}"})
            return {"result": "saved", "uuid": f"k{self.n}"}
        elif path.startswith("kea/dhcpv4/setSubnet/"):
            next(x for x in self.kea["subnets"] if x["uuid"] == path.split("/")[-1]).update(data["subnet4"])
        elif path.startswith("kea/dhcpv4/delSubnet/"):
            u = path.split("/")[-1]
            assert not any(r["subnet"] == u for r in self.kea["reservations"]), "subnet still has reservations"
            self.kea["subnets"] = [x for x in self.kea["subnets"] if x["uuid"] != u]
        elif path == "kea/dhcpv4/addReservation":
            self.n += 1
            assert any(x["uuid"] == data["reservation"]["subnet"] for x in self.kea["subnets"])
            self.kea["reservations"].append({**data["reservation"], "uuid": f"kr{self.n}"})
        elif path.startswith("kea/dhcpv4/delReservation/"):
            self.kea["reservations"] = [x for x in self.kea["reservations"] if x["uuid"] != path.split("/")[-1]]
        elif path == "firewall/filter/addRule":
            self.rules.append({**data["rule"], "uuid": f"f{len(self.rules)}"})
        elif path.startswith("firewall/filter/delRule/"):
            self.rules = [r for r in self.rules if r["uuid"] != path.split("/")[-1]]
        elif path == "firewall/d_nat/addRule":
            self.nat.append({**data["rule"], "uuid": f"n{len(self.nat)}"})
        elif path.startswith("firewall/d_nat/delRule/"):
            self.nat = [r for r in self.nat if r["uuid"] != path.split("/")[-1]]
        return {"result": "saved"}

    def assign(self, device, descr, ipaddr, subnet):
        return self.php("assign", device=device, descr=descr, ipaddr=ipaddr, subnet=subnet)["name"]

    def unassign(self, device):
        self.php("unassign", device=device)

    def php(self, op, **a):
        self.calls.append(op)
        if op == "assign":
            n = next((k for k, v in self.assigned.items() if v["device"] == a["device"]),
                     f"opt{len(self.assigned) + 4}")
            self.assigned[n] = {"device": a["device"], "ipaddr": a["ipaddr"], "subnet": a["subnet"], "descr": a["descr"]}
            return {"ok": True, "name": n}
        if op == "unassign":
            self.assigned = {k: v for k, v in self.assigned.items() if v["device"] != a["device"]}
            return {"ok": True}
        raise AssertionError(op)


class SiteNetworkTest(unittest.TestCase):
    """VLANs defined once and converged on router, switch and access point."""

    SW = "ac:8b:a9:00:00:42"

    def setUp(self):
        import tempfile
        from unicli.controller import Controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        st = Settings(state_dir=self.tmp.name, inform_host="10.0.0.1", drivers=["unifi", "opnsense", "omada-eap"])
        self.store = Store(st.db_path)
        self.addCleanup(self.store.close)
        self.ctl = ctl = Controller(st, self.store)
        self.eap, self.opn = FakeEAP(), FakeOPNsense()
        ctl.drivers["omada-eap"].connect = lambda *a: self.eap
        ctl.drivers["opnsense"].api = lambda host: self.opn
        # run background jobs inline
        from unicli.drivers import base
        self._orig = base.run_in_thread
        base.run_in_thread = lambda fn, *a: fn(*a)
        self.addCleanup(setattr, base, "run_in_thread", self._orig)
        ctl.store.upsert_device(self.SW, state="adopted", last_seen=__import__("time").time(), last_inform=json.dumps(
            {"port_table": [{"port_idx": i, "port_poe": False} for i in range(1, 5)]}))
        self.ap = ctl.api_adopt("10.0.0.20", "admin", "pw", driver="omada-eap")["mac"]
        ctl.api_serve(self.ap, "all")
        self.fw = "a8:b8:e0:00:00:01"
        ctl.store.upsert_device(self.fw, driver="opnsense", state="adopted", ip="10.0.0.1")
        ctl.drivers["opnsense"].changed(self.fw)

    def status(self, vid):
        return {d["role"]: (d["state"], d["detail"]) for d in self.ctl.api_network_status()[str(vid)]["devices"]}

    def test_validation(self):
        from unicli import networks
        from unicli.controller import APIError
        n = networks.validate({"20": {"name": "iot", "subnet": "10.20.0.1/24"}})
        self.assertEqual(n["20"]["dhcp"], {"start": "10.20.0.100", "end": "10.20.0.199"})
        for bad in ({"1": {}}, {"0": {"guest": True, "subnet": "10.1.0.1/24"}}, {"20": {"subnet": "10.20.0.0/24"}}, {"20": {"subnet": "10.20.0.1/24"},
                    "30": {"subnet": "10.20.0.129/25"}}, {"20": {"ssids": [{"name": "x", "passphrase": "short"}]}},
                    {"20": {"subnet": "10.20.0.1/24", "dhcp": {"start": "10.20.0.1", "end": "10.20.0.9"}}},
                    {"20": {"ssids": [{"name": "a"}]}, "30": {"ssids": [{"name": "a"}]}}):
            with self.assertRaises(APIError, msg=bad):
                networks.validate(bad)
        self.assertEqual(networks.public({"5": {"ssids": [{"passphrase": "x"}]}})["5"]["ssids"][0]["passphrase"],
                         "(set)")

    def test_untagged_network(self):
        """The untagged network: SSIDs without a tag, the router's untagged
        interface (here a bridge with the trunk in it), switches untouched."""
        from unicli.controller import APIError
        ctl, eap, opn = self.ctl, self.eap, self.opn
        opn.lan_bridge = True
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        eap.vlan[("home", 0)] = 30   # was on a VLAN: comes back off it
        sw_before = ctl.cfg(self.store.get_device(self.SW))["vlans"]
        ctl.api_network_set("untagged", "lan", ssids=[{"name": "home", "passphrase": "home-pass-1"}])
        self.assertEqual(list(ctl.networks()), ["0"])
        self.assertEqual(ctl.cfg(self.store.get_device(self.SW))["vlans"], sw_before)
        self.assertEqual((opn.vlans, opn.ranges), ([], []))
        self.assertEqual((eap.vlan[("home", 0)], eap.vlan[("home", 1)]), (0, 0))
        for drv, mac in ((ctl.drivers["omada-eap"], self.ap), (ctl.drivers["opnsense"], self.fw)):
            drv._run(mac, False)
        st = self.status(0)
        self.assertEqual((st["switch"][0], st["router"][0], st["ap"][0]), ("n/a", "n/a", "ok"))
        # DHCP on the untagged traffic: on the bridge the trunk is in, address checked
        ctl.api_network_set(0, subnet="192.168.1.1/24", dhcp={"start": "192.168.1.100", "end": "192.168.1.199"})
        self.assertEqual([(r["interface"], r["start_addr"], r["description"]) for r in opn.ranges],
                         [("lan", "192.168.1.100", "unicli vlan 0")])
        self.assertEqual((opn.vlans, opn.rules, opn.assigned), ([], [], {}))
        ctl.drivers["opnsense"]._run(self.fw, False)
        self.assertEqual(self.status(0)["router"], ("ok", "lan (bridge0) 192.168.1.1/24, DHCP 192.168.1.100-192.168.1.199 (dnsmasq)"))
        # another address than the router has: refused, not changed
        ctl.api_network_set(0, subnet="192.168.5.1/24", dhcp={"start": "192.168.5.100", "end": "192.168.5.199"})
        err = self.store.get_device(self.fw)["provision_error"]
        self.assertIn("does not change it", err)
        self.assertEqual(opn.ranges[0]["start_addr"], "192.168.1.100")
        # a DHCP range UniCLI did not make on that interface: left alone, refused
        ctl.api_network_set(0, subnet="192.168.1.1/24", dhcp=False)
        self.assertEqual(opn.ranges, [])
        opn.ranges.append({"uuid": "theirs", "interface": "lan", "start_addr": "192.168.1.10",
                           "end_addr": "192.168.1.50", "description": "home"})
        ctl.api_network_set(0, dhcp={"start": "192.168.1.100", "end": "192.168.1.199"})
        self.assertIn("did not make", self.store.get_device(self.fw)["provision_error"])
        self.assertEqual([r["uuid"] for r in opn.ranges], ["theirs"])
        with self.assertRaisesRegex(APIError, "guest"):
            ctl.api_network_set(0, guest=True)
        ctl.api_network_remove("untagged")
        self.assertEqual(ctl.cfg(self.store.get_device(self.SW))["vlans"], sw_before)
        self.assertEqual([r["uuid"] for r in opn.ranges], ["theirs"])

    def test_dhcp_backends(self):
        """dhcp_server=kea: UniCLI's subnet and fixed addresses go to Kea
        (enabled on our interface); back to dnsmasq: Kea's are removed first,
        Kea turned off again (UniCLI turned it on), dnsmasq's made."""
        ctl, opn = self.ctl, self.opn
        drv = ctl.drivers["opnsense"]
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})   # stored before dhcp_server existed
        ctl.api_set(self.fw, "dhcp_server", "kea")
        ctl.api_network_set(20, "iot", subnet="10.20.0.1/24")
        ctl.api_dhcp_reserve(20, "02-00-00-00-fa-01", "10.20.0.20", "printer")
        self.assertEqual(opn.ranges, [])
        (sub,) = opn.kea["subnets"]
        ifn = next(k for k, v in opn.assigned.items() if v["ipaddr"] == "10.20.0.1")
        self.assertNotIn("interface", sub)
        self.assertEqual((sub["subnet"], sub["pools"], sub["option_data"], sub["ping_check"], sub["description"]),
                         ("10.20.0.0/24", "10.20.0.100-10.20.0.199",
                          {"routers": "10.20.0.1", "domain_name_servers": "10.20.0.1"}, "1", "unicli vlan 20"))
        # a subnet without the options (made by an older UniCLI) is corrected
        sub["option_data"] = {}
        opn.calls.clear()
        ctl.api_provision(self.fw)
        self.assertEqual(sub["option_data"]["routers"], "10.20.0.1")
        self.assertEqual([(r["hw_address"], r["ip_address"], r["hostname"], r["subnet"]) for r in opn.kea["reservations"]],
                         [("02:00:00:00:fa:01", "10.20.0.20", "printer", sub["uuid"])])
        self.assertEqual((opn.kea["enabled"], opn.kea["interfaces"]), ("1", [ifn]))
        drv._run(self.fw, False)
        self.assertEqual(self.status(20)["router"][0], "ok")
        self.assertIn("(kea, 1 fixed)", self.status(20)["router"][1])
        d = ctl.api_dhcp()["networks"]["20"]
        self.assertEqual(([(s["backend"], s["ours"], s["active"], s["fixed"]) for s in d["servers"]], d["warnings"]),
                         ([("kea", True, True, 1)], []))
        # a range change is a setSubnet; the reservation stays
        ctl.api_network_set(20, dhcp={"start": "10.20.0.50", "end": "10.20.0.60"})
        self.assertEqual([x["pools"] for x in opn.kea["subnets"]], ["10.20.0.50-10.20.0.60"])
        self.assertEqual(len(opn.kea["reservations"]), 1)
        # back to dnsmasq
        opn.calls.clear()
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1", "dhcp_server": "dnsmasq"})
        self.assertEqual((opn.kea["subnets"], opn.kea["reservations"], opn.kea["enabled"], opn.kea["interfaces"]),
                         ([], [], "0", []))
        # dnsmasq's range saved first, then Kea applied (off), then dnsmasq
        self.assertEqual([c for c in opn.calls if c.startswith("applied")], ["applied kea", "applied dnsmasq"])
        self.assertLess(opn.calls.index("addRange"), opn.calls.index("applied kea"))
        self.assertEqual([(r["interface"], r["start_addr"], r["end_addr"]) for r in opn.ranges],
                         [(ifn, "10.20.0.50", "10.20.0.60")])
        self.assertEqual([(h["hwaddr"], h["ip"], h["host"], h["descr"]) for h in opn.hosts],
                         [("02:00:00:00:fa:01", "10.20.0.20", "printer", "unicli vlan 20")])
        ctl.api_dhcp_unreserve(20, "02:00:00:00:fa:01")
        self.assertEqual(opn.hosts, [])
        drv._run(self.fw, False)
        self.assertEqual(self.status(20)["router"][0], "ok")
        # Kea the router already ran is left on when UniCLI's subnets go
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1", "dhcp_server": "kea"})
        opn.kea["subnets"].append({"uuid": "theirs", "subnet": "10.9.9.0/24", "pools": "10.9.9.10 - 10.9.9.20",
                                   "interface": "lan", "description": "office"})
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1", "dhcp_server": "dnsmasq"})
        self.assertEqual(([x["uuid"] for x in opn.kea["subnets"]], opn.kea["enabled"]), (["theirs"], "1"))
        # no Kea on the router
        opn.kea_installed = False
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1", "dhcp_server": "kea"})
        self.assertIn("Kea is not installed", self.store.get_device(self.fw)["provision_error"])
        from unicli.controller import APIError
        with self.assertRaises(APIError):
            ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1", "dhcp_server": "isc"})

    def test_dhcp_switch_refused(self):
        """Kea refusing UniCLI's subnet leaves dnsmasq serving; switching
        back after the failure applies again (the state was unknown)."""
        ctl, opn = self.ctl, self.opn
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set(20, "iot", subnet="10.20.0.1/24")
        self.assertEqual(len(opn.ranges), 1)
        opn.kea["reject"] = True
        ctl.api_set(self.fw, "dhcp_server", "kea")
        self.assertIn("validation failed", self.store.get_device(self.fw)["provision_error"])
        self.assertEqual(len(opn.ranges), 1)                   # dnsmasq untouched
        self.assertNotIn("reconfigure", opn.calls[-3:])
        opn.ranges.clear()                                     # as if part of it had been changed
        ctl.api_set(self.fw, "dhcp_server", "dnsmasq")
        self.assertEqual(len(opn.ranges), 1)
        self.assertIsNone(self.store.get_device(self.fw)["provision_error"])

    def test_dhcp_leases_and_log(self):
        """Leases from dnsmasq and Kea with network, UniCLI device and where
        it is; log lines of both servers parsed into one timeline (router
        clock in UTC), filtered by MAC."""
        import datetime
        ctl, opn = self.ctl, self.opn
        opn.lan_bridge = True
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set("untagged", "lan")
        ctl.api_network_set(20, "iot", subnet="10.20.0.1/24")
        vif = next(k for k, v in opn.assigned.items() if v["ipaddr"] == "10.20.0.1")
        vdev = opn.assigned[vif]["device"]
        opn.leases["dnsmasq"] = [
            {"address": "192.168.1.137", "hwaddr": "02:00:00:00:FA:11", "hostname": "laptop", "expire": "1797578325",
             "if_name": "lan", "lease_type": "dynamic", "is_reserved": ""},
            {"address": "fd00::5", "hwaddr": "02:00:00:00:fa:12", "if_name": "lan"},           # IPv6: left out
            {"address": "10.20.0.150", "hwaddr": "02:00:00:00:fa:13", "hostname": "", "expire": "1797578325",
             "if_name": vif, "lease_type": "static", "is_reserved": "['hwaddr']"}]
        opn.leases["kea"] = [{"address": "192.168.1.101", "hwaddr": "02:00:00:00:fa:14", "expire": 1797578325,
                              "hostname": "", "if_name": "lan", "lease_type": "dynamic", "is_reserved": [], "state": 0}]
        self.store.upsert_device("02:00:00:00:fa:11", name="kitchen-laptop")
        import time as _t
        self.store.execute("INSERT INTO clients(mac, device, port, vlan, ip, first_seen, last_seen) VALUES (?,?,?,?,?,?,?)",
                           ("02:00:00:00:fa:11", self.SW, 3, 0, None, _t.time(), _t.time()))
        ctl.drivers["opnsense"]._run(self.fw, False)
        le = ctl.api_dhcp_leases()
        self.assertEqual([(x["vid"], x["ip"], x["mac"], x["backend"], x["fixed"]) for x in le],
                         [("0", "192.168.1.101", "02:00:00:00:fa:14", "kea", False),
                          ("0", "192.168.1.137", "02:00:00:00:fa:11", "dnsmasq", False),
                          ("20", "10.20.0.150", "02:00:00:00:fa:13", "dnsmasq", True)])
        self.assertEqual((le[1]["device"], le[1]["where"], le[1]["expire"]),
                         ("kitchen-laptop", f"{self.store.get_device(self.SW)['name'] or self.SW} port 3", 1797578325))
        self.assertEqual([x["ip"] for x in ctl.api_dhcp_leases("20")], ["10.20.0.150"])
        # the log: router clock is UTC, local logs 5 h behind (EST)
        opn.clock = "Thu Dec 17 11:54:59 UTC 2026"
        opn.logs["dnsmasq"] = [
            {"timestamp": "2026-12-17T11:47:07", "process_name": "dnsmasq-dhcp", "line": "DHCPDISCOVER(bridge0) 02:00:00:00:fa:11"},
            {"timestamp": "2026-12-17T11:47:08", "process_name": "dnsmasq-dhcp",
             "line": "DHCPACK(bridge0) 192.168.1.137 02:00:00:00:fa:11 laptop"},
            {"timestamp": "2026-12-17T11:47:09", "process_name": "dnsmasq-dhcp",
             "line": f"DHCPNAK({vdev}) 10.20.0.9 02:00:00:00:fa:13 wrong network"},
            {"timestamp": "2026-12-17T11:47:10", "process_name": "dnsmasq", "line": "DHCP read /etc/hosts"}]
        opn.logs["kea"] = [
            {"timestamp": "2026-12-17T11:36:22", "process_name": "kea-dhcp4",
             "line": "INFO  [kea-dhcp4.leases.0x4c] DHCP4_LEASE_ALLOC [hwtype=1 02:00:00:00:fa:14], cid=[no info], "
                     "tid=0x1: lease 192.168.1.101 has been allocated for 4000 seconds"},
            {"timestamp": "2026-12-17T11:36:32", "process_name": "kea-dhcp4",
             "line": "INFO  [kea-dhcp4.hooks.0x4c] HOOKS_LIBRARY_CLOSED DHCP hooks library closed"}]
        ev = ctl.api_dhcp_log()
        self.assertEqual([(e["event"], e["ip"], e["mac"], e["vid"], e["backend"]) for e in ev],
                         [("ack", "192.168.1.101", "02:00:00:00:fa:14", None, "kea"),   # untagged: no subnet here
                          ("discover", None, "02:00:00:00:fa:11", "0", "dnsmasq"),
                          ("ack", "192.168.1.137", "02:00:00:00:fa:11", "0", "dnsmasq"),
                          ("nak", "10.20.0.9", "02:00:00:00:fa:13", "20", "dnsmasq")])
        want = datetime.datetime(2026, 12, 17, 11, 47, 8, tzinfo=datetime.timezone.utc).timestamp()
        off = round((datetime.datetime(2026, 12, 17, 11, 54, 59) - datetime.datetime.now(datetime.timezone.utc)
                     .replace(tzinfo=None)).total_seconds() / 900) * 900
        self.assertEqual(ev[2]["ts"], want - off)
        self.assertEqual((ev[2]["hostname"], ev[3]["detail"], ev[0]["detail"]), ("laptop", "wrong network", "lease 4000 s"))
        self.assertEqual([e["event"] for e in ctl.api_dhcp_log("02-00-00-00-FA-11")], ["discover", "ack"])
        self.assertEqual(ctl.api_dhcp_log(since=ev[2]["ts"])[0]["event"], "nak")

    def test_dhcp_probe(self):
        import struct
        from unicli import dhcpprobe
        ctl = self.ctl
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set("untagged", "lan")
        ctl.api_network_set(20, "iot", subnet="10.20.0.1/24", dhcp=True)
        # a real OFFER packet
        xid = b"\x01\x02\x03\x04"
        pkt = struct.pack("!BBBB4sHH4s4s4s4s16s64s128s", 2, 1, 6, 0, xid, 0, 0, bytes(4),
                          bytes([10, 20, 0, 150]), bytes(4), bytes(4), bytes(16), bytes(64), bytes(128))
        pkt += dhcpprobe.COOKIE + b"\x35\x01\x02\x36\x04\x0a\x14\x00\x01\x03\x04\x0a\x14\x00\x01" \
            b"\x06\x08\x0a\x14\x00\x01\x01\x01\x01\x01\x33\x04\x00\x00\x0e\x10\xff"
        o = dhcpprobe.parse_offer(pkt, xid)
        self.assertEqual(o, {"ip": "10.20.0.150", "server": "10.20.0.1", "router": "10.20.0.1",
                             "dns": ["10.20.0.1", "1.1.1.1"], "mask": None, "lease": 3600})
        self.assertIsNone(dhcpprobe.parse_offer(pkt, b"xxxx"))       # another transaction
        mac = dhcpprobe.probe_mac()
        self.assertEqual(int(mac[:2], 16) & 3, 2)                    # unicast, locally administered
        # the probe on each site network, with the network answering as scripted
        import ipaddress
        answers = {"eth-lan": [], "eth-iot": [
            {"ip": "10.20.0.150", "server": "10.20.0.1", "from": "10.20.0.1", "from_mac": "02:00:00:00:fa:01",
             "router": "10.20.0.1", "dns": [], "mask": None, "lease": 3600},
            {"ip": "10.20.0.77", "server": "10.20.0.9", "from": "10.20.0.9", "from_mac": "02:00:00:00:fa:09",
             "router": "10.20.0.9", "dns": [], "mask": None, "lease": 600}]}
        old = dhcpprobe.local_interfaces, dhcpprobe.probe
        dhcpprobe.local_interfaces = lambda: [("eth-iot", ipaddress.IPv4Interface("10.20.0.5/24"))]
        dhcpprobe.probe = lambda iface, timeout=5, mac=None: {"interface": iface, "mac": "02:00:00:00:00:99",
                                                              "offers": [dict(x) for x in answers[iface]]}
        try:
            r = ctl.api_dhcp_probe()
        finally:
            dhcpprobe.local_interfaces, dhcpprobe.probe = old
        iot, lan = r["20"], r["0"]
        self.assertEqual(iot["interface"], "eth-iot")
        self.assertEqual([x["known"] for x in iot["offers"]], ["fw", None])
        self.assertIn("VLAN 20: 2 DHCP servers answered: 10.20.0.1, 10.20.0.9", iot["warnings"])
        self.assertIn("VLAN 20: unknown DHCP server 10.20.0.9 (02:00:00:00:fa:09) offered 10.20.0.77",
                      iot["warnings"])
        self.assertIsNone(lan["interface"])                          # this host is not on it
        self.assertTrue(lan["warnings"][0].startswith("untagged: this host has no address on it"))

    def test_client_history(self):
        ctl = self.ctl
        t = time.time() - 3600

        def h(mac, ip, at=None, port=None, ssid=None, vlan="0", name=None, seen=None, **kw):
            return {"mac": mac, "ip": ip, "at": at, "port": port, "ssid": ssid, "vlan": vlan, "name": name,
                    "where": (f"{at} port {port}" if port is not None else at), "last_seen": seen,
                    "first_seen": kw.get("first", seen), "dhcp": kw.get("dhcp"), "managed": kw.get("managed")}

        def snap(hosts, now):
            ctl._history_at = 0
            ctl._record_history(hosts, now)
        a, b, c = "02:00:00:00:fa:01", "02:00:00:00:fa:02", "02:00:00:00:fa:03"
        old = t - 20 * 86400
        snap([h(a, "192.168.1.10", "ap1", ssid="home", seen=t, first=old),
              h(b, "192.168.1.11", "sw", 3, seen=t, first=old),
              h("02:00:00:00:aa:01", "192.168.1.2", "sw", 1, seen=t, managed="ap1")], t)
        self.assertEqual(ctl.api_host_history(), [])                         # the first snapshot is a baseline
        t += 120
        snap([h(a, "192.168.1.20", "ap2", ssid="home", name="phone", seen=t), h(b, "192.168.1.11", "sw", 3, seen=t),
              h(c, "192.168.1.30", "sw", 5, seen=t)], t)                       # a moved, new IP; c is new
        ev = {(e["mac"], e["kind"]): e for e in ctl.api_host_history()}
        self.assertEqual((ev[(a, "ip")]["old"], ev[(a, "ip")]["new"]), ("192.168.1.10", "192.168.1.20"))
        self.assertEqual((ev[(a, "moved")]["old"], ev[(a, "moved")]["new"]), ("ap1 home", "ap2 home"))
        self.assertEqual(ev[(c, "new")]["new"], "192.168.1.30 sw port 5")
        self.assertNotIn((a, "name"), ev)                                     # no name before: not a change
        self.assertEqual([x["mac"] for x in ctl.api_hosts_new(1)], [c])
        # b goes quiet: offline only after 15 minutes, then online again
        t += 600
        snap([h(a, "192.168.1.20", "ap2", ssid="home", seen=t), h(b, "192.168.1.11", "sw", 3, seen=t - 600)], t)
        self.assertNotIn((b, "offline"), {(e["mac"], e["kind"]) for e in ctl.api_host_history()})
        t += 600
        snap([h(a, "192.168.1.20", "ap2", ssid="home", seen=t)], t)           # b and c left the view
        kinds = [(e["mac"], e["kind"]) for e in ctl.api_host_history(since=t)]
        self.assertIn((b, "offline"), kinds)
        self.assertIn((c, "offline"), kinds)
        t += 120
        snap([h(a, "192.168.1.20", "ap2", ssid="home", seen=t), h(b, "192.168.1.11", "sw", 4, seen=t)], t)
        kinds = [(e["mac"], e["kind"]) for e in ctl.api_host_history(b, since=t)]
        self.assertEqual(sorted(kinds), [(b, "moved"), (b, "online")])
        self.assertEqual([e["kind"] for e in ctl.api_host_history(b, kinds=["moved"])], ["moved"])

    def test_host_labels_and_alerts(self):
        import http.server
        import threading as th
        from unicli import alerts as al
        from unicli.errors import APIError
        ctl = self.ctl
        t = time.time() - 3600
        old = t - 20 * 86400

        def h(mac, ip, at="sw", port=3, seen=None, first=None, **kw):
            return {"mac": mac, "ip": ip, "at": at, "port": port, "ssid": None, "vlan": kw.get("vlan", ""),
                    "name": kw.get("name"), "hostname": kw.get("name"), "where": f"{at} port {port}",
                    "last_seen": seen, "first_seen": first or seen, "random": kw.get("random", False),
                    "vendor": "Acme", "network": "lan", "label": kw.get("label"), "reserved": kw.get("reserved"),
                    "mac_auth": None, "managed": None, "dhcp": None}

        def snap(hosts, now):
            ctl._history_at = 0
            ctl._record_history(hosts, now)
        # friendly names
        r = ctl.api_host_label("02:00:00:00:fa:01", "  Living   room TV ")
        self.assertEqual((r["label"], r["old"]), ("Living room TV", None))
        self.assertEqual(ctl.store.get_setting("host_labels"), {"02:00:00:00:fa:01": "Living room TV"})
        with self.assertRaises(APIError):
            ctl.api_host_label("02:00:00:00:fa:01", "x" * 65)
        with self.assertRaises(APIError):
            ctl.api_host_label("nonsense", "x")
        self.assertEqual(ctl.api_host_label("02:00:00:00:fa:01", "")["old"], "Living room TV")
        self.assertEqual(ctl.store.get_setting("host_labels"), {})
        # a local webhook receiver
        got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append((self.headers["Content-Type"], self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        th.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_port}/secret-token/x"
        # rules: off by default -> nothing raised
        self.assertIsNone(ctl.alert("new-host", "x", mac="02:00:00:00:fa:09"))
        ctl.api_alert_rule("new-host", enabled=True, random=False)
        n = ctl.api_alert_notify_add("webhook", url)
        self.assertEqual(n["describe"], f"webhook http://127.0.0.1:{srv.server_port}/…")   # no token shown
        self.assertNotIn("secret-token", json.dumps(ctl.api_alert_config()))
        with self.assertRaises(APIError):
            ctl.api_alert_notify_add("webhook", "ftp://x")
        ctl.caller.uid = 1000                                                   # a socket-group user
        with self.assertRaises(APIError) as e:
            ctl.api_alert_notify_add("command", "/bin/true")
        self.assertIn("only root", str(e.exception))
        ctl.caller.uid = None
        snap([h("02:00:00:00:fa:01", "192.168.1.10", seen=t, first=old)], t)  # baseline: no alerts
        self.assertEqual(ctl.api_alerts(), [])
        t += 120
        ctl.api_host_label("02:00:00:00:fa:05", "printer")                    # named before it shows up
        snap([h("02:00:00:00:fa:01", "192.168.1.10", seen=t, first=old),
              h("02:00:00:00:fa:02", "192.168.1.20", port=5, seen=t, name="android-1"),
              h("02:00:00:00:fa:03", "192.168.1.21", seen=t, reserved="192.168.1.21"),   # reserved: known
              h("02:00:00:00:fa:04", "192.168.1.22", seen=t, random=True),            # random: rule says no
              h("02:00:00:00:fa:05", "192.168.1.23", seen=t, label="printer")], t)
        a = ctl.api_alerts()
        self.assertEqual([x["mac"] for x in a], ["02:00:00:00:fa:02"])
        self.assertEqual(a[0]["message"], "new device 02:00:00:00:fa:02: Acme, 192.168.1.20, on sw port 5, "
                                          "network lan, calls itself android-1")
        for _ in range(50):
            if got:
                break
            time.sleep(0.05)
        ctype, body = got[0]
        self.assertEqual(ctype, "application/json")
        self.assertEqual(json.loads(body)["kind"], "new-host")
        self.assertEqual(json.loads(body)["data"]["ip"], "192.168.1.20")
        self.assertIsNone(ctl.alert("new-host", "again", mac="02:00:00:00:fa:02"))     # still open: not twice
        # naming it acknowledges its new-device alert
        self.assertEqual(ctl.api_host_label("02:00:00:00:fa:02", "Bob's phone")["acked"], 1)
        self.assertEqual(ctl.api_alerts(), [])
        self.assertEqual(len(ctl.api_alerts(all=True)), 1)
        # device-offline, text format, ack by id and all, test
        ctl.api_alert_rule("device-offline", enabled=True)
        ctl.api_alert_notify_remove(1)
        ctl.api_alert_notify_add("webhook", url, "text")
        got.clear()
        i = ctl.alert("device-offline", "usw stopped reporting", mac="aa:bb:cc:00:00:01")
        ctl.alert("device-offline", "ap stopped reporting", mac="aa:bb:cc:00:00:02")
        self.assertEqual(ctl.api_alert_ack(ids=[i]), {"acked": 1, "open": 1})
        self.assertEqual(ctl.api_alert_ack(all=True), {"acked": 1, "open": 0})
        r = ctl.api_alert_test()
        self.assertTrue(r[0]["ok"], r)
        for _ in range(50):
            if len(got) >= 3:
                break
            time.sleep(0.05)
        self.assertIn(("text/plain; charset=utf-8", b"UniCLI: test alert from UniCLI"), got)
        with self.assertRaises(APIError):
            ctl.api_alert_rule("new-host", nets=["999"])
        self.assertEqual(ctl.api_alert_rule("new-host", nets=["untagged"])["networks"], [""])
        self.assertEqual(al.mask_url("https://ntfy.sh/"), "https://ntfy.sh/")
        # masked by default; show: the full URL and, for ntfy, what a phone subscribes to
        n = ctl.api_alert_config()["notify"][0]
        self.assertNotIn("target", n)
        self.assertIn("/…", n["describe"])
        n = ctl.api_alert_config(show=True)["notify"][0]
        self.assertEqual(n["target"], url)
        self.assertEqual(al.subscribe({"type": "webhook", "url": "https://ntfy.sh/my-topic", "format": "text"}),
                         {"server": "https://ntfy.sh", "topic": "my-topic"})
        self.assertEqual(al.subscribe({"type": "webhook", "url": "https://ntfy.example.org/a", "format": "json"}),
                         {"server": "https://ntfy.example.org", "topic": "a"})
        for other in ({"type": "webhook", "url": "https://hooks.example.com/a/b", "format": "text"},
                      {"type": "webhook", "url": "https://example.com/hook", "format": "json"},
                      {"type": "command", "path": "/bin/x"}):
            self.assertIsNone(al.subscribe(other))

    def test_dhcp_watch_alerts(self):
        from unicli.errors import APIError
        ctl = self.ctl
        res = {"0": {"network": "0", "name": "lan", "interface": "eth0", "warnings": [],
                     "expected": [{"device_name": "gw", "backend": "dnsmasq", "device": "aa:bb:cc:00:00:01",
                                   "ips": ["192.168.1.1"]}],
                     "offers": [{"ip": "192.168.1.50", "server": "192.168.1.1", "from": "192.168.1.1",
                                 "from_mac": "aa:bb:cc:00:00:01", "router": "192.168.1.1", "known": "gw"},
                                {"ip": "192.168.0.10", "server": "192.168.0.1", "from": "192.168.0.1",
                                 "from_mac": "02:00:00:00:fa:66", "router": "192.168.0.1", "known": None}]},
               "20": {"network": "20", "name": "iot", "interface": None, "warnings": [], "expected": [
                   {"device_name": "gw", "backend": "dnsmasq", "device": "aa:bb:cc:00:00:01", "ips": []}],
                      "offers": []}}
        ctl.api_dhcp_probe = lambda **k: res
        ctl._dhcp_watch()
        self.assertEqual(ctl.api_alerts(), [])                                  # rules off: nothing
        ctl.api_alert_rule("rogue-dhcp", enabled=True, interval=10)
        ctl.api_alert_rule("dhcp-down", enabled=True)
        with self.assertRaises(APIError):
            ctl.api_alert_rule("rogue-dhcp", interval=2)
        with self.assertRaises(APIError):
            ctl.api_alert_rule("new-host", interval=10)
        ctl._dhcp_watch()
        a = ctl.api_alerts()
        self.assertEqual([(x["kind"], x["mac"]) for x in a], [("rogue-dhcp", "02:00:00:00:fa:66")])
        self.assertEqual(a[0]["message"], "unknown DHCP server 192.168.0.1 (02:00:00:00:fa:66, unknown vendor) "
                                          "on untagged (lan) offered 192.168.0.10 with router 192.168.0.1")
        ctl._dhcp_watch()
        self.assertEqual(len(ctl.api_alerts()), 1)                                # still open: not again
        res["0"]["offers"] = res["0"]["offers"][1:]                               # the router went quiet
        ctl._dhcp_watch()
        down = [x for x in ctl.api_alerts() if x["kind"] == "dhcp-down"]
        self.assertEqual([x["message"] for x in down], ["gw (dnsmasq) did not answer DHCP on untagged (lan)"])
        # VLAN 20: no address here: no dhcp-down for it
        self.assertEqual(len(down), 1)
        # the schedule: maintenance starts it once per interval
        started = []
        ctl._dhcp_watch = lambda: started.append(1)
        ctl._dhcp_watch_at, ctl._dhcp_watch_busy = 0.0, False
        ctl.api_alert_rule("firmware-available", enabled=False)                # no lookups online in tests
        ctl.store.set_setting("backup", {"schedule": "off"})
        with unittest.mock.patch("threading.Thread") as T:
            T.side_effect = lambda target, **k: SimpleNamespace(start=target)
            ctl.maintenance()
            ctl._dhcp_watch_busy = False
            ctl.maintenance()                                                     # not due again yet
        self.assertEqual(len(started), 1)
        # the probe's MAC is stable and is not a client
        m = ctl.dhcp_probe_mac()
        self.assertEqual(m, ctl.dhcp_probe_mac())
        self.assertTrue(int(m[:2], 16) & 2)

    def test_oui_vendor(self):
        from unicli import controller
        old = controller._OUI
        controller._OUI = {"001122": "Acme", "70B3D5": "IEEE Registration Authority", "70B3D51": "Small Co",
                           "70B3D5123": "Tiny Co"}
        try:
            self.assertEqual(controller.oui_vendor("00:11:22:33:44:55"), "Acme")
            self.assertEqual(controller.oui_vendor("70:b3:d5:12:34:56"), "Tiny Co")      # MA-S, 36 bits
            self.assertEqual(controller.oui_vendor("70:b3:d5:1f:00:00"), "Small Co")     # MA-M, 28 bits
            self.assertIsNone(controller.oui_vendor("70:b3:d5:ff:00:00"))               # only the registry
            self.assertIsNone(controller.oui_vendor("02:00:00:00:00:01"))
            self.assertEqual([controller._ipv4(x) for x in ("10.0.0.1", "--", "0.0.0.0", None, " 10.0.0.2 ")],
                             ["10.0.0.1", None, None, None, "10.0.0.2"])
        finally:
            controller._OUI = old

    def test_hosts(self):
        """One row per MAC from the switch MAC tables (edge ports only), the
        access points (SSID, band, signal, name), the router's ARP (IP,
        vendor), its DHCP leases, the reservations and the RADIUS MAC list."""
        import time as _t
        ctl, opn, st = self.ctl, self.opn, self.store
        opn.lan_bridge = True
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set("untagged", "lan")
        ctl.api_network_set(20, "iot", subnet="10.20.0.1/24")
        ctl.api_dhcp_reserve(20, "02:00:00:00:fa:21", "10.20.0.21", "printer")
        ctl.api_radius_mac_set("02:00:00:00:fa:22", name="badge-reader", vlan=20, create=True)
        ap = "02:00:00:00:aa:01"
        st.upsert_device(ap, name="hall-ap", state="adopted", driver="unifi", model="UAP6MP")
        now = _t.time()

        def seen(mac, dev, port=None, vlan=None, ip=None, ago=0, **kw):
            cols = ["mac", "device", "port", "vlan", "ip", "first_seen", "last_seen", *kw]
            st.execute(f"INSERT INTO clients({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                       (mac, dev, port, vlan, ip, now - 3600, now - ago, *kw.values()))
        uplink = next(p["port"] for p in ctl.driver_for(st.get_device(self.SW)).ports(st.get_device(self.SW))
                      if p["uplink"]) if any(p["uplink"] for p in ctl.driver_for(st.get_device(self.SW)).ports(
                          st.get_device(self.SW))) else None
        seen("02:00:00:00:fa:11", self.SW, port=3, vlan=0)                        # wired laptop
        if uplink is not None:
            seen("02:00:00:00:fa:11", self.SW, port=uplink, vlan=0)               # (uplink: ignored)
        seen("02:00:00:00:fa:11", self.fw, vlan=0, ip="192.168.1.137", vendor="Acme Corp")
        seen("06:00:00:00:fa:12", ap, vlan=20, ssid="iot-wifi", band="5g", signal=-61, hostname="phone")
        seen("02:00:00:00:fa:13", self.SW, port=5, vlan=20, ago=7200)             # gone 2 h ago
        opn.leases["dnsmasq"] = [
            {"address": "192.168.1.137", "hwaddr": "02:00:00:00:fa:11", "hostname": "laptop", "expire": "1797578325",
             "if_name": "lan", "lease_type": "dynamic"},
            {"address": "192.168.1.150", "hwaddr": "02:00:00:00:fa:14", "hostname": "tv", "expire": "1797578325",
             "if_name": "lan", "lease_type": "static", "is_reserved": "['hwaddr']"}]
        # the router's ARP: the WAN and its own addresses are left out
        vif = next(k for k, v in opn.assigned.items() if v["ipaddr"] == "10.20.0.1")
        opn.arp = [{"mac": "02:00:00:00:fa:31", "ip": "10.20.0.31", "intf": opn.assigned[vif]["device"],
                    "manufacturer": "IEEE Registration Authority", "permanent": False},
                   {"mac": "02:00:00:00:fa:32", "ip": "203.0.113.1", "intf": "igc0", "permanent": False},
                   {"mac": "02:00:00:00:fa:33", "ip": "10.20.0.1", "intf": opn.assigned[vif]["device"],
                    "permanent": True}]
        drv = ctl.drivers["opnsense"]
        raw, _ = drv.poll(st.get_device(self.fw))
        st.upsert_device(self.fw, last_inform=json.dumps(raw))
        fw = st.get_device(self.fw)
        self.assertEqual(drv.clients(fw, []), [{"mac": "02:00:00:00:fa:31", "ip": "10.20.0.31", "port": None,
                                                 "vlan": 20, "vendor": None}])
        ctl.drivers["opnsense"]._run(self.fw, False)
        hs = {h["mac"]: h for h in ctl.api_hosts()["hosts"]}
        lap = hs["02:00:00:00:fa:11"]
        sw = st.get_device(self.SW)["name"] or self.SW
        self.assertEqual((lap["ip"], lap["name"], lap["vendor"], lap["vlan"], lap["network"], lap["link"],
                          lap["where"], lap["dhcp"], lap["online"]),
                         ("192.168.1.137", "laptop", "Acme Corp", "0", "lan", "wired", f"{sw} port 3", "dynamic", True))
        ph = hs["06:00:00:00:fa:12"]
        self.assertEqual((ph["name"], ph["link"], ph["where"], ph["ssid"], ph["band"], ph["signal"], ph["random"],
                          ph["vendor"], ph["network"]),
                         ("phone", "wifi", "hall-ap", "iot-wifi", "5g", -61, True, "(random MAC)", "iot"))
        self.assertEqual((hs["02:00:00:00:fa:13"]["online"], hs["02:00:00:00:fa:13"]["where"]),
                         (False, f"{sw} port 5"))
        self.assertEqual((hs["02:00:00:00:fa:14"]["ip"], hs["02:00:00:00:fa:14"]["dhcp"],
                          hs["02:00:00:00:fa:14"]["last_seen"]), ("192.168.1.150", "fixed", None))
        pr = hs["02:00:00:00:fa:21"]
        self.assertEqual((pr["name"], pr["reserved"], pr["ip"], pr["vlan"]), ("printer", "10.20.0.21", "10.20.0.21", "20"))
        self.assertEqual((hs["02:00:00:00:fa:22"]["mac_auth"], hs["02:00:00:00:fa:22"]["name"]),
                         ("vlan 20", "badge-reader"))
        seen(ap, self.SW, port=4, vlan=0)                                         # the AP itself, wired
        self.assertEqual(next(h for h in ctl.api_hosts()["hosts"] if h["mac"] == ap)["managed"], "hall-ap")
        seen("02:00:00:00:aa:03", self.SW, port=4, vlan=0)                       # its BSSID (mesh): the AP's own
        seen("02:00:00:00:aa:31", self.SW, port=4, vlan=0)                       # too far off: a host
        hs = {h["mac"]: h for h in ctl.api_hosts()["hosts"]}
        self.assertEqual((hs["02:00:00:00:aa:03"]["managed"], hs["02:00:00:00:aa:31"]["managed"]), ("hall-ap", None))
        st.execute("UPDATE clients SET ip=? WHERE mac=?", ("192.168.1.77", ap))       # an old sighting of another address
        st.upsert_device(ap, ip="192.168.1.88", last_seen=time.time())          # where UniCLI polls it now
        self.assertEqual(next(h for h in ctl.api_hosts()["hosts"] if h["mac"] == ap)["ip"], "192.168.1.88")
        # a port that sees the router links to it: hosts learned there are behind it, not "at" it
        seen(self.fw, self.SW, port=7, vlan=0)
        seen("02:00:00:00:fa:77", self.SW, port=7, vlan=0)
        seen("02:00:00:00:fa:78", self.SW, port=6, vlan=0)                      # this controller's own NIC
        with unittest.mock.patch("unicli.controller._local_macs", lambda: {"02:00:00:00:fa:78"}):
            hs = {h["mac"]: h for h in ctl.api_hosts()["hosts"]}
        self.assertIsNone(hs["02:00:00:00:fa:77"]["where"] if hs["02:00:00:00:fa:77"]["link"] == "wired"
                          and "port 7" in (hs["02:00:00:00:fa:77"]["where"] or "") else None)
        self.assertNotIn("port 7", hs["02:00:00:00:fa:77"]["where"] or "")
        self.assertEqual(hs["02:00:00:00:fa:78"]["managed"], "controller")
        from unicli.controller import sibling_mac
        self.assertTrue(sibling_mac("ba:00:00:00:0e:83", "a8:00:00:00:0e:81"))    # first byte made local
        self.assertFalse(sibling_mac("5c:00:00:00:0e:83", "a8:00:00:00:0e:81"))   # other vendor
        self.assertTrue(sibling_mac("a8:00:00:00:0f:01", "a8:00:00:00:0e:f8"))    # across a byte
        self.assertFalse(sibling_mac("a8:00:00:00:0e:80", "a8:00:00:00:0e:81"))   # below the base
        self.assertEqual(sorted(h["mac"] for h in ctl.api_hosts(network=20)["hosts"]),
                         ["02:00:00:00:fa:13", "02:00:00:00:fa:21", "02:00:00:00:fa:22", "02:00:00:00:fa:31",
                          "06:00:00:00:fa:12"])
        self.assertNotIn("02:00:00:00:fa:13", [h["mac"] for h in ctl.api_hosts(max_age=3600)["hosts"]])
        # sorting: IP, hosts without one last, also reversed
        from unicli.cli import _sort_hosts
        rows = ctl.api_hosts()["hosts"]
        ips = [h["ip"] for h in _sort_hosts(rows, "ip", False)]
        import ipaddress
        have = [i for i in ips if i]
        self.assertEqual(have, sorted(have, key=ipaddress.IPv4Address))
        self.assertEqual(ips, have + [None] * (len(ips) - len(have)))
        rev = [h["ip"] for h in _sort_hosts(rows, "ip", True)]
        self.assertEqual(rev, have[::-1] + [None] * (len(ips) - len(have)))
        self.assertEqual([h["mac"] for h in _sort_hosts(rows, "vlan,signal", False)][0], "02:00:00:00:fa:11")
        # actions on a host, by MAC: reserve its address, MAC authentication
        from unicli.controller import APIError
        r = ctl.api_host_reserve("02:00:00:00:FA:31")                 # its current address and network
        self.assertEqual((r["ip"], r["network"], r["name"]), ("10.20.0.31", "20", ""))
        self.assertIn({"mac": "02:00:00:00:fa:31", "ip": "10.20.0.31", "name": ""},
                      ctl.networks()["20"]["reservations"])
        with self.assertRaisesRegex(APIError, "no known address"):
            ctl.api_host_reserve("06:00:00:00:fa:12")
        r = ctl.api_host_reserve("06:00:00:00:fa:12", "10.20.0.40")   # named after the host
        self.assertEqual(r["name"], "phone")
        with self.assertRaisesRegex(APIError, "already reserved for 02:00:00:00:fa:21"):
            ctl.api_host_reserve("02:00:00:00:fa:13", "10.20.0.21")
        with self.assertRaisesRegex(APIError, "not in VLAN 20"):
            ctl.api_host_reserve("02:00:00:00:fa:13", "192.168.1.9")
        with self.assertRaisesRegex(APIError, "on no known network"):
            ctl.api_host_reserve("02:00:00:00:fa:99", "10.20.0.50")
        ctl.api_host_reserve("02:00:00:00:fa:99", "10.20.0.50", name="a b!", network=20)  # name made a host name
        self.assertIn({"mac": "02:00:00:00:fa:99", "ip": "10.20.0.50", "name": "a-b"},
                      ctl.networks()["20"]["reservations"])
        self.assertEqual(ctl.api_host_unreserve("02:00:00:00:fa:31")["networks"], ["20"])
        self.assertNotIn("02:00:00:00:fa:31", [x["mac"] for x in ctl.networks()["20"]["reservations"]])
        with self.assertRaises(APIError):
            ctl.api_host_unreserve("02:00:00:00:fa:31")
        r = ctl.api_host_mac_auth("06:00:00:00:fa:12")
        self.assertEqual((r["name"], r["vlan"], r["added"]), ("phone", None, True))
        r = ctl.api_host_mac_auth("06:00:00:00:fa:12", vlan=20)        # changed: the name stays
        self.assertEqual((r["name"], r["vlan"], r["added"]), ("phone", 20, False))
        ctl.api_host_mac_auth_remove("06:00:00:00:fa:12")
        self.assertNotIn("06:00:00:00:fa:12", ctl.api_radius_mac_list())
        from unicli import cli
        a = cli.build_parser().parse_args(["clients", "reserve", "02:00:00:00:fa:12", "10.20.0.40", "--name", "x"])
        self.assertEqual((a.device, a.rest, a.host_name), ("reserve", ["02:00:00:00:fa:12", "10.20.0.40"], "x"))

    def test_dhcp_takeover(self):
        """The router's own range and fixed addresses on the LAN become
        UniCLI's (same range, so clients keep their addresses); hosts with
        settings UniCLI does not model are left alone."""
        from unicli.controller import APIError
        ctl, opn = self.ctl, self.opn
        opn.lan_bridge = True
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set("untagged", "lan")
        opn.ranges.append({"uuid": "theirs", "interface": "lan", "start_addr": "192.168.1.100",
                           "end_addr": "192.168.1.199", "domain_type": "range", "description": ""})
        opn.hosts += [{"uuid": "h-a", "host": "nas", "ip": "192.168.1.6", "hwaddr": "02:00:00:00:fa:02", "descr": ""},
                      {"uuid": "h-b", "host": "plug", "ip": "192.168.1.175", "hwaddr": "02:00:00:00:fa:03",
                       "descr": "", "domain": "example.org"},
                      {"uuid": "h-dns", "host": "web", "ip": "192.168.1.10", "hwaddr": "", "descr": ""},
                      {"uuid": "h-out", "host": "x", "ip": "10.1.1.1", "hwaddr": "02:00:00:00:fa:04", "descr": ""}]
        drv = ctl.drivers["opnsense"]
        drv._run(self.fw, False)
        d = ctl.api_dhcp()["networks"]["0"]
        self.assertEqual([(s["backend"], s["ours"], s["active"], s["fixed"]) for s in d["servers"]],
                         [("dnsmasq", False, True, 2)])
        self.assertEqual(d["warnings"], [])
        plan = ctl.api_dhcp_takeover("untagged", dry_run=True)
        self.assertEqual((plan["subnet"], plan["range"], plan["interface"], plan["backend_after"]),
                         ("192.168.1.1/24", {"start": "192.168.1.100", "end": "192.168.1.199"}, "lan", "dnsmasq"))
        self.assertEqual([r["mac"] for r in plan["reservations"]], ["02:00:00:00:fa:02"])
        self.assertEqual([(r["mac"], r["why"]) for r in plan["kept"]], [("02:00:00:00:fa:03", "domain")])
        self.assertEqual(len(opn.ranges), 1)                       # dry run: nothing changed
        ctl.api_dhcp_takeover("untagged")
        n = ctl.networks()["0"]
        self.assertEqual((n["subnet"], n["dhcp"], n["reservations"]),
                         ("192.168.1.1/24", {"start": "192.168.1.100", "end": "192.168.1.199"},
                          [{"mac": "02:00:00:00:fa:02", "ip": "192.168.1.6", "name": "nas"}]))
        self.assertEqual([(r["interface"], r["start_addr"], r["description"]) for r in opn.ranges],
                         [("lan", "192.168.1.100", "unicli vlan 0")])
        self.assertEqual(sorted((h["uuid"] if not h["descr"] else h["descr"], h["ip"]) for h in opn.hosts),
                         [("h-b", "192.168.1.175"), ("h-dns", "192.168.1.10"), ("h-out", "10.1.1.1"),
                          ("unicli vlan 0", "192.168.1.6")])
        self.assertIsNone(self.store.get_setting(f"dhcp_takeover:{self.fw}"))
        self.assertIsNone(self.store.get_device(self.fw)["provision_error"])
        with self.assertRaisesRegex(APIError, "no DHCP range"):
            ctl.api_dhcp_takeover("untagged")
        # then to Kea: the kept dnsmasq host is reported
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1", "dhcp_server": "kea"})
        self.assertEqual([x["subnet"] for x in opn.kea["subnets"]], ["192.168.1.0/24"])
        self.assertEqual(opn.kea["interfaces"], ["lan"])
        self.assertEqual(opn.ranges, [])
        drv._run(self.fw, False)
        d = ctl.api_dhcp()["networks"]["0"]
        self.assertEqual([(s["backend"], s["ours"]) for s in d["servers"]], [("kea", True)])

    def test_dhcp_warnings(self):
        """Two servers on one network, a configured but stopped one, none."""
        ctl, opn = self.ctl, self.opn
        drv = ctl.drivers["opnsense"]
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set(20, "iot", subnet="10.20.0.1/24")
        ctl.api_network_set(30, "cams", subnet="10.30.0.1/24", dhcp=False)
        ifn = next(r["interface"] for r in opn.ranges)
        opn.kea["subnets"].append({"uuid": "theirs", "subnet": "10.20.0.0/24", "pools": "10.20.0.10-10.20.0.20",
                                   "interface": ifn, "description": ""})
        drv._run(self.fw, False)
        w = ctl.api_dhcp()["networks"]
        self.assertTrue(any("is configured but Kea is disabled" in x for x in w["20"]["warnings"]))
        self.assertTrue(any("takeover" in x for x in w["20"]["warnings"]))
        self.assertTrue(w["30"]["warnings"][0].startswith("no DHCP server known on VLAN 30"))
        opn.kea.update(enabled="1", interfaces=[ifn])
        drv._run(self.fw, False)
        w = ctl.api_dhcp()["networks"]
        self.assertTrue(w["20"]["warnings"][0].startswith("2 DHCP servers on VLAN 20"))
        self.assertTrue(ctl.api_network_status()["20"]["dhcp_warnings"])
        # UniCLI refuses to add its range next to the router's own
        ctl.api_network_set(20, dhcp={"start": "10.20.0.100", "end": "10.20.0.150"})
        self.assertIn("did not make", self.store.get_device(self.fw)["provision_error"])

    def test_untagged_on_unbridged_trunk(self):
        """Without a bridge the trunk's own interface carries untagged traffic."""
        from unicli.drivers.opnsense import OPNsenseDriver
        rows = [{"device": "igc1", "identifier": "opt1", "ipv4": [{"ipaddr": "10.9.0.1/24"}]}]
        self.assertEqual(OPNsenseDriver.untagged_if("igc1", rows, [])["identifier"], "opt1")
        self.assertIsNone(OPNsenseDriver.untagged_if("igc2", rows, []))
        self.ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        self.ctl.api_network_set("untagged", "lan", subnet="10.9.0.1/24")
        self.assertIn("opt1 has no address", self.store.get_device(self.fw)["provision_error"])

    def test_converge_and_take_down(self):
        ctl, opn, eap = self.ctl, self.opn, self.eap
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set(99, "test", "10.99.0.1/24",
                            ssids=[{"name": "unicli-test", "passphrase": "test-pass-99"}])
        ctl.api_network_set(20, "iot", ssids=[{"name": "home-iot"}])  # existing SSID, switch + AP only
        # router: VLAN device, assignment, DHCP, firewall
        self.assertEqual([(v["if"], v["tag"]) for v in opn.vlans], [("igc1", "99")])
        self.assertEqual(list(opn.assigned.values())[0]["ipaddr"], "10.99.0.1")
        self.assertEqual((opn.ranges[0]["start_addr"], opn.ranges[0]["end_addr"]), ("10.99.0.100", "10.99.0.199"))
        self.assertIn(opn.ranges[0]["interface"], opn.listen)
        self.assertEqual(opn.rules[0]["source_net"], opn.ranges[0]["interface"])
        # switch: both VLANs in its configuration
        self.assertEqual(sorted(ctl.cfg(self.store.get_device(self.SW))["vlans"]), ["1", "20", "99"])
        # AP: new SSID on both bands, both SSIDs on their VLANs, passphrase kept
        self.assertEqual(eap.vlan[("unicli-test", 0)], 99)
        self.assertEqual(eap.vlan[("home-iot", 1)], 20)
        self.assertEqual(eap.vlan.get(("home", 0)), 0)
        self.assertEqual(eap.rows[1][1]["psk_key"], "secret-2")
        st = self.status(99)
        self.assertEqual((st["router"][0], st["ap"][0]), ("ok", "ok"), st)
        self.assertEqual(self.status(20)["router"][0], "n/a")
        self.assertNotIn("test-pass-99", json.dumps(ctl.api_networks()))
        self.assertNotIn("secret", json.dumps(ctl.api_raw(self.ap)))
        # nothing to do the second time
        eap.writes.clear()
        opn.calls.clear()
        for drv, mac in ((ctl.drivers["omada-eap"], self.ap), (ctl.drivers["opnsense"], self.fw)):
            drv.apply(self.store.get_device(mac))
        self.assertEqual((eap.writes, opn.calls), ([], []))
        # taking the networks down undoes only what unicli did
        ctl.api_network_remove(99)
        ctl.api_network_remove(20)
        self.assertEqual((opn.vlans, opn.assigned, opn.ranges, opn.rules), ([], {}, [], []))
        self.assertEqual([r["ssidname"] for r in eap.rows[0]], ["home", "home-iot"])
        self.assertEqual(eap.vlan[("home-iot", 0)], 0)
        self.assertEqual(sorted(ctl.cfg(self.store.get_device(self.SW))["vlans"]), ["1"])
        self.assertEqual(ctl.api_network_status(), {})

    def test_eap_security_and_guest(self):
        ctl, eap = self.ctl, self.eap
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set(50, "guest", "10.50.0.1/24", guest=True,
                            ssids=[{"name": "visitors", "passphrase": "pass-guest-1", "security": "wpa2/wpa3"}])
        rows = {r: next(x for x in eap.rows[r] if x["ssidname"] == "visitors") for r in (0, 1)}
        self.assertEqual({(x["psk_version"], x["psk_cipher"], x["guest"]) for x in rows.values()}, {(4, 3, 1)})
        self.assertEqual(self.status(50)["ap"][0], "ok")
        # an existing SSID moved onto a guest network: guest on, and off again with the network
        ctl.api_network_set(20, "iot", "10.20.0.1/24", guest=True, ssids=[{"name": "home-iot"}])
        self.assertEqual({x["guest"] for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "home-iot"}, {1})
        self.assertEqual({x["psk_version"] for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "home-iot"}, {2})
        ctl.api_network_set(20, guest=False)
        self.assertEqual({x["guest"] for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "home-iot"}, {0})
        # back to WPA2; WPA3-only and per-SSID isolation are reported, not applied
        ctl.api_network_set(50, ssids=[{"name": "visitors", "security": "wpa2"}])
        self.assertEqual({x["psk_version"] for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "visitors"}, {2})
        ctl.api_network_set(50, ssids=[{"name": "visitors", "security": "wpa3"}])
        st = self.status(50)["ap"]
        self.assertEqual(st[0], "pending")
        self.assertIn("no WPA3-only mode", st[1])
        # WPA-Enterprise: the first auth and acct server of the profile
        ctl.api_radius_set("corp", auth=[{"ip": "10.0.0.5", "secret": "s3cret"}, {"ip": "10.0.0.6", "secret": "x"}])
        ctl.api_network_set(51, "corp", "10.51.0.1/24", ssids=[{"name": "corp", "security": "wpa2-enterprise",
                                                                 "radius": "corp"}])
        rows = [x for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "corp"]
        self.assertEqual(len(rows), 2)
        self.assertEqual({(x["securityMode"], x["wpa_version"], x["server"], x["port"], x["wpa_key"],
                           x["acct_enable"]) for x in rows}, {(2, 2, "10.0.0.5", 1812, "s3cret", 0)})
        self.assertEqual(eap.vlan[("corp", 1)], 51)
        self.assertEqual(self.status(51)["ap"][0], "ok")
        # accounting, transition mode, a new secret: updated in place
        eap.writes.clear()
        ctl.api_radius_set("corp", acct=[{"ip": "10.0.0.7", "secret": "acct"}])
        ctl.api_network_set(51, ssids=[{"name": "corp", "security": "wpa2/wpa3-enterprise"}])
        rows = [x for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "corp"]
        self.assertEqual({(x["wpa_version"], x["acct_enable"], x["acct_server"], x["acct_port"], x["acct_key"])
                          for x in rows}, {(4, 1, "10.0.0.7", 1813, "acct")})
        self.assertNotIn("insert", [w[0] for w in eap.writes])
        self.assertEqual(self.status(51)["ap"][0], "ok")
        # what the firmware cannot do is reported
        ctl.api_network_set(51, ssids=[{"name": "corp", "security": "wpa3-enterprise", "radius_vlan": "optional"}])
        st = self.status(51)["ap"]
        self.assertEqual(st[0], "pending")
        self.assertIn("no WPA3-Enterprise-only mode", st[1])
        self.assertIn("cannot take VLANs from RADIUS", st[1])
        # back to WPA-Personal: needs a passphrase, then PSK fields
        ctl.api_network_set(51, ssids=[{"name": "corp", "security": "wpa2", "passphrase": "corp-pass-1"}])
        rows = [x for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "corp"]
        self.assertEqual({(x["securityMode"], x["psk_key"], x["psk_version"]) for x in rows}, {(3, "corp-pass-1", 2)})
        self.assertEqual(self.status(51)["ap"][0], "ok")
        # an existing PSK SSID turned enterprise
        ctl.api_network_set(51, ssids=[{"name": "corp", "security": "wpa2-enterprise", "radius": "corp"}])
        self.assertEqual({x["securityMode"] for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "corp"}, {2})
        # MAC authentication on WPA-Personal: the EAP keeps PSK and says it cannot
        ctl.api_network_set(51, ssids=[{"name": "corp", "security": "wpa2", "passphrase": "corp-pass-1",
                                        "mac_auth": True}])
        self.assertEqual(ctl.networks()["51"]["ssids"][0]["radius"], "corp")  # kept for MAC authentication
        self.assertEqual({x["securityMode"] for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "corp"}, {3})
        st = self.status(51)["ap"]
        self.assertEqual(st[0], "pending")
        self.assertIn("no RADIUS MAC authentication", st[1])
        ctl.api_network_set(51, ssids=[{"name": "corp", "mac_auth": False}])
        self.assertNotIn("radius", ctl.networks()["51"]["ssids"][0])  # off: the profile goes too
        self.assertEqual(self.status(51)["ap"][0], "ok")
        ctl.api_network_remove(51)
        self.assertFalse([x for r in (0, 1) for x in eap.rows[r] if x["ssidname"] == "corp"])

    def test_eap_upgrade_and_reboot(self):
        import tempfile
        ctl, eap = self.ctl, self.eap
        mac = next(d["mac"] for d in self.store.devices() if d.get("driver") == "omada-eap")
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "EAP670v1_test.bin")
            with open(img, "wb") as f:
                f.write(b"\x01" * (2 << 20))
            ctl.api_upgrade(mac, file=img)
            self.assertEqual(eap.writes[-1], ("firmware", "EAP670v1_test.bin", 2 << 20))
            from unicli.controller import APIError
            with self.assertRaises(APIError):  # wrong checksum: nothing uploaded
                ctl.api_upgrade(mac, file=img, sha256="00" * 32)
            small = os.path.join(tmp, "tiny.bin")
            with open(small, "wb") as f:
                f.write(b"x")
            with self.assertRaises(APIError):
                ctl.api_upgrade(mac, file=small)
            self.assertEqual(len([w for w in eap.writes if w[0] == "firmware"]), 1)
        ctl.api_reboot(mac)
        self.assertEqual(eap.writes[-1], ("reboot",))

    def test_host_without_internet(self):
        from unicli.controller import APIError
        ctl, opn = self.ctl, self.opn
        opn.lan_bridge = True
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        ctl.api_network_set("untagged", "lan", subnet="192.168.1.1/24",
                            dhcp={"start": "192.168.1.100", "end": "192.168.1.199"})
        cam = "02:00:00:00:fa:44"
        with self.assertRaisesRegex(APIError, "fixed address first"):
            ctl.api_host_internet(cam, False)
        ctl.api_dhcp_reserve(0, cam, "192.168.1.181", "cam")
        r = ctl.api_host_internet(cam, False)
        self.assertEqual((r["changed"], r["ip"], r["network"]), (True, "192.168.1.181", "0"))
        self.assertIs(ctl.networks()["0"]["reservations"][0]["internet"], False)
        by = {x["description"]: x for x in opn.rules}
        self.assertEqual(sorted(by), [f"unicli no-internet {w} {cam} 192.168.1.181"
                                   for w in ("block", "dhcp", "dns", "local", "multicast", "ntp")])
        self.assertEqual([by[f"unicli no-internet {w} {cam} 192.168.1.181"]["sequence"] for w in ("dns", "dhcp", "ntp", "local", "multicast",
                                                                                    "block")],
                         ["10", "11", "12", "13", "14", "15"])
        self.assertEqual(by[f"unicli no-internet local {cam} 192.168.1.181"]["destination_net"], "192.168.1.0/24")
        blk = by[f"unicli no-internet block {cam} 192.168.1.181"]
        self.assertEqual((blk["action"], blk["interface"], blk["source_net"], blk["destination_net"]),
                         ("block", "lan", "192.168.1.181", "any"))
        self.assertEqual([(x["descr"], x["source"]["network"], x["destination"]["port"], x["target"], x["interface"])
                          for x in opn.nat], [(f"unicli no-internet ntp {cam} 192.168.1.181", "192.168.1.181", "123",
                                               "192.168.1.1", "lan")])
        self.assertIn("apply", opn.calls)
        self.assertEqual([h for h in ctl.api_hosts()["hosts"] if h["mac"] == cam][0]["internet"], False)
        self.assertFalse(ctl.api_host_internet(cam, False)["changed"])           # already
        old = next(x for x in opn.rules if " block " in x["description"])        # an older place: replaced
        old["sequence"] = "13"
        opn.calls.clear()
        ctl.drivers["opnsense"].apply(self.store.get_device(self.fw))
        self.assertEqual(next(x for x in opn.rules if " block " in x["description"])["sequence"], "15")
        self.assertEqual(len(opn.rules), 6)
        opn.calls.clear()
        ctl.drivers["opnsense"].apply(self.store.get_device(self.fw))
        self.assertNotIn("addRule", opn.calls)                                   # nothing left to change
        ctl.drivers["opnsense"]._run(self.fw, False)
        st = self.status(0)["router"]
        self.assertEqual(st[0], "ok", st)
        self.assertIn("1 host(s) without internet", st[1])
        opn.ndp = [{"mac": cam, "ip": "2600::181", "intf": "bridge0"}]           # it got IPv6: the block is IPv4
        ctl.drivers["opnsense"]._run(self.fw, False)
        self.assertEqual(self.status(0)["router"][0], "error")
        self.assertIn("IPv4 only", self.status(0)["router"][1])
        opn.ndp = []
        opn.nat.clear()                                                          # removed on the router
        ctl.drivers["opnsense"]._run(self.fw, False)
        self.assertEqual(self.status(0)["router"], ("pending", f"internet block missing for {cam}"))
        with self.assertRaisesRegex(APIError, "internet .* on"):
            ctl.api_host_unreserve(cam)
        ctl.api_dhcp_reserve(0, cam, "192.168.1.182", "cam")                     # a new address keeps the block
        self.assertEqual({x["source_net"] for x in opn.rules} | {x["source"]["network"] for x in opn.nat},
                         {"192.168.1.182"})
        self.assertIs(ctl.networks()["0"]["reservations"][0]["internet"], False)
        ctl.api_host_internet(cam, True)
        self.assertEqual((opn.rules, opn.nat), ([], []))
        self.assertNotIn("internet", ctl.networks()["0"]["reservations"][0])
        ctl.api_host_unreserve(cam)

    def test_guest_network(self):
        from unicli.controller import APIError
        ctl, opn = self.ctl, self.opn
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})
        with self.assertRaises(APIError):  # the router enforces it: a subnet is needed
            ctl.api_network_set(50, "guest", guest=True)
        ctl.api_network_set(50, "guest", "10.50.0.1/24", guest=True)
        by = {r["description"]: r for r in opn.rules}
        self.assertEqual(sorted(by), ["unicli guest block-10 vlan 50", "unicli guest block-172 vlan 50",
                                      "unicli guest block-192 vlan 50", "unicli guest block-router vlan 50",
                                      "unicli guest dhcp vlan 50", "unicli guest dns vlan 50", "unicli vlan 50"])
        order = [r["description"].split()[2] if "guest" in r["description"] else "pass"
                 for r in sorted(opn.rules, key=lambda r: int(r["sequence"]))]
        self.assertEqual(order, ["dns", "dhcp", "block-router", "block-10", "block-172", "block-192", "pass"])
        self.assertEqual(by["unicli guest block-router vlan 50"]["destination_net"], "(self)")
        self.assertEqual(by["unicli guest dns vlan 50"]["destination_port"], "53")
        self.assertEqual(self.status(50)["router"][0], "ok")
        self.assertIn("guest", self.status(50)["router"][1])
        # not a guest network any more: only the general rule stays
        ctl.api_network_set(50, guest=False)
        self.assertEqual([r["description"] for r in opn.rules], ["unicli vlan 50"])
        self.assertEqual(self.status(50)["router"][0], "ok")

    def test_router_needs_trunk_and_ap_needs_passphrase(self):
        from unicli.controller import APIError
        ctl = self.ctl
        ctl.api_network_set(30, "cams", "10.30.0.1/24", ssids=[{"name": "new-ssid"}])
        fw, ap = self.store.get_device(self.fw), self.store.get_device(self.ap)
        self.assertIn("trunk", fw["provision_error"])
        self.assertIn("passphrase", ap["provision_error"])
        self.assertTrue(ctl._synced(self.ap)[1].startswith("rejected"))
        with self.assertRaises(APIError):
            ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc9"})


class CryptTest(unittest.TestCase):
    def test_known_hash(self):  # factory ubnt/ubnt hash from the device
        self.assertEqual(sha512_crypt("ubnt", "9f.islzc"),
                         "$6$9f.islzc$hbiqKhBL0GLVy6ZsQYDGVVfdzQX8KKgo4sRa.er6vOz.lOwaL/"
                         "sdQ7nsNo1xUAt7Z2pDsay1Oq.xGQFlIXZU30")


if __name__ == "__main__":
    unittest.main()


# ----------------------------------------------------------------------
# physical topology
# ----------------------------------------------------------------------
def _node(id, role, ups, macs=None, fdb=None, lldp=None, speed=1000, bridge=None):
    from unicli.topology import Node
    ports = [{"port": i, "name": f"Port {i}", "up": i in ups, "speed": speed if i in ups else 0}
             for i in range(1, max(ups or [1]) + 1)]
    return Node(id, id, role, ports, macs or {id: None}, fdb, lldp or [],
                bridge=role in ("switch", "router") if bridge is None else bridge)


class TopologyTest(unittest.TestCase):
    def links(self, topo):
        return sorted(tuple(sorted([tuple(lk["a"]), tuple(lk["b"])])) + (lk["via"],) for lk in topo["links"])

    def test_fdb_chain(self):
        from unicli.topology import infer, paths
        # router -- s1:1 ; s1:5 -- s2:1 ; s2:3 -- ap
        r = _node("r", "router", {2})
        s1 = _node("s1", "switch", {1, 5}, fdb={1: {"r"}, 5: {"s2", "ap", "aa:aa:aa:aa:aa:01"}})
        s2 = _node("s2", "switch", {1, 3}, fdb={1: {"s1", "r"}, 3: {"ap"}})
        ap = _node("ap", "ap", {1}, bridge=False)
        topo = infer([r, s1, s2, ap])
        self.assertEqual(self.links(topo), [(("ap", 1), ("s2", 3), "fdb"), (("r", 2), ("s1", 1), "fdb"),
                                           (("s1", 5), ("s2", 1), "fdb")])
        hops = paths([r, s1, s2, ap], topo, "r")["ap"]
        self.assertEqual([(h["node"], h["in"], h["out"]) for h in hops],
                         [("r", None, 2), ("s1", 1, 5), ("s2", 1, 3), ("ap", 1, None)])

    def test_lldp_and_segment(self):
        from unicli.topology import infer
        s1 = _node("s1", "switch", {1, 2}, fdb={2: {"ap2", "ap3"}},
                   lldp=[{"port": 1, "chassis": "s2", "port_id": "Port 4"}])
        s2 = _node("s2", "switch", {4}, fdb={})
        ap2, ap3 = _node("ap2", "ap", {1}, bridge=False), _node("ap3", "ap", {1}, bridge=False)
        topo = infer([s1, s2, ap2, ap3])
        self.assertEqual(self.links(topo), [(("s1", 1), ("s2", 4), "lldp")])
        self.assertEqual(topo["segments"][0]["at"], ["s1", 2])
        self.assertEqual(topo["segments"][0]["nodes"], ["ap2", "ap3"])

    def test_blind_switch_and_counters(self):
        from unicli.topology import infer
        # s1:3 -- es (no MAC table) ; the AP behind es is found by its counters
        s1 = _node("s1", "switch", {3}, fdb={3: {"es", "ap"}})
        es = _node("es", "switch", {1, 2, 7})
        ap = _node("ap", "ap", {1}, bridge=False)
        samples, rx, tx = {}, 0, 0
        for i in range(40):
            rx, tx = rx + 1000 + 37 * (i % 7), tx + 400 + 91 * (i % 5)
            samples.setdefault(("ap", 1), {"packets": []})["packets"].append((i * 60, rx, tx))
            samples.setdefault(("es", 7), {"packets": []})["packets"].append((i * 60 + 5, tx, rx))
            samples.setdefault(("es", 2), {"packets": []})["packets"].append((i * 60, i * 999, i * 5))
        topo = infer([s1, es, ap], samples=samples)
        got = self.links(topo)
        self.assertIn((("es", None), ("s1", 3), "fdb"), got)  # es's own uplink port: not knowable here
        self.assertIn((("ap", 1), ("es", 7), "counters"), got)

    def test_wifi_client_behind_router_port(self):
        from unicli.topology import infer
        # the router learned the AP's Wi-Fi client on (a VLAN of) port 2
        r = _node("r", "router", {1, 2}, fdb={2: {"phone"}})
        ap = _node("ap", "ap", {1}, macs={"ap": None, "phone": None}, bridge=False)
        self.assertEqual(self.links(infer([r, ap])), [(("ap", 1), ("r", 2), "fdb")])

    def test_router_arp_does_not_hide_the_ap(self):
        from unicli.topology import infer, paths
        # The router's "table" for port 2 is ARP on a VLAN: a guest client the
        # AP does not list (yet) shows there, the AP itself (no address on the
        # VLAN) never does.  The counters must still link the AP.
        def mk(partial):
            r = _node("r", "router", {1, 2}, fdb={2: {"aa:aa:aa:aa:aa:09"}})
            r.partial = {1, 2} if partial else set()
            return r
        ap = _node("ap", "ap", {1}, bridge=False)
        samples, rx, tx = {}, 0, 0
        for i in range(40):
            rx, tx = rx + 1000 + 37 * (i % 7), tx + 400 + 91 * (i % 5)
            samples.setdefault(("ap", 1), {"packets": []})["packets"].append((i * 60, rx, tx))
            samples.setdefault(("r", 2), {"packets": []})["packets"].append((i * 60 + 5, tx, rx))
        # read as a full table, port 2 is "explained" and the AP lands on a guess
        self.assertNotIn((("ap", 1), ("r", 2), "counters"), self.links(infer([mk(False), ap], samples=samples)))
        topo = infer([mk(True), ap], samples=samples)
        self.assertEqual(self.links(topo), [(("ap", 1), ("r", 2), "counters")])
        self.assertIn("ap", paths([mk(True), ap], topo, "r"))

    def test_manual_wins(self):
        from unicli.topology import infer
        s1 = _node("s1", "switch", {1}, fdb={1: {"ap"}})
        ap = _node("ap", "ap", {1}, bridge=False)
        topo = infer([s1, ap], manual=[{"a": ["s1", 1], "b": ["ap", 1]}])
        self.assertEqual(self.links(topo), [(("ap", 1), ("s1", 1), "manual")])


class TopoMapTest(unittest.TestCase):
    TOPO = {
        "tree": [
            {"name": "gw", "role": "router", "depth": 0, "via": None, "island": 0, "from": None, "port": None},
            {"name": "core", "role": "switch", "depth": 1, "via": "lldp", "island": 0, "from": "gw igc1",
             "port": "core port 24"},
            {"name": "ap-hall", "role": "ap", "depth": 2, "via": "fdb", "island": 0, "from": "core port 3",
             "port": "ap-hall (port unknown)"},
            {"name": "ap-garden", "role": "ap", "depth": 3, "via": "mesh", "island": 0, "from": "ap-hall",
             "port": "ap-garden (port unknown)"},
            {"name": "edge", "role": "switch", "depth": 2, "via": "guess", "island": 0, "from": "core port 5",
             "port": "edge port 1"},
            {"name": "nas", "role": "switch", "depth": 1, "via": "lldp", "island": 0, "from": "gw igc2",
             "port": "nas port 1"},
            {"name": "controller", "role": "controller", "depth": 0, "via": None, "island": 1, "from": None,
             "port": None},
            {"name": "lab", "role": "switch", "depth": 1, "via": "fdb", "island": 1, "from": "controller enp1s0",
             "port": "lab port 1"}],
        "hosts": [{"at": {"name": "core"}, "count": 4}, {"at": {"name": "core"}, "count": 1}],
        "unplaced": [{"name": "attic", "role": "ap"}]}
    DEVS = [{"mac": "02:00:00:00:00:01", "name": "core", "model": "USL8LPB", "ip": "10.0.0.2", "online": True},
            {"mac": "02:00:00:00:00:02", "name": "ap-garden", "model": "UAP6MP", "ip": "10.0.0.5", "online": False}]
    HOSTS = [{"link": "wifi", "at": "ap-hall"}, {"link": "wifi", "at": "ap-hall"},
             {"link": "wifi", "at": "ap-hall", "managed": "ap-garden"}]

    def test_render(self):
        from unicli import topomap
        lines, marks = topomap.render(self.TOPO, self.DEVS, self.HOSTS)
        text = "\n".join(lines)
        self.assertIn("● core", text)
        self.assertIn("○ ap-garden", text)
        self.assertIn("5 wired", text)                       # host counts of a device summed
        self.assertIn("2 Wi-Fi", text)                       # UniCLI's own (mesh) AP is not a client
        self.assertIn("switch · USL8LPB", text)
        self.assertIn("this host", text)
        self.assertIn("igc1", text)
        self.assertIn("p24", text)                           # 'core port 24' -> p24
        self.assertIn("┄", text)                             # mesh uplink
        self.assertIn("mesh", text)
        self.assertIn("╌", text)                             # guessed link
        self.assertIn("not connected to the router as far as UniCLI can tell:", text)
        self.assertTrue(lines[-1].startswith("not placed yet: attic (ap)"))
        # every child's line enters its box: '┤' right before the child's name row
        row = next(i for i, ln in enumerate(lines) if "core" in ln and "●" in ln)
        self.assertIn("┤ switch · USL8LPB", lines[row + 1])
        self.assertIn("├", lines[row + 1])                   # and leaves the parent's box
        kinds = {k for *_, k in marks}
        self.assertTrue({"online", "offline", "line", "mesh", "guess", "title"} <= kinds)
        for w in (100, 80, 60):   # too narrow for readable boxes across: the map goes down
            narrow, _ = topomap.render(self.TOPO, self.DEVS, self.HOSTS, width=w)
            self.assertLessEqual(max(map(len, narrow)), w)
            self.assertIn("p24", "\n".join(narrow))       # ports survive narrowing
        across, _ = topomap.render(self.TOPO, self.DEVS, self.HOSTS, width=60, layout="across")
        self.assertGreater(max(map(len, across)), 60)      # forced across: as narrow as it gets
        down, dmarks = topomap.render(self.TOPO, self.DEVS, self.HOSTS, layout="down")
        text = "\n".join(down)
        self.assertIn("┌─ igc1 → p24 ", text)               # the ports on the child's top edge
        self.assertIn("┌─ mesh ", text)
        self.assertIn("└┄┄┤", text)                         # mesh uplink line
        self.assertIn("└╌╌┤", text)                         # guessed link
        row = next(i for i, ln in enumerate(down) if "● core" in ln)
        self.assertTrue(down[row + 1].lstrip("│ ").startswith(("├──┤", "└──┤")))
        self.assertIn(topomap.ISLAND_TITLE, text)
        self.assertTrue(down[-1].startswith("not placed yet"))
        self.assertTrue({"online", "offline", "line", "mesh", "guess", "title"} <= {k for *_, k in dmarks})
        self.assertEqual(topomap.render({"tree": []})[0], [])

    def test_tui_view(self):
        import curses
        from types import SimpleNamespace
        from unicli.tui.clients import TopologyView
        drawn = []
        app = SimpleNamespace(s=SimpleNamespace(put=lambda y, x, t, a=0, maxw=None: drawn.append((y, x, t))),
                              say=lambda *a, **k: None)
        v = TopologyView(app)
        v.data, v.loaded_at = (self.TOPO, self.DEVS, self.HOSTS), time.time()
        v.draw(2, 12, 70)
        self.assertTrue(any("core" in t for _, _, t in drawn))
        self.assertTrue(all(x + len(t) <= 70 for _, x, t in drawn))
        v.key(curses.KEY_NPAGE)
        v.key(curses.KEY_END)
        drawn.clear()
        v.draw(2, 12, 70)
        self.assertTrue(any("not placed yet" in t for _, _, t in drawn))
        v.key("f")
        self.assertFalse(v.fit)
        v.key("t")
        self.assertEqual(v.layout, "across")
        v.key("t")
        drawn.clear()
        v.draw(2, 40, 70)
        rows: dict = {}
        for y, x, t in sorted(drawn, key=lambda d: (d[0], d[1])):
            rows[y] = rows.get(y, "").ljust(x) + t
        self.assertTrue(any("┌─ igc1 → p24" in r for r in rows.values()))


class LinkProbeTest(unittest.TestCase):
    def test_probe(self):
        import tempfile
        from unittest import mock
        from unicli import controller, topology
        from unicli.errors import APIError
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp), Store(os.path.join(tmp, "s.db")))
        ctl.PROBE_WINDOW = 0

        def node(i, name, role, ports):
            return topology.Node(i, name, role, [{"port": p, "up": True, "name": n} for p, n in ports], {}, None,
                                 None, role == "switch")
        nodes = [node("controller", "controller", "controller", [(1, "enp1s0"), (2, "enp2s0")]),
                 node("sw", "core", "switch", [(1, "Port 1"), (4, "Port 4"), (10, "Port 10")]),
                 node("gw", "gw", "router", [(1, "igc0 (LAN)")])]
        topo = {"links": [{"a": ["gw", 1], "b": ["sw", 10], "via": "fdb"},
                          {"a": ["controller", 2], "b": ["sw", 1], "via": "manual"}],   # wrong: re-probed
                "segments": [], "hosts": {}}
        ctl.topology = lambda fresh=False: (nodes, topo)
        clock = {"t": 1000.0, "burst": False}
        # background per second: port 4 also carries 30 pkt/s of another host's
        base = {("sw", 4): (60, 50), ("sw", 10): (500, 400), ("sw", 1): (5, 5), ("gw", 1): (400, 500)}
        path = {("sw", 4), ("sw", 10), ("gw", 1)}
        counters = {k: [0, 0] for k in base}
        host = {"rx": 0, "tx": 0}

        def advance(dt):
            host["rx"] += (20 + (200 if clock["burst"] else 0)) * dt
            host["tx"] += (20 + (200 if clock["burst"] else 0)) * dt
            for k, (rx, tx) in base.items():
                extra = 200 if clock["burst"] and k in path else 0
                counters[k][0] += (rx + extra) * dt
                counters[k][1] += (tx + extra) * dt
            clock["t"] += dt

        def fresh(mac, after, timeout=25.0):
            advance(10)
            return clock["t"], {p: (counters[(m, p)][0], counters[(m, p)][1], "packets")
                                for (m, p) in counters if m == mac}
        def iface(name):
            return clock["t"], host["rx"], host["tx"]

        class Ping:
            def __init__(self, *a, **k):
                clock["burst"] = True

            def terminate(self):
                clock["burst"] = False

            def communicate(self, timeout=None):
                return "", ""
        ctl._fresh_counters = fresh
        ctl._iface_counters = iface
        added = []
        ctl.api_link_add = lambda a, ap, b, bp: added.append((a, ap, b, bp)) or {"a": f"{a} {ap}", "b": f"{b} {bp}"}
        with mock.patch.object(topology, "host_ports", return_value=[{"name": "enp1s0"}, {"name": "enp2s0"}]), \
                mock.patch.object(controller.subprocess, "Popen", Ping), \
                mock.patch.object(controller.shutil, "which", return_value="/bin/ping"), \
                mock.patch.object(controller.time, "sleep"):
            r = ctl.api_link_probe("controller:enp2s0", target="192.168.1.1")
            self.assertEqual(r["attach"]["label"], "core port 4")
            self.assertEqual([x["label"] for x in r["path"] if x["linked"]], ["core port 10", "gw igc0"])
            self.assertNotIn("core port 1", [x["label"] for x in r["path"]])   # the old (wrong) link: no burst
            self.assertIn("unmanaged switch", r["note"])                        # 60+50 vs this host's 40
            self.assertEqual(added, [("controller", "enp2s0", "sw", "4")])
            r = ctl.api_link_probe("enp2s0", target="192.168.1.1", dry_run=True)
            self.assertIsNone(r["added"])
            self.assertEqual(len(added), 1)
            with self.assertRaises(APIError):
                ctl.api_link_probe("wlan9", target="192.168.1.1")
            path.clear()                                                         # burst seen nowhere
            r = ctl.api_link_probe("enp2s0", target="192.168.1.1")
            self.assertIsNone(r["attach"])
            self.assertIn("does not reach", r["note"])


class BackupTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.mkdtemp()
        self.ctl = controller.Controller(Settings(state_dir=self.tmp), Store(os.path.join(self.tmp, "s.db")))
        self.ctl.store.set_setting("backup", {"dir": os.path.join(self.tmp, "bk")})
        for mac, name, seen in (("aa:bb:cc:00:00:01", "usw", time.time()), ("aa:bb:cc:00:00:02", "ap", None)):
            self.ctl.store.upsert_device(mac, name=name, state="adopted", driver="unifi", last_seen=seen,
                                         desired_cfg=json.dumps({"name": name, "led": True}))

    def test_run_list_prune_restore(self):
        from unicli import backup
        from unicli.errors import APIError
        ctl = self.ctl
        drv = ctl.drivers["unifi"]
        drv.backup = lambda dev: [("system.cfg", b"netconf.1.status=enabled\n")]
        ctl.api_alert_rule("backup-failed", enabled=True)
        r = ctl.api_backup_now()
        self.assertEqual(sorted(d["name"] for d in r["devices"]), ["ap", "usw"])
        usw = next(d for d in r["devices"] if d["name"] == "usw")
        self.assertEqual(usw["files"], ["usw.unicli.json", "usw.system.cfg"])
        ap = next(d for d in r["devices"] if d["name"] == "ap")
        self.assertIn("offline", ap["error"])                                   # only UniCLI's config of it
        self.assertEqual(r["state"], "unicli-state.db.gz")
        st = os.stat(r["path"])
        self.assertEqual(st.st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(r["path"], "usw.system.cfg")).st_mode & 0o777, 0o600)
        import gzip
        import sqlite3
        plain = os.path.join(self.tmp, "restored.db")
        with gzip.open(os.path.join(r["path"], "unicli-state.db.gz")) as f, open(plain, "wb") as out:
            out.write(f.read())
        db = sqlite3.connect(plain)
        self.assertEqual(db.execute("select count(*) from devices").fetchone()[0], 2)   # a real copy
        self.assertFalse(any(n.endswith(".tmp") for n in os.listdir(r["path"])))
        self.assertEqual([a["kind"] for a in ctl.api_alerts()], ["backup-failed"])
        # retention
        ctl.api_backup_config(keep=2)
        for _ in range(2):
            time.sleep(1.05)
            last = ctl.api_backup_now(devices=["usw"])
        runs = ctl.api_backup_list()["runs"]
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0]["id"], last["id"])
        self.assertEqual([d["name"] for d in runs[0]["devices"]], ["usw"])
        # restore: UniCLI's configuration comes back
        put = []
        ctl.api_set_config = lambda mac, cfg: put.append((mac, cfg)) or {"mac": mac, "cfgversion": "x"}
        r = ctl.api_backup_restore("usw")
        self.assertEqual(put, [("aa:bb:cc:00:00:01", {"name": "usw", "led": True})])
        self.assertEqual(r["other_files"], ["usw.system.cfg"])
        ctl.store.upsert_device("aa:bb:cc:00:00:01", name="USW-Lite-8-PoE")    # factory reset: default name again
        r = ctl.api_backup_restore("usw")                                        # the backup's name still finds it
        self.assertEqual(put[-1][0], "aa:bb:cc:00:00:01")
        with self.assertRaises(APIError):
            ctl.api_backup_restore("ap")                                         # not in the latest backup
        # settings: checked; the folder only for root
        with self.assertRaises(APIError):
            ctl.api_backup_config(schedule="weekly")
        with self.assertRaises(APIError):
            ctl.api_backup_config(at="25:00")
        with self.assertRaises(APIError):
            ctl.api_backup_config(dir="/etc")
        ctl.caller.uid = 1000
        with self.assertRaises(APIError) as e:
            ctl.api_backup_config(dir=os.path.join(self.tmp, "elsewhere"))
        self.assertIn("only root", str(e.exception))
        self.assertEqual(ctl.api_backup_config(schedule="hourly", every=3)["every"], 3)
        ctl.caller.uid = None
        self.assertEqual(backup.config(ctl.store)["schedule"], "hourly")

    def test_due(self):
        from unicli import backup
        day = {"schedule": "daily", "at": "03:30", "every": 6}
        t = time.mktime((2026, 12, 17, 3, 29, 0, 0, 0, -1))
        self.assertFalse(backup.due(day, t - 86400, t))                         # 03:29: not yet
        self.assertTrue(backup.due(day, t - 86400, t + 120))                    # 03:31: due
        self.assertFalse(backup.due(day, t + 100, t + 120))                     # ran at 03:30: done today
        self.assertFalse(backup.due(day, t - 86400, t + 8 * 3600))              # 11:29, hours late: tomorrow
        hourly = {"schedule": "hourly", "at": "03:30", "every": 6}
        self.assertTrue(backup.due(hourly, t - 6 * 3600, t))
        self.assertFalse(backup.due(hourly, t - 5 * 3600, t))
        self.assertFalse(backup.due({"schedule": "off", "at": "03:30", "every": 6}, 0, t))

    def test_tui_alerts(self):
        from unicli.tui.views import EventsView
        acks = []

        class App:
            m = SimpleNamespace(mac=None, device={}, all_devices=[])
            said = ""

            def call(self, method, **p):
                if method == "alerts":
                    return [{"id": 7, "ts": 1797500000, "kind": "device-offline", "message": "usw stopped reporting",
                             "mac": None}]
                if method == "alert_ack":
                    acks.append(p)
                    return {"acked": 1, "open": 0}
                return []

            def say(self, text, attr=0, sticky=False):
                self.said = text

            def refresh_alerts(self):
                pass
        v = EventsView(App())
        v.key("!")
        self.assertTrue(v.alerts_mode)
        v.alerts = App().call("alerts")
        v.key("x")
        self.assertEqual(acks, [{"ids": [7]}])
        v.key("X")
        self.assertEqual(acks[-1], {"all": True})
        v.key("!")
        self.assertFalse(v.alerts_mode)


class FirmwareFetchTest(unittest.TestCase):
    """The controller downloads an upgrade URL once and serves it."""

    def setUp(self):
        import hashlib
        import http.server
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.mkdtemp()
        self.ctl = controller.Controller(Settings(state_dir=self.tmp, inform_host="127.0.0.1"), Store(os.path.join(self.tmp, "s.db")))
        for mac, name in (("aa:bb:cc:00:00:01", "ap1"), ("aa:bb:cc:00:00:02", "ap2")):
            self.ctl.store.upsert_device(mac, name=name, model="UAP6MP", state="adopted", driver="unifi",
                                         last_seen=time.time(), desired_cfg=json.dumps({"name": name}))
        self.images = {"/fw/a.bin": b"A" * 300000, "/fw/b.bin": b"B" * 1000, "/fw/c%20d.bin": b"C" * 10}
        self.sha = {k: hashlib.sha256(v).hexdigest() for k, v in self.images.items()}
        self.hits: list = []
        test = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                test.hits.append(self.path)
                data = test.images.get(self.path)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                time.sleep(0.2)                               # long enough for concurrent callers to queue up
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.queued: list = []
        self.ctl._queue = lambda device, action, **a: self.queued.append((device, action, a)) or {
            "mac": self.ctl.resolve(device)["mac"]}

    def tearDown(self):
        self.srv.shutdown()

    def test_config(self):
        from unicli.errors import APIError
        c = self.ctl.api_firmware_config()
        self.assertEqual((c["fetch"], c["keep"], c["cache"]), ("controller", 5, []))
        self.assertEqual(self.ctl.api_firmware_config(fetch="device", keep=3)["fetch"], "device")
        self.assertEqual(self.ctl.api_firmware_config()["keep"], 3)
        with self.assertRaises(APIError):
            self.ctl.api_firmware_config(fetch="nobody")
        with self.assertRaises(APIError):
            self.ctl.api_firmware_config(keep=0)

    def test_upgrade_two_devices_one_download(self):
        url = self.base + "/fw/a.bin"
        r1 = self.ctl.api_upgrade("ap1", url=url, sha256=self.sha["/fw/a.bin"].upper())
        r2 = self.ctl.api_upgrade("ap2", url=url, sha256=self.sha["/fw/a.bin"])
        self.assertEqual(self.hits, ["/fw/a.bin"])
        self.assertEqual((r1["fetched"], r2["fetched"]), ("downloaded", "cached"))
        name = r1["image"]
        self.assertEqual(name, self.sha["/fw/a.bin"][:16] + "-a.bin")
        for dev, action, a in self.queued:
            self.assertEqual(action, "upgrade")
            self.assertTrue(a["url"].endswith("/firmware/" + name))          # served by the controller
            self.assertEqual(a["sha256sum"], self.sha["/fw/a.bin"])
            self.assertTrue(a["md5sum"])
        path = os.path.join(self.ctl.s.firmware_dir, name)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), self.images["/fw/a.bin"])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        # without a SHA-256 the same URL is reused too
        self.ctl.api_upgrade("ap1", url=url)
        self.assertEqual(len(self.hits), 1)
        # the device fetches it itself when asked
        self.ctl.api_upgrade("ap2", url=url, fetch="device")
        self.assertEqual(self.queued[-1][2]["url"], url)
        self.assertEqual(len(self.hits), 1)

    def test_concurrent_fetches_download_once(self):
        url = self.base + "/fw/a.bin"
        out, errs = [], []

        def go():
            try:
                out.append(self.ctl.api_firmware_fetch(url))
            except Exception as e:  # noqa: BLE001
                errs.append(e)
        ts = [threading.Thread(target=go) for _ in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(errs, [])
        self.assertEqual(self.hits, ["/fw/a.bin"])
        self.assertEqual(sorted(r["cached"] for r in out), [False] + [True] * 5)

    def test_bad_downloads_leave_nothing(self):
        from unicli.errors import APIError
        with self.assertRaises(APIError) as e:
            self.ctl.api_firmware_fetch(self.base + "/fw/b.bin", sha256="0" * 64)
        self.assertIn("mismatch", str(e.exception))
        with self.assertRaises(APIError):
            self.ctl.api_firmware_fetch(self.base + "/fw/missing.bin")
        with self.assertRaises(APIError):
            self.ctl.api_firmware_fetch("ftp://example/x.bin")
        with self.assertRaises(APIError):
            self.ctl.api_firmware_fetch(self.base + "/fw/b.bin", sha256="xyz")
        self.assertEqual(os.listdir(self.ctl.s.firmware_dir), [])
        self.assertEqual(self.ctl.api_firmware_cache(), [])

    def test_keep_prunes_least_recently_used(self):
        self.ctl.api_firmware_config(keep=2)
        a = self.ctl.api_firmware_fetch(self.base + "/fw/a.bin")
        time.sleep(0.01)
        b = self.ctl.api_firmware_fetch(self.base + "/fw/b.bin")
        time.sleep(0.01)
        self.ctl.api_firmware_fetch(self.base + "/fw/a.bin")                      # a used again
        time.sleep(0.01)
        c = self.ctl.api_firmware_fetch(self.base + "/fw/c%20d.bin")
        names = [e["name"] for e in self.ctl.api_firmware_cache()]
        self.assertEqual(names, [c["name"], a["name"]])                            # b went
        self.assertTrue(c["name"].endswith("-c_20d.bin"))
        self.assertEqual(sorted(os.listdir(self.ctl.s.firmware_dir)), sorted(names))
        self.assertNotIn(b["name"], os.listdir(self.ctl.s.firmware_dir))


class HostMovedTest(unittest.TestCase):
    """Untagged hosts are network 0 whatever switch-internal VLAN carries them;
    the host-moved alert."""

    def setUp(self):
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.mkdtemp()
        st = Settings(state_dir=self.tmp, inform_host="127.0.0.1", drivers=["unifi", "opnsense"])
        self.ctl = controller.Controller(st, Store(os.path.join(self.tmp, "s.db")))

    def test_switch_vlan_1_is_the_untagged_network(self):
        ctl = self.ctl
        nets = {"0": {"name": "home"}, "20": {"name": "iot"}}
        self.assertEqual(ctl._site_vid(1, {1}, nets), "0")
        self.assertEqual(ctl._site_vid(20, {1}, nets), "20")
        self.assertEqual(ctl._site_vid(30, {30}, nets), "0")          # a switch whose uplink is untagged in 30
        self.assertEqual(ctl._site_vid(20, {20}, nets), "20")         # a site VLAN stays itself
        self.assertEqual(ctl._site_vid(99, {1}, nets), "99")
        sw, gw, host = "02:00:00:00:fb:01", "02:00:00:00:fb:02", "02:00:00:00:fa:10"
        ctl.store.upsert_device(sw, name="sw", state="adopted", driver="unifi", last_seen=time.time(),
                                last_inform=json.dumps({"port_table": []}),
                                desired_cfg=json.dumps({"name": "sw", "ports": {"1": {"native_vlan": 1}}}))
        ctl.store.upsert_device(gw, name="gw", state="adopted", driver="opnsense", last_seen=time.time())
        now = time.time()
        for dev, vlan, port, ts in ((gw, 0, None, now - 30), (sw, 1, 3, now)):        # the switch speaks last
            ctl.store.execute("INSERT INTO clients(mac, device, port, vlan, ip, first_seen, last_seen) "
                              "VALUES (?,?,?,?,?,?,?)", (host, dev, port, vlan, "192.168.1.50", ts, ts))
        h = next(x for x in ctl.api_hosts(leases=False)["hosts"] if x["mac"] == host)
        self.assertEqual(h["vlan"], "0")
        ap, other = "02:00:00:00:fb:03", "02:00:00:00:fa:11"   # an access point that said "VLAN 1" for untagged
        ctl.store.upsert_device(ap, name="eap", state="adopted", driver="opnsense", last_seen=time.time())
        ctl.store.execute("INSERT INTO clients(mac, device, port, vlan, first_seen, last_seen) VALUES (?,?,?,?,?,?)",
                          (other, ap, None, 1, now, now))
        h = next(x for x in ctl.api_hosts(leases=False)["hosts"] if x["mac"] == other)
        self.assertEqual(h["vlan"], "0")

    def snap(self, hosts, now):
        self.ctl._history_at = 0
        self.ctl._record_history(hosts, now)

    @staticmethod
    def h(mac, at=None, port=None, ssid=None, vlan="0", seen=None, first=None, link=None, **kw):
        return {"mac": mac, "ip": "192.168.1.9", "at": at, "port": port, "ssid": ssid, "vlan": vlan, "name": kw.get("name"),
                "where": f"{at} port {port}" if port is not None else at, "last_seen": seen,
                "first_seen": first or seen, "link": link or ("wired" if port is not None else "wifi"),
                "managed": kw.get("managed")}

    def test_host_moved(self):
        ctl, h = self.ctl, self.h
        a, b, c, d, e = (f"02:00:00:00:fa:2{i}" for i in range(5))
        t0 = time.time() - 86400
        old = t0 - 30 * 86400
        self.snap([h(a, "sw", 3, seen=t0, first=old, name="printer"), h(b, "ap1", ssid="home", seen=t0, first=old),
                   h(c, "sw", 4, seen=t0, first=old), h(d, "sw", 5, vlan="1", seen=t0, first=old),
                   h(e, "ap1", ssid="vwire-x", seen=t0, first=old)], t0)
        t = t0 + 7200
        self.snap([h(a, "sw", 7, seen=t, name="printer"),        # wired port move: alert
                   h(b, "ap2", ssid="home", seen=t),             # Wi-Fi roaming: no alert (wifi off)
                   h(c, "sw", 4, vlan="20", seen=t),             # network change: alert
                   h(d, "sw", 5, vlan="0", seen=t),              # recorded as "VLAN 1" before: same network
                   h(e, "ap2", ssid="vwire-x", seen=t)], t)      # a mesh link
        al = {x["mac"]: x for x in ctl.api_alerts() if x["kind"] == "host-moved"}
        self.assertEqual(sorted(al), [a, c])
        self.assertIn("printer (02:00:00:00:fa:20) moved from sw port 3 to sw port 7", al[a]["message"])
        self.assertIn("untagged", al[c]["message"])
        self.assertIn("VLAN 20", al[c]["message"])
        self.assertNotIn((d, "network"), {(x["mac"], x["kind"]) for x in ctl.api_host_history()})
        # it moves again within the settle time: no alert (also after the first is acknowledged)
        ctl.api_alert_ack(all=True)
        t += 600
        self.snap([h(a, "sw", 8, seen=t)], t)
        self.assertEqual([x for x in ctl.api_alerts() if x["kind"] == "host-moved"], [])
        # Wi-Fi roaming when asked for
        ctl.api_alert_rule("host-moved", enabled=True, wifi=True)
        t += 7200
        self.snap([h(b, "ap1", ssid="home", seen=t)], t)
        self.assertEqual([x["mac"] for x in ctl.api_alerts() if x["kind"] == "host-moved"], [b])
        # a host back after days away elsewhere: recorded, but no "moved" alert against a stale place
        ctl.api_alert_ack(all=True)
        t += 7200
        self.snap([h(e, "ap2", ssid="vwire-x", seen=t)], t)              # c is gone: marked offline
        self.snap([h(c, "sw", 4, vlan="0", seen=t + 4 * 86400)], t + 4 * 86400)
        self.assertEqual([x for x in ctl.api_alerts() if x["kind"] == "host-moved"], [])
        self.assertIn((c, "network"), {(x["mac"], x["kind"]) for x in ctl.api_host_history()})
        r = ctl.api_alert_rule("host-moved", enabled=True, settle=5, wired=False)
        self.assertEqual((r["settle"], r["wired"], r["network"]), (5, False, True))
        from unicli.errors import APIError
        with self.assertRaises(APIError):
            ctl.api_alert_rule("new-host", enabled=True, wired=True)


    def test_blind_switch_and_link_ports(self):
        """A host seen only on an uplink to a switch without a MAC table is on
        that switch (port unknown); a "move" away from a link port is none."""
        ctl, h = self.ctl, self.h
        sw, big, host, other = "02:00:00:00:fb:21", "02:00:00:00:fb:22", "02:00:00:00:fa:30", "02:00:00:00:fa:31"
        for mac, name in ((sw, "sw"), (big, "big")):
            ctl.store.upsert_device(mac, name=name, state="adopted", driver="unifi", last_seen=time.time(),
                                    last_inform=json.dumps({"port_table": [{"port_idx": 1}]}))
        now = time.time()
        for mac, port in ((big, 1), (host, 1)):          # big is learned on sw port 1: an uplink
            ctl.store.execute("INSERT INTO clients(mac, device, port, vlan, first_seen, last_seen) VALUES (?,?,?,?,?,?)",
                              (mac, sw, port, 0, now, now))
        ctl._blind_neighbours = lambda: {(sw, 1): "big"}
        x = next(x for x in ctl.api_hosts(leases=False)["hosts"] if x["mac"] == host)
        self.assertEqual((x["at"], x["port"], x["link"], x["where"]), ("big", None, "wired", "big (port unknown)"))
        self.assertIn(("sw", 1), ctl._link_places)
        # history: from the blind switch to a real port alerts; from a link port does not
        t0 = now - 86400
        old = t0 - 30 * 86400
        self.snap([h(host, "big", None, link="wired", seen=t0, first=old), h(other, "sw", 1, seen=t0, first=old)], t0)
        t = t0 + 7200
        self.snap([h(host, "sw", 6, seen=t), h(other, "sw", 6, seen=t)], t)
        al = {a["mac"]: a for a in ctl.api_alerts() if a["kind"] == "host-moved"}
        self.assertEqual(sorted(al), [host])
        self.assertIn("moved from big to sw port 6", al[host]["message"])
        self.assertIn((other, "moved"), {(e["mac"], e["kind"]) for e in ctl.api_host_history()})

class DriftTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.mkdtemp()
        self.ctl = controller.Controller(Settings(state_dir=self.tmp, inform_host="127.0.0.1"),
                                         Store(os.path.join(self.tmp, "s.db")))
        self.mac = "02:00:00:00:fb:11"
        self.ctl.store.upsert_device(self.mac, name="sw1", state="adopted", driver="unifi", last_seen=time.time(),
                                     desired_cfg=json.dumps({"name": "sw1"}))
        self.drv = self.ctl.drivers["unifi"]
        self.items: list | None = []
        self.drv.drift = lambda dev: self.items
        self.drv.sync_status = lambda dev: (True, "in sync")
        self.provisioned = []
        self.ctl.api_provision = lambda device: self.provisioned.append(device) or {"mac": device}

    def test_drift_alert_once_and_fix(self):
        ctl = self.ctl
        r = ctl.api_drift()
        self.assertEqual([d["status"] for d in r["devices"]], ["ok"])
        self.items = ["switch.port.3.status changed"]
        r = ctl.api_drift()
        self.assertEqual(r["devices"][0]["status"], "drift")
        self.assertEqual([a["kind"] for a in ctl.api_alerts()], ["config-drift"])
        ctl.api_alert_ack(all=True)
        ctl.api_drift()                                                  # the same difference: no new alert
        self.assertEqual(ctl.api_alerts(), [])
        self.assertEqual(ctl.api_drift_status()["devices"][self.mac]["items"], self.items)
        self.items = ["switch.port.3.status changed", "users.1.name changed"]
        ctl.api_drift()                                                  # it changed again: alert
        self.assertEqual(len(ctl.api_alerts()), 1)
        r = ctl.api_drift(fix=True)
        self.assertTrue(r["devices"][0]["fixed"])
        self.assertEqual(self.provisioned, [self.mac])
        self.assertEqual(ctl.api_alerts(), [])                           # acknowledged by the fix
        # not asked while UniCLI's own change is under way, nor when the driver can't tell
        self.drv.sync_status = lambda dev: (False, "provisioning")
        self.assertEqual(ctl.api_drift()["devices"][0]["status"], "provisioning")
        self.drv.sync_status = lambda dev: (True, "in sync")
        self.items = None
        self.assertEqual(ctl.api_drift()["devices"][0]["status"], "unsupported")

        def boom(dev):
            raise RuntimeError("ssh refused")
        self.drv.drift = boom
        r = ctl.api_drift()["devices"][0]
        self.assertEqual((r["status"], r["error"]), ("unknown", "ssh refused"))

    def test_unifi_cfg_diff(self):
        from unicli.drivers.unifi import cfg_diff
        want = "a.b=1\nusers.1.password=x\nswitch.port.3.status=enabled\n"
        have = "a.b=2\nusers.1.password=y\nextra.key2=z\n"
        out = cfg_diff(want, have)
        self.assertIn("a.b = '2' (UniCLI sets '1')", out)
        self.assertIn("users.1.password changed", out)                   # secrets never shown
        self.assertIn("switch.port.3.status missing (UniCLI sets 'enabled')", out)
        self.assertIn("extra.key2 added on the device: (hidden)", out)
        self.assertEqual(cfg_diff(want, want), [])

    def test_router_drift_from_network_state(self):
        drv = self.ctl.drivers.get("opnsense")
        if drv is None:
            from unicli.drivers.opnsense import OPNsenseDriver as O
            drv = O(self.ctl)
        drv.network_state = lambda dev, nets: {"0": ("ok", "x"), "20": ("missing", "no VLAN 20 on igc1"),
                                              "30": ("n/a", "no subnet")}
        self.assertEqual(drv.drift({"mac": "m"}), ["VLAN 20: no VLAN 20 on igc1"])


class MetricsTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.mkdtemp()
        self.ctl = controller.Controller(Settings(state_dir=self.tmp, inform_host="127.0.0.1"),
                                         Store(os.path.join(self.tmp, "s.db")))
        self.mac = "02:00:00:00:fb:21"
        self.ctl.store.upsert_device(self.mac, name='sw "1"', model="USL8LPB", state="adopted", driver="unifi",
                                     last_seen=time.time(), desired_cfg=json.dumps({"name": "sw1"}))
        drv = self.ctl.drivers["unifi"]
        from unicli.drivers.base import port_status
        drv.ports = lambda dev: [port_status(port=1, name="uplink", up=True, speed=1000, rx_bytes=10, tx_bytes=20,
                                             poe_capable=True, poe_power="2.5"),
                                 port_status(port=2, up=False, speed=1000, rx_bytes=0, tx_bytes=0)]
        drv.info = lambda dev: {"uptime": 100, "cpu": "5.5", "mem": 40}
        self.ctl.store.execute("INSERT INTO host_state(mac, vlan, online) VALUES ('02:00:00:00:fa:01','0',1)")
        self.ctl.store.execute("INSERT INTO clients(mac, device, band, first_seen, last_seen) VALUES (?,?,?,?,?)",
                               ("02:00:00:00:fa:02", self.mac, "5g", time.time(), time.time()))

    def test_collect(self):
        text = self.ctl.api_metrics()
        lines = text.splitlines()
        lab = 'device="sw \\"1\\"",mac="02:00:00:00:fb:21",model="USL8LPB",role="switch"'
        self.assertIn(f"unicli_device_up{{{lab}}} 1", lines)
        self.assertIn(f"unicli_device_cpu_percent{{{lab}}} 5.5", lines)
        self.assertIn('unicli_port_rx_bytes_total{device="sw \\"1\\"",port="1",name="uplink"} 10', lines)
        self.assertIn('unicli_port_speed_mbps{device="sw \\"1\\"",port="2"} 0', lines)    # no link
        self.assertIn(f"unicli_device_poe_used_watts{{{lab}}} 2.5", lines)
        self.assertIn('unicli_network_hosts_online{vlan="0",network="untagged"} 1', lines)
        self.assertIn('unicli_ap_clients{device="sw \\"1\\"",band="5g"} 1', lines)
        self.assertIn('unicli_alerts_open{kind="host-moved"} 0', lines)
        self.assertIn("# TYPE unicli_port_rx_bytes_total counter", lines)
        # each metric's samples follow its own HELP/TYPE, once
        names = [ln.split()[2] for ln in lines if ln.startswith("# TYPE")]
        self.assertEqual(len(names), len(set(names)))
        cur = None
        for ln in lines:
            if ln.startswith("# TYPE"):
                cur = ln.split()[2]
            elif not ln.startswith("#"):
                self.assertEqual(ln.split("{")[0].split(" ")[0], cur)
        self.assertNotIn("02:00:00:00:fa:0", text)                      # no client MACs

    def test_listener_and_token(self):
        import urllib.error
        import urllib.request
        from unicli import metrics
        from unicli.errors import APIError
        self.assertIsNone(metrics.check_listen(""))
        self.assertEqual(metrics.check_listen(":9131"), ("0.0.0.0", 9131))
        with self.assertRaises(ValueError):
            metrics.check_listen("localhost")
        self.ctl.service = True
        with unittest.mock.patch.object(self.ctl, "_caller_is_root", lambda: False):
            with self.assertRaises(APIError):
                self.ctl.api_metrics_config(listen="127.0.0.1:0")
        with self.assertRaises(APIError):
            self.ctl.api_metrics_config(token="short")
        r = self.ctl.api_metrics_config(listen="127.0.0.1:0", token="t" * 20)
        self.addCleanup(self.ctl.stop)
        self.assertTrue(r["running"] and r["token"])
        port = self.ctl._metrics_srv.server_address[1]
        url = f"http://127.0.0.1:{port}/metrics"
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(url, timeout=5)
        self.assertEqual(e.exception.code, 401)
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + "t" * 20})
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertIn(b"unicli_device_up", resp.read())
        self.ctl.api_metrics_config(listen="")
        self.assertIsNone(self.ctl._metrics_srv)


class FakeTapoCamera:
    """The camera side of the Tapo encrypt_type 3 local API, over HTTPS on localhost."""

    def __init__(self, password):
        import datetime as dt
        import http.server
        import ssl
        import tempfile
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        self.password = password
        self.state = {"led": "on", "lens": "off", "motion": "on", "zone": "UTC", "third": None,
                      "third_enabled": "off", "connected": None, "rebooted": 0}
        self.calls: list = []
        self.wifi_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        self.pub_b64 = base64.b64encode(self.wifi_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tapo")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        d = tempfile.mkdtemp()
        cp, kp = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        with open(cp, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(kp, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()))
        cam = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                out = cam.handle(self.path, body, self.headers)
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.port = self.srv.server_address[1]
        self.sess = None
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()

    def handle(self, path, body, headers):
        from unicli.drivers.tapo import client as tc
        req = json.loads(body)
        if path == "/" and req["method"] == "login":
            p = req["params"]
            if "digest_passwd" not in p:
                self.nonce = "ABCDEF0123456789"
                self.cnonce = p["cnonce"]
                hp = tc.sha256(self.password)
                return {"error_code": -40413, "result": {"data": {
                    "code": -40401, "encrypt_type": ["3"], "nonce": self.nonce, "key": self.pub_b64,
                    "device_confirm": tc.sha256(self.cnonce + hp + self.nonce) + self.nonce + self.cnonce}}}
            hp = tc.sha256(self.password)
            if p["digest_passwd"] != tc.sha256(hp + self.cnonce + self.nonce) + self.cnonce + self.nonce:
                self.calls.append(("bad-login",))
                return {"error_code": -40401, "result": {"data": {"code": -40401}}}
            hk = tc.sha256(self.cnonce + hp + self.nonce)
            self.sess = {"key": hashlib.sha256(("lsk" + self.cnonce + self.nonce + hk).encode()).digest()[:16],
                         "iv": hashlib.sha256(("ivb" + self.cnonce + self.nonce + hk).encode()).digest()[:16],
                         "tag": tc.sha256(hp + self.cnonce), "seq": 100, "stok": "STOK" + self.nonce}
            return {"error_code": 0, "result": {"stok": self.sess["stok"], "start_seq": 100, "user_group": "root"}}
        if path == "/" :
            self.calls.append(("legacy", req["method"]))
            return {"error_code": -40210}
        s = self.sess
        if not s or path != f"/stok={s['stok']}/ds":
            return {"error_code": -40401}
        assert headers["Tapo_tag"] == tc.sha256(s["tag"] + body + headers["Seq"]), "bad tapo_tag"
        assert int(headers["Seq"]) == s["seq"], "bad seq"
        s["seq"] += 1
        inner = json.loads(tc._aes(s["key"], s["iv"], base64.b64decode(req["params"]["request"]), False))
        res = [self.method(r["method"], r.get("params") or {}) for r in inner["params"]["requests"]]
        out = json.dumps({"method": "multipleRequest", "result": {"responses": res}, "error_code": 0})
        return {"error_code": 0, "result": {"response": base64.b64encode(
            tc._aes(s["key"], s["iv"], out.encode(), True)).decode()}}

    def decrypt(self, b64):
        from cryptography.hazmat.primitives.asymmetric import padding
        return self.wifi_key.decrypt(base64.b64decode(b64), padding.PKCS1v15()).decode()

    def method(self, m, p):
        from unicli.drivers.tapo import client as tc
        st = self.state
        self.calls.append((m, p))
        ok = lambda r=None: {"method": m, "result": r or {}, "error_code": 0}   # noqa: E731
        if m == "getDeviceInfo":
            return ok({"device_info": {"basic_info": {"device_model": "C125", "hw_version": "1.6", "sw_version":
                                                      "1.2.3 Build x", "mac": "50-3D-D1-00-FA-01", "device_alias": "cam"}}})
        if m == "getLedStatus":
            return ok({"led": {"config": {"enabled": st["led"]}}})
        if m == "setLedStatus":
            st["led"] = p["led"]["config"]["enabled"]
            return ok()
        if m == "getLensMaskConfig":
            return ok({"lens_mask": {"lens_mask_info": {"enabled": st["lens"]}}})
        if m == "setLensMaskConfig":
            st["lens"] = p["lens_mask"]["lens_mask_info"]["enabled"]
            return ok()
        if m == "getDetectionConfig":
            return ok({"motion_detection": {"motion_det": {"enabled": st["motion"], "sensitivity": st.get("sens") or "medium",
                                                           "digital_sensitivity": st.get("dsens") or "50"}}})
        if m == "setDetectionConfig":
            md = p["motion_detection"]["motion_det"]
            st["motion"] = md["enabled"]
            st["sens"], st["dsens"] = md.get("sensitivity", st.get("sens")), md.get("digital_sensitivity", st.get("dsens"))
            return ok()
        if m == "getTimezone":
            return ok({"system": {"basic": {"zone_id": st["zone"], "timezone": "UTC+00:00"}}})
        if m == "setTimezone":
            st["zone"] = p["system"]["basic"]["zone_id"]
            return ok()
        if m == "getClockStatus":
            return ok({"system": {"clock_status": {"seconds_from_1970": 1}}})
        if m == "getConnectionType":
            return ok({"link_type": "wifi", "ssid": "x", "rssiValue": -50})
        if m == "getThirdAccount":
            return ok({"user_management": {"third_account": {"username": (st["third"] or {}).get("user") or "",
                                                             "enabled": st["third_enabled"]}}})
        if m == "setAccountEnabled":
            st["third_enabled"] = p["user_management"]["set_account_enabled"]["enabled"]
            return ok()
        if m == "changeThirdAccount":
            a = p["user_management"]["change_third_account"]
            st["third"] = {"user": a["username"], "md5": a["passwd"]}
            return ok()
        if m == "changeAdminPassword":
            a = p["user_management"]["change_admin_password"]
            assert a["old_passwd"] == tc.sha256(self.password)
            new = self.decrypt(a["ciphertext"])
            assert tc.sha256(new) == a["passwd"]
            self.password = new
            return ok()
        if m == "scanApList":
            return ok({"onboarding": {"ap_list": [{"ssid": "iot", "bssid": "02:00:00:00:fa:99", "rssi": -40,
                                                   "auth": 3, "encryption": 2}], "public_key": self.pub_b64}})
        if m == "connectAp":
            c = p["onboarding"]["connect"]
            st["connected"] = {"ssid": c["ssid"], "psk": self.decrypt(c["password"]), "unique_key": c["unique_key"]}
            return ok()
        if m == "getRecordPlan":
            return ok({"record_plan": {"chn1_channel": dict(st.setdefault("plan", {
                "enabled": "off", **{d: '["0000-2400:2"]' for d in ("monday", "tuesday", "wednesday", "thursday",
                                                                    "friday", "saturday", "sunday")}}))}})
        if m == "setRecordPlan":
            st.setdefault("plan", {}).update(p["record_plan"]["chn1_channel"])
            return ok()
        if m == "getSdCardStatus":
            return ok({"harddisk_manage": {"hd_info": [{"hd_info_1": {
                "status": st.get("sd", "normal"), "detect_status": "normal", "rw_attr": "rw",
                "total_space_accurate": "31000000000B", "free_space_accurate": "29000000000B"}}]}})
        if m == "formatSdCard":
            st["sd"] = "normal"
            st["formatted"] = st.get("formatted", 0) + 1
            return ok()
        if m == "getCircularRecordingConfig":
            return ok({"harddisk_manage": {"harddisk": {"loop": st.get("loop", "on")}}})
        if m == "setCircularRecordingConfig":
            st["loop"] = p["harddisk_manage"]["harddisk"]["loop"]
            return ok()
        if m == "getUserID":
            st["uid"] = st.get("uid", 0) + 1
            return ok({"user_id": st["uid"]})
        if m == "searchDateWithVideo":
            if p["playback"]["search_year_utility"]["end_date"] > "20371231":   # as the real C125
                return {"method": m, "error_code": -71105}
            return ok({"playback": {"search_results": [{"search_results_1": {"date": "20261217"}}]}})
        if m == "searchVideoWithUTC":
            q = p["playback"]["search_video_with_utc"]
            if q["id"] != st.get("uid") or st.pop("expire_uid", False):
                return {"method": m, "error_code": -71103}
            if q["end_time"] - q["start_time"] > 86400:   # as the real C125
                return {"method": m, "error_code": -71105}
            clips = [c for c in st.get("clips", []) if q["start_time"] <= c[0] <= q["end_time"]]
            return ok({"playback": {"search_video_results": [
                {f"search_video_results_{i + 1}": {"startTime": a, "endTime": b, "vedio_type": t}}
                for i, (a, b, t) in enumerate(clips)]}})
        if m == "searchDetectionList":
            q = p["playback"]["search_detection_list"]
            if q["id"] != st.get("uid"):
                return {"method": m, "error_code": -71103}
            return ok({"playback": {"search_detection_list": [
                {"start_time": a, "end_time": b, "alarm_type": 6 if ev & 32 else 2, "events_1": ev}
                for a, b, _ in st.get("clips", []) if q["start_time"] <= a <= q["end_time"]
                for ev in [st.get("detections", {}).get(a, 2)]]}})
        if m == "rebootDevice":
            st["rebooted"] += 1
            return ok()
        return {"method": m, "error_code": -40210}


class FakeTapoMedia:
    """The camera's media port (8800): HTTP Digest login, then an encrypted
    multipart stream of a recording (MPEG-TS with H.264 and G.711 A-law)."""

    def __init__(self, password):
        import socketserver
        self.password, self.logins, self.requests = password, [], []
        self.ts = self.make_ts()
        fake = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    fake.serve(self.request)
                except OSError:
                    pass
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()

    @staticmethod
    def make_ts():
        def pkt(pid, payload, start=True):
            payload = payload[:184]
            hdr = bytes([0x47, (0x40 if start else 0) | pid >> 8, pid & 0xFF])
            if len(payload) < 184:   # pad with an adaptation field
                n = 184 - len(payload)
                af = bytes([n - 1]) + (b"\x00" + b"\xff" * (n - 2) if n > 1 else b"")
                return hdr + b"\x30" + af + payload
            return hdr + b"\x10" + payload

        def pes(sid, t, data):
            b = int(t * 90000)
            pts = bytes([0x21 | (b >> 29) & 0x0E, (b >> 22) & 0xFF, 0x01 | (b >> 14) & 0xFE, (b >> 7) & 0xFF,
                         0x01 | (b << 1) & 0xFE])
            return b"\0\0\1" + bytes([sid]) + (8 + len(data)).to_bytes(2, "big") + b"\x80\x80\x05" + pts + data
        pat = b"\x00" + bytes.fromhex("00b00d0001c100000001e012") + b"\0" * 4
        pmt = b"\x00" + bytes.fromhex("02b0170001c10000e044f0001be044f00090e045f000") + b"\0" * 4
        out = pkt(0, pat) + pkt(0x12, pmt)
        for i in range(20):    # 2 s: video frames, A-law (0xd5 = silence, and some sound)
            out += pkt(0x44, pes(0xE0, i / 10, b"\0\0\0\1\x65" + bytes(40)))
            out += pkt(0x45, pes(0xC0, i / 10, (b"\xd5\x55" * 400)[:160]))
        return out

    def serve(self, sock):
        from unicli.drivers.tapo.client import _aes
        f = sock.makefile("rb")

        def head():
            lines = []
            while (ln := f.readline()) not in (b"\r\n", b""):
                lines.append(ln.decode().strip())
            return lines
        h = head()
        if not h or not h[0].startswith("POST /stream"):
            return
        nonce = "srvnonce123"
        sock.sendall(b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm="TP-LINK Streaming Media", '
                     b'nonce="' + nonce.encode() + b'", opaque="op1", encrypt_type="3", qop="auth"\r\n'
                     b'Content-Length: 14\r\n\r\nHTTP ERROR 401')
        h = head()
        auth = next((x.split(":", 1)[1].strip() for x in h if x.lower().startswith("authorization:")), "")
        kv = dict(p.split("=", 1) for p in auth[7:].split(","))
        kv = {k.strip(): v.strip().strip('"') for k, v in kv.items()}
        hashed = hashlib.sha256(self.password.encode()).hexdigest().upper()
        ha1 = hashlib.md5(f"admin:TP-LINK Streaming Media:{hashed}".encode()).hexdigest()
        ha2 = hashlib.md5(b"POST:/stream").hexdigest()
        want = hashlib.md5(f"{ha1}:{nonce}:{kv.get('nc')}:{kv.get('cnonce')}:auth:{ha2}".encode()).hexdigest()
        self.logins.append(kv.get("response") == want)
        if kv.get("response") != want:
            sock.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            return
        knonce = "kxnonce456"
        key = hashlib.md5(f"{knonce}:{hashed}".encode()).digest()
        iv = hashlib.md5(f"tapoUser:{knonce}".encode()).digest()
        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: multipart/mixed;boundary=--device-stream-boundary--\r\n"
                     b'Key-Exchange: username="tapoUser" nonce="' + knonce.encode() + b'"\r\n\r\n')
        f.readline()                                     # --client-stream-boundary--
        h = {k.strip().lower(): v.strip() for k, v in (x.split(":", 1) for x in head())}
        req = json.loads(f.read(int(h["content-length"])))
        self.requests.append(req)
        self.window = int(h.get("x-data-window-size", 0))

        def part(ctype, body, extra=""):
            body = _aes(key, iv, body, True)
            sock.sendall(b"--device-stream-boundary--\r\nContent-Type: " + ctype.encode() + b"\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nX-If-Encrypt: 1\r\n" + extra.encode() + b"\r\n"
                         + body + b"\r\n")
        dl = req["params"]["download"]
        if not isinstance(dl["client_id"], int) or req["params"]["method"] != "get":
            part("application/json", json.dumps({"type": "response", "seq": req["seq"],
                                                 "params": {"error_code": -52407}}).encode())
            return
        part("application/json", json.dumps({"type": "response", "seq": req["seq"],
                                             "params": {"error_code": 0, "session_id": 7}}).encode())
        for i in range(0, len(self.ts), 188 * 10):
            part("video/mp2t", self.ts[i:i + 188 * 10], f"X-Session-Id: 7\r\nX-Data-Sequence: {i // 1880}\r\n")
        part("application/json", json.dumps({"type": "notification", "params": {
            "event_type": "stream_status", "status": "finished"}}).encode())
        sock.settimeout(2)
        try:
            while sock.recv(4096):
                pass
        except OSError:
            pass


class TapoTest(unittest.TestCase):
    def setUp(self):
        from unicli.drivers.tapo import client as tc
        self.tc = tc
        self.cam = FakeTapoCamera(tc.FACTORY_PASSWORD)
        self.addCleanup(self.cam.close)

    def tapo(self, pw, **kw):
        return self.tc.Tapo("127.0.0.1", pw, port=self.cam.port, **kw)

    def test_client_login_and_requests(self):
        tc = self.tc
        t = self.tapo("wrong")
        self.assertFalse(t.password_ok())
        with self.assertRaises(tc.TapoAuthError):
            t.login()
        self.assertNotIn(("bad-login",), self.cam.calls)                 # a wrong password is never sent
        t = self.tapo(tc.FACTORY_PASSWORD)
        self.assertTrue(t.password_ok())
        raw = t.read()
        self.assertEqual(raw["errors"], {})
        self.assertEqual(raw["led"]["led"]["config"]["enabled"], "on")
        self.assertEqual(t.call("setLedStatus", {"led": {"config": {"enabled": "off"}}}), {})
        self.assertEqual(self.cam.state["led"], "off")
        with self.assertRaises(tc.TapoError):
            t.call("noSuchMethod", {})
        # several threads on one new client (status poll, camera watch, a CLI call): one login, no refusals
        shared, errors = self.tapo(tc.FACTORY_PASSWORD), []

        def use():
            try:
                shared.read()
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        ths = [threading.Thread(target=use) for _ in range(4)]
        for th in ths:
            th.start()
        for th in ths:
            th.join(20)
        self.assertEqual(errors, [])
        # certificate pinning
        pinned = self.tapo(tc.FACTORY_PASSWORD, pin=t.cert)
        pinned.read()
        with self.assertRaises(tc.TapoError) as e:
            self.tapo(tc.FACTORY_PASSWORD, pin="0" * 64).read()
        self.assertIn("certificate changed", str(e.exception))

    def test_onboarding_steps(self):
        from unicli.drivers.tapo import onboard
        plan = {"host": "127.0.0.1", "admin_password": "Admin-pw-123456", "rtsp_user": "tapoadmin",
                "rtsp_password": "rtsp-pw-1", "ssid": "iot", "psk": "wifi-secret-1"}
        port = self.cam.port
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r = onboard.run(plan, tapo_cls=lambda host, pw: self.tc.Tapo(host, pw, port=port))
        self.assertTrue(r["done"])
        self.assertEqual(r["device"]["mac"], "50-3D-D1-00-FA-01")
        st = self.cam.state
        self.assertEqual(self.cam.password, "Admin-pw-123456")
        self.assertEqual(st["third"], {"user": "tapoadmin", "md5": self.tc.md5("rtsp-pw-1")})
        self.assertEqual(st["third_enabled"], "on")
        self.assertEqual(st["connected"], {"ssid": "iot", "psk": "wifi-secret-1", "unique_key": 1})
        self.assertNotIn("wifi-secret-1", out.getvalue())                # secrets never printed
        self.assertNotIn("Admin-pw", out.getvalue())
        self.assertFalse(any(c[0] == "bindToCloud" for c in self.cam.calls))
        # a camera that is not factory-fresh
        with self.assertRaises(self.tc.TapoError) as e, contextlib.redirect_stdout(io.StringIO()):
            onboard.run(plan, tapo_cls=lambda host, pw: self.tc.Tapo(host, pw, port=port))
        self.assertIn("not factory-fresh", str(e.exception))
        # an SSID the camera does not see
        self.cam.password = self.tc.FACTORY_PASSWORD
        with self.assertRaises(self.tc.TapoError), contextlib.redirect_stdout(io.StringIO()):
            onboard.run({**plan, "ssid": "elsewhere"}, tapo_cls=lambda host, pw: self.tc.Tapo(host, pw, port=port))

    def test_driver_adopt_apply_drift_rtsp(self):
        import tempfile
        from unicli import controller
        from unicli.errors import APIError
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp, inform_host="127.0.0.1", drivers=["unifi", "tapo"]),
                                    Store(os.path.join(tmp, "s.db")))
        drv = ctl.drivers["tapo"]
        port = self.cam.port
        drv.connect = lambda host, pw, pin=None: self.tc.Tapo(host, pw, port=port, pin=pin)
        jobs = []
        drv.changed = lambda mac: jobs.append(mac)
        self.cam.password = "cam-admin-pw-1"
        with self.assertRaises(APIError):
            drv.adopt(None, "127.0.0.1", "admin", "not-it")
        self.assertNotIn(("bad-login",), self.cam.calls)
        r = drv.adopt(None, "127.0.0.1", "admin", "cam-admin-pw-1")
        mac = r["mac"]
        self.assertEqual(mac, "50:3d:d1:00:fa:01")
        d = ctl.store.get_device(mac)
        self.assertEqual((d["driver"], d["model"], d["adopt_pass"]), ("tapo", "C125", "cam-admin-pw-1"))
        self.assertTrue(drv.vault(mac)["cert"])
        self.assertEqual(ctl.api_devices()[0]["kind"], "camera")
        self.assertIsNone(ctl.api_devices()[0]["role"])               # not part of the site networks
        # desired settings -> applied
        cfg = ctl.cfg(d)
        cfg.update(led=False, privacy=True, timezone="America/Chicago")
        ctl.store.upsert_device(mac, desired_cfg=json.dumps(drv.validate(cfg, d)))
        d = ctl.store.get_device(mac)
        drv.apply(d)
        st = self.cam.state
        self.assertEqual((st["led"], st["lens"], st["zone"], st["third_enabled"]), ("off", "on", "America/Chicago", "on"))
        self.assertEqual(st["third"]["user"], "tapoadmin")
        self.assertEqual(st["third"]["md5"], self.tc.md5(drv.vault(mac)["rtsp_password"]))
        calls = len(self.cam.calls)
        raw, _ = drv.poll(d)
        ctl.store.upsert_device(mac, last_inform=json.dumps(raw))
        d = ctl.store.get_device(mac)
        self.assertEqual(drv.drift(d), [])
        drv.apply(d)                                                   # nothing to change: no set calls
        self.assertFalse(any(c[0].startswith(("set", "change")) for c in self.cam.calls[calls:]))
        st["led"] = "on"                                               # changed on the camera
        raw, _ = drv.poll(d)
        ctl.store.upsert_device(mac, last_inform=json.dumps(raw))
        self.assertEqual(drv.drift(ctl.store.get_device(mac)), ["status LED on (UniCLI: off)"])
        with self.assertRaises(APIError):
            drv.validate({"led": "maybe"}, d)
        with self.assertRaises(APIError):
            drv.validate({"timezone": "Mars/Base"}, d)
        # RTSP URLs (root only), rotation
        u = ctl.api_camera_rtsp(mac)
        self.assertTrue(u["urls"]["high"].startswith("rtsp://tapoadmin:"))
        self.assertTrue(u["urls"]["high"].endswith("@127.0.0.1:554/stream1"))
        old = u["password"]
        self.assertNotEqual(ctl.api_camera_rtsp(mac, rotate=True)["password"], old)
        with unittest.mock.patch.object(ctl, "_caller_is_root", lambda: False):
            with self.assertRaises(APIError):
                ctl.api_camera_rtsp(mac)
        # a status from before the camera reported its recording (older UniCLI): left alone, not "off"
        st["plan"] = {"enabled": "on", **{x: '["0000-2400:2"]' for x in ("monday", "tuesday", "wednesday", "thursday",
                                                                       "friday", "saturday", "sunday")}}
        stale = {k: v for k, v in json.loads(ctl.store.get_device(mac)["last_inform"]).items()
                 if k not in ("record_plan", "loop")}
        old_cfg = {k: v for k, v in json.loads(ctl.store.get_device(mac)["desired_cfg"]).items()
                   if k not in ("recording", "record_schedule", "motion_sensitivity", "loop_recording")}
        ctl.store.upsert_device(mac, last_inform=json.dumps(stale), desired_cfg=json.dumps(old_cfg))
        d = ctl.store.get_device(mac)
        self.assertIsNone(drv.validate(ctl.cfg(d), d)["recording"])
        drv.apply(d)
        self.assertEqual(st["plan"]["enabled"], "on")                     # still recording
        st["plan"]["enabled"] = "off"
        raw, _ = drv.poll(d)
        ctl.store.upsert_device(mac, last_inform=json.dumps(raw))
        # recording: imported from the camera (off now), then set
        d = ctl.store.get_device(mac)
        cfg = drv.validate(ctl.cfg(d), d)
        self.assertEqual((cfg["recording"], cfg["motion_sensitivity"], cfg["loop_recording"]), ("off", "medium", True))
        cfg.update(recording="motion", motion_sensitivity="high", loop_recording="off")   # "off" from config set
        cfg = drv.validate(cfg, d)
        self.assertIs(cfg["loop_recording"], False)
        ctl.store.upsert_device(mac, desired_cfg=json.dumps(cfg))
        drv.apply(ctl.store.get_device(mac))
        self.assertEqual(st["plan"]["enabled"], "on")
        self.assertEqual(st["plan"]["monday"], '["0000-2400:2"]')
        self.assertEqual((st["sens"], st["dsens"], st["loop"]), ("high", "80", "off"))
        raw, _ = drv.poll(d)
        ctl.store.upsert_device(mac, last_inform=json.dumps(raw))
        self.assertEqual(drv.drift(ctl.store.get_device(mac)), [])
        # a schedule
        cfg.update(recording="schedule", record_schedule={"all": ["0000-0700 continuous", "0700-2400 motion"],
                                                          "sunday": []})
        ctl.store.upsert_device(mac, desired_cfg=json.dumps(drv.validate(cfg, d)))
        drv.apply(ctl.store.get_device(mac))
        self.assertEqual(st["plan"]["friday"], '["0000-0700:1","0700-2400:2"]')
        self.assertEqual(st["plan"]["sunday"], "[]")
        raw, _ = drv.poll(d)
        ctl.store.upsert_device(mac, last_inform=json.dumps(raw))
        self.assertEqual(drv.drift(ctl.store.get_device(mac)), [])
        self.assertEqual(drv.state(raw)["record_schedule"]["monday"], ["0000-0700 continuous", "0700-2400 motion"])
        for bad in ({"recording": "sometimes"}, {"recording": "schedule", "record_schedule": None},
                    {"recording": "schedule", "record_schedule": {"all": ["0700-0600 motion"]}},
                    {"recording": "schedule", "record_schedule": {"all": ["0000-0800 motion", "0700-0900 continuous"]}},
                    {"recording": "schedule", "record_schedule": {"moonday": ["0000-2400 motion"]}},
                    {"motion_sensitivity": "extreme"}):
            with self.assertRaises(APIError, msg=bad):
                drv.validate({**cfg, **bad}, d)
        self.assertTrue(drv.warnings(drv.validate({**cfg, "recording": "motion", "motion": False}, d)))
        cfg.update(recording="off")
        ctl.store.upsert_device(mac, desired_cfg=json.dumps(drv.validate(cfg, d)))
        drv.apply(ctl.store.get_device(mac))
        self.assertEqual(st["plan"]["enabled"], "off")
        # clips (the user id expires once on the way) and the SD card
        now = int(time.time())
        st["clips"] = [(now - 3600, now - 3534, 2), (now - 600, now - 540, 1), (now - 200000, now - 199000, 2)]
        st["expire_uid"] = True
        r = ctl.api_camera_clips(mac)
        self.assertEqual([(c["seconds"], c["kind"]) for c in r["clips"]], [(66, "motion"), (60, "continuous")])
        self.assertEqual(r["days"], ["20261217"])
        r = ctl.api_camera_clips(mac, start=now - 3 * 86400)      # a day per search, as the camera wants
        self.assertEqual([c["seconds"] for c in r["clips"]], [1000, 66, 60])
        with self.assertRaises(APIError):
            ctl.api_camera_clips(mac, start=now - 40 * 86400)
        self.assertEqual(ctl.api_camera_sd(mac)["sd_card"]["status"], "ok")
        with unittest.mock.patch.object(ctl, "_caller_is_root", lambda: False):
            with self.assertRaises(APIError):
                ctl.api_camera_sd(mac, format=True)
        st["sd"] = "unformatted"
        with unittest.mock.patch("time.sleep", lambda s: None):
            self.assertEqual(ctl.api_camera_sd(mac, format=True)["sd_card"]["status"], "ok")
        self.assertEqual(st["formatted"], 1)
        # download a recording (the media port, port 8800)
        media = FakeTapoMedia("cam-admin-pw-1")
        self.addCleanup(media.close)
        drv.media_port = media.port
        out = tempfile.mkdtemp()
        ctl.store.upsert_device(mac, name="Front Door")
        r = ctl.api_camera_download(mac, now - 3600, now - 3534, out)
        self.assertTrue(r["complete"])
        self.assertEqual(os.path.dirname(r["file"]), out)
        self.assertTrue(os.path.basename(r["file"]).startswith("Front_Door-"))
        with open(r["file"], "rb") as f:
            self.assertEqual(f.read(), media.ts)
        with open(r["audio"], "rb") as f:
            w = f.read()
        self.assertEqual((w[:4], w[8:12], int.from_bytes(w[20:22], "little")), (b"RIFF", b"WAVE", 6))   # A-law
        self.assertEqual(int.from_bytes(w[24:28], "little"), 8000)
        self.assertEqual(w[58:62], b"\xd5\x55\xd5\x55")
        dl = media.requests[-1]["params"]["download"]
        self.assertEqual((dl["start_time"], dl["end_time"], dl["channels"]), (str(now - 3600), str(now - 3534), [0]))
        self.assertEqual(media.window, 200)
        self.assertEqual(os.listdir(out).__len__(), 2)                     # no partial file left
        clips = {c["start"]: c for c in ctl.api_camera_clips(mac)["clips"]}
        self.assertEqual(clips[now - 3600]["downloaded"], r["file"])       # remembered
        self.assertIsNone(clips[now - 600]["downloaded"])
        with self.assertRaises(APIError):                                  # never overwrites
            ctl.api_camera_download(mac, now - 3600, now - 3534, out)
        for bad in ((now - 100, now - 200, out), (now - 3600, now - 3534, "relative/dir"),
                    (now - 86400, now, out)):
            with self.assertRaises(APIError):
                ctl.api_camera_download(mac, *bad)
        # not root (the socket group): only into a directory the caller owns
        mine = tempfile.mkdtemp()
        with unittest.mock.patch.object(ctl, "_caller_is_root", lambda: False):
            ctl.caller.uid = os.getuid() + 4242
            with self.assertRaises(APIError) as e:
                ctl.api_camera_download(mac, now - 600, now - 540, mine)
            self.assertIn("not your directory", str(e.exception))
            self.assertEqual(os.listdir(mine), [])
            ctl.caller.uid = os.getuid()
            os.symlink("/nonexistent-target", os.path.join(mine, "Front_Door-" + time.strftime(
                "%Y%m%d-%H%M%S", time.localtime(now - 1200)) + ".ts"))
            with self.assertRaises(APIError) as e:                          # a planted link is not followed
                ctl.api_camera_download(mac, now - 1200, now - 1140, mine)
            self.assertIn("exists already", str(e.exception))
            r2 = ctl.api_camera_download(mac, now - 600, now - 540, mine)
            self.assertEqual(os.path.dirname(r2["file"]), mine)
            ctl.caller.uid = os.getuid() + 4242
            with self.assertRaises(APIError):                               # someone else's copy
                ctl.api_camera_delete_download(mac, now - 600)
            self.assertTrue(os.path.exists(r2["file"]))
            ctl.caller.uid = os.getuid()
            self.assertEqual(len(ctl.api_camera_delete_download(mac, now - 600)["removed"]), 2)
            ctl.caller.uid = None
        # camera watch: motion alerts
        from unicli import camwatch
        d = ctl.store.get_device(mac)
        ac = camwatch.config(ctl.store)
        motion = lambda: ctl.store.query("SELECT message FROM alerts WHERE kind='camera-motion'")  # noqa: E731
        ctl._camera_watch_one(d, ac)
        self.assertEqual(motion(), [])                                      # what was there is not news
        st["clips"].append((now - 50, now - 20, 2))
        ctl._camera_watch_one(d, ac)
        self.assertEqual(len(motion()), 1)
        self.assertIn("Front Door: motion at", motion()[0]["message"])
        st["clips"].append((now - 15, now - 5, 2))
        ctl._camera_watch_one(d, ac)
        self.assertEqual(len(motion()), 1)                                  # cooldown (10 min)
        ctl.api_alert_rule("camera-motion", cooldown=0)
        st["clips"].append((now - 4, now - 1, 2))
        ctl._camera_watch_one(d, ac)
        self.assertEqual(len(motion()), 2)                                  # again, though one is open
        with self.assertRaises(APIError):
            ctl.api_alert_rule("new-host", cooldown=5)
        # people only: a clip without a person is no alert; one with is "person at"
        ctl.api_alert_rule("camera-motion", person=True)
        st["clips"].append((now - 3, now - 2, 2))
        ctl._camera_watch_one(d, ac)
        self.assertEqual(len(motion()), 2)
        st.setdefault("detections", {})[now - 2] = 34
        st["clips"].append((now - 2, now - 1, 2))
        ctl._camera_watch_one(d, ac)
        self.assertEqual(len(motion()), 3)
        self.assertIn("Front Door: person at", motion()[-1]["message"])
        cl = {c["start"]: c for c in ctl.api_camera_clips(mac)["clips"]}
        self.assertEqual((cl[now - 3]["person"], cl[now - 2]["person"]), (False, True))
        self.assertEqual(cl[now - 2]["detected"], {"alarm_type": 6, "events": 34})
        ctl.api_alert_rule("camera-motion", person=False)
        with self.assertRaises(APIError):
            ctl.api_alert_rule("new-host", person=True)
        # a picture with the alert (the clip's busiest moment), and without one when that fails
        sent = []
        ctl.api_alert_rule("camera-motion", cooldown=0)
        with unittest.mock.patch("unicli.snapshot.available", lambda: True):
            ctl.api_alert_rule("camera-motion", image=True)
        with unittest.mock.patch("unicli.snapshot.available", lambda: False):
            with self.assertRaises(APIError):
                ctl.api_alert_rule("camera-motion", image=True)
        got = []
        with unittest.mock.patch.object(drv, "picture", lambda dev, a, b: got.append((a, b)) or b"\xff\xd8pic"), \
                unittest.mock.patch("unicli.alerts.dispatch", lambda store, a, n: sent.append(a)):
            st["clips"].append((now - 1, now, 2))
            ctl._camera_watch_one(d, ac)
        self.assertEqual((got, sent[-1]["image"]), ([(now - 1, now)], b"\xff\xd8pic"))
        with unittest.mock.patch.object(drv, "picture", unittest.mock.Mock(side_effect=APIError("no ffmpeg"))), \
                unittest.mock.patch("unicli.alerts.dispatch", lambda store, a, n: sent.append(a)):
            st["clips"].append((now, now + 1, 2))
            ctl._camera_watch_one(d, ac)
        self.assertEqual((len(sent), sent[-1]["image"]), (2, None))
        self.assertTrue(any("no picture" in e["message"] for e in ctl.store.events(limit=20)))
        ctl.api_alert_rule("camera-motion", image=False)
        # the clip archive
        arch = tempfile.mkdtemp()
        with unittest.mock.patch.object(ctl, "_caller_is_root", lambda: False):
            with self.assertRaises(APIError):
                ctl.api_camera_archive(enabled=True, dir=arch)
        for bad in ({"keep_days": 0}, {"dir": "rel"}, {"dir": "/"}, {"colour": 1}):
            with self.assertRaises(APIError):
                ctl.api_camera_archive(**bad)
        ar = ctl.api_camera_archive(enabled=True, dir=arch, keep_days=10, min_free_gb=0)
        self.assertTrue(ar["enabled"] and ar["since"] <= time.time() - 86400 + 5)
        with unittest.mock.patch.object(ctl, "is_online", lambda dev: True):
            ctl._camera_watch()
            for _ in range(500):
                if not ctl._archive_busy:
                    break
                time.sleep(0.01)
        idx = ctl.store.get_setting(f"camera_archive:{mac}")
        self.assertEqual(sorted(int(k) for k in idx), [now - 3600, now - 600])   # finished; not the old one,
        day = time.strftime("%Y-%m-%d", time.localtime(now - 600))                # not those still recording
        f = idx[str(now - 600)]
        self.assertEqual(os.path.dirname(f), os.path.join(arch, "Front_Door", day))
        self.assertTrue(os.path.exists(f[:-3] + ".wav"))
        saved = {c["start"]: c["downloaded"] for c in ctl.api_camera_clips(mac)["clips"]}
        self.assertEqual(saved[now - 600], f)                              # shown as saved too
        self.assertEqual(os.path.dirname(saved[now - 3600]), out)          # the copy saved by hand stays shown
        ar = ctl.api_camera_archive()
        self.assertEqual((ar["cameras"][0]["clips"], ar["cameras"][0]["skipped"]), (2, 0))
        ac = camwatch.config(ctl.store)
        st["clips"].append((now - 7200, now - 7000, 1))                     # a new finished clip...
        ctl._archive_camera(d, drv.clips(d, now - 86400, now), {**ac, "min_free_gb": 1e9})
        self.assertNotIn(str(now - 7200), ctl.store.get_setting(f"camera_archive:{mac}"))   # ...disk full
        self.assertIn("archiving paused", ctl.store.query(
            "SELECT message FROM alerts WHERE kind='archive-failed'")[0]["message"])
        media.password = "not-it"                                          # it fails: given up after 3 tries
        for _ in range(3):
            ctl._archive_camera(d, drv.clips(d, now - 86400, now), ac)
        self.assertEqual(ctl.store.get_setting(f"camera_archive:{mac}")[str(now - 7200)], "")
        self.assertEqual(len(ctl.store.query("SELECT id FROM alerts WHERE kind='archive-failed'")), 2)
        media.password = "cam-admin-pw-1"
        with unittest.mock.patch("time.time", lambda: now + 11 * 86400):     # retention: 10 days
            ctl._archive_prune(ac)
        self.assertEqual(ctl.store.get_setting(f"camera_archive:{mac}"), {})
        self.assertEqual(os.listdir(arch), [])                              # files and empty folders gone
        self.assertEqual(len(os.listdir(out)), 2)                           # the copy saved by hand is not touched
        ctl.api_camera_archive(enabled=False)
        media.password = "something-else"                                  # the camera refuses the login
        with self.assertRaises(APIError) as e:
            ctl.api_camera_download(mac, now - 600, now - 540, out)
        self.assertIn("refused", str(e.exception))
        self.assertEqual(media.logins[-2:], [False, False])                # SHA-256, then the one MD5 retry
        self.assertEqual(len(os.listdir(out)), 2)
        with unittest.mock.patch.object(ctl, "_caller_is_root", lambda: False):
            with self.assertRaises(APIError):
                ctl.api_camera_delete_download(mac, now - 3600)
        gone = ctl.api_camera_delete_download(mac, now - 3600)            # the .ts and the .wav
        self.assertEqual(sorted(gone["removed"]), sorted([r["file"], r["audio"]]))
        self.assertEqual(os.listdir(out), [])
        self.assertIsNone({c["start"]: c for c in ctl.api_camera_clips(mac)["clips"]}[now - 3600]["downloaded"])
        self.assertEqual(ctl.store.get_setting(f"camera_downloads:{mac}"), {})
        with self.assertRaises(APIError):
            ctl.api_camera_delete_download(mac, now - 3600)                # nothing left to delete
        # set up again (reset + onboard): the record is updated, the new admin password kept
        with self.assertRaises(APIError):
            drv.adopt(None, "127.0.0.1", "admin", "cam-admin-pw-1")       # a plain adopt still refuses
        self.cam.password = "second-admin-pw"
        drv.set_vault(mac, admin_password="second-admin-pw")
        drv.adopt_onboarded(mac, "127.0.0.1")
        self.assertEqual(ctl.store.get_device(mac)["adopt_pass"], "second-admin-pw")
        self.assertIsNone(drv.vault(mac).get("admin_password"))
        # reboot
        drv.expand(ctl.store.get_device(mac), {"action": "reboot"})
        self.assertEqual(st["rebooted"], 1)


class CameraCliTest(unittest.TestCase):
    def test_delete_downloads(self):
        from contextlib import redirect_stderr, redirect_stdout
        from unicli import cli
        calls = []
        clips = [{"start": 1000, "end": 1066, "seconds": 66, "kind": "motion", "downloaded": None},
                 {"start": 2000, "end": 2180, "seconds": 180, "kind": "motion", "downloaded": "/d/cam-2.ts"},
                 {"start": 3000, "end": 3060, "seconds": 60, "kind": "motion", "downloaded": "/d/cam-3.ts"}]

        class Be:
            mode = "service"

            def call(self, method, **kw):
                calls.append((method, kw))
                if method == "camera_clips":
                    return {"clips": clips, "start": 0, "end": 4000, "days": [], "sd_card": None}
                if method == "camera_delete_download":
                    f = {2000: "/d/cam-2", 3000: "/d/cam-3"}[kw["start"]]
                    return {"removed": [f + ".ts", f + ".wav"]}
                raise AssertionError(method)

        def run(*args):
            app = cli.App(cli.build_parser().parse_args(["camera", "delete", "cam", *args]), Be(), None)
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                cli.cmd_camera(app)
            return out.getvalue()
        deleted = lambda: [kw["start"] for m, kw in calls if m == "camera_delete_download"]  # noqa: E731
        for bad in ((), ("--clip", "1"), ("--clip", "4")):          # say which; not saved; no such clip
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                run(*bad)
        self.assertEqual(deleted(), [])
        self.assertIn("deleted /d/cam-2.ts, /d/cam-2.wav", run("--clip", "2"))
        self.assertEqual(deleted(), [2000])
        calls.clear()
        run("--all")                                                 # only the clips with a copy
        self.assertEqual(deleted(), [2000, 3000])


class TuiApTest(unittest.TestCase):
    """An access point run by the UniFi driver (a "switch" driver) on the device tabs."""

    def make(self, dev, cfg, ports):
        import unicli.tui.app as appmod
        from unicli.tui.app import TUI
        from unicli.tui.model import Model
        drivers = [{"name": "unifi", "role": "switch"}]
        be = SimpleNamespace(mode="service", call=lambda m, **k: drivers if m == "drivers" else [])
        m = Model()
        m.mac, m.device, m.cfg, m.ports = dev["mac"], dev, cfg, ports
        m.all_devices = m.devices = [dev]
        drawn = []
        with unittest.mock.patch.object(appmod, "Screen", lambda win: None):
            t = TUI(None, be, None, m, None)
        t.s = SimpleNamespace(put=lambda y, x, txt, a=0, maxw=None: drawn.append(txt) or x + len(txt),
                              hbar=lambda *a, **k: None, size=(30, 100))
        return t, drawn

    def test_camera_tabs(self):
        dev = {"mac": "02:00:00:00:fa:02", "name": "cam", "driver": "tapo", "role": None, "kind": "camera",
               "state": "adopted", "version": "1.4.2", "capabilities": ["reboot"], "ports": 0,
               "sd_card": {"status": "ok", "free": 27_300_000_000}}
        cfg = {"name": "cam", "led": True, "privacy": False, "motion": True, "rtsp": True, "timezone": "UTC",
               "recording": "motion", "record_schedule": None, "motion_sensitivity": "medium", "loop_recording": True}
        t, drawn = self.make(dev, cfg, [])
        for v in t.views[t.device_tabs:]:
            t.tab = t.views.index(v)
            drawn.clear()
            if not t.not_here():
                v.draw(2, 25, 100)
        t.goto("Device")
        items = {i[0]: i[1] for i in t.view.items()}
        self.assertIn("on motion, all day", items["Recording"])
        self.assertIn("27.3 GB free", items["Recordings"])
        self.assertIn("Format SD card", items)
        self.assertNotIn("Spanning tree", items)
        self.assertNotIn("Locate", items)                              # not a camera capability
        # Recordings: the clip list, newest first; download one into a directory
        import tempfile
        from unicli.tui.forms import Form
        from unicli.tui.views import Recordings
        now = int(time.time())
        calls = []
        clips = [{"start": now - 7200, "end": now - 7100, "seconds": 100, "kind": "motion",
                  "downloaded": "/somewhere/cam-old.ts"},
                 {"start": now - 3600, "end": now - 3534, "seconds": 66, "kind": "motion"},
                 {"start": now - 600, "end": now - 420, "seconds": 180, "kind": "motion"}]

        def call(m, **k):
            calls.append((m, k))
            if m == "camera_clips":
                return {"clips": clips, "days": ["20261217"], "sd_card": dev["sd_card"]}
            if m == "camera_download":
                if k["start"] == now - 3600:
                    raise RuntimeError("the camera is busy")
                return {"file": os.path.join(k["dir"], "cam-x.ts"), "bytes": 3_400_000, "complete": True}
            if m == "camera_delete_download":
                return {"removed": ["/d/cam-x.ts", "/d/cam-x.wav"]}
        t.call = call
        t.s.popup = lambda bh, bw, title, attr=None: (0, 0, bh, bw)
        t.view.act_clips()
        rec = t.overlay
        self.assertIsInstance(rec, Recordings)
        for _ in range(100):
            if not rec.loading:
                break
            time.sleep(0.01)
        drawn.clear()
        rec.draw(t.s)
        self.assertTrue(any("180 s" in x for x in drawn) and any("3 recording(s)" in x for x in drawn))
        self.assertEqual(rec.clips[0]["seconds"], 180)                 # newest first
        self.assertEqual(rec.marks[now - 7200][0], "saved cam-old.ts")  # downloaded before
        self.assertIn("saved cam-old.ts", drawn)
        out = tempfile.mkdtemp()
        rec.key("d")
        self.assertIsInstance(t.overlay, Form)
        t.overlay.key(27)                                              # Esc: back to the list
        self.assertIs(t.overlay, rec)
        self.assertFalse(rec.closed)
        rec.key("d")
        t.overlay.values["dir"] = out
        t.overlay.key(10)                                              # Enter: download
        self.assertIs(t.overlay, rec)
        rec.worker.join(5)
        self.assertEqual(calls[-1], ("camera_download", {"device": dev["mac"], "start": now - 600,
                                                         "end": now - 420, "dir": out}))
        self.assertEqual(rec.marks[now - 600][0], "saved cam-x.ts 3.4 MB")
        rec.key(258)                                                   # KEY_DOWN; the other clip fails
        rec.key("d")
        t.overlay.key(10)
        rec.worker.join(5)
        self.assertEqual(rec.marks[now - 3600][0], "failed")
        self.assertIn("busy", t.status[0])
        rec.key("a")                                                   # all: only the one not saved
        t.overlay.key(10)
        rec.worker.join(5)
        self.assertEqual([k["start"] for m, k in calls if m == "camera_download"],
                         [now - 600, now - 3600, now - 3600])
        # delete a downloaded copy: confirm first; Esc / n go back to the list
        from unicli.tui.forms import Confirm
        rec.key("x")                                                   # clip 2: its download failed
        self.assertIs(t.overlay, rec)
        self.assertIn("no downloaded copy", t.status[0])
        rec.key(259)                                                   # KEY_UP: the saved clip
        rec.key("x")
        self.assertIsInstance(t.overlay, Confirm)
        self.assertIn("cam-x.ts", " ".join(t.overlay.lines))
        t.overlay.key(27)
        self.assertIs(t.overlay, rec)
        rec.key("x")
        t.overlay.key("n")
        self.assertIs(t.overlay, rec)
        self.assertNotIn("camera_delete_download", [m for m, k in calls])
        rec.key("x")
        t.overlay.key("y")
        self.assertIs(t.overlay, rec)
        self.assertEqual(calls[-1], ("camera_delete_download", {"device": dev["mac"], "start": now - 600}))
        self.assertNotIn(now - 600, rec.marks)
        self.assertIn("deleted cam-x.ts, cam-x.wav", t.status[0])
        rec.key("p")                                                   # a longer period: asks again
        for _ in range(100):
            if not rec.loading:
                break
            time.sleep(0.01)
        self.assertAlmostEqual(calls[-1][1]["start"], time.time() - 3 * 86400, delta=60)
        rec.key(27)
        self.assertTrue(rec.closed)
        t.overlay = None
        # motion alerts & clip archive form: only what changed is sent
        sent = []

        def call2(m, **k):
            sent.append((m, k))
            if m == "alert_config":
                return {"rules": {"camera-motion": {"enabled": True, "cooldown": 10}}}
            if m == "camera_archive":
                return {"enabled": False, "dir": "/var/lib/unicli/clips", "keep_days": 30, "min_free_gb": 2,
                        "free": 5e10, "cameras": [{"clips": 0, "bytes": 0}]}
            return {}
        t.call = call2
        t.goto("Device")
        dict((i[0], i[2]) for i in t.view.items())["Motion alerts & archive"]()
        f = t.overlay
        self.assertIsInstance(f, Form)
        f.values.update(enabled=True, keep_days="14", cooldown="5")
        f.key(10)
        self.assertIsNone(f.error or None)
        self.assertIn(("alert_rule", {"kind": "camera-motion", "enabled": True, "cooldown": 5, "person": False, "image": False}), sent)
        self.assertEqual(sent[-1], ("camera_archive", {"enabled": True, "keep_days": 14}))
        t.tab = 0
        t.select_device = lambda mac: None
        t.views[0].key(10)
        self.assertEqual(t.view.name, "Device")                        # a camera has no Ports tab to open

    def test_ap_tabs(self):
        dev = {"mac": "02:00:00:00:fa:01", "name": "ap1", "driver": "unifi", "role": "ap", "state": "adopted",
               "version": "6.6.73", "capabilities": ["locate", "reboot", "reset", "upgrade", "ssh_login"],
               "ports": 0}
        t, drawn = self.make(dev, {"name": "ap1", "vlans": {}}, [])
        for v in t.views[t.device_tabs:]:
            t.tab = t.views.index(v)
            drawn.clear()
            if t.not_here():
                self.assertNotEqual(v.name, "Device")
                continue
            v.draw(2, 25, 100)                                        # no KeyError on a config without ports
        t.goto("Device")
        labels = [i[0] for i in t.view.items()]
        self.assertIn("Upgrade firmware", labels)
        self.assertNotIn("Spanning tree", labels)                     # switch settings are not offered
        self.assertTrue(t.not_here() is False)
        t.goto("VLANs")
        self.assertTrue(t.not_here())
        # Enter on the Devices tab: an AP without ports opens the Device tab, one with ports opens Ports
        t.tab = 0
        t.select_device = lambda mac: None
        t.views[0].key(10)
        self.assertEqual(t.view.name, "Device")
        dev["ports"] = 2
        t.tab = 0
        t.views[0].key(10)
        self.assertEqual(t.view.name, "Ports")

    def test_router_actions_follow_caps(self):
        dev = {"mac": "02:00:00:00:fa:02", "name": "gw", "driver": "opnsense", "role": "router",
               "state": "adopted", "capabilities": ["vlans"], "ports": 4}
        t, _ = self.make(dev, {"name": "gw"}, [])
        t.goto("Device")
        labels = [i[0] for i in t.view.items()]
        self.assertNotIn("Upgrade firmware", labels)
        self.assertNotIn("Reboot", labels)
        self.assertIn("remove it from UniCLI (the device is not reset)", [i[1] for i in t.view.items()])


class FirmwareTest(unittest.TestCase):
    def test_default_rules(self):
        from unicli import alerts
        on = {k for k, v in alerts.DEFAULT_RULES.items() if v["enabled"]}
        self.assertEqual(on, {"device-offline", "backup-failed", "firmware-available", "host-moved", "config-drift",
                              "camera-motion", "archive-failed"})

    def test_versions_and_unifi_list(self):
        from unicli import firmware
        self.assertTrue(firmware.newer("8.8.16.20189", "6.6.73.15340"))
        self.assertFalse(firmware.newer("7.6.11.17272", "7.6.11.17272"))
        self.assertFalse(firmware.newer("", "7.6.11"))                       # unknown is never "newer"
        self.assertTrue(firmware.newer("26.7.12", "26.7.11p1-amd64"))
        lst = {"_embedded": {"firmware": [{"platform": "USL8LPB", "version": "v7.6.12+17300", "sha256_checksum": "ab" * 32,
                                           "file_size": 1, "updated": "2026-12-01T00:00:00Z",
                                           "_links": {"data": {"href": "https://fw.example/x.bin"}}}]}}
        calls = []
        with unittest.mock.patch.object(firmware, "fetch_json", lambda url: calls.append(url) or lst):
            f = firmware.unifi_latest("usl8lpb", fresh=True)
            self.assertEqual(f["version"], "7.6.12.17300")
            self.assertIsNone(firmware.unifi_latest("NOPE"))                   # cached: no second request
            self.assertEqual(len(calls), 1)

    def test_check_and_alert(self):
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp, drivers=["unifi", "easysmart"]),
                                    Store(os.path.join(tmp, "s.db")))
        ctl.store.upsert_device("aa:bb:cc:00:00:01", name="usw", state="adopted", driver="unifi", model="USL8LPB",
                                version="7.6.11.17272")
        ctl.store.upsert_device("aa:bb:cc:00:00:02", name="sw", state="adopted", driver="easysmart",
                                model="TL-SG1024DE", version="1.0.1")
        from unicli import firmware
        firmware._unifi.update(at=time.time(), by_model={"USL8LPB": {"version": "7.6.12.17300", "url": "https://x/y",
                                                                     "sha256": "cd" * 32, "size": 1,
                                                                     "date": "2026-12-01"}})
        ctl.api_alert_rule("firmware-available", enabled=True)
        r = ctl.api_firmware_check()
        by = {d["name"]: d for d in r["devices"]}
        self.assertTrue(by["usw"]["available"])
        self.assertEqual(by["usw"]["sha256"], "cd" * 32)
        self.assertIsNone(by["sw"]["available"])
        self.assertIn("TP-Link", by["sw"]["note"])
        self.assertEqual([a["kind"] for a in ctl.api_alerts()], ["firmware-available"])
        self.assertEqual(ctl.api_firmware_status()["devices"], r["devices"])
        ctl.store.upsert_device("aa:bb:cc:00:00:01", version="7.6.12.17300")      # upgraded since
        row = next(d for d in ctl.api_firmware_status()["devices"] if d["name"] == "usw")
        self.assertFalse(row["available"])
        self.assertEqual(ctl.api_alerts(), [])                                     # its alert acknowledged
        firmware._unifi.update(at=0.0, by_model={})


class ExpectDownTest(unittest.TestCase):
    def test_no_offline_alert_for_own_restarts(self):
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp), Store(os.path.join(tmp, "s.db")))
        ctl.api_alert_rule("firmware-available", enabled=False)
        ctl.store.set_setting("backup", {"schedule": "off"})
        for mac in ("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"):
            ctl.store.upsert_device(mac, name=mac[-2:], state="adopted", driver="unifi", last_seen=time.time())
        ctl.maintenance()                                                        # both online
        ctl.expect_down("aa:bb:cc:00:00:01", "upgrade")
        for mac in ("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"):
            ctl.store.upsert_device(mac, last_seen=time.time() - 3600)
        ctl.maintenance()
        self.assertEqual([a["message"].split()[0] for a in ctl.api_alerts()], ["02"])   # only the other one
        # a device UniCLI knows is never a "new host"
        ctl.api_alert_rule("new-host", enabled=True)
        ctl._alert_new_host({"mac": "aa:bb:cc:00:00:01", "vendor": "Ubiquiti"})
        ctl._alert_new_host({"mac": "02:00:00:00:fa:01", "vendor": None})
        self.assertEqual(sorted(a["kind"] for a in ctl.api_alerts()), ["device-offline", "new-host"])


class BackOnlineTest(unittest.TestCase):
    def test_back_online_notification(self):
        import tempfile
        from unicli import alerts, controller
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp), Store(os.path.join(tmp, "s.db")))
        ctl.api_alert_rule("firmware-available", enabled=False)
        ctl.store.set_setting("backup", {"schedule": "off"})
        sent = []
        mac, other = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
        for m in (mac, other):
            ctl.store.upsert_device(m, name="usw" if m == mac else "ap", ip="10.0.0.2", state="adopted",
                                    driver="unifi", last_seen=time.time())

        def tick():
            with unittest.mock.patch.object(alerts, "dispatch", lambda store, a, n: sent.append(a)):
                ctl.maintenance()
        ctl.store.execute("INSERT INTO alerts(ts, kind, mac, message, data, acked) VALUES (?,?,?,?,?,?)",
                          (time.time() - 86400 * 3, "device-offline", mac, "old", "{}", time.time() - 86400))
        tick()
        self.assertEqual(sent, [])            # online from the start; an old alert (before this) is not news
        ctl.store.upsert_device(mac, last_seen=time.time() - 1800)
        tick()
        self.assertEqual([a["kind"] for a in sent], ["device-offline"])
        ctl.store.upsert_device(mac, last_seen=time.time())
        tick()
        self.assertEqual([a["kind"] for a in sent], ["device-offline", "device-online"])
        self.assertIn("usw (10.0.0.2) is back online (offline about 30 min)", sent[-1]["message"])
        self.assertEqual(ctl.api_alerts(), [])                        # acknowledged by itself
        self.assertTrue(ctl.api_alerts(all=True)[0]["acked"])
        tick()
        self.assertEqual(len(sent), 2)                                # once per outage
        # acknowledged by hand while it was down: still told it is back
        ctl.store.upsert_device(mac, last_seen=time.time() - 600)
        tick()
        ctl.api_alert_ack(all=True)
        ctl.store.upsert_device(mac, last_seen=time.time())
        tick()
        self.assertEqual([a["kind"] for a in sent][-2:], ["device-offline", "device-online"])
        # back by an inform (observe sets it online before maintenance looks), as UniFi devices do
        ctl.store.upsert_device(mac, last_seen=time.time() - 600)
        tick()
        self.assertEqual(sent[-1]["kind"], "device-offline")
        ctl.observe(mac, {"uptime": 100}, full=False)
        tick()
        self.assertEqual(sent[-1]["kind"], "device-online")
        tick()
        self.assertEqual(sent[-1]["kind"], "device-online")
        self.assertEqual(sum(a["kind"] == "device-online" for a in sent), 3)
        # after a service restart (no memory of who was offline): the alert table tells
        ctl.store.upsert_device(other, last_seen=time.time() - 600)
        tick()
        ctl._online.clear()
        ctl.store.upsert_device(other, last_seen=time.time())
        tick()
        self.assertEqual(sent[-1]["kind"], "device-online")
        self.assertIn("ap", sent[-1]["message"])
        # recovery off: no message, and the alert stays open until acknowledged
        n = len(sent)
        ctl.api_alert_rule("device-offline", recovery=False)
        ctl.store.upsert_device(mac, last_seen=time.time() - 600)
        tick()
        ctl.store.upsert_device(mac, last_seen=time.time())
        tick()
        self.assertEqual([a["kind"] for a in sent[n:]], ["device-offline"])
        self.assertEqual([a["kind"] for a in ctl.api_alerts()], ["device-offline"])
        with self.assertRaises(controller.APIError):
            ctl.api_alert_rule("new-host", recovery=True)


class RelocateTest(unittest.TestCase):
    def test_missing_device_followed_by_its_mac(self):
        import tempfile
        from unicli import controller
        from unicli.drivers.base import PushDriver
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp), Store(os.path.join(tmp, "s.db")))
        mac, other, rtr = "02:00:00:00:fa:61", "02:00:00:00:fa:62", "02:00:00:00:fa:60"
        at = {"10.0.0.9": mac, "10.0.0.8": other}      # who answers where now

        class D(PushDriver):
            name = "fake"
            polled = []
            sightings = []
            leases = []

            def desired_version(self, dev):
                return None

            def poll(self, dev):
                self.polled.append(dev["ip"])
                if dev["ip"] not in at:
                    raise OSError("timed out")
                return {"mac": at[dev["ip"]]}, {}

            def identity(self, raw):
                return {raw["mac"]} if raw.get("mac") else None

            def clients(self, dev, ports):
                return self.sightings if dev["mac"] == rtr else []

            def leases_seen(self, dev):
                return self.leases if dev["mac"] == rtr else []
        drv = D(ctl)
        ctl.drivers["fake"] = drv
        ctl.store.upsert_device(mac, name="sw", ip="10.0.0.5", state="adopted", driver="fake", last_seen=time.time())
        ctl.store.upsert_device(rtr, name="rtr", ip="10.0.0.1", state="adopted", driver="fake", last_seen=time.time())

        def router_status():                                # the router reports: its ARP table and leases
            with unittest.mock.patch("threading.Thread", lambda target, **kw: types.SimpleNamespace(
                    start=target)):
                ctl.observe(rtr, {"mac": rtr})
        import types
        drv.leases = [{"mac": mac, "ip": "10.0.0.9"}]
        router_status()
        self.assertEqual(drv.polled, [])                    # online: nothing to follow
        ctl._online[mac] = False                            # stopped reporting
        drv.sightings = [{"mac": mac, "ip": "10.0.0.5"}]    # its own address: nothing new
        drv.leases = []
        router_status()
        self.assertEqual(drv.polled, [])
        at["10.0.0.9"] = other                              # its MAC leased there, but another answers
        drv.leases = [{"mac": mac, "ip": "10.0.0.9"}]
        router_status()
        self.assertEqual((drv.polled, ctl.store.get_device(mac)["ip"]), (["10.0.0.9"], "10.0.0.5"))
        router_status()
        self.assertEqual(drv.polled, ["10.0.0.9"])          # that address is not tried again at once
        at["10.0.0.9"] = mac
        ctl._addr_tried.clear()
        router_status()
        self.assertEqual(ctl.store.get_device(mac)["ip"], "10.0.0.9")
        self.assertTrue(ctl._online[mac])
        self.assertTrue(any("found at 10.0.0.9 by its MAC (was 10.0.0.5)" in e["message"]
                            for e in ctl.store.events(limit=20)))
        self.assertEqual(ctl.addresses_of(mac), ["10.0.0.5"])  # (the router's sighting in the clients table)

        # every poll: the answer must be the same device
        ctl._online[mac] = True
        n = len(ctl.store.events(limit=500))
        at["10.0.0.9"] = other                              # another device took its address
        drv.__dict__.pop("_identity_notes", None)
        seen = ctl.store.get_device(mac)["last_seen"]
        drv._run(mac, False)
        drv._run(mac, False)
        self.assertEqual(ctl.store.get_device(mac)["last_seen"], seen)          # its status not taken
        ev = [e["message"] for e in ctl.store.events(limit=500)[:len(ctl.store.events(limit=500)) - n]]
        self.assertEqual(sum("another device answers at 10.0.0.9" in m for m in ev), 1)   # said once
        # a device whose status does not name the MAC it is kept under (a router's bridge MAC):
        # what it names at the first poll is remembered, and later polls must share some of it
        at["10.0.0.9"] = "02:00:00:00:fa:71"
        ids = {"10.0.0.9": {"02:00:00:00:fa:71", "02:00:00:00:fa:72"}}
        drv.identity = lambda raw: ids.get("10.0.0.9")
        ctl.store.set_setting(f"identity:{mac}", None)
        drv._run(mac, False)
        self.assertGreater(ctl.store.get_device(mac)["last_seen"], seen)
        ids["10.0.0.9"] = {"02:00:00:00:fa:72", "02:00:00:00:fa:73"}            # a NIC replaced: still it
        self.assertTrue(drv.same_device(ctl.store.get_device(mac), {}, "10.0.0.9"))
        ids["10.0.0.9"] = {"02:00:00:00:fa:99"}
        self.assertFalse(drv.same_device(ctl.store.get_device(mac), {}, "10.0.0.9"))
        # an answer from the old address after the device was followed elsewhere is dropped
        drv.identity = lambda raw: None
        seen = ctl.store.get_device(mac)["last_seen"]
        real_poll = drv.poll

        def slow_poll(dev):
            ctl.store.upsert_device(mac, ip="10.0.0.20")       # followed while this poll ran
            return real_poll(dev)
        drv.poll = slow_poll
        drv._run(mac, False)
        self.assertEqual((ctl.store.get_device(mac)["ip"], ctl.store.get_device(mac)["last_seen"]),
                         ("10.0.0.20", seen))


class AlertImageTest(unittest.TestCase):
    def test_busiest_frame(self):
        from unicli import snapshot
        bg = bytes(100)
        person = bytes([0] * 40 + [200] * 20 + [0] * 40)
        self.assertEqual(snapshot.busiest([bg, bg, person, bg, bytes([1] * 100)]), 2)

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg is not installed")
    def test_picture(self):
        import subprocess
        from unicli import snapshot
        ts = subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=320x180:rate=10",
                             "-t", "3", "-c:v", "libx264", "-f", "mpegts", "pipe:1"], capture_output=True,
                            check=True).stdout
        with unittest.mock.patch("os.geteuid", lambda: 1000):     # (in a test namespace there is no nobody)
            j = snapshot.picture(ts)
        self.assertEqual(j[:2], b"\xff\xd8")

    def test_send_with_picture(self):
        import http.server
        import tempfile
        import threading as th
        from unicli import alerts
        got, status = [], [200]

        class H(http.server.BaseHTTPRequestHandler):
            def handle_one(self):
                got.append((self.command, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(status[0])
                self.end_headers()
            do_POST = do_PUT = handle_one

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        th.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_port}/topic123"
        a = {"id": 7, "ts": time.time(), "kind": "camera-motion", "mac": None, "message": "Café: person at 10:00",
             "data": {}, "image": b"\xff\xd8pic"}
        with unittest.mock.patch.object(alerts, "is_ntfy", lambda n: True):
            alerts.send({"type": "webhook", "url": url, "format": "text"}, a)
            self.assertEqual((got[-1][0], got[-1][2], got[-1][1]["Filename"], got[-1][1]["Content-Type"]),
                             ("PUT", b"\xff\xd8pic", "camera-motion-7.jpg", "image/jpeg"))
            self.assertTrue(got[-1][1]["Message"].startswith("=?UTF-8?B?"))          # not ASCII: encoded
            self.assertEqual((got[-1][1]["Title"], got[-1][1]["Priority"], got[-1][1]["Tags"]),
                             ("Camera: person", "5", "movie_camera"))
            status[0] = 413                                                          # attachment refused
            with self.assertRaises(OSError):
                alerts.send({"type": "webhook", "url": url, "format": "text"}, a)   # the text went, refused too
            self.assertEqual([g[0] for g in got[-2:]], ["PUT", "POST"])
            self.assertEqual(got[-1][2].decode(), "UniCLI: Café: person at 10:00")
            status[0] = 200
        alerts.send({"type": "webhook", "url": url, "format": "json"}, a)            # JSON: base64
        self.assertEqual(json.loads(got[-1][2])["image"], {"type": "image/jpeg", "base64": "/9hwaWM="})
        alerts.send({"type": "webhook", "url": url, "format": "text"}, a)            # plain text webhook: text only
        self.assertEqual((got[-1][0], got[-1][2]), ("POST", "UniCLI: Café: person at 10:00".encode()))
        self.assertNotIn("Priority", got[-1][1])                                     # ntfy headers for ntfy only
        self.assertEqual(alerts.style({"kind": "firmware-available", "message": "x"}),
                         ("Firmware update available", 2, "package"))
        self.assertEqual(alerts.style({"kind": "camera-motion", "message": "cam: motion at 10:00"})[:2],
                         ("Camera: motion", 4))
        self.assertEqual(json.loads(json.dumps(alerts.payload({**a, "image": None})))["title"], "Camera: person")
        out = tempfile.mkdtemp()
        sh = os.path.join(out, "n.sh")
        with open(sh, "w") as f:
            f.write(f"#!/bin/sh\ncp \"$UNICLI_ALERT_IMAGE\" {out}/got.jpg\n")
        os.chmod(sh, 0o755)
        alerts.send({"type": "command", "path": sh}, a)
        with open(os.path.join(out, "got.jpg"), "rb") as f:
            self.assertEqual(f.read(), b"\xff\xd8pic")
        self.assertEqual([x for x in os.listdir(tempfile.gettempdir()) if x.startswith("unicli-alert-")], [])
        self.assertFalse(alerts.is_ntfy({"type": "webhook", "url": url, "format": "text"}))
        self.assertTrue(alerts.is_ntfy({"type": "webhook", "url": "https://ntfy.sh/abc", "format": "text"}))


class FormReplaceTest(unittest.TestCase):
    def test_typing_replaces_backspace_edits(self):
        from unicli.tui.forms import BACKSPACE, Field, Form
        f = Form("t", [Field("name", "name", "OPNsense.internal", replace=True)], lambda v: None)
        for ch in "CoreRouter":
            f.key(ch)
        self.assertEqual(f.values["name"], "CoreRouter")
        g = Form("t", [Field("name", "name", "lab-ap", replace=True)], lambda v: None)
        g.key(next(iter(BACKSPACE)))
        for ch in "2":
            g.key(ch)
        self.assertEqual(g.values["name"], "lab-a2")
        h = Form("t", [Field("name", "name", "x")], lambda v: None)              # other fields: append as before
        h.key("y")
        self.assertEqual(h.values["name"], "xy")


class RenameTest(unittest.TestCase):
    def test_rename(self):
        import tempfile
        from unicli import controller
        from unicli.errors import APIError
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp), Store(os.path.join(tmp, "s.db")))
        ctl.store.upsert_device("aa:bb:cc:00:00:01", name="usw", state="adopted", driver="unifi")
        ctl.store.upsert_device("aa:bb:cc:00:00:02", name="ap", state="adopted", driver="unifi")
        ctl.store.upsert_device("aa:bb:cc:00:00:03", name=None, state="pending", driver="unifi")
        sent = []
        ctl.api_set_config = lambda mac, cfg: sent.append((mac, cfg["name"])) or {"mac": mac, "cfgversion": "x"}
        r = ctl.api_rename("usw", "Core switch")
        self.assertEqual((r["old"], r["name"]), ("usw", "Core switch"))
        self.assertEqual(sent, [("aa:bb:cc:00:00:01", "Core switch")])
        for bad in ("", "AP", "02:00:00:00:fa:01", "10.0.0.1", "x" * 65):
            with self.assertRaises(APIError):
                ctl.api_rename("usw", bad)                                      # empty, taken, MAC/IP-like, long
        with self.assertRaises(APIError):
            ctl.api_rename("aa:bb:cc:00:00:03", "new")                          # not adopted


class RouterMacsTest(unittest.TestCase):
    def test_bridge_macs_are_the_routers(self):
        import tempfile
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=tmp, drivers=["unifi", "opnsense"]),
                                    Store(os.path.join(tmp, "s.db")))
        drv = ctl.drivers["opnsense"]
        drv.raw = lambda dev: {"interfaces": [
            {"device": "igc0", "macaddr": "02:00:00:00:fa:10", "is_physical": True},
            {"device": "ix0", "macaddr": "02:00:00:00:fa:11", "is_physical": True},
            {"device": "bridge0", "macaddr": "02:00:00:00:fa:12", "is_physical": False},
            {"device": "lo0", "macaddr": "00:00:00:00:00:00", "is_physical": False}]}
        from unicli.drivers.opnsense import _port_media
        self.assertEqual(_port_media({"supported_media": ["autoselect", "10Gbase-SR"], "media": "Ethernet autoselect"}),
                         "SFP+")                                                  # an empty cage
        self.assertEqual(_port_media({"supported_media": ["autoselect", "2500Base-T", "1000baseT"]}), "RJ45")
        self.assertEqual(_port_media({"media": "1000baseSX <full-duplex>"}), "SFP")
        self.assertEqual(_port_media({"supported_media": ["10Gbase-Twinax"]}), "SFP+")
        self.assertEqual(_port_media({"macaddr": "00:00:00:00:00:00", "supported_media": [], "media": None}),
                         "virtual")                                               # Zenarmor's zen0
        m = drv.macs({"mac": "02:00:00:00:fa:01"})
        self.assertEqual(m, {"02:00:00:00:fa:01": None, "02:00:00:00:fa:10": 1, "02:00:00:00:fa:11": 2,
                             "02:00:00:00:fa:12": None})


class CorrelateGapTest(unittest.TestCase):
    def test_gap_is_not_interpolated(self):
        from unicli.topology import correlate
        a, b, rx, tx = [], [], 0, 0
        for i in range(30):
            rx, tx = rx + 1000 + 50 * (i % 3), tx + 300
            if not 5 <= i < 12:  # a's device was unreachable for a while
                a.append((i * 60, rx, tx))
            b.append((i * 60 + 30, tx + 150, rx + 500))
        self.assertLess(correlate(a, b), 0.15)


class JSParseTest(unittest.TestCase):
    def test_pages(self):
        from unicli.drivers.easysmart.client import js_var, mask_ports
        html = """<script>
var info_ds = {
descriStr:["TL-SG1024DE"],
macStr:["50:C7:BF:00:00:01"], // the MAC
firmwareStr:['1.0.0 Build 20200617 Rel.40876']
};
var max_port_num = 24;
var qvlan_ds = {state:1,portNum:24,vids:[1,30],count:2,maxVids:32,names:['Default','cams'],
 tagMbrs:[0x0,0x80],untagMbrs:[0xFFFFFF,0x10],lagIds:[0,0]};
var logonInfo = new Array(
0,
0,0);
</script>"""
        self.assertEqual(js_var(html, "info_ds")["macStr"], ["50:C7:BF:00:00:01"])
        self.assertEqual(js_var(html, "max_port_num"), 24)
        q = js_var(html, "qvlan_ds")
        self.assertEqual((q["vids"], q["names"]), ([1, 30], ["Default", "cams"]))
        self.assertEqual(mask_ports(q["tagMbrs"][1], 24), [8])
        self.assertEqual(len(mask_ports(q["untagMbrs"][0], 24)), 24)
        self.assertEqual(js_var(html, "logonInfo")[0], 0)
        self.assertIsNone(js_var(html, "nothing"))


class FakeEasySmart:
    def __init__(self, n=8):
        from unicli.drivers.easysmart.client import port_mask
        self.mask = port_mask
        self.n, self.state, self.writes = n, 1, []
        self.vl = {1: {"name": "Default", "u": set(range(1, n + 1)) - {5}, "t": set()},
                   30: {"name": "cams", "u": {5}, "t": {8}}}
        self.pv = {p: 1 for p in range(1, n + 1)}
        self.pv[5] = 30
        self.up = {1, 3, 5, 8}

    def sysinfo(self):
        return {"descriStr": "TL-SG1024DE", "macStr": "50:C7:BF:00:00:01", "ipStr": "10.0.0.30",
                "firmwareStr": "1.0.0 Build 20200617", "hardwareStr": "TL-SG1024DE 4.0"}

    def port_settings(self):
        return {"state": [1] * self.n, "spd_act": [6 if p in self.up else 0 for p in range(1, self.n + 1)],
                "max_port_num": self.n}

    def port_stats(self):
        return {"pkts": [0] * (4 * self.n)}

    def vlans(self):
        v = sorted(self.vl)
        return {"state": self.state, "portNum": self.n, "count": len(v), "maxVids": 32, "vids": v,
                "names": [self.vl[x]["name"] for x in v], "tagMbrs": [self.mask(self.vl[x]["t"]) for x in v],
                "untagMbrs": [self.mask(self.vl[x]["u"]) for x in v]}

    def pvids(self):
        return {"pvids": [self.pv[p] for p in range(1, self.n + 1)]}

    ip = {"state": 0, "ipStr": "10.0.0.30", "netmaskStr": "255.255.255.0", "gatewayStr": "10.0.0.1"}

    def ip_settings(self):
        return dict(self.ip)

    def ip_set(self, dhcp, ip="", netmask="", gateway=""):
        self.writes.append(("ip", dhcp, ip))
        self.ip = {"state": 1, "ipStr": "10.0.0.77", "netmaskStr": "255.255.255.0", "gatewayStr": "10.0.0.1"} \
            if dhcp else {"state": 0, "ipStr": ip, "netmaskStr": netmask, "gatewayStr": gateway}

    def vlan_enable(self):
        self.state = 1

    def vlan_set(self, vid, name, types, n):
        self.writes.append(("vlan", vid, dict(types)))
        self.vl[vid] = {"name": name, "u": {p for p, t in types.items() if t == 0},
                        "t": {p for p, t in types.items() if t == 1}}

    def vlan_delete(self, vid):
        self.writes.append(("delete", vid))
        del self.vl[vid]

    def pvid_set(self, ports, vid):
        self.writes.append(("pvid", tuple(ports), vid))
        for p in ports:
            self.pv[p] = vid

    def logout(self):
        pass


class EasySmartTest(unittest.TestCase):
    """TL-SG1024DE between the router and the access point."""
    from unicli.errors import APIError

    def setUp(self):
        import tempfile
        from unicli import topology
        from unicli.controller import Controller
        from unicli.drivers import base
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        st = Settings(state_dir=self.tmp.name, inform_host="10.0.0.1",
                      drivers=["unifi", "opnsense", "omada-eap", "easysmart"])
        self.store = Store(st.db_path)
        self.addCleanup(self.store.close)
        orig_hp = topology.host_ports
        topology.host_ports = lambda: [{"port": 1, "name": "eth0", "up": True, "speed": 1000,
                                        "mac": "02:00:00:00:00:01", "rx_bytes": 0, "tx_bytes": 0,
                                        "rx_packets": 0, "tx_packets": 0}]
        self.addCleanup(setattr, topology, "host_ports", orig_hp)
        orig = base.run_in_thread
        base.run_in_thread = lambda fn, *a: fn(*a)
        self.addCleanup(setattr, base, "run_in_thread", orig)
        self.ctl = ctl = Controller(st, self.store)
        self.es, self.eap, self.opn = FakeEasySmart(), FakeEAP(), FakeOPNsense()
        ctl.drivers["easysmart"].connect = lambda *a: self.es
        ctl.drivers["omada-eap"].connect = lambda *a: self.eap
        ctl.drivers["opnsense"].api = lambda host: self.opn
        self.sw = ctl.api_adopt("10.0.0.30", "admin", "pw", driver="easysmart")["mac"]
        self.ap = ctl.api_adopt("10.0.0.20", "admin", "pw", driver="omada-eap")["mac"]
        ctl.api_serve(self.ap, "all")
        self.fw = "a8:b8:e0:00:00:01"
        ctl.store.upsert_device(self.fw, driver="opnsense", state="adopted", ip="10.0.0.1")
        ctl.drivers["opnsense"].changed(self.fw)
        ctl.api_set_config(self.fw, {"name": "fw", "trunk": "igc1"})

    def test_adopt_with_template(self):
        ctl = self.ctl
        ctl.api_template_set("wg", {"name": "wg-{n}", "config": {
            "vlans": {"40": {"name": "office"}}, "ports": {"2,4": {"native_vlan": 40, "tagged": "none"}}}})
        ctl.api_forget(self.sw, reset=False)
        r = ctl.api_adopt("10.0.0.30", "admin", "pw", driver="easysmart", template="wg")
        self.assertEqual((r["template_applied"], r["warnings"]), ("wg", []))
        d = self.store.get_device(self.sw)
        cfg = ctl.cfg(d)
        self.assertEqual(d["name"], "wg-1")
        self.assertEqual([cfg["ports"][p]["native_vlan"] for p in ("1", "2", "4", "5")], [1, 40, 40, 30])
        self.assertEqual(self.es.pv[2], 40)  # pushed to the switch
        self.assertIn(2, self.es.vl[40]["u"])
        # saved from an Easy Smart switch: only what that driver manages
        t = ctl.api_template_save("es", self.sw)
        self.assertEqual(set(t["config"]), {"vlans", "management_vlan", "ports"})
        self.assertEqual(set(t["config"]["ports"]["*"]), {"native_vlan", "tagged"})

    def test_adopt_imports_and_changes_nothing(self):
        d = self.store.get_device(self.sw)
        self.assertEqual(self.sw, "50:c7:bf:00:00:01")
        self.assertEqual(self.es.writes, [])
        cfg = self.ctl.cfg(d)
        self.assertEqual((cfg["ports"]["5"]["native_vlan"], cfg["ports"]["8"]["tagged"]), (30, [30]))
        self.assertEqual(d["cfgversion"], self.ctl.desired_version(d))
        self.assertEqual([p["speed"] for p in self.ctl.api_ports(self.sw)][:3], [1000, 0, 1000])

    def test_dhcp_and_follow(self):
        from unicli.drivers.easysmart import discovery
        es = self.es
        orig = discovery.discover
        discovery.discover = lambda t=3, i=None: [{"mac": self.sw, "ip": es.ip["ipStr"], "dhcp": es.ip["state"] == 1}]
        self.addCleanup(setattr, discovery, "discover", orig)
        import unicli.drivers.easysmart as drv_mod
        orig_sleep = drv_mod.time.sleep
        drv_mod.time.sleep = lambda s: None
        self.addCleanup(setattr, drv_mod.time, "sleep", orig_sleep)
        net = self.ctl.api_get_section(self.sw, "network")
        self.assertEqual(net["ip"], "10.0.0.30/24")
        self.ctl.api_set_section(self.sw, "network", {"mode": "dhcp"})
        self.assertEqual(es.writes, [("ip", True, "")])
        d = self.store.get_device(self.sw)
        self.assertEqual(d["ip"], "10.0.0.77")
        self.assertEqual(d["cfgversion"], self.ctl.desired_version(d))

    def test_lockout_guard(self):
        with self.assertRaises(self.APIError) as e:  # port 3 is up, uplink unknown
            self.ctl.api_set_port(self.sw, 3, {"native_vlan": 30})
        self.assertIn("leads to the controller", str(e.exception))
        self.ctl.api_link_add("controller", "eth0", self.sw, "1")
        self.ctl.api_set_port(self.sw, 3, {"native_vlan": 30})
        self.assertEqual(self.es.pv[3], 30)
        self.assertIn(3, self.es.vl[30]["u"])
        self.assertNotIn(3, self.es.vl[1]["u"])
        with self.assertRaises(self.APIError):
            self.ctl.api_set_port(self.sw, 1, {"native_vlan": 30})

    def test_vlan_path_is_tagged(self):
        ctl = self.ctl
        ctl.api_link_add("fw", "igc1", self.sw, "8")
        ctl.api_link_add(self.sw, "3", self.ap, "1")
        ctl.api_link_add("controller", "eth0", self.sw, "1")
        ctl.api_network_set(99, "test", "10.99.0.1/24", ssids=[{"name": "unicli-test", "passphrase": "test-pass-99"}])
        vl = self.es.vl[99]
        self.assertEqual((vl["t"], vl["u"]), ({3, 8}, set()))
        self.assertEqual(self.es.vl[30]["t"], {8})  # untouched
        st = ctl.api_network_status()["99"]
        self.assertEqual([(p["state"], p["path"]) for p in st["paths"]],
                         [("ok", "fw igc1 → TL-SG1024DE 8→3 → EAP670-X")], st)
        self.assertTrue(st["converged"], st)
        # the AP moved behind another router port: reported, not "fixed"
        ctl.api_link_remove("fw", "igc1")
        st = ctl.api_network_status()["99"]
        self.assertFalse(st["converged"])
        # removing the network takes VLAN 99 off the switch
        ctl.api_link_add("fw", "igc1", self.sw, "8")
        ctl.api_network_remove(99)
        self.assertNotIn(99, self.es.vl)


class EasySmartDiscoveryTest(unittest.TestCase):
    def test_round_trip(self):
        import struct
        from unicli.drivers.easysmart import discovery as d
        mac, seq = bytes.fromhex("020000000001"), 4242
        req = d.crypt(d.request(mac, seq))
        self.assertEqual(struct.unpack(d._HDR, req[:32])[:5], (1, 0, bytes(6), mac, seq))
        tlv = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in (
            (1, b"TL-SG1024DE\0"), (3, bytes.fromhex("50c7bf000001")), (4, bytes([192, 168, 0, 101])),
            (8, b"TL-SG1024DE 3.0\0"), (9, b"\0")))
        body = tlv + b"\xff\xff\x00\x00"
        hdr = struct.pack(d._HDR, 1, 2, bytes.fromhex("50c7bf000001"), mac, seq, 0, 32 + len(body), 0, 0, 0, 0)
        r = d.parse(d.crypt(hdr + body), mac, seq)
        self.assertEqual((r["mac"], r["ip"], r["hardware"], r["dhcp"]),
                         ("50:c7:bf:00:00:01", "192.168.0.101", "TL-SG1024DE 3.0", False))
        self.assertIsNone(d.parse(d.crypt(hdr + body), mac, seq + 1))  # not our request


class OPNsenseAssignmentAPITest(unittest.TestCase):
    """The 26.7+ assignment API path of the OPNsense client."""

    def client(self):
        from unicli.drivers.opnsense.client import OPNsense
        o = object.__new__(OPNsense)
        o.rows_ = [{"identifier": "lan", "if": "bridge0", "descr": "LAN"},
                   {"identifier": "opt1", "if": "igc1", "descr": "WLAN"}]
        o.posts = []

        def call(path, data=None):
            if path == "interfaces/assignment/search_item":
                return {"rows": [dict(r) for r in o.rows_]}
            o.posts.append((path, data))
            if path == "interfaces/assignment/add_item":
                o.rows_.append({"identifier": "opt9", "if": data["interface"]["if"],
                                "descr": data["interface"]["descr"]})
                return {"result": "saved", "uuid": "opt9"}
            if path.startswith("interfaces/assignment/del_item/"):
                o.rows_ = [r for r in o.rows_ if r["identifier"] != path.rsplit("/", 1)[1]]
                return {"result": "deleted"}
            return {"status": "ok", "result": "saved"}
        o.call = call
        return o

    def test_assign_and_unassign(self):
        from unicli.drivers.opnsense.client import OPNsenseError
        o = self.client()
        self.assertEqual(o.assign("vlan0.99", "unicli_test", "10.99.0.1", 24), "opt9")
        add = o.posts[0]
        self.assertEqual(add, ("interfaces/assignment/add_item", {"interface": {
            "if": "vlan0.99", "descr": "unicli_test", "enable": "1", "lock": "0", "type4": "staticv4",
            "ipaddr": "10.99.0.1/24"}}))
        self.assertEqual(o.posts[1][0], "interfaces/assignment/reconfigure")
        with self.assertRaises(OPNsenseError):  # not ours
            o.assign("igc1", "unicli_x", "10.1.0.1", 24)
        with self.assertRaises(OPNsenseError):
            o.unassign("igc1")
        o.unassign("vlan0.99")
        self.assertNotIn("opt9", [r["identifier"] for r in o.rows_])


class OPNsenseBridgeFdbTest(unittest.TestCase):
    """Bridge tables: the add-on API route first, SSH when it is not there."""

    def client(self, answer, ssh_key=""):
        from unicli.drivers.opnsense.client import OPNsense, OPNsenseError
        o = object.__new__(OPNsense)
        o.ssh_key, o.shelled = ssh_key, []

        def call(path, data=None):
            assert path == "unicli/bridge/fdb"
            if isinstance(answer, int):
                raise OPNsenseError(f"{path}: HTTP {answer}", answer)
            return answer
        o.call = call
        o.shell = lambda cmd, timeout=30: o.shelled.append(cmd) or "== bridge0\n  aa:bb:cc:00:00:01 Vlan1 igc1 1200 flags=0<>\n"
        return o

    def test_api_route(self):
        o = self.client({"status": "ok", "rows": [{"bridge": "bridge0", "mac": "AA:BB:CC:00:00:02", "member": "igc1"}]},
                        ssh_key="/k")
        self.assertEqual(o.bridge_fdb(), [{"bridge": "bridge0", "mac": "aa:bb:cc:00:00:02", "member": "igc1"}])
        self.assertEqual(o.shelled, [])

    def test_fallbacks(self):
        from unicli.drivers.opnsense.client import OPNsenseError
        for code in (403, 404):
            o = self.client(code, ssh_key="/k")
            self.assertEqual(o.bridge_fdb(), [{"bridge": "bridge0", "mac": "aa:bb:cc:00:00:01", "member": "igc1"}])
        with self.assertRaises(OPNsenseError):  # neither the add-on nor SSH
            self.client(404).bridge_fdb()
        with self.assertRaises(OPNsenseError):  # the router is in trouble: no SSH attempt
            self.client(500, ssh_key="/k").bridge_fdb()


class EAPWireFormatTest(unittest.TestCase):
    """SSID list edits go out as the AP's own web page sends them (captured)."""

    def test_insert_and_update(self):
        from unicli.drivers.omada_eap.client import EAPClient
        c = object.__new__(EAPClient)
        sent = []
        c.call = lambda name, **kw: sent.append((name, kw))
        c.ssid_insert(0, {"ssidname": "t", "ssidbcast": 1, "guest": 0, "psk_key": "x" * 8,
                          "psk_version": 2, "psk_cipher": 3, "psk_key_update": 0})
        stored = {"key": 4, "ssidname": "t", "ssidbcast": 1, "guest": 0, "limit": False, "securityMode": 3,
                  "psk_version": 2, "psk_cipher": 3, "psk_key": "x" * 8, "psk_key_update": 0, "wpa_version": 0}
        c.ssid_update(1, stored, {**stored, "ssidbcast": 0}, 3)
        c.ssid_remove(0, 4, 3)
        (_, ins), (_, upd), (_, rem) = sent
        self.assertEqual(rem, {"operation": "remove", "key": 4, "index": 3, "radioID": 0})
        self.assertEqual({k: ins[k] for k in ("operation", "key", "index", "old", "radioID")},
                         {"operation": "insert", "key": "add", "index": 0, "old": "add", "radioID": 0})
        new = json.loads(ins["new"])
        self.assertTrue(all(isinstance(v, str) for v in new.values()), new)  # numbers crash the AP
        self.assertEqual((new["securityMode"], new["radioID"], new["limit"], new["psk_key"]), ("3", "0", "", "x" * 8))
        self.assertEqual((upd["key"], json.loads(upd["old"])["key"], json.loads(upd["new"])["ssidbcast"],
                          json.loads(upd["new"])["radioID"]), (4, 4, "0", "1"))


    def test_firmware_upload(self):
        import threading
        from unicli.drivers.omada_eap.client import EAPClient, EAPError
        c = object.__new__(EAPClient)
        import http.cookiejar
        c.base, c.lock, c.logged_in, c.timeout = "https://eap", threading.Lock(), True, 10
        c.jar, c.login = http.cookiejar.CookieJar(), lambda: None
        sent = []

        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"success":true}'
        c.opener = type("O", (), {"open": lambda self, req, timeout: sent.append(req) or Resp()})()
        answers = [b'{"errCode":"0","success":true}', b'{"errCode":"50002","success":false}']
        gets = []
        c._open = lambda path, data, method: gets.append((path, data["operation"], method)) or answers.pop(0)
        c.firmware_upgrade(b"\x00" * 100, "EAP670v1_1.1.0.bin")
        req = sent[0]
        self.assertEqual(req.full_url, "https://eap/data/firmware.set.json")
        self.assertIn(b'Content-Disposition: form-data; name="image"; filename="EAP670v1_1.1.0.bin"', req.data)
        self.assertTrue(req.get_header("Content-type").startswith("multipart/form-data; boundary="))
        self.assertEqual(gets[0], ("/data/firmware.set.json", "update", "GET"))
        with self.assertRaisesRegex(EAPError, "already runs this version"):
            c.firmware_upgrade(b"\x00" * 100, "x.bin")

    def test_enterprise(self):
        from unicli.drivers.omada_eap.client import EAPClient
        c = object.__new__(EAPClient)
        sent = []
        c.call = lambda name, **kw: sent.append((name, kw))
        row = {"ssidname": "t", "ssidbcast": 1, "guest": 0, "psk_version": 2, "securityMode": 2, "wpa_version": 4,
               "wpa_cipher": 3, "server": "10.0.0.5", "port": 1812, "wpa_key": "s"}
        c.ssid_insert(1, {**row, "acct_enable": 0})
        c.ssid_insert(1, {**row, "acct_enable": 1, "acct_server": "10.0.0.6", "acct_port": 1813, "acct_key": "a",
                          "acct_update_enable": 1, "acct_update_interval": 600})
        plain, acct = (json.loads(kw["new"]) for _, kw in sent)
        for new in (plain, acct):
            self.assertTrue(all(isinstance(v, str) for v in new.values()), new)
            self.assertEqual((new["securityMode"], new["wpa_version"], new["server"], new["port"], new["wpa_key"]),
                             ("2", "4", "10.0.0.5", "1812", "s"))
            self.assertNotIn("psk_key", new)
        # accounting inputs are disabled (not sent) while accounting is off
        self.assertEqual(plain["acct_enable"], "0")
        self.assertNotIn("acct_server", plain)
        self.assertEqual((acct["acct_server"], acct["acct_port"], acct["acct_key"], acct["acct_update_interval"]),
                         ("10.0.0.6", "1813", "a", "600"))


class RadiusdTest(unittest.TestCase):
    def test_nt_hash(self):
        from unicli import radiusd
        self.assertEqual(radiusd.nt_hash(""), "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(radiusd.nt_hash("password"), "8846f7eaee8fb117ad06bdd830b7586c")
        self.assertEqual(radiusd._md4(b"abc").hex(), "a448017aaf21d8525fc10ae87aa6729d")  # RFC 1320
        self.assertEqual(radiusd._md4(b"1234567890" * 8).hex(), "e33b4ddc9c38f2199c3e7b164fcc0536")

    def test_users_and_certs(self):
        from unicli import radiusd
        from unicli.controller import APIError
        for bad in (("a b", "longenough", None), ('a"', "longenough", None), ("ok", "short", None),
                    ("ok", "longenough", 0), ("ok", "longenough", "20")):
            with self.assertRaises(APIError):
                radiusd.check_user(*bad)
        c = radiusd.make_certs()
        self.assertEqual(radiusd.check_certs(c["cert"], c["key"], c["ca"])["cert"], c["cert"])
        other = radiusd.make_certs()
        with self.assertRaises(APIError):
            radiusd.check_certs(c["cert"], other["key"], c["ca"])


class TemplateTest(unittest.TestCase):
    """One configuration for many switches."""

    def test_port_keys_and_merge(self):
        from unicli import templates
        base = default_cfg(ConfigTest.INFORM)  # 8 ports, PoE on 1-4
        tpl = templates.check({"name": "wg-{n}", "config": {
            "vlans": {"20": {"name": "iot"}}, "stp": {"priority": 4096},
            "ports": {"*": {"native_vlan": 20, "tagged": "none", "poe": "off"},
                      "1-2,7": {"tagged": [1]}, "8": {"name": "uplink", "native_vlan": 1, "tagged": "all"},
                      "10": {"enabled": False}}}})
        cfg, warn = templates.merge(base, tpl, "wg-1")
        devcfg.validate(cfg)
        self.assertEqual(cfg["name"], "wg-1")
        self.assertEqual(cfg["vlans"], {"1": {"name": "default"}, "20": {"name": "iot"}})
        self.assertEqual(cfg["stp"], {"enabled": True, "version": "rstp", "priority": 4096})
        self.assertEqual([cfg["ports"][str(i)]["tagged"] for i in (1, 3, 7, 8)], [[1], "none", [1], "all"])
        self.assertEqual((cfg["ports"]["8"]["name"], cfg["ports"]["3"]["name"]), ("uplink", "Port 3"))
        self.assertEqual((cfg["ports"]["1"]["poe"], cfg["ports"]["5"]["poe"]), ("off", None))
        self.assertEqual(warn, ["ports 10: the switch has no port 10"])

    def test_check_rejects(self):
        from unicli import templates
        for bad in ({"config": {"network": {"mode": "static", "ip": "10.0.0.5/24", "gateway": "10.0.0.1"}}},
                    {"config": {"name": "x"}},
                    {"config": {"ports": {"1-": {}}}},
                    {"config": {"ports": {"*": {"native_vlan": 30}}}},  # VLAN not defined
                    {"config": {"ports": {"3": {"poe": "lots"}}}}):
            with self.assertRaises(templates.TemplateError, msg=bad):
                templates.check(bad)

    def test_names(self):
        from unicli import templates
        self.assertEqual(templates.device_name("wg-{n}", "aa:bb:cc:dd:ee:ff", {"wg-1", "wg-2"}), "wg-3")
        self.assertEqual(templates.device_name("sw-{mac}", "aa:bb:cc:dd:ee:ff", set()), "sw-ddeeff")

    def test_from_config_round_trip(self):
        from unicli import templates
        src = default_cfg(ConfigTest.INFORM)
        src["vlans"]["20"] = {"name": "iot"}
        for i in range(1, 8):
            src["ports"][str(i)].update(native_vlan=20, tagged="none")
        src["ports"]["8"]["name"] = "uplink"
        src["network"] = {"mode": "static", "ip": "10.0.0.5/24", "gateway": "10.0.0.1"}
        tpl = templates.from_config(src, "wg", "USW-Lite-8-PoE")
        self.assertNotIn("network", tpl["config"])
        self.assertEqual(set(tpl["config"]["ports"]), {"*", "8"})
        other = default_cfg(ConfigTest.INFORM)
        cfg, warn = templates.merge(other, tpl, None)
        self.assertEqual(warn, [])
        for k in ("vlans", "ports", "stp"):
            self.assertEqual(cfg[k], devcfg.validate(src)[k], k)


class TemplateControllerTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        import time
        from unicli.controller import Controller
        from unicli.drivers import base
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        st = Settings(state_dir=self.tmp.name, inform_host="10.0.0.1", drivers=["unifi"])
        self.store = Store(st.db_path)
        self.addCleanup(self.store.close)
        orig = base.run_in_thread
        base.run_in_thread = lambda fn, *a: fn(*a)
        self.addCleanup(setattr, base, "run_in_thread", orig)
        self.ctl = Controller(st, self.store)
        self.inf = json.dumps({"port_table": [{"port_idx": i, "port_poe": i <= 4} for i in range(1, 9)]})
        self.store.upsert_device("ac:8b:a9:00:00:01", state="adopted", name="proto", last_seen=time.time(),
                                 last_inform=self.inf)
        cfg = self.ctl.cfg(self.store.get_device("ac:8b:a9:00:00:01"))
        cfg["vlans"]["20"] = {"name": "iot"}
        cfg["ports"]["3"].update(native_vlan=20, tagged="none")
        self.ctl.api_set_config("ac:8b:a9:00:00:01", cfg)

    def test_save_apply_and_pending(self):
        from unicli.errors import APIError
        ctl = self.ctl
        ctl.api_template_save("wg", "ac:8b:a9:00:00:01", name_pattern="wg-{n}")
        self.assertEqual(ctl.api_templates()["wg"]["config"]["ports"]["3"], {"native_vlan": 20, "tagged": "none"})
        # an already adopted switch
        self.store.upsert_device("ac:8b:a9:00:00:02", state="adopted", last_inform=self.inf)
        dry = ctl.api_template_apply("wg", "ac:8b:a9:00:00:02", dry_run=True)
        self.assertIsNone(self.store.get_device("ac:8b:a9:00:00:02")["desired_cfg"])
        self.assertEqual(dry["config"]["name"], "wg-1")
        ctl.api_template_apply("wg", "ac:8b:a9:00:00:02")
        self.assertEqual(ctl.cfg(self.store.get_device("ac:8b:a9:00:00:02"))["ports"]["3"]["native_vlan"], 20)
        # adoption still in progress: held until the switch reports its ports
        mac = "ac:8b:a9:00:00:03"
        self.store.upsert_device(mac, state="pending")
        self.store.set_setting("pending_templates", {mac: "wg"})
        ctl.api_alert_rule("firmware-available", enabled=False)                # no lookups online in tests
        self.store.set_setting("backup", {"schedule": "off"})
        ctl.maintenance()
        self.assertEqual(self.store.get_setting("pending_templates"), {mac: "wg"})
        self.store.upsert_device(mac, state="adopted", last_inform=self.inf)
        d = self.store.get_device(mac)
        cfg = ctl.initial_config(d, ctl.driver_for(d).default_config(d))  # what the UniFi inform path does
        self.assertEqual((cfg["name"], cfg["ports"]["3"]["native_vlan"]), ("wg-2", 20))
        self.assertEqual(self.store.get_setting("pending_templates"), {})
        self.assertEqual(self.store.get_device(mac)["name"], "wg-2")
        with self.assertRaises(APIError):
            ctl.api_adopt("ac:8b:a9:00:00:04", template="nope")
        ctl.api_template_remove("wg")
        self.assertEqual(ctl.api_templates(), {})


class UniFiAPTest(unittest.TestCase):
    """UniFi access points: configuration model, rendering, adoption over inform."""

    MAC = "ac:8b:a9:00:00:77"
    RADIOS = [{"name": "wifi0", "radio": "ng", "max_txpower": 22}, {"name": "wifi1", "radio": "na", "max_txpower": 26}]

    def setUp(self):
        import tempfile
        from unicli.controller import Controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        st = Settings(state_dir=self.tmp.name, inform_host="10.0.0.1")
        self.store = Store(st.db_path)
        self.addCleanup(self.store.close)
        self.ctl = Controller(st, self.store)
        self.drv = self.ctl.drivers["unifi"]
        with open(os.path.join(os.path.dirname(__file__), "data", "u6pro-default.cfg")) as f:
            self.base = f.read()

    def payload(self, cfgversion="?", vaps=()):
        return {"mac": self.MAC, "model": "UAP6MP", "model_display": "U6-Pro", "ip": "10.0.0.20",
                "hostname": "U6-Pro", "version": "6.6.73", "cfgversion": cfgversion, "uptime": 100,
                "default": cfgversion == "?", "radio_table": self.RADIOS, "if_table": [{"name": "eth0"}],
                "vap_table": [{"essid": e, "radio": r, "radio_name": "wifi0" if r == "ng" else "wifi1",
                               "usage": "user", "up": True, "num_sta": 0,
                               "sta_table": [{"mac": "AA:00:00:00:00:01", "ip": "10.20.0.50"}] if e == "lab-iot" else
                               [{"mac": "AA:00:00:00:00:02", "vlan_id": 30}] if e == "corp" else []}
                              for e, r in vaps]}

    def inform(self, key: bytes, **kw):
        raw = inform.encode(self.MAC, json.dumps(self.payload(**kw)).encode(), key, gcm=False)
        resp = self.drv.handle_inform(raw, "10.0.0.20")
        return None if resp is None else json.loads(inform.decode(resp, key).payload)

    def test_validate(self):
        from unicli.devcfg import ConfigError
        from unicli.drivers.unifi import apcfg
        c = apcfg.validate({"name": "ap1", "radios": {"5g": {"channel": "36", "power": 20}},
                            "ssids": [{"name": "lab", "passphrase": "longenough", "vlan": "20", "bands": "5g"}]})
        self.assertEqual(c["radios"], {"2g": {"channel": "auto", "power": "auto", "width": "auto"},
                                       "5g": {"channel": 36, "power": 20, "width": "auto"}})
        self.assertEqual(c["ssids"], [{"name": "lab", "passphrase": "longenough", "vlan": 20, "bands": ["5g"],
                                       "hidden": False, "security": "wpa2", "isolation": False}])
        for bad in ({"ports": {}}, {"radios": {"2g": {"channel": 36}}}, {"radios": {"5g": {"power": 99}}},
                    {"ssids": [{"name": "x", "passphrase": "short"}]},
                    {"ssids": [{"name": "x", "passphrase": "longenough", "vlan": 5000}]},
                    {"ssids": [{"name": "x", "passphrase": "longenough"}, {"name": "x", "passphrase": "longenough"}]},
                    {"network": {"mode": "static", "ip": "10.0.0.5/24"}}):
            with self.assertRaises(ConfigError, msg=bad):
                apcfg.validate({"name": "ap", **bad})

    def test_render_peer_key(self):
        """unifi.key/unifi.mcip (wevent's AP-to-AP protocol) are rendered from
        the site key, one key per site, and a bad key is refused."""
        from unicli.devcfg import ConfigError
        from unicli.drivers.unifi import apcfg
        radios = apcfg.radios_of({"radio_table": self.RADIOS}, self.base)
        cfg = apcfg.validate({"name": "ap1"})
        get = dict(l.split("=", 1) for l in
                   apcfg.render(cfg, self.base + "\nunifi.key=old\n", radios, [], "admin", "$6$h",
                                peer_key="ab" * 16).splitlines())
        self.assertEqual((get["unifi.key"], get["unifi.mcip"]), ("ab" * 16, apcfg.PEER_MCAST))
        with self.assertRaises(ConfigError):
            apcfg.render(cfg, self.base, radios, [], "admin", "$6$h", peer_key="xyz")
        drv = self.ctl.drivers["unifi"]
        k = drv.peer_key()
        self.assertRegex(k, r"^[0-9a-f]{32}$")
        self.assertEqual(drv.peer_key(), k)

    def test_render_mesh(self):
        """With the site mesh on: a hidden WPA2 backhaul (vwire, downlink) and
        an uplink station (vport) on the 5 GHz radio, the mesh keys, and the
        station named as the wireless uplink; with it off, none of that."""
        from unicli.devcfg import ConfigError
        from unicli.drivers.unifi import apcfg
        radios = apcfg.radios_of({"radio_table": self.RADIOS}, self.base)
        cfg = apcfg.validate({"name": "ap1"})
        ssids = [apcfg.validate_ssid({"name": "lab", "passphrase": "pass-lab-1"}, "t")]
        mesh = {"essid": "vwire-0123456789abcdef", "psk": "f" * 32}
        lines = apcfg.render(cfg, self.base, radios, ssids, "admin", "$6$h", mesh).splitlines()
        get = dict(l.split("=", 1) for l in lines)
        wl = {get[k]: k.split(".")[1] for k in get if k.startswith("wireless.") and k.endswith(".devname")}
        self.assertEqual(set(wl), {"ath0", "ath1", "vwireap2", "vwiresta3"})
        down, sta = wl["vwireap2"], wl["vwiresta3"]
        self.assertEqual([get[f"wireless.{down}.{k}"] for k in ("mode", "usage", "vwire", "hide_ssid", "ssid", "parent")],
                         ["master", "downlink", "enabled", "true", mesh["essid"], "wifi1"])
        self.assertEqual([get[f"wireless.{sta}.{k}"] for k in ("mode", "usage", "vport", "wds", "ssid")],
                         ["managed", "uplink", "enabled", "enabled", mesh["essid"]])
        aaa = [k.split(".")[1] for k in get if k.startswith("aaa.") and k.endswith(".devname") and get[k] == "vwireap2"]
        self.assertEqual(len(aaa), 1)
        self.assertEqual((get[f"aaa.{aaa[0]}.wpa.psk"], get[f"aaa.{aaa[0]}.wpa.key.1.mgmt"]), (mesh["psk"], "WPA-PSK"))
        self.assertFalse(any(v == "vwiresta3" for k, v in get.items() if k.startswith("aaa.")))
        self.assertEqual((get["connectivity.uplink_wds"], get["mesh.version"], get["mesh.essid"], get["mesh.psk"]),
                         ("vwiresta3", "3", mesh["essid"], mesh["psk"]))
        r5 = {get[k] for k in get if k.startswith("radio.2.") and k.endswith("devname")}
        self.assertEqual(r5, {"ath1", "vwireap2", "vwiresta3"})
        self.assertIn("managed", {get[k] for k in get if k.startswith("radio.2.virtual.") and k.endswith(".mode")})
        bridged = {v for k, v in get.items() if k.startswith("bridge.1.port.")}
        self.assertTrue({"vwireap2", "vwiresta3"} <= bridged)
        self.assertEqual(get["vlan.status"], "disabled")
        self.assertNotIn("mesh.serial1", get)
        pinned = apcfg.validate({"name": "ap1", "mesh_parent": "AC:8B:A9:00:00:01"})
        self.assertIn("mesh.serial1=ac:8b:a9:00:00:01",
                      apcfg.render(pinned, self.base, radios, ssids, "admin", "$6$h", mesh).splitlines())
        with self.assertRaises(ConfigError):
            apcfg.validate({"name": "ap", "mesh_parent": "lab-ap"})
        # tagged VLANs of the mesh ride VLAN devices on both mesh devices, even
        # those this AP does not serve itself (a child's)
        tagged = ssids + [apcfg.validate_ssid({"name": "iot", "passphrase": "pass-iot-1", "vlan": 20}, "t")]
        get = dict(l.split("=", 1) for l in apcfg.render(
            cfg, self.base, radios, tagged, "admin", "$6$h", {**mesh, "vlans": [0, 20, 30]}).splitlines())
        vl = {(get[f"vlan.{i}.devname"], get[f"vlan.{i}.id"]) for i in range(1, 10) if f"vlan.{i}.devname" in get}
        self.assertEqual(vl, {(d, v) for d in ("eth0", "vwireap4", "vwiresta5") for v in ("20", "30")})
        br = {get[k]: {v for kk, v in get.items() if kk.startswith(k[:-len("devname")] + "port.")}
              for k in get if re.match(r"^bridge\.\d+\.devname$", k)}
        self.assertEqual(br["br0.30"], {"eth0.30", "vwireap4.30", "vwiresta5.30"})
        self.assertEqual(br["br0.20"], {"eth0.20", "vwireap4.20", "vwiresta5.20", "ath1", "ath3"})
        self.assertIn("vwiresta5.20", {v for k, v in get.items() if k.startswith("netconf.")})
        # off (or the AP left out): nothing of it
        plain = apcfg.render(cfg, self.base, radios, ssids, "admin", "$6$h")
        self.assertNotIn("vwireap", plain)
        self.assertNotIn("vwiresta", plain)
        self.assertNotIn("vwire=enabled", plain)
        self.assertNotIn("mesh.", plain)
        self.assertNotIn("uplink_wds", plain)
        # the backhaul takes one of the 5 GHz radio's SSIDs
        with self.assertRaises(ConfigError):
            apcfg.render(cfg, self.base, radios, [dict(ssids[0], name=f"s{i}") for i in range(8)], "a", "h", mesh)
        with self.assertRaises(ConfigError):
            apcfg.validate({"name": "ap", "mesh": "yes"})

    def test_keep_served(self):
        """Access points adopted before serving was explicit keep serving all
        site networks (once); new ones serve none."""
        from unicli.controller import Controller
        old = "ac:8b:a9:00:00:78"
        for mac in (self.MAC, old):
            self.store.upsert_device(mac, state="adopted", model="UAP6MP", last_inform=json.dumps(self.payload()))
        self.store.upsert_device(old, desired_cfg=json.dumps({"name": "old"}))
        self.store.upsert_device("f0:00:00:00:fa:01", state="adopted", driver="omada-eap")
        self.store.set_setting("site_networks_explicit:unifi", None)
        ctl = Controller(self.ctl.s, self.store)
        for mac in (self.MAC, old):
            self.assertIs(ctl.drivers["unifi"].site_networks(self.store.get_device(mac)), True)
        # a driver enabled later gets its turn then
        self.assertIsNone(self.store.get_setting("eap_site_networks:f0:00:00:00:fa:01"))
        import dataclasses
        Controller(dataclasses.replace(self.ctl.s, drivers=["unifi", "omada-eap"]), self.store)
        self.assertIs(self.store.get_setting("eap_site_networks:f0:00:00:00:fa:01"), True)
        self.store.upsert_device("ac:8b:a9:00:00:79", state="adopted", model="UAP6MP",
                                 last_inform=json.dumps(self.payload()))
        Controller(self.ctl.s, self.store)   # done once only
        self.assertIs(ctl.drivers["unifi"].site_networks(self.store.get_device("ac:8b:a9:00:00:79")), False)

    def test_topology_mesh_link(self):
        from unicli import topology
        sw = topology.Node("sw", "sw", "switch", [{"port": 2, "up": True}], {"sw": None}, {2: {"p"}}, [], bridge=True)
        p = topology.Node("p", "parent", "ap", [], {"p": None}, None, [], bridge=False)
        c = topology.Node("c", "child", "ap", [], {"c": None}, None, [], bridge=False, uplink="p")
        t = topology.infer([sw, p, c])
        mesh = [lk for lk in t["links"] if lk["via"] == "mesh"]
        self.assertEqual([(lk["a"], lk["b"]) for lk in mesh], [(["p", None], ["c", None])])
        hops = topology.paths([sw, p, c], t, "sw")["c"]
        self.assertEqual([(h["node"], h["via"]) for h in hops], [("sw", None), ("p", "fdb"), ("c", "mesh")])

    def test_topology_wifi_client_device(self):
        """An adopted device that is an AP's Wi-Fi client (a camera) hangs off
        that AP, not off the wired port where both are learned."""
        from unicli import topology
        rt = topology.Node("rt", "router", "router", [{"port": 2, "up": True}], {"rt": 2},
                           {2: {"ap", "cam"}}, [], bridge=True, partial={2})
        ap = topology.Node("ap", "ap", "ap", [], {"ap": None}, None, [], bridge=False)
        cam = topology.Node("cam", "cam", "device", [], {"cam": None}, None, [], bridge=False,
                            uplink="ap", uplink_via="wifi")
        t = topology.infer([rt, ap, cam])
        self.assertEqual(t["segments"], [])
        self.assertEqual(sorted((lk["a"][0], lk["b"][0], lk["via"]) for lk in t["links"]),
                         [("ap", "cam", "wifi"), ("rt", "ap", "fdb")])
        hops = topology.paths([rt, ap, cam], t, "rt")["cam"]
        self.assertEqual([(h["node"], h["via"]) for h in hops], [("rt", None), ("ap", "fdb"), ("cam", "wifi")])

    def test_mesh_api(self):
        r = self.ctl.api_mesh("status")
        self.assertEqual((r["enabled"], r["essid"]), (False, None))
        self.assertIsNone(self.ctl.mesh())
        r = self.ctl.api_mesh("on")
        self.assertRegex(r["essid"], r"^vwire-[0-9a-f]{16}$")
        self.assertRegex(self.ctl.mesh()["psk"], r"^[0-9a-f]{32}$")
        essid = r["essid"]
        self.ctl.api_mesh("off")
        self.assertIsNone(self.ctl.mesh())
        self.assertEqual(self.ctl.api_mesh("on")["essid"], essid)   # made once per site
        # the mesh carries the tagged VLANs of every access point taking part
        for mac in (self.MAC, "ac:8b:a9:00:00:78"):
            self.store.upsert_device(mac, state="adopted", model="UAP6MP", last_inform=json.dumps(self.payload()))
        self.ctl.api_network_set(20, "iot", ssids=[{"name": "iot", "passphrase": "pass-iot-1"}])
        self.ctl.api_network_set(30, "cams", ssids=[{"name": "cams", "passphrase": "pass-cam-1"}])
        self.assertEqual(self.ctl.mesh()["vlans"], [])
        self.ctl.api_serve(self.MAC, "20")
        self.assertEqual(self.ctl.mesh()["vlans"], [20])
        self.ctl.api_set_config("ac:8b:a9:00:00:78", {**self.ctl.cfg(self.store.get_device("ac:8b:a9:00:00:78")),
                                                      "site_networks": [30], "mesh": False})
        self.assertEqual(self.ctl.mesh()["vlans"], [20])   # not meshing: its own VLANs stay off the mesh
        # pinning, and the parent found from the uplink BSSID
        from unicli.controller import APIError
        parent = "ac:8b:a9:00:00:78"
        with self.assertRaises(APIError):
            self.ctl.api_mesh_pin(self.MAC, self.MAC)
        r = self.ctl.api_mesh_pin(self.MAC, parent)
        self.assertEqual(self.ctl.cfg(self.store.get_device(self.MAC))["mesh_parent"], parent)
        pname = self.store.get_device(parent)["name"] or parent
        self.assertEqual({a["mac"]: a.get("pinned") for a in r["aps"]}[self.MAC], pname)
        r = self.ctl.api_mesh_pin(self.MAC, "auto")
        self.assertIsNone({a["mac"]: a.get("pinned") for a in r["aps"]}[self.MAC])
        self.assertIsNone(self.ctl.cfg(self.store.get_device(self.MAC))["mesh_parent"])
        pi = self.payload()
        pi["vap_table"] = [{"name": "vwireap4", "usage": "downlink", "bssid": "b6:8b:a9:00:00:7a"}]
        self.store.upsert_device(parent, last_inform=json.dumps(pi))
        ci = dict(self.payload(), uplink="vwiresta5", uplink_bssid="B6:8B:A9:00:00:7A")
        self.store.upsert_device(self.MAC, last_inform=json.dumps(ci))
        self.assertEqual(self.drv.wireless_uplink(self.store.get_device(self.MAC)), parent)
        st = {a["mac"]: a for a in self.ctl.api_mesh()["aps"]}[self.MAC]
        self.assertEqual((st["uplink"], st["parent"]), ("wireless", pname))
        self.assertIsNone(self.drv.wireless_uplink(self.store.get_device(parent)))   # wired

    def test_mesh_adopt(self):
        """Factory-default APs heard in meshing APs' scans are listed, and an
        over-the-air offer goes to the parents that hear one, MAC as 12 hex
        digits (mesh-monitor's format)."""
        from unicli.controller import APIError
        parent, other = self.MAC, "ac:8b:a9:00:00:78"
        with self.assertRaises(APIError):
            self.ctl.api_mesh_adopt("02:00:00:00:fa:01")          # mesh off
        self.ctl.api_mesh("on")
        p = self.payload()
        p["radio_table"] = [dict(r) for r in p.get("radio_table") or [{}]]
        p["radio_table"][0]["scan_table"] = [
            {"serialno": "0200000000FA01", "is_default": True, "is_vport": True, "is_meshv3": True,
             "model_display": "U6-Pro", "signal": -40},                       # bad serial: ignored
            {"serialno": "020000FA0101", "is_default": True, "is_vport": True, "is_meshv3": True,
             "model_display": "U6-Pro", "signal": -40},
            {"serialno": "020000FA0102", "is_default": False, "is_vport": True, "is_meshv3": True}]
        self.store.upsert_device(parent, state="adopted", model="UAP6MP", last_inform=json.dumps(p))
        self.store.upsert_device(other, state="adopted", model="UAP6MP", last_inform=json.dumps(self.payload()))
        c = self.ctl.api_mesh()["candidates"]
        self.assertEqual([(x["mac"], x["model"], [h["mac"] for h in x["heard_by"]]) for x in c],
                         [("02:00:00:fa:01:01", "U6-Pro", [parent])])
        with self.assertRaises(APIError):
            self.ctl.api_mesh_adopt("not-a-mac")
        with self.assertRaises(APIError):
            self.ctl.api_mesh_adopt(other)                           # adopted already
        r = self.ctl.api_mesh_adopt("020000FA0101")
        self.assertEqual((r["mac"], r["seconds"]), ("02:00:00:fa:01:01", 300))
        q = self.store.pending_commands(parent)
        self.assertEqual(self.drv.message(json.loads(q[-1]["payload"])),
                         {"_type": "cmd", "cmd": "set-meshv3-payload", "mac": "020000fa0101"})
        self.assertEqual(self.store.pending_commands(other), [])     # does not hear it
        self.ctl.api_mesh_adopt("02:00:00:fa:01:02")                 # heard by none: every meshing AP
        self.assertEqual(len(self.store.pending_commands(other)), 1)
        self.ctl.api_mesh_adopt("02-00-00-fa-01-03", via=other)
        self.assertEqual(json.loads(self.store.pending_commands(other)[-1]["payload"])["mac"], "02:00:00:fa:01:03")
        self.ctl.api_set_config(other, {**self.ctl.cfg(self.store.get_device(other)), "mesh": False})
        with self.assertRaises(APIError):
            self.ctl.api_mesh_adopt("02:00:00:fa:01:03", via=other)   # not meshing

    def test_render(self):
        from unicli.drivers.unifi import apcfg
        radios = apcfg.radios_of({"radio_table": self.RADIOS}, self.base)
        self.assertEqual([(r["index"], r["phy"], r["band"]) for r in radios], [(1, "wifi0", "2g"), (2, "wifi1", "5g")])
        cfg = apcfg.validate({"name": "ap1", "radios": {"5g": {"channel": 36, "power": 20}}})
        ssids = [apcfg.validate_ssid(s, "t") for s in (
            {"name": "lab", "passphrase": "pass-lab-1"},
            {"name": "lab-iot", "passphrase": "pass-iot-1", "vlan": 20, "bands": ["5g"]})]
        out = apcfg.render(cfg, self.base, radios, ssids, "admin", "$6$h")
        lines = set(out.splitlines())
        # factory SSID, logins and the mesh uplink VAP are gone
        self.assertNotIn("factorypsk1", out)
        self.assertNotIn("users.2.name=ubnt", lines)
        self.assertNotIn("wireless.2.usage=uplink", lines)
        self.assertNotIn("radio.2.mode=managed", lines)
        for want in ("users.1.name=admin", "radio.1.devname=ath0", "radio.2.devname=ath1",
                     "radio.2.virtual.1.devname=ath2", "radio.2.channel=36", "radio.2.txpower=20",
                     "radio.1.channel=0", "wireless.1.parent=wifi0", "wireless.3.parent=wifi1",
                     "wireless.3.ssid=lab-iot", "aaa.3.br.devname=br0.20", "aaa.1.br.devname=br0",
                     "aaa.3.wpa.psk=pass-iot-1", "vlan.1.id=20", "vlan.1.devname=eth0",
                     "bridge.2.devname=br0.20", "bridge.2.port.1.devname=eth0.20", "bridge.2.port.2.devname=ath2",
                     "bridge.1.port.2.devname=ath0", "bridge.1.port.3.devname=ath1",
                     "netconf.1.devname=br0", "dhcpc.1.devname=br0", "resolv.host.1.name=ap1"):
            self.assertIn(want, lines, want)
        # the factory per-model radio tuning is kept, width auto keeps the factory mode
        self.assertIn("radio.2.ieee_mode=11naht40", lines)
        self.assertIn("radio.1.ieee_mode=11nght20", lines)
        self.assertIn("aaa.1.wpa.key.1.mgmt=WPA-PSK", lines)
        self.assertIn("aaa.1.wpa3.support=disabled", lines)
        # width and WPA3
        cfg2 = apcfg.validate({"name": "ap1", "radios": {"5g": {"width": 80}, "2g": {"width": 40}}})
        sec = [apcfg.validate_ssid(dict(s, security=m), "t") for s, m in
               (({"name": "t", "passphrase": "pass-lab-1"}, "wpa2/wpa3"),
                ({"name": "w3", "passphrase": "pass-lab-1", "bands": ["5g"]}, "wpa3"))]
        l2 = apcfg.render(cfg2, self.base, radios, sec, "admin", "$6$h").splitlines()
        self.assertEqual([l for l in l2 if "ieee_mode" in l], ["radio.1.ieee_mode=11nght40", "radio.2.ieee_mode=11naht80"])
        for want in ("aaa.1.wpa3.support=enabled", "aaa.1.wpa3.transition=enabled", "aaa.1.pmf.mode=1",
                     "aaa.1.wpa.key.1.mgmt=WPA-PSK", "aaa.3.wpa3.transition=disabled", "aaa.3.pmf.mode=2",
                     "aaa.3.wpa.key.1.mgmt=SAE", "aaa.3.ssid=w3"):
            self.assertIn(want, l2, want)
        from unicli.devcfg import ConfigError
        for bad in ({"radios": {"2g": {"width": 80}}}, {"radios": {"5g": {"width": 30}}},
                    {"ssids": [{"name": "x", "passphrase": "longenough", "security": "wep"}]}):
            with self.assertRaises(ConfigError, msg=bad):
                apcfg.validate({"name": "ap", **bad})
        # no SSIDs: radios off, no VAPs
        empty = set(apcfg.render(cfg, self.base, radios, [], "admin", "$6$h").splitlines())
        self.assertIn("radio.1.status=disabled", empty)
        self.assertIn("wireless.status=disabled", empty)
        self.assertFalse(any(l.startswith(("wireless.1.", "aaa.1.")) for l in empty))
        with self.assertRaises(Exception):
            apcfg.render(cfg, self.base, radios, [dict(ssids[0], name=f"s{i}") for i in range(9)], "a", "h")

    def test_builtin_radius_server(self):
        from unicli import radiusd
        from unicli.controller import APIError
        ctl, store, drv = self.ctl, self.store, self.drv
        calls = []
        ctl._systemctl = lambda *a: calls.append(a) or "inactive"
        ctl.route_source = lambda ip: "10.0.0.1" if ip.startswith("10.0.0.") else None
        self._adopted()
        with self.assertRaises(APIError):  # the name is the built-in server's
            ctl.api_radius_set("local", auth=[{"ip": "10.0.0.5", "secret": "s"}])
        st = ctl.api_radius_server(enable=True)
        self.assertEqual(calls[0], ("enable", "--now", "unicli-radius"))
        self.assertEqual(st["listen"], ["10.0.0.1"])  # this host towards the adopted devices
        self.assertEqual([(c["ip"], c["reachable"]) for c in st["clients"]], [("10.0.0.20", True)])
        self.assertIn("UniCLI RADIUS CA", ctl.api_radius_ca()["subject"])
        self.assertEqual(ctl.api_radius_list()["local"]["auth"][0]["ip"], "(this controller)")
        # users: the NT hash only
        with self.assertRaises(APIError):
            ctl.api_radius_user_set("alice", create=True)  # no password
        ctl.api_radius_user_set("alice", password="password", create=True)
        ctl.api_radius_user_set("bob", password="bobs-password", vlan="20", create=True)
        ctl.api_radius_user_set("bob", vlan=None)
        ctl.api_radius_user_set("bob", password="bobs-new-password")
        self.assertEqual(ctl.api_radius_user_list(), {"alice": {"vlan": None}, "bob": {"vlan": None}})
        users = store.get_setting("radius_users")
        self.assertEqual(users["alice"], {"nt": "8846f7eaee8fb117ad06bdd830b7586c", "vlan": None})
        self.assertNotIn("password", json.dumps(users))
        ctl.api_radius_user_set("bob", vlan=20)
        # an SSID on the built-in server: the AP gets this host's address towards it
        ctl.api_set_config(self.MAC, {**ctl.cfg(store.get_device(self.MAC)), "ssids": [
            {"name": "corp", "security": "wpa2-enterprise", "radius": "local", "radius_vlan": "optional"}]})
        sc = drv.render(store.get_device(self.MAC))[0]
        secret = store.get_setting("radius_server")["secret"]
        for line in ("aaa.1.radius.auth.1.ip=10.0.0.1", f"aaa.1.radius.auth.1.secret={secret}",
                     "aaa.1.radius.acct.1.ip=10.0.0.1"):
            self.assertIn(line, sc)
        with self.assertRaises(APIError):  # in use
            ctl.api_radius_server(enable=False)
        # what freeradius gets
        sup = radiusd.Supervisor(store, run_dir=self.tmp.name)
        files = sup.wanted()[1]
        self.assertIn('client ap_ac8ba9000077 {\n    ipaddr = 10.0.0.20\n', files["clients.conf"])
        self.assertIn(f'secret = "{secret}"', files["clients.conf"])
        self.assertIn('"alice"\tNT-Password := 0x8846f7eaee8fb117ad06bdd830b7586c\n', files["users"])
        self.assertIn('Tunnel-Private-Group-Id = "20"', files["users"].split('"bob"')[1])
        self.assertIn("ipaddr = 10.0.0.1\n        port = 1812", files["radiusd.conf"])
        self.assertIn("use_tunneled_reply = yes", files["radiusd.conf"])
        v = sup.wanted()[0]
        ctl.api_radius_user_remove("alice")
        self.assertNotEqual(sup.wanted()[0], v)
        self.assertNotIn("alice", sup.wanted()[1]["users"])
        # logins become events
        import io
        proc = type("P", (), {"stdout": io.StringIO(
            "Auth: (9) Login OK: [bob] (from client ap_ac8ba9000077 port 0 via TLS tunnel)\n"
            "Auth: (10) Login OK: [bob] (from client ap_ac8ba9000077 port 0 cli AA-BB-CC-00-00-02)\n"
            "Auth: (19)   Login incorrect (mschap: MS-CHAP2-Response is incorrect): [eve] (from client U6-Pro port 0 "
            "via TLS tunnel)\n"
            "Tue Dec 15 23:14:57 2026 : Auth: (20) Login incorrect (eap_peap: The users session was previously "
            "rejected: returning reject (again.)): [eve] (from client U6-Pro port 1 cli AA-BB-CC-00-00-03)\n"
            "Auth: (30) Login incorrect (eap_peap: x (again.)): [mallory] (from client U6-Pro port 1 cli "
            "AA-BB-CC-00-00-04)\n")})()
        sup._read(proc)
        ev = [e["message"] for e in store.events(10) if e["kind"] == "radius" and "via" in e["message"]]
        self.assertEqual(sorted(ev), ["accepted bob (aa:bb:cc:00:00:02) via U6-Pro",
                                      "rejected eve (aa:bb:cc:00:00:03) via U6-Pro: wrong password",
                                      "rejected mallory (aa:bb:cc:00:00:04) via U6-Pro: eap_peap: x (again.)"])
        # MAC authentication (switch ports in mac_based mode)
        ctl.api_radius_mac_set("AA-BB-CC-00-00-09", name="printer", vlan="20", create=True)
        ctl.api_radius_mac_set("aabbcc00000a", create=True)
        with self.assertRaises(APIError):
            ctl.api_radius_mac_set("aa:bb:cc:00:00:09", create=True)  # exists
        with self.assertRaises(APIError):
            ctl.api_radius_mac_set("not-a-mac")
        ctl.api_radius_mac_set("aa:bb:cc:00:00:0a", vlan=30)
        self.assertEqual(ctl.api_radius_mac_list(), {"aa:bb:cc:00:00:09": {"name": "printer", "vlan": 20},
                                                     "aa:bb:cc:00:00:0a": {"name": None, "vlan": 30}})
        files = sup.wanted()[1]
        self.assertIn('"aa:bb:cc:00:00:09"\n\tTunnel-Type = VLAN,', files["macs"])
        self.assertIn("files macs {", files["radiusd.conf"])
        self.assertIn("expr {", files["radiusd.conf"])  # %{tolower:} needs it
        self.assertEqual(radiusd.norm_mac("AA.BB.CC.00.00.0A"), "aa:bb:cc:00:00:0a")
        sup._read(type("P", (), {"stdout": io.StringIO(
            "Auth: (2) Login OK: [AABBCC000009] (from client sw port 5 cli AA:BB:CC:00:00:09)\n"
            "Auth: (3) Login incorrect (unknown MAC address): [AABBCC00000B] (from client sw port 6 cli "
            "AA:BB:CC:00:00:0B)\n")})())
        ev = [e["message"] for e in store.events(20) if e["kind"] == "radius" and " port " in e["message"]]
        self.assertEqual(ev, ["accepted MAC aa:bb:cc:00:00:09 (printer) on sw port 5",
                              "rejected MAC aa:bb:cc:00:00:0b on sw port 6: unknown MAC address"])
        ctl.api_radius_mac_remove("AA:BB:CC:00:00:0A")
        self.assertEqual(list(ctl.api_radius_mac_list()), ["aa:bb:cc:00:00:09"])
        self.assertEqual(ctl.radius_server_status()["macs"], 1)
        # EAP-TLS client certificates
        import base64
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import pkcs12
        r = ctl.api_radius_cert_issue("laptop", vlan="20")
        key, cert, cas = pkcs12.load_key_and_certificates(base64.b64decode(r["data"]), r["password"].encode())
        self.assertEqual(cert.subject.rfc4514_string(), "CN=laptop")
        self.assertIn(x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
                      cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        srv = store.get_setting("radius_server")
        self.assertEqual(cert.issuer, x509.load_pem_x509_certificate(srv["client_ca"].encode()).subject)
        self.assertEqual(cas[0], x509.load_pem_x509_certificate(srv["ca"].encode()))  # to check the server
        self.assertNotIn(r["data"], json.dumps(store.get_setting("radius_certs")))  # the key is not kept
        files = sup.wanted()[1]
        self.assertIn("tls {\n            tls = tls-common", files["radiusd.conf"])
        self.assertIn("check_crl = yes", files["radiusd.conf"])
        self.assertIn("certs/clients.pem", files["radiusd.conf"])
        self.assertTrue(files["certs/clients.pem"].startswith(srv["client_ca"]))  # only the client CA
        self.assertIn("BEGIN X509 CRL", files["certs/clients.pem"])
        self.assertIn('"laptop"\n\tTunnel-Type = VLAN,', files["certs.users"])
        first = r["serial"]
        r2 = ctl.api_radius_cert_issue("laptop", format="pem")  # re-issuing revokes the old one
        self.assertIn(b"BEGIN PRIVATE KEY", base64.b64decode(r2["data"]))
        crl = x509.load_pem_x509_crl(store.get_setting("radius_server")["crl"].encode())
        self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(int(first, 16)))
        ctl.api_radius_cert_set("laptop", vlan=None)
        self.assertEqual(ctl.api_radius_cert_list()["certs"]["laptop"]["vlan"], None)
        ctl.api_radius_cert_revoke("laptop")
        self.assertEqual(ctl.api_radius_cert_list()["revoked"], 2)
        sup._read(type("P", (), {"stdout": io.StringIO(
            "Auth: tls: Certificate CN (laptop) does not match specified value (admin)!\n"
            "Auth: (5) Login incorrect (eap_tls: (TLS) TLS - Alert write:fatal:internal error): [admin] (from client "
            "sw port 1 cli AA-BB-CC-00-00-05)\n"
            "Auth: (6) Login incorrect (eap_tls: (TLS) OpenSSL says error 23 : certificate revoked): [laptop] (from "
            "client sw port 1 cli AA-BB-CC-00-00-06)\n"
            "Auth: (7) Login OK: [AABBCC000009] (from client sw port 0 cli AA-BB-CC-00-00-09)\n")})())
        ev = [e["message"] for e in store.events(5) if e["kind"] == "radius"][-3:]
        self.assertEqual(ev, ["rejected admin (aa:bb:cc:00:00:05) via sw: the certificate is laptop's",
                              "rejected laptop (aa:bb:cc:00:00:06) via sw: certificate revoked",
                              "accepted MAC aa:bb:cc:00:00:09 (printer) via sw"])
        # Wi-Fi MAC authentication on a WPA-Personal SSID
        ctl.api_set_config(self.MAC, {**ctl.cfg(store.get_device(self.MAC)), "ssids": [
            {"name": "iot", "passphrase": "longenough", "radius": "local", "mac_auth": True,
             "radius_vlan": "optional"}]})
        sc = drv.render(store.get_device(self.MAC))[0].splitlines()
        for line in ("aaa.1.wpa.key.1.mgmt=WPA-PSK", "aaa.1.wpa.psk=longenough", "aaa.1.radius.macacl.status=enabled",
                     "aaa.1.radius.auth.1.ip=10.0.0.1", "aaa.1.dynamic_vlan=1"):
            self.assertIn(line, sc)
        from unicli.devcfg import ConfigError
        for bad in ({"name": "x", "passphrase": "longenough", "mac_auth": True},       # no profile
                    {"name": "x", "passphrase": "longenough", "radius": "local"}):     # profile without mac_auth
            with self.assertRaises((ConfigError, APIError), msg=bad):
                ctl.api_set_config(self.MAC, {**ctl.cfg(store.get_device(self.MAC)), "ssids": [bad]})
        # a switch's 802.1X on the built-in server: this host's address, the server's secret
        dev = store.get_device(self.MAC)
        cfg = {"dot1x": {"enabled": True, "profile": "local", "radius": [], "dynamic_vlan": True}}
        out = drv._dot1x_servers(dev, cfg)["dot1x"]
        self.assertNotIn("profile", out)
        self.assertEqual(out["radius"], [{"ip": "10.0.0.1", "secret": secret, "auth_port": 1812,
                                          "acct_ip": "10.0.0.1", "acct_port": 1813, "acct_secret": secret}])
        store.upsert_device("ac:8b:a9:00:00:99", name="sw", state="adopted", desired_cfg=json.dumps(cfg))
        self.assertIn("802.1X on sw", ctl._radius_users("local"))
        store.upsert_device("ac:8b:a9:00:00:99", desired_cfg=json.dumps({"dot1x": {**cfg["dot1x"], "enabled": False}}))
        self.assertNotIn("802.1X on sw", ctl._radius_users("local"))
        store.upsert_device("ac:8b:a9:00:00:99", desired_cfg=None)
        ctl.api_set_config(self.MAC, {**ctl.cfg(store.get_device(self.MAC)), "ssids": []})
        ctl.api_radius_server(enable=False)
        self.assertNotIn("local", ctl.radius_profiles())
        self.assertEqual(sup.wanted(), (None, {}))

    def test_radius_removal_ends_sessions(self):
        import io
        from unicli import radiusd
        ctl, store, drv = self.ctl, self.store, self.drv
        ctl._systemctl = lambda *a: "inactive"
        ctl.route_source = lambda ip: "10.0.0.1"
        self._adopted()
        ctl.api_radius_server(enable=True)
        ctl.api_radius_user_set("bob", password="bobs-password", create=True)
        ctl.api_radius_mac_set("aa:bb:cc:00:00:09", name="printer", create=True)
        ended = []

        def end(dev, station, port):
            ended.append((dev["mac"], station, port))
            if station == "aa:bb:cc:00:00:07":
                raise RuntimeError("SSH failed")
            return "none" if station == "aa:bb:cc:00:00:08" else None
        drv.end_session = end
        sup = radiusd.Supervisor(store, run_dir=self.tmp.name)
        sup._read(type("P", (), {"stdout": io.StringIO(
            # PEAP with an anonymous outer identity: the inner login names the user
            "Auth: (9) Login OK: [bob] (from client ap_ac8ba9000077 port 0 via TLS tunnel)\n"
            "Auth: (10) Login OK: [anonymous] (from client ap_ac8ba9000077 port 0 cli AA-BB-CC-00-00-02)\n"
            "Auth: (11) Login OK: [bob] (from client ap_ac8ba9000077 port 6 cli AA-BB-CC-00-00-07)\n"
            "Auth: (12) Login OK: [AABBCC000009] (from client ap_ac8ba9000077 port 5 cli AA:BB:CC:00:00:09)\n"
            "Auth: (13) Login OK: [bob] (from client unknown-nas port 1 cli AA-BB-CC-00-00-03)\n")})())
        self.assertEqual(set(radiusd.sessions_of(store, "user", "bob")), {"aa:bb:cc:00:00:02", "aa:bb:cc:00:00:07"})
        self.assertIn("accepted bob (as anonymous) (aa:bb:cc:00:00:02) via U6-Pro",
                      [e["message"] for e in store.events(20)])
        # a password change keeps the sessions; a VLAN change ends them (the VLAN is given at login)
        ctl.api_radius_user_set("bob", password="bobs-new-password")
        self.assertEqual(ended, [])
        ctl.api_radius_mac_set("aa:bb:cc:00:00:09", vlan=20)
        self.assertEqual(ended, [(self.MAC, "aa:bb:cc:00:00:09", "5")])
        ctl.api_radius_user_remove("bob")
        self.assertEqual(sorted(ended[1:]), [(self.MAC, "aa:bb:cc:00:00:02", None),
                                             (self.MAC, "aa:bb:cc:00:00:07", "6")])
        ev = [e["message"] for e in store.events(10) if e["kind"] == "radius"]
        self.assertIn("ended the session of MAC aa:bb:cc:00:00:09 on U6-Pro (VLAN changed)", ev)  # an AP: no port
        self.assertIn("ended the session of bob (aa:bb:cc:00:00:02) on U6-Pro (user removed)", ev)
        self.assertIn("could not end the session of bob (aa:bb:cc:00:00:07) on U6-Pro: SSH failed", ev)
        self.assertEqual(radiusd.sessions_of(store, "user", "bob"), {})
        # removing again finds nothing left to end; a device that cannot end sessions says so
        del drv.end_session
        ctl.api_radius_mac_remove("aa:bb:cc:00:00:09")  # its session was ended with the VLAN change
        self.assertEqual(len(ended), 3)

    def test_unifi_end_session_commands(self):
        from unicli.drivers import unifi
        drv = self.drv
        dev = self._adopted()
        ran = []

        class SSH:
            def __init__(self, host, u, p, timeout=None):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def run(self, cmd, timeout=30):
                ran.append(cmd)
                return 0, "No Auth Manager sessions currently exist\n" if "cli -c" in cmd else ""
        old = unifi.DeviceSSH
        unifi.DeviceSSH = SSH
        try:
            self.assertIsNone(drv.end_session(dev, "aa:bb:cc:00:00:02", None))  # an AP: hostapd
            self.assertIn("hostapd_cli -p /var/run/hostapd", ran[-1])
            self.assertIn("deauthenticate aa:bb:cc:00:00:02", ran[-1])
            self.assertIn("pmksa | grep -qi ' aa:bb:cc:00:00:02 ' && $c pmksa_flush", ran[-1])  # no cached re-entry
            self.assertLess(ran[-1].index("pmksa_flush"), ran[-1].index("deauthenticate"))
            drv.is_ap = lambda d: False
            self.assertEqual(drv.end_session(dev, "aa:bb:cc:00:00:02", "6"), "none")  # a switch: auth manager
            self.assertEqual(ran[-1], 'cli -c "clear authentication sessions mac AA:BB:CC:00:00:02"')
            from unicli.controller import APIError
            with self.assertRaises(APIError):
                drv.end_session(dev, "aa:bb:cc:00:00:02; reboot", None)
        finally:
            unifi.DeviceSSH = old

    def _adopted(self):
        self.inform(inform.DEFAULT_KEY)
        self.store.upsert_device(self.MAC, state="adopting", authkey="11" * 16, baseline_cfg=self.base)
        self.inform(inform.DEFAULT_KEY)
        self.inform(bytes.fromhex("11" * 16))
        return self.store.get_device(self.MAC)

    def test_enterprise(self):
        from unicli.controller import APIError
        drv, store, ctl = self.drv, self.store, self.ctl
        dev = self._adopted()
        with self.assertRaises(APIError):  # no such profile yet
            ctl.api_network_set(20, "corp", ssids=[{"name": "corp", "security": "wpa2-enterprise", "radius": "lab"}])
        with self.assertRaises(APIError):  # profile needs an auth server
            ctl.api_radius_set("lab", auth=[])
        ctl.api_radius_set("lab", auth=[{"ip": "10.0.0.5", "secret": "s3cret"},
                                        {"ip": "10.0.0.6", "port": 1645, "secret": "s3cret"}],
                           acct=[{"ip": "10.0.0.5", "secret": "s3cret"}])
        self.assertEqual(ctl.api_radius_list()["lab"]["auth"][0], {"ip": "10.0.0.5", "port": 1812, "secret": "(set)"})
        with self.assertRaises(APIError):  # enterprise has no passphrase
            ctl.api_network_set(20, "corp", ssids=[{"name": "corp", "security": "wpa2-enterprise", "radius": "lab",
                                                    "passphrase": "longenough"}])
        with self.assertRaises(APIError):  # and a PSK SSID no RADIUS profile
            ctl.api_network_set(20, "corp", ssids=[{"name": "corp", "radius": "lab", "passphrase": "longenough"}])
        ctl.api_network_set(20, "corp", ssids=[{"name": "corp", "security": "wpa2-enterprise", "radius": "lab",
                                                "radius_vlan": "optional"}])
        ctl.api_serve(self.MAC, "20")
        sc = drv.render(store.get_device(self.MAC))[0]
        for line in ("aaa.1.ssid=corp", "aaa.1.wpa.key.1.mgmt=WPA-EAP", "aaa.1.radius.auth.1.ip=10.0.0.5",
                     "aaa.1.radius.auth.1.port=1812", "aaa.1.radius.auth.1.secret=s3cret",
                     "aaa.1.radius.auth.2.port=1645", "aaa.1.radius.acct.1.port=1813", "aaa.1.dynamic_vlan=1",
                     "aaa.1.nas_identifier=U6-Pro", "aaa.1.br.devname=br0.20"):
            self.assertIn(line, sc)
        self.assertNotIn("aaa.1.wpa.psk", sc)
        self.assertEqual(drv.network_state(store.get_device(self.MAC), ctl.networks())["20"][0], "pending")
        self.inform(bytes.fromhex("11" * 16), cfgversion="x", vaps=[("corp", "ng"), ("corp", "na")])
        self.assertEqual(drv.network_state(store.get_device(self.MAC), ctl.networks())["20"][0], "ok")
        self.assertEqual({c["vlan"] for c in drv.clients(store.get_device(self.MAC), [])}, {30})  # from RADIUS
        # WPA3-Enterprise: SHA-256 key management, PMF required; transition offers both
        ctl.api_network_set(20, ssids=[{"name": "corp", "security": "wpa3-enterprise"}])
        sc = drv.render(store.get_device(self.MAC))[0]
        self.assertIn("aaa.1.wpa.key.1.mgmt=WPA-EAP", sc)  # key 1 must be WPA-EAP (firmware)
        self.assertIn("aaa.1.wpa.key.2.mgmt=WPA-EAP-SHA256", sc)
        self.assertIn("aaa.1.wpa3.transition=disabled", sc)
        self.assertIn("aaa.1.pmf.mode=2", sc)
        self.assertIn("aaa.1.dynamic_vlan=1", sc)  # kept through the change
        ctl.api_network_set(20, ssids=[{"name": "corp", "security": "wpa2/wpa3-enterprise"}])
        sc = drv.render(store.get_device(self.MAC))[0]
        self.assertIn("aaa.1.wpa.key.2.mgmt=WPA-EAP-SHA256", sc)
        self.assertIn("aaa.1.pmf.mode=1", sc)
        # a new secret reaches the AP's configuration
        v1 = drv.desired_version(store.get_device(self.MAC))
        ctl.api_radius_set("lab", auth=[{"ip": "10.0.0.5", "secret": "other"}])
        self.assertNotEqual(drv.desired_version(store.get_device(self.MAC)), v1)
        self.assertEqual(len(ctl.radius_profiles()["lab"]["acct"]), 1)  # kept: not given
        # a profile in use cannot go; back to PSK drops the RADIUS settings
        with self.assertRaises(APIError):
            ctl.api_radius_remove("lab")
        ctl.api_network_set(20, ssids=[{"name": "corp", "security": "wpa2", "passphrase": "longenough"}])
        self.assertNotIn("radius", ctl.networks()["20"]["ssids"][0])
        # the AP's own enterprise SSID
        with self.assertRaises(APIError):
            ctl.api_set_config(self.MAC, {**ctl.cfg(dev), "ssids": [
                {"name": "own", "security": "wpa3-enterprise", "radius": "nope"}]})
        ctl.api_set_config(self.MAC, {**ctl.cfg(dev), "ssids": [
            {"name": "own", "security": "wpa3-enterprise", "radius": "lab"}]})
        with self.assertRaises(APIError):
            ctl.api_radius_remove("lab")
        self.assertIn("aaa.2.radius.auth.1.secret=other", drv.render(store.get_device(self.MAC))[0])
        ctl.api_set_config(self.MAC, {**ctl.cfg(dev), "ssids": []})
        ctl.api_radius_remove("lab")
        self.assertEqual(ctl.api_radius_list(), {})

    def test_adopt_and_provision(self):
        drv, store, ctl = self.drv, self.store, self.ctl
        from unicli.controller import APIError
        resp = self.inform(inform.DEFAULT_KEY)
        dev = store.get_device(self.MAC)
        self.assertEqual(dev["state"], "pending")
        self.assertEqual(drv.role(dev), "ap")
        self.assertNotIn("poe", drv.caps(dev))
        # adoption as if over SSH: key plus the factory configuration
        store.upsert_device(self.MAC, state="adopting", authkey="11" * 16, baseline_cfg=self.base)
        resp = self.inform(inform.DEFAULT_KEY)
        self.assertIn("authkey=" + "11" * 16, resp["mgmt_cfg"])
        key = bytes.fromhex("11" * 16)
        resp = self.inform(key)
        self.assertEqual(resp["_type"], "setparam")
        sc = resp["system_cfg"]
        self.assertIn("netconf.1.devname=br0", sc)
        self.assertNotIn("switch.", sc)
        self.assertIn("wireless.status=disabled", sc)
        dev = store.get_device(self.MAC)
        self.assertEqual(ctl.cfg(dev)["name"], "U6-Pro")
        # an SSID of its own, and one from a site network
        ctl.api_set_config(self.MAC, {**ctl.cfg(dev), "ssids": [
            {"name": "lab", "passphrase": "pass-lab-1", "bands": ["2g"]}]})
        ctl.api_network_set(20, "iot", ssids=[{"name": "lab-iot", "passphrase": "pass-iot-1", "bands": ["5g"]}])
        ctl.api_network_set(30, "cams", ssids=[{"name": "cams"}])  # no passphrase: cannot be generated
        # a new access point serves no site network until told to
        self.assertNotIn("lab-iot", drv.render(store.get_device(self.MAC))[0])
        self.assertEqual(ctl.api_serve(self.MAC)["serves"], [])
        self.assertEqual(ctl.api_network_status()["20"]["devices"][0]["state"], "n/a")
        with self.assertRaises(APIError):
            ctl.api_serve(self.MAC, "40")   # no such site network
        self.assertEqual(ctl.api_serve(self.MAC, "20,30")["serves"], ["20", "30"])
        self.assertEqual(ctl.api_serve(self.MAC, "all")["site_networks"], True)
        dev = store.get_device(self.MAC)
        sys_cfg, version, _ = drv.render(dev)
        self.assertIn("aaa.1.ssid=lab", sys_cfg)
        self.assertIn("aaa.2.br.devname=br0.20", sys_cfg)
        self.assertNotIn("cams", sys_cfg)
        resp = self.inform(key, cfgversion="0" * 16)
        self.assertEqual(resp["system_cfg"], sys_cfg)
        with self.assertRaises(Exception):  # same name as a site SSID
            ctl.api_set_config(self.MAC, {**ctl.cfg(dev), "ssids": [{"name": "lab-iot", "passphrase": "x" * 8}]})
        # status: SSIDs per site network, clients on the SSID's VLAN
        dev = store.get_device(self.MAC)
        store.upsert_device(self.MAC, last_inform=json.dumps(self.payload(version, [("lab", "ng"), ("lab-iot", "na")])))
        dev = store.get_device(self.MAC)
        st = drv.network_state(dev, ctl.networks())
        self.assertEqual(st["20"][0], "ok")
        self.assertEqual(st["30"][0], "pending")
        self.assertEqual(drv.clients(dev, []), [{"mac": "aa:00:00:00:00:01", "ip": "10.20.0.50", "port": None,
                                                 "vlan": 20, "ssid": "lab-iot", "band": "5g", "signal": None,
                                                 "hostname": None}])
        # 160 MHz only on radios that have it (this test radio does not say so)
        with self.assertRaises(Exception):
            ctl.api_set_config(self.MAC, {**ctl.cfg(dev), "radios": {"5g": {"width": 160}}})
        # a site SSID with WPA3 reaches the AP
        ctl.api_network_set(20, "iot", ssids=[{"name": "lab-iot", "security": "wpa3"}])
        self.assertIn("aaa.2.wpa3.transition=disabled", drv.render(store.get_device(self.MAC))[0])
        # isolation: per SSID, and always on a guest network's SSIDs
        self.assertIn("wireless.2.l2_isolation=disabled", drv.render(store.get_device(self.MAC))[0])
        ctl.api_network_set(60, "guest", "10.60.0.1/24", guest=True,
                            ssids=[{"name": "visitors", "passphrase": "pass-guest-1", "bands": ["2g"]}])
        sc = drv.render(store.get_device(self.MAC))[0]
        n = next(l.split(".")[1] for l in sc.splitlines() if l.endswith(".ssid=visitors") and l.startswith("wireless."))
        self.assertIn(f"wireless.{n}.l2_isolation=enabled", sc)
        # an AP can stay out of the site networks, or serve some of them
        cfg = ctl.cfg(store.get_device(self.MAC))
        ctl.api_set_config(self.MAC, {**cfg, "site_networks": [60]})
        sc = drv.render(store.get_device(self.MAC))[0]
        self.assertIn("ssid=visitors", sc)
        self.assertNotIn("ssid=lab-iot", sc)
        self.assertEqual(drv.network_state(store.get_device(self.MAC), ctl.networks())["20"][0], "n/a")
        ctl.api_set_config(self.MAC, {**cfg, "site_networks": False})
        sc = drv.render(store.get_device(self.MAC))[0]
        self.assertNotIn("ssid=visitors", sc)
        self.assertIn("aaa.1.ssid=lab", sc)  # its own SSIDs stay
        ctl.api_set_config(self.MAC, cfg)
        info = ctl.api_device(self.MAC)
        self.assertEqual(info["role"], "ap")
        self.assertEqual([s["ssid"] for s in info["ssids"]], ["lab", "lab-iot"])


class FakeRTLPSwitch:
    """An RTLPlayground switch: 8 RJ45 ports and an empty SFP+ cage (port 9),
    interpreting the console commands the driver sends like the firmware."""

    MAC = "02:00:00:00:f8:01"

    def __init__(self, signed=False):
        self.pw = "1234"
        self.signed = signed  # firmware with signed requests (GET /auth)
        self.apikey, self.password_login = None, True
        self.hostname = "RTLPlayground-00f801"
        self.dhcp, self.ip = True, "10.0.0.40"
        self.vlans = {1: ["", set(range(1, 10)), set()]}
        self.pvid = {p: 1 for p in range(1, 10)}
        self.ports = {p: {"name": "", "enabled": True, "adv": None} for p in range(1, 10)}
        self.isolation = {p: set(range(0, 10)) for p in range(1, 10)}
        self.ingress = {p: "a" for p in range(1, 10)}
        self.mtu = {p: 16383 for p in range(1, 10)}
        self.lags = {}
        self.mirror = None
        self.stp = [False, "rstp", 8]
        self.lldp, self.mgmt = False, 1
        self.startup = "ip 192.168.10.247\ngw 192.168.10.1\nnetmask 255.255.255.0"
        self.sent = []
        self.l2 = [{"vlan": "001", "mac": "02:00:00:00:18:07", "type": "l", "port": 1, "lag": 0, "idx": "0001"}]

    def run(self, line):
        from unicli.drivers.rtlplayground.client import RTLPError
        self.sent.append(line)
        w = line.split()
        ok = True
        if w[0] == "apikey" and self.signed:
            if w[1:] == ["off"]:
                self.apikey, self.password_login = None, True
            elif w[1:] == ["password", "off"] and self.apikey:
                self.password_login = False
            elif w[1:] == ["password", "on"]:
                self.password_login = True
            elif len(w) == 2 and len(w[1]) == 64:
                self.apikey = w[1]
            else:
                ok = False
        elif w[0] == "hostname":
            self.hostname = w[1]
        elif w[0] == "passwd":
            self.pw = w[1]
        elif w[:2] == ["ip", "dhcp"]:
            self.dhcp = True
            if getattr(self, "dhcp_ip", None):   # its DHCP address (default: it keeps the one it has)
                self.ip = self.dhcp_ip
        elif w[0] == "ip":
            self.dhcp, self.ip = False, w[1]
        elif w[0] in ("gw", "netmask", "ntp", "syslog", "dns"):
            pass
        elif w[0] == "ingress":
            for x in w[1:]:
                self.ingress[int(x[:-1])] = x[-1]
        elif w[0] == "mtu":
            self.mtu[int(w[1])] = int(w[2])
        elif w[0] == "vlan" and w[2:] == ["d"]:
            self.vlans.pop(int(w[1]), None)
        elif w[0] == "vlan" and w[2:] == ["mgmt"]:
            self.mgmt = int(w[1])
        elif w[0] == "vlan":
            rest = w[2:]
            name = rest.pop(0) if rest and rest[0][0].isalpha() else ""
            u = {int(x) for x in rest if not x.endswith("t")}
            t = {int(x[:-1]) for x in rest if x.endswith("t")}
            self.vlans[int(w[1])] = [name, u, t]
        elif w[0] == "pvid":
            self.pvid[int(w[1])] = int(w[2])
        elif w[0] == "port" and w[2] == "name":
            self.ports[int(w[1])]["name"] = " ".join(w[3:])
        elif w[0] == "port" and w[2] in ("auto", "on"):
            self.ports[int(w[1])].update(enabled=True, adv=None)
        elif w[0] == "port" and w[2] == "off":
            self.ports[int(w[1])]["enabled"] = False
        elif w[0] == "port" and w[2] in ("10m", "100m", "1g", "2g5", "10g"):
            adv = {"10m": "10M", "100m": "100M", "1g": "1G", "2g5": "2.5G", "10g": "10G"}[w[2]]
            if w[2] in ("10m", "100m"):
                adv += "-FD" if w[3:] == ["full"] else "-HD"
            self.ports[int(w[1])].update(enabled=True, adv=[adv])
        elif w[0] == "isolate":
            self.isolation[int(w[1])] = set(range(0, 10)) if w[2] == "off" else {int(x) for x in w[2:]}
        elif w[0] == "lag" and w[2] == "d":
            self.lags.pop(int(w[1]), None)
        elif w[0] == "lag":
            self.lags[int(w[1])] = {int(x) for x in w[3:]}
        elif w[0] == "mirror":
            self.mirror = None if w[1] == "off" else (int(w[1]), {int(x) for x in w[2:]})
        elif w[0] == "stp":
            if w[1] in ("on", "off"):
                self.stp[0] = w[1] == "on"
            elif w[1] == "version":
                self.stp[1] = w[2]
            elif w[1] == "prio":
                self.stp[2] = int(w[2])
        elif w[0] == "lldp":
            self.lldp = w[1] == "on"
        else:
            ok = False
        if not ok:
            raise RTLPError(f"the switch rejected {line!r}: Error")
        return "OK"

    def json(self, path):
        if path == "/information.json":
            return {"ip_address": self.ip, "ip_gateway": "10.0.0.1", "ip_netmask": "255.255.255.0",
                    "syslog_server": "0.0.0.0:514", "ip_source": "dhcp" if self.dhcp else "static",
                    "mac_address": self.MAC, "hostname": self.hostname, "sw_ver": "v0.1.0-f339d33",
                    "uptime": "0x000000a2", "hw_ver": "SWTG018AS-A V2.0", "chip_temp": "47.6 C", "sfp_slot_0": ""}
        if path == "/ports.json":
            all_adv = ["2.5G", "1G", "100M-FD", "100M-HD", "10M-FD", "10M-HD"]
            return [{"port": p, "name": x["name"], "isSFP": False, "enabled": x["enabled"],
                     "adv": x["adv"] or all_adv, "mtu": hex(self.mtu[p]), "ingress": self.ingress[p]} if p < 9 else
                    {"port": 9, "name": x["name"], "isSFP": True, "enabled": False, "mtu": hex(self.mtu[p]),
                     "ingress": self.ingress[p]}
                    for p, x in self.ports.items()]
        if path == "/traffic.json":
            return [{"port": p, "link": "1000M" if p in (1, 2) else "DOWN", "txG": "0x10", "txB": "0x0",
                     "rxG": "0x20", "rxB": "0x1"} for p in self.ports]
        if path.startswith("/counters.json"):
            return ["0x100", "0x200", "0x1", "0x2", "0x3", "0x4", "0x5", "0x6"] + ["0x0"] * 52
        if path == "/vlanlist.json":
            return {"mgmt": self.mgmt, "vlan": [{"id": v, "name": x[0]} for v, x in sorted(self.vlans.items())]}
        if path.startswith("/vlan.json"):
            v = self.vlans[int(path.split("=")[1])]
            return {"untagged_members": sorted(v[1]), "tagged_members": sorted(v[2]), "name": v[0],
                    "pvid": sorted(p for p, x in self.pvid.items() if x == int(path.split("=")[1]))}
        if path == "/isolation.json":
            return [{"port": p, "allow": sorted(a - {0}) + [0]} for p, a in self.isolation.items()]
        if path == "/lag.json":
            return {"lags": [{"lagNum": n, "type": "lacp" if n + 1 in self.lags else "static",
                              "members": sorted(self.lags.get(n + 1, ())), "hash": "3f"} for n in range(4)]}
        if path == "/mirror.json":
            m = self.mirror
            return {"enabled": bool(m), "mirrorPort": m[0] if m else 1, "mirror_rx": sorted(m[1]) if m else [],
                    "mirror_tx": sorted(m[1]) if m else []}
        if path == "/stp.json":
            return {"on": self.stp[0], "type": self.stp[1], "prio": self.stp[2], "ports": []}
        if path == "/lldp.json":
            return {"on": self.lldp, "neighbors": [{"port": 1, "chassis": "02:00:00:00:18:07", "portId": "Port 8",
                                                    "sysName": "USW-Lite-8-PoE", "ttl": 118}]}
        if path == "/l2.json":
            return self.l2
        raise AssertionError(path)


class FakeRTLPClient:
    def __init__(self, sw, host, password, key=None):
        import threading
        self.sw, self.host, self.password = sw, host, password
        self.key = bytes.fromhex(key) if key else None
        self.cookie, self.epoch, self.lock = None, None, threading.Lock()
        self.sw.clients.append(self)

    @property
    def logged_in(self):
        return bool(self.epoch if self.key else self.cookie)

    def auth_info(self):
        from unicli.drivers.rtlplayground.client import RTLPError
        if getattr(self.sw, "track_ip", False) and self.host != self.sw.ip:
            raise RTLPError(f"{self.host}: timed out")
        if not self.sw.signed:
            return None
        return {"epoch": "00", "counter": "00000000", "key": bool(self.sw.apikey),
                "password": self.sw.password_login}

    def login(self):
        from unicli.drivers.rtlplayground.client import AuthError, RTLPError
        if getattr(self.sw, "track_ip", False) and self.host != self.sw.ip:
            raise RTLPError(f"{self.host}: timed out")
        if self.key:
            if not self.sw.apikey:
                raise AuthError("the switch has no API key")
            self.epoch = "00"
            return
        if self.password != self.sw.pw or not self.sw.password_login:
            raise AuthError("login refused")
        self.cookie = "1"

    def _check(self):
        from unicli.drivers.rtlplayground.client import AuthError, RTLPError
        if getattr(self.sw, "track_ip", False) and self.host != self.sw.ip:
            raise RTLPError(f"{self.host}: timed out")
        if not self.logged_in:  # as the real client: logs in first
            self.login()
        if self.key:
            if not self.epoch or self.key.hex() != self.sw.apikey:
                raise AuthError("bad signature")
        elif not self.cookie or self.password != self.sw.pw or not self.sw.password_login:
            raise AuthError("not logged in")

    def get(self, path):
        self._check()
        return self.sw.json(path)

    def config(self):
        self._check()
        return self.sw.startup

    def cmd(self, line):
        self._check()
        return self.sw.run(line)

    def put_config(self, text):
        self._check()
        self.sw.startup = text.strip()


class RTLPlaygroundTest(unittest.TestCase):
    """Firmware without signed requests: password login."""
    from unicli.errors import APIError
    SIGNED = False

    def setUp(self):
        import tempfile
        from unicli.controller import Controller
        from unicli.drivers import base
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        st = Settings(state_dir=self.tmp.name, inform_host="10.0.0.1", drivers=["unifi", "rtlplayground"])
        self.store = Store(st.db_path)
        self.addCleanup(self.store.close)
        orig = base.run_in_thread
        base.run_in_thread = lambda fn, *a: fn(*a)
        self.addCleanup(setattr, base, "run_in_thread", orig)
        self.ctl = ctl = Controller(st, self.store)
        self.sw = FakeRTLPSwitch(signed=self.SIGNED)
        self.sw.clients = []
        self.drv = ctl.drivers["rtlplayground"]
        self.drv.connect = lambda host, pw, key=None: FakeRTLPClient(self.sw, host, pw, key)
        self.home = 1
        ctl.port_toward_controller = lambda mac: self.home
        self.mac = ctl.api_adopt("10.0.0.40", driver="rtlplayground")["mac"]

    def dev(self):
        return self.store.get_device(self.mac)

    def test_adopt_changes_only_the_password(self):
        site = self.ctl.device_creds()["password"]
        self.assertEqual(self.sw.pw, site)
        self.assertEqual(self.dev()["adopt_pass"], site)
        self.assertEqual([x for x in self.sw.sent if not x.startswith("passwd")], [])
        self.assertTrue(self.ctl.cfg(self.dev())["jumbo"])
        self.assertTrue(self.ctl.api_device(self.mac)["in_sync"])
        startup = self.sw.startup.split("\n")
        self.assertIn(f"passwd {site}", startup)
        self.assertIn("vlan 1 1 2 3 4 5 6 7 8 9", startup)
        self.assertNotIn("port 9 off", startup)  # the empty SFP cage is not a disabled port
        self.assertEqual(self.drv.lldp(self.dev())[0]["name"], "USW-Lite-8-PoE")
        self.assertEqual(self.ctl.api_device(self.mac)["lldp"][0]["local_port_idx"], 1)
        self.assertEqual(self.drv.fdb(self.dev())[1], {"02:00:00:00:18:07"})
        p1 = self.drv.ports(self.dev())[0]
        self.assertEqual((p1["up"], p1["speed"], p1["rx_bytes"], p1["tx_packets"], p1["mac_count"]),
                         (True, 1000, 256, 15, 1))

    def test_ports_in_front_panel_order(self):
        # the Binardat 2G06-04210GSM firmware reports its ports as 5 4 3 2 1 6
        raw = json.loads(self.dev()["last_inform"])
        order = [5, 4, 3, 2, 1, 6, 7, 8, 9]
        raw["ports"] = sorted(raw["ports"], key=lambda p: order.index(int(p["port"])))
        d = dict(self.dev(), last_inform=json.dumps(raw))
        self.assertEqual([p["port"] for p in self.drv.ports(d)], list(range(1, 10)))

    def test_vlans_ports_and_services(self):
        cfg = self.ctl.cfg(self.dev())
        cfg["vlans"]["20"] = {"name": "iot net"}
        cfg["ports"]["1"]["tagged"] = [20]
        cfg["ports"]["3"].update(native_vlan=20, tagged="none", name="printer", speed="1000-full")
        cfg["ports"]["4"].update(enabled=False, isolation=True)
        cfg["ports"]["5"]["isolation"] = True
        cfg["lags"] = {"2": {"ports": [6, 7]}}
        cfg["mirror"] = {"source": 2, "destination": 8}
        cfg["stp"] = {"enabled": True, "version": "rstp", "priority": 4096}
        cfg["ntp"] = ["pool.ntp.org"]
        self.sw.sent.clear()
        self.ctl.api_set_config(self.mac, cfg)
        sw = self.sw
        self.assertEqual(sw.vlans[20], ["iot_net", {3}, {1}])
        self.assertEqual(sw.vlans[1][1], {1, 2, 4, 5, 6, 7, 8, 9})
        self.assertEqual((sw.pvid[3], sw.ports[3]["name"], sw.ports[3]["adv"]), (20, "printer", ["1G"]))
        self.assertFalse(sw.ports[4]["enabled"])
        self.assertEqual(sw.isolation[4], {0, 1, 2, 3, 6, 7, 8, 9})
        self.assertEqual((sw.lags, sw.mirror, sw.stp), ({2: {6, 7}}, (8, {2}), [True, "rstp", 1]))
        self.assertIn("ntp server pool.ntp.org", sw.sent)
        for line in ("vlan 20 iot_net 3 1t", "pvid 3 20", "port 3 1g full", "port 4 off", "lag 2 lacp 6 7",
                     "mirror 8 2", "stp prio 1", "ntp on"):
            self.assertIn(line, sw.startup.split("\n"))
        self.assertTrue(self.ctl.api_device(self.mac)["in_sync"])
        # nothing is sent again when nothing changed
        sw.sent.clear()
        self.drv.apply(self.dev())
        self.assertEqual(sw.sent, [])
        # a port without a native VLAN takes tagged frames only; jumbo frames off
        cfg["ports"]["5"].update(native_vlan=None, tagged=[20])
        cfg["jumbo"] = False
        self.ctl.api_set_config(self.mac, cfg)
        self.assertEqual((sw.ingress[5], sw.ingress[4]), ("t", "a"))
        self.assertEqual(set(sw.mtu.values()), {1536})
        self.assertIn("mtu 1 1536", sw.startup.split("\n"))
        cfg["ports"]["5"].update(native_vlan=1, tagged="none")
        cfg["jumbo"] = True
        # removing it all again
        cfg["vlans"].pop("20")
        cfg["ports"]["1"]["tagged"] = "all"
        cfg["ports"]["3"].update(native_vlan=1, speed="auto")
        cfg["lags"], cfg["mirror"] = {}, None
        self.ctl.api_set_config(self.mac, cfg)
        self.assertNotIn(20, sw.vlans)
        self.assertEqual((sw.lags, sw.mirror, sw.ports[3]["adv"]), ({}, None, None))

    def test_lockout_guard_and_limits(self):
        cfg = self.ctl.cfg(self.dev())
        bad = json.loads(json.dumps(cfg))
        bad["vlans"]["20"] = {"name": "iot"}
        bad["ports"]["1"].update(native_vlan=20, tagged="none")
        with self.assertRaisesRegex(self.APIError, "leads to the controller"):
            self.ctl.api_set_config(self.mac, bad)
        bad = json.loads(json.dumps(cfg))
        bad["ports"]["1"]["enabled"] = False
        with self.assertRaisesRegex(self.APIError, "cannot be disabled"):
            self.ctl.api_set_config(self.mac, bad)
        self.home = None  # uplink unknown: ports that are up keep their management VLAN
        bad = json.loads(json.dumps(cfg))
        bad["vlans"]["20"] = {"name": "iot"}
        bad["ports"]["2"].update(native_vlan=20, tagged="none")
        with self.assertRaisesRegex(self.APIError, "port 2 is up"):
            self.ctl.api_set_config(self.mac, bad)
        bad["ports"]["2"].update(native_vlan=1)
        bad["ports"]["4"].update(native_vlan=20)  # port 4 is down: fine
        self.ctl.api_set_config(self.mac, bad)
        for change, msg in ((lambda c: c["ports"]["9"].update(enabled=False), "SFP"),
                            (lambda c: c.update(stp={"enabled": True, "priority": 1000}), "4096"),
                            (lambda c: c.update(ntp=["a", "b"]), "one NTP"),
                            (lambda c: c["ports"]["2"].update(dot1x="auto"), "802.1X")):
            c = self.ctl.cfg(self.dev())
            change(c)
            with self.assertRaisesRegex(self.APIError, msg):
                self.ctl.api_set_config(self.mac, c)

    def test_drift_and_password_recovery(self):
        self.sw.run("vlan 30 3")  # by hand on the switch
        self.drv._job(self.mac, False)  # poll: notices, marks for re-applying
        self.assertIsNone(self.dev()["cfgversion"])
        self.drv._job(self.mac, True)
        self.assertNotIn(30, self.sw.vlans)
        self.assertTrue(self.ctl.api_device(self.mac)["in_sync"])
        # the password reset by hand to the factory one: UniCLI logs in with it and sets the site's again
        self.sw.pw = "1234"
        self.store.upsert_device(self.mac, cfgversion=None)
        self.drv._job(self.mac, True)
        self.assertEqual(self.sw.pw, self.ctl.device_creds()["password"])

    def test_forget_factory_resets(self):
        r = self.ctl.api_forget(self.mac)  # the switch restarts without answering (the fake: an error)
        self.assertEqual(self.sw.sent[-1], "factory-reset")
        self.assertEqual(r, {"mac": self.mac, "removed": True, "reset": True})
        self.assertIsNone(self.store.get_device(self.mac))


class RTLPlaygroundKeyTest(RTLPlaygroundTest):
    """Firmware with signed requests: UniCLI gives the switch a key of its own."""
    SIGNED = True

    def test_adopt_changes_only_the_password(self):
        key = self.dev()["authkey"]
        self.assertRegex(key or "", r"^[0-9a-f]{64}$")
        self.assertEqual((self.sw.apikey, self.sw.password_login), (key, False))
        self.assertEqual(self.sw.pw, "1234")  # no password is sent at all
        self.assertFalse([x for x in self.sw.sent if x.startswith("passwd")])
        self.assertEqual([x for x in self.sw.sent if not x.startswith("apikey")], [])
        self.assertTrue(self.ctl.api_device(self.mac)["in_sync"])
        self.assertFalse([x for x in self.sw.startup.split("\n") if x.startswith(("passwd", "apikey"))])
        self.assertEqual(self.ctl.api_device(self.mac)["login"], "API key (signed requests)")
        self.assertNotIn(key, json.dumps(self.ctl.api_device(self.mac)))
        # every request after the key was set is signed
        self.assertTrue(all(c.key for c in self.sw.clients[-1:]))

    def test_drift_and_password_recovery(self):
        # reset by hand (the key is gone, the factory password is back): UniCLI
        # logs in with the password and gives the switch a new key
        old = self.dev()["authkey"]
        self.sw.apikey, self.sw.password_login, self.sw.pw = None, True, "1234"
        self.drv._job(self.mac, False)
        new = self.dev()["authkey"]
        self.assertTrue(new and new != old)
        self.assertEqual((self.sw.apikey, self.sw.password_login), (new, False))
        # a key UniCLI does not know (replaced by someone else): refused, not overwritten
        self.sw.apikey = "ab" * 32
        self.drv._clients.clear()
        with self.assertRaisesRegex(self.APIError, "refuses UniCLI's API key"):
            self.drv._read(self.dev())
        self.assertEqual(self.sw.apikey, "ab" * 32)

    def test_factory_reset_by_button(self):
        """Held >10 s: factory configuration, no key, factory password, at
        192.168.10.247.  UniCLI finds it by this host's ARP table, logs in
        with the factory password, gives it a new key and applies its
        configuration again, which moves it back to DHCP."""
        from unittest import mock
        self.ctl.api_set_vlan(self.mac, 20, "iot")
        self.ctl.api_set_port(self.mac, 3, {"name": "printer", "native_vlan": 20, "tagged": "none"})
        self.drv._job(self.mac, True)
        self.assertTrue(self.ctl.api_device(self.mac)["in_sync"])
        old = self.dev()["authkey"]
        fresh = FakeRTLPSwitch(signed=True)
        fresh.clients, fresh.track_ip = self.sw.clients, True
        fresh.dhcp, fresh.ip, fresh.dhcp_ip = False, "192.168.10.247", "10.0.0.40"
        self.sw.__dict__.update(fresh.__dict__)
        self.drv._clients.clear()
        self.drv._find_ips = lambda mac: ["192.168.10.247", "10.0.0.40"] if mac == self.mac else []
        with mock.patch("unicli.drivers.rtlplayground.time.sleep"):
            self.drv._job(self.mac, False)     # poll: found, logged in, new key
            self.assertEqual(self.dev()["ip"], "192.168.10.247")
            new = self.dev()["authkey"]
            self.assertTrue(new and new != old)
            self.assertFalse(self.ctl.api_device(self.mac)["in_sync"])
            self.drv._job(self.mac, True)      # apply: configuration back, DHCP again
        self.assertEqual((self.sw.pvid[3], self.sw.ports[3]["name"], 20 in self.sw.vlans), (20, "printer", True))
        self.assertEqual((self.sw.dhcp, self.dev()["ip"]), (True, "10.0.0.40"))
        self.assertEqual(self.sw.apikey, new)
        self.assertTrue(self.ctl.api_device(self.mac)["in_sync"])
        kinds = [e["message"] for e in self.ctl.api_events(device=self.mac)]
        self.assertTrue(any("found at 192.168.10.247 (its factory address" in m for m in kinds))
        self.assertTrue(any("lost its API key" in m for m in kinds))

    def test_readopt_keeps_configuration(self):
        """unicli adopt NEW-IP for a switch UniCLI already has (it could not
        find it): nothing is imported; UniCLI's configuration goes back."""
        from unittest import mock
        self.ctl.api_set_port(self.mac, 3, {"name": "printer"})
        self.drv._job(self.mac, True)
        fresh = FakeRTLPSwitch(signed=True)
        fresh.clients, fresh.track_ip = self.sw.clients, True
        fresh.dhcp, fresh.ip, fresh.dhcp_ip = False, "192.168.10.247", "10.0.0.41"
        self.sw.__dict__.update(fresh.__dict__)
        self.drv._clients.clear()
        self.drv._find_ips = lambda mac: ["10.0.0.41"]
        with mock.patch("unicli.drivers.rtlplayground.time.sleep"):
            r = self.ctl.api_adopt("192.168.10.247", driver="rtlplayground")
            self.drv._job(self.mac, True)
        self.assertIn("found again", r["note"])
        self.assertEqual(self.ctl.cfg(self.dev())["ports"]["3"]["name"], "printer")
        self.assertEqual((self.sw.ports[3]["name"], self.dev()["ip"]), ("printer", "10.0.0.41"))
        self.assertTrue(self.ctl.api_device(self.mac)["in_sync"])

    def test_upgrade_to_signed_firmware(self):
        # adopted with old firmware, then upgraded: the next poll moves it to a key
        self.ctl.api_forget(self.mac)
        self.sw.signed, self.sw.apikey, self.sw.password_login = False, None, True
        self.mac = self.ctl.api_adopt("10.0.0.40", driver="rtlplayground")["mac"]
        self.assertIsNone(self.dev()["authkey"])
        self.sw.signed = True
        self.drv._job(self.mac, False)
        self.assertEqual(self.sw.apikey, self.dev()["authkey"])
        self.assertFalse(self.sw.password_login)
        self.store.upsert_device(self.mac, cfgversion=None)
        self.drv._job(self.mac, True)
        self.assertFalse([x for x in self.sw.startup.split("\n") if x.startswith("passwd")])


class ECSPTransportTest(unittest.TestCase):
    """Omada ECSP framing, against the shapes an EAP670 (fw 1.3.13) sends."""
    DISCOVERY = {"header": {"version": "1.3.0", "mac": "02-00-00-00-FA-01", "type": 1, "device": "ap", "error": 0,
                            "dest": "c21f969b5f03d33d43e04f8f136e7682", "verCap": 3},
                 "body": {"deviceInfo": {"model": "EAP670", "firmwareVersion": "1.3.13 Build 20260828 Rel. 12552",
                                         "ip": "10.0.0.9"}}}

    def test_udp_and_pre_adopt(self):
        from unicli.drivers.omada_eap import ecsp
        d = ecsp.udp_pack(self.DISCOVERY)
        self.assertEqual(int.from_bytes(d[:4], "big"), len(d) - 4)
        self.assertEqual(ecsp.udp_unpack(d), self.DISCOVERY)
        with self.assertRaises(ecsp.ECSPError):
            ecsp.udp_unpack(d[:-1])
        r = ecsp.pre_adopt_request(self.DISCOVERY)
        self.assertEqual(r, {"header": {"version": "2.0.0", "mac": "02-00-00-00-FA-01", "type": 2, "error": 0,
                                        "dest": "c21f969b5f03d33d43e04f8f136e7682"},
                             "body": {"adoptPort": 29814}})
        self.assertEqual(list(r["header"]), ["version", "mac", "type", "error", "dest"])  # TP-Link's order
        self.assertEqual((ecsp.ecsp_major("1.3.0"), ecsp.ecsp_major("x 4.0.0"), ecsp.ecsp_major(None)), (1, 4, 1))
        # the AP adopts with the version named here: never echo its own "1.3.0" (that is v1)
        self.assertEqual((ecsp.negotiated_version(3), ecsp.negotiated_version(15), ecsp.negotiated_version(1)),
                         ("2.0.0", "2.0.0", None))

    def test_tcp_frames_and_ping(self):
        import socket
        from unicli.drivers.omada_eap import ecsp
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        ch = ecsp.Channel(a, None)
        msg = ecsp.message(ecsp.header(ecsp.MessageType.INFORM_REQUEST, "02:00:00:00:fa:01", "1.3.0"), {"x": 1})
        b.sendall(ecsp.frame(msg, False))                       # old format
        self.assertEqual(ch.recv(), msg)
        b.sendall(ecsp.frame(None, True, ecsp.FRAME_PING) + ecsp.frame(msg, True))  # ping, then a magic frame
        self.assertEqual(ch.recv(), msg)
        self.assertEqual(b.recv(100), b"\x00\x00\x00\x02\xf0\x02")  # the pong
        ch.magic = True
        ch.send(msg)
        raw = b.recv(1000)
        self.assertEqual(raw[4:6], b"\xf0\x03")
        self.assertEqual(json.loads(raw[6:]), msg)

    def test_nul_padding(self):
        # the EAP670 pads its JSON with NULs over TLS
        from unicli.drivers.omada_eap import ecsp
        self.assertEqual(ecsp.loads(b'{"header":{"type":3}}\x00\x00'), {"header": {"type": 3}})
        with self.assertRaisesRegex(ecsp.ECSPError, "more bytes"):
            ecsp.loads(b'{"header":{"type":3}}{"x":1}')

    def test_legacy_auth_vectors(self):
        # produced by TP-Link's own EcspUtils/CipherUtils (controller 6.4.0.53)
        from unicli.drivers.omada_eap import ecsp
        rk = "3f2c1a8e-6b7d-4c9e-a1f0-123456789abc"
        self.assertEqual(ecsp.legacy_auth("admin", ecsp.password_hash("admin", 5, None), rk),
                         "3DAE5F3B6E0100B78E27BA58160EBCD2B004F54D0EC8A53BB6B7D0B85090EA06")
        self.assertEqual(ecsp.legacy_auth("admin", ecsp.password_hash("admin", 4, "0123456789ABCDEF"), rk),
                         "E6C8C212AF31AD00A8AC7B32578B9496E190D7F770FEBADD0E9502E0850CCFFA")
        for bad in ("0123456789abcdef", "0123"):
            with self.assertRaises(ecsp.ECSPError):
                ecsp.password_hash("admin", 4, bad)

    def _fake_ap(self, sock, user, pw, cipher=4, salt="00112233445566778899AABB", accept=True):
        """The AP's side, as the EAP670 does it (legacy path)."""
        import uuid
        from unicli.drivers.omada_eap import ecsp
        ap = ecsp.Channel(sock, None)
        mac = "02:00:00:00:fa:01"
        ap.send({"header": {"version": "1.3.0", "mac": mac.upper(), "type": 3, "device": "ap", "seq": 0,
                            "error": 0, "verCap": 3}, "body": {}})
        r = ap.recv()
        self.result["pcir"] = r
        sys_key = str(uuid.uuid4())
        pwh = ecsp.password_hash(pw, cipher, salt)
        ap.send({"header": {"version": "1.3.0", "mac": mac.upper(), "type": 1048577, "error": 0},
                 "body": {"auth": ecsp.legacy_auth(user, pwh, r["body"]["randomKeyForDeviceVerify"]),
                          "randomKeyForSystemVerify": sys_key, "cipherType": cipher, "salt": salt}})
        r = ap.recv()
        self.result["dvr"] = r
        if r["header"]["error"] != 0:
            return
        ok = accept and r["body"]["auth"] == ecsp.legacy_auth(user, pwh, sys_key)
        self.result["ap_accepted"] = ok
        ap.send({"header": {"version": "1.3.0", "mac": mac.upper(), "type": 1048579, "error": 0 if ok else -1}})
        if ok:
            self.result["ack"] = ap.recv()

    def _run_verify(self, accounts, **kw):
        import socket
        import threading
        from unicli.drivers.omada_eap import ecsp
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.result = {}
        t = threading.Thread(target=self._fake_ap, args=(b,), kwargs=kw, daemon=True)
        t.start()
        try:
            return ecsp.verify(ecsp.Channel(a, None), accounts, "10.0.0.1", timeout=5)
        finally:
            t.join(5)

    def test_verify_legacy(self):
        from unicli.drivers.omada_eap import ecsp
        v = self._run_verify([("admin", "admin"), ("site", "s3cret!")], user="site", pw="s3cret!")
        self.assertEqual((v.mac, v.username), ("02:00:00:00:fa:01", "site"))
        r = self.result["pcir"]
        self.assertEqual((r["header"]["type"], r["header"]["version"], r["header"]["seq"], r["header"]["mac"]),
                         (1048576, "2.0.0", 0, "02-00-00-00-FA-01"))
        self.assertEqual(r["body"]["destIp"], "10.0.0.1")
        self.assertTrue(self.result["ap_accepted"])
        self.assertEqual(self.result["ack"]["header"]["type"], 1048585)
        # MD5 without a salt
        self.assertEqual(self._run_verify([("admin", "admin")], user="admin", pw="admin", cipher=5,
                                          salt=None).username, "admin")
        # an account UniCLI does not know: refused with error -1, nothing more
        with self.assertRaisesRegex(ecsp.ECSPError, "matches none"):
            self._run_verify([("admin", "admin")], user="admin", pw="other")
        self.assertEqual(self.result["dvr"]["header"]["error"], -1)
        # the AP rejects the controller's proof
        with self.assertRaisesRegex(ecsp.ECSPError, "did not accept"):
            self._run_verify([("admin", "admin")], user="admin", pw="admin", accept=False)


class ECSPControllerTest(unittest.TestCase):
    """UniCLI's ECSP controller against a fake EAP (legacy verification, plain TCP)."""
    MAC = "02:00:00:00:fa:01"

    def setUp(self):
        from unicli.drivers.omada_eap import ctlserver
        self.negotiations, self.configured = [], []
        self.srv = ctlserver.ECSPServer(
            "127.0.0.1", None, None,
            accounts=lambda mac: [("admin", "s3cret")] if mac == self.MAC else [],
            build_negotiation=lambda sess: self.negotiations.append(sess.negotiation) or {"userAccount": {"x": 1}},
            build_config=lambda sess: {"ssid_2G": {"radioId": 0, "ssid": []}},
            on_configured=lambda sess: self.configured.append(sess.config_error),
            discovery_port=0, manage_port=0)
        self.srv.start()
        self.addCleanup(self.srv.stop)

    def discover(self, mac):
        import socket
        from unicli.drivers.omada_eap import ecsp
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(u.close)
        u.settimeout(2)
        u.sendto(ecsp.udp_pack({"header": {"version": "1.3.0", "mac": mac.upper(), "type": 1, "device": "ap",
                                           "error": 0, "verCap": 3}, "body": {}}), ("127.0.0.1", self.srv.discovery_port))
        try:
            return ecsp.udp_unpack(u.recv(4096))
        except socket.timeout:
            return None

    def H(self, t, mac=None, **kw):
        return {"version": "2.3.0", "mac": (mac or self.MAC).upper(), "type": t, "device": "ap", "error": 0, **kw}

    def ap_adopt(self, mac, pw="s3cret", reported=0):
        """The AP side through INIT_SYNC_RESULT_ACK; returns (channel, refusal or None)."""
        import socket
        import uuid
        from unicli.drivers.omada_eap import ecsp
        ap = ecsp.Channel(socket.create_connection(("127.0.0.1", self.srv.manage_port), timeout=5), None)
        self.addCleanup(ap.close)
        ap.send({"header": self.H(3, mac, seq=0), "body": {}})
        r = ap.recv()
        sys_key = str(uuid.uuid4())
        pwh = ecsp.password_hash(pw, None, None)
        ap.send({"header": self.H(1048577, mac), "body": {
            "auth": ecsp.legacy_auth("admin", pwh, r["body"]["randomKeyForDeviceVerify"]),
            "randomKeyForSystemVerify": sys_key}})
        r = ap.recv()
        if r["header"]["error"] != 0:
            return ap, r
        self.assertEqual(r["body"]["auth"], ecsp.legacy_auth("admin", pwh, sys_key))
        ap.send({"header": self.H(1048579, mac)})
        self.assertEqual(ap.recv()["header"]["type"], 1048585)
        ap.send({"header": self.H(1048580, mac), "body": {"configVersion": reported, "deviceInfo": {"model": "EAP670"}}})
        r = ap.recv()
        self.assertEqual(r["header"]["type"], 1048581)
        self.assertNotIn("seq", r["header"])
        self.assertEqual((r["body"]["configVersion"], r["body"]["userAccount"]), (reported, {"x": 1}))
        ap.send({"header": self.H(1048582, mac)})
        self.assertEqual(ap.recv()["header"]["type"], 1048586)
        return ap, None

    def wait(self, cond):
        import time
        for _ in range(200):
            if cond():
                return True
            time.sleep(0.02)
        return False

    def test_only_our_ap_is_invited(self):
        r = self.discover(self.MAC)
        self.assertEqual((r["header"]["type"], r["header"]["version"], r["body"]["adoptPort"]),
                         (2, "2.0.0", self.srv.manage_port))
        self.assertIsNone(self.discover(self.MAC))                 # not again within 30 s
        self.assertIsNone(self.discover("02:00:00:00:fa:99"))      # not ours: never invited

    def test_adopt_config_on_first_inform_then_changes(self):
        import base64
        import json as js
        import threading
        from unicli.drivers.omada_eap import ecsp
        ap, err = self.ap_adopt(self.MAC)
        self.assertIsNone(err)
        self.assertEqual(self.negotiations[0]["deviceInfo"]["model"], "EAP670")
        # the first inform, compressed and in two fragments
        part1 = ecsp.lzo_pack(js.dumps({"deviceInfo": {"upTime": 10}, "clients": [{"mac": "a"}]}).encode() + b"\0")
        ap.send({"header": self.H(256, seq=7, compress="lzo-2.07", seqNum="3.1", last=False),
                 "body": {"compressData": base64.b64encode(part1).decode()}})
        ap.send({"header": self.H(256, seq=8, seqNum="3.2", last=True), "body": {"clients": [{"mac": "b"}]}})
        r = ap.recv()
        self.assertEqual((r["header"]["type"], r["header"]["seq"]), (512, 8))
        full = ap.recv()                               # the full configuration follows the first inform
        self.assertEqual(full["header"]["type"], 4096)
        self.assertEqual((full["body"]["configVersion"], full["body"]["ssid_2G"]), (1, {"radioId": 0, "ssid": []}))
        self.assertNotIn("configVersionInc", full["body"])
        self.assertEqual(full["header"]["seq"], full["body"]["sequenceId"])
        ap.send({"header": self.H(8192), "body": {"sequenceId": full["body"]["sequenceId"], "errcode": 0,
                                                  "configVersion": 1}})
        self.assertTrue(self.wait(lambda: self.configured))
        self.assertEqual(self.configured, [None])
        sess = self.srv.sessions[self.MAC]
        self.assertEqual([c["mac"] for c in sess.informs["clients"]], ["a", "b"])
        # an incremental change: configVersionInc only, the AP counts on itself
        out = {}
        t = threading.Thread(target=lambda: out.update(r=sess.set({"led": {"enable": 0}})))
        t.start()
        req = ap.recv()
        self.assertEqual((req["body"]["led"], "configVersion" in req["body"], req["body"]["configVersionInc"]),
                         ({"enable": 0}, False, 1))
        ap.send({"header": self.H(8192), "body": {"sequenceId": req["body"]["sequenceId"], "errcode": 0,
                                                  "configVersion": 2}})
        t.join(5)
        self.assertEqual((out["r"]["configVersion"], sess.config_version), (2, 2))
        ap.close()
        self.assertTrue(self.wait(lambda: self.MAC not in self.srv.sessions))

    def test_refused_configuration_is_reported(self):
        ap, _ = self.ap_adopt(self.MAC, reported=7)
        ap.send({"header": self.H(256, seq=1), "body": {"deviceInfo": {}}})
        self.assertEqual(ap.recv()["header"]["type"], 512)
        full = ap.recv()
        self.assertEqual(full["body"]["configVersion"], 8)        # rebased on what the AP reported
        ap.send({"header": self.H(8192), "body": {"sequenceId": full["body"]["sequenceId"], "errcode": -1001}})
        self.assertTrue(self.wait(lambda: self.configured))
        self.assertIn("-1001", self.configured[0])

    def test_strangers_and_wrong_password(self):
        from unicli.drivers.omada_eap import ecsp
        with self.assertRaises((ConnectionError, OSError, ecsp.ECSPError)):
            self.ap_adopt("02:00:00:00:fa:99")   # not ours: dropped after its first message
        ap, r = self.ap_adopt(self.MAC, pw="wrong")
        self.assertEqual(r["header"]["error"], -1)
        self.assertFalse(self.negotiations)

    def test_lzo_stream(self):
        from unicli.drivers.omada_eap import ecsp
        data = b"x" * 70000 + b"y" * 10
        self.assertEqual(ecsp.lzo_unpack(ecsp.lzo_pack(data)), data)   # two 64 KiB blocks
        with self.assertRaises(ecsp.ECSPError):
            ecsp.lzo_unpack(b"\0\0\0\5")
        self.assertEqual(ecsp.next_config_version(65533), 1)


class ECSPConfigTest(unittest.TestCase):
    """Site networks -> what an adopted Omada AP is sent (shapes as TP-Link's controller sends them)."""
    PROFILES = {"office": {"auth": [{"ip": "10.0.0.1", "port": 1812, "secret": "rs"}],
                           "acct": [{"ip": "10.0.0.1", "port": 1813, "secret": "as"}]},
                "local": {"auth": [{"ip": "10.0.0.1", "port": 1812, "secret": "ls"}]}}
    NEGO = {"radioCap": [{"radioId": 0, "maxPow": 25, "supportSsidNum": 8},
                         {"radioId": 1, "maxPow": 28, "supportSsidNum": 8}],
            "lanSetting": {"connType": 1, "useFallBack": True, "fallBackIp": "192.168.0.254"}}

    def build(self, networks):
        from unicli.drivers.omada_eap import ctlconfig
        return ctlconfig.full_config(networks, self.PROFILES.get, "ab" * 16, ("admin", "pw"), self.NEGO, now=0)

    def test_securities(self):
        cfg = self.build({
            "0": {"ssids": [{"name": "home", "security": "wpa2/wpa3", "passphrase": "p" * 8, "bands": ["2g", "5g"]}]},
            "20": {"ssids": [
                {"name": "corp", "security": "wpa3-enterprise", "radius": "office", "radius_vlan": "optional",
                 "bands": ["5g"]},
                {"name": "mixed", "security": "wpa2/wpa3-enterprise", "radius": "office", "bands": ["5g"]},
                {"name": "iot", "security": "wpa2", "passphrase": "q" * 8, "radius": "local", "mac_auth": True,
                 "hidden": True, "isolation": True, "bands": ["2g"]}]}})
        s2 = {s["ssidName"]: s for s in cfg["ssid_2G"]["ssid"]}
        s5 = {s["ssidName"]: s for s in cfg["ssid_5G"]["ssid"]}
        self.assertEqual(sorted(s2), ["home", "iot"])
        self.assertEqual(sorted(s5), ["corp", "home", "mixed"])
        home = s5["home"]
        self.assertEqual((home["securityMode"], home["pskVer"], home["pskCipher"], home["pmfMode"], home["vlanId"],
                          home["macAuth"]), (3, 4, 3, 2, 0, {"enable": False}))
        corp = s5["corp"]
        self.assertEqual((corp["securityMode"], corp["wpaVer"], corp["wpaCipher"], corp["pmfMode"], corp["dyVlanMode"],
                          corp["vlanId"], corp["wpaServer"], corp["wpaKey"]), (2, 4, 6, 1, 1, 20, "10.0.0.1", "rs"))
        self.assertEqual(corp["radiusAuth"], {"servers": [{"ip": "10.0.0.1", "port": 1812, "pwd": "rs"}]})
        self.assertEqual((corp["radiusAccounting"]["enable"], corp["radiusAccounting"]["port"]), (True, 1813))
        self.assertEqual((s5["mixed"]["wpaCipher"], s5["mixed"]["pmfMode"], s5["mixed"]["dyVlanMode"]), (3, 2, 0))
        iot = s2["iot"]
        self.assertEqual((iot["pskVer"], iot["pmfMode"], iot["ssidBcast"], iot["ssidIsolation"]), (2, 3, False, True))
        self.assertEqual((iot["macAuth"]["enable"], iot["macAuth"]["pwd"], iot["macAuth"]["radiusServer"][0]["ip"]),
                         (True, "ls", "10.0.0.1"))
        self.assertEqual([s["index"] for s in cfg["ssid_5G"]["ssid"]], [0, 1, 2])
        # the radios and the rest
        self.assertEqual((cfg["wirelessBasic_2G"]["txPower"], cfg["wirelessBasic_5G"]["chanWidth"]), (25, 6))
        self.assertNotIn("userAccount", cfg)   # set in the negotiation, not again
        self.assertEqual(cfg["lanSetting"]["fallBackIp"], "192.168.0.254")
        self.assertEqual(cfg["controllerInfo"], {"ip": "", "discoverPort": 29810, "destOmadacId": "ab" * 16})

    def test_refused(self):
        from unicli.errors import APIError
        for s, msg in (({"name": "x", "security": "wpa3", "passphrase": "p" * 8}, "no setting"),
                       ({"name": "x", "security": "wpa2-enterprise", "radius": "office", "radius_vlan": "required"},
                        "optional"),
                       ({"name": "x", "security": "wpa2"}, "passphrase"),
                       ({"name": "x", "security": "wpa2-enterprise", "radius": "gone"}, "no RADIUS")):
            with self.assertRaisesRegex(APIError, msg):
                self.build({"0": {"ssids": [s]}})
        nine = [{"name": f"s{i}", "security": "wpa2", "passphrase": "p" * 8, "bands": ["2g"]} for i in range(9)]
        with self.assertRaisesRegex(APIError, "at most 8"):
            self.build({"0": {"ssids": nine}})

    def test_dst(self):
        import os
        import time
        from unicli.drivers.omada_eap import ctlconfig
        old = os.environ.get("TZ")
        self.addCleanup(lambda: (os.environ.__setitem__("TZ", old) if old else os.environ.pop("TZ", None),
                                 time.tzset()))
        os.environ["TZ"] = "America/New_York"
        time.tzset()
        dec = 1797436800        # 2026-12-15 UTC: outside DST, next period 2027-03-14 .. 2027-11-07
        d = ctlconfig.dst_setting(dec)
        self.assertEqual((d["enable"], d["offset"]), (1, 3600))
        self.assertEqual((time.strftime("%Y-%m-%d %H:%M", time.gmtime(d["start"])),
                          time.strftime("%Y-%m-%d %H:%M", time.gmtime(d["end"]))),
                         ("2027-03-14 07:00", "2027-11-07 06:00"))
        jul = ctlconfig.dst_setting(1783000000)   # 2026-07: inside the current period
        self.assertLess(jul["start"], 1783000000)
        self.assertGreater(jul["end"], 1783000000)
        self.assertEqual(ctlconfig.time_setting(dec)["timeZone"], 420)       # UTC-5 standard, all year
        self.assertEqual(ctlconfig.time_setting(1783000000)["timeZone"], 420)
        os.environ["TZ"] = "UTC"
        time.tzset()
        self.assertEqual(ctlconfig.dst_setting(dec), {"enable": 0, "start": 0, "end": 0, "offset": 0})

    def test_negotiation(self):
        from unicli.drivers.omada_eap import ctlconfig
        n = ctlconfig.negotiation("ab" * 16, ("admin", "pw"), now=0)
        self.assertEqual(n["userAccount"]["curPassword"], "21232F297A57A5A743894A0E4A801FC3")  # md5("admin")
        self.assertEqual(n["controllerSetting"]["managePort"], 29814)
        self.assertEqual((n["informSubscribe"]["base"], n["informSubscribe"]["roaming.probeClients"]),
                         (3, {"enable": False}))
        self.assertEqual(list(n["informSubscribe"]), sorted(n["informSubscribe"]))
        self.assertRegex(n["timeSetting"]["date"], r"^\d{4}/\d\d/\d\d$")
        self.assertEqual(set(n["dst"]), {"enable", "start", "end", "offset"})
        self.assertNotIn("userAccount", ctlconfig.negotiation("ab" * 16, ("admin", "pw"), current=("admin", "pw")))


class OmadaControllerModeTest(unittest.TestCase):
    """The Omada driver as TP-Link's controller: an AP switched to controller
    mode is invited, adopted, configured from the site networks and polled
    from its reports."""

    def setUp(self):
        import datetime
        import os
        import tempfile
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from unicli.controller import Controller
        from unicli.drivers import base
        from unicli.drivers.omada_eap import controlled
        from unicli.settings import Settings
        from unicli.store import Store
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .sign(k, hashes.SHA256()))
        with open(os.path.join(self.tmp.name, "controller-chain.pem"), "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(os.path.join(self.tmp.name, "controller-key.pem"), "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
        st = Settings(state_dir=self.tmp.name, inform_host="127.0.0.1", drivers=["omada-eap"],
                      omada_controller=True, omada_cert_dir=self.tmp.name)
        self.store = Store(st.db_path)
        self.addCleanup(self.store.close)
        self.ctl = ctl = Controller(st, self.store)
        self.eap = FakeEAP()
        self.drv = ctl.drivers["omada-eap"]
        self.drv.connect = lambda *a: self.eap
        self._orig = base.run_in_thread
        base.run_in_thread = lambda fn, *a: fn(*a)
        self.addCleanup(setattr, base, "run_in_thread", self._orig)
        self.addCleanup(setattr, controlled.Controlled, "PORTS", controlled.Controlled.PORTS)
        controlled.Controlled.PORTS = (0, 0)
        self.assertEqual(ctl.start(), [])
        self.addCleanup(ctl.stop)
        self.srv = self.drv.controlled.server
        ctl.api_radius_set("office", auth=[{"ip": "10.0.0.1", "port": 1812, "secret": "rs"}])
        ctl.api_network_set(20, "corp", "10.20.0.1/24", ssids=[
            {"name": "corp", "security": "wpa3-enterprise", "radius": "office", "radius_vlan": "optional"}])
        ctl.api_network_set("untagged", "lan", ssids=[{"name": "home", "security": "wpa2/wpa3", "passphrase": "home-pass-1"}])
        self.mac = ctl.api_adopt("10.0.0.20", "admin", "pw", driver="omada-eap")["mac"]
        ctl.api_serve(self.mac, "all")

    def H(self, t, **kw):
        return {"version": "2.3.0", "mac": self.mac.replace(":", "-").upper(), "type": t, "device": "ap",
                "error": 0, **kw}

    def announce(self):
        import socket
        from unicli.drivers.omada_eap import ecsp
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(u.close)
        u.settimeout(1)
        u.sendto(ecsp.udp_pack({"header": {**self.H(1, version="1.3.0"), "verCap": 3}, "body": {}}),
                 ("127.0.0.1", self.srv.discovery_port))
        try:
            return ecsp.udp_unpack(u.recv(4096))
        except socket.timeout:
            return None

    def connect(self):
        """The AP's side up to its first inform; returns the channel."""
        import socket
        from unicli.drivers.omada_eap import ecsp
        ap = ecsp.Channel(socket.create_connection(("127.0.0.1", self.srv.manage_port), timeout=5), None)
        self.addCleanup(ap.close)
        ap.send({"header": self.H(3, seq=0), "body": {}})
        r = ap.recv()
        self.assertEqual(r["body"]["destIp"], "127.0.0.1")   # the address it reached, not inform_host
        pwh = ecsp.password_hash("pw", None, None)   # still its standalone login
        ap.send({"header": self.H(1048577), "body": {
            "auth": ecsp.legacy_auth("admin", pwh, r["body"]["randomKeyForDeviceVerify"]),
            "randomKeyForSystemVerify": str(__import__("uuid").uuid4())}})
        self.assertEqual(ap.recv()["header"]["error"], 0)
        ap.send({"header": self.H(1048579)})
        ap.recv()
        ap.send({"header": self.H(1048580), "body": {"configVersion": 0, "radioCap": [
            {"radioId": 0, "maxPow": 25, "supportSsidNum": 8}, {"radioId": 1, "maxPow": 28, "supportSsidNum": 8}]}})
        neg = ap.recv()
        self.assertEqual(neg["header"]["type"], 1048581)
        self.neg = neg["body"]
        ap.send({"header": self.H(1048582)})
        ap.recv()
        ap.send({"header": self.H(256, seq=1), "body": {
            "deviceInfo": {"name": "ap", "model": "EAP670", "firmwareVersion": "1.3.13", "ip": "10.0.0.20",
                           "upTime": 100},
            "wSettings_5G": {"ch": "120 / 5600MHz", "bw": "80MHz", "txPower": "28dBm"},
            "clients": [{"mac": "02-00-00-00-FA-02", "ip": "10.20.0.50", "ssid": "corp", "vlan": 20, "rid": 1}]}})
        self.assertEqual(ap.recv()["header"]["type"], 512)
        return ap

    def test_uptime_text(self):
        from unicli.drivers.omada_eap.controlled import uptime_seconds
        self.assertEqual(uptime_seconds("0 days 08:09:47"), 29387)
        self.assertEqual(uptime_seconds("2 days 00:00:01"), 172801)
        self.assertEqual(uptime_seconds(12), 12)
        self.assertIsNone(uptime_seconds("soon"))

    def test_avoid_dfs_channels(self):
        from unicli.errors import APIError
        from unicli.drivers.omada_eap import ctlconfig
        self.store.set_setting(f"eap_negotiation:{self.mac}", {"channelInfo": [
            {"radioId": 0, "channelList": [{"fr": 2412, "vl": 1}]},
            {"radioId": 1, "channelList": [{"fr": 5180, "vl": 1, "dFlag": 0}, {"fr": 5260, "vl": 5, "dFlag": 4418},
                                           {"fr": 5745, "vl": 20, "dFlag": 0}]}]})
        with self.assertRaises(APIError):   # standalone: not here
            self.ctl.api_omada_radio(self.mac, "5g", dfs=False)
        self.ctl.api_omada_mode(self.mac, "controller")
        dev = self.store.get_device(self.mac)
        before = self.drv.desired_version(dev)
        self.assertEqual(self.ctl.api_omada_radio(self.mac, "5g", dfs=False)["dfs"], False)
        self.assertNotEqual(self.drv.desired_version(dev), before)
        cfg = self.drv.controlled.config(dev, self.store.get_setting(f"eap_negotiation:{self.mac}"))
        self.assertEqual(cfg["wirelessBasic_5G"]["channelRange"], [5180, 5745])
        self.assertNotIn("channelRange", cfg["wirelessBasic_2G"])
        self.ctl.api_omada_radio(self.mac, "5g", dfs=True)
        cfg = self.drv.controlled.config(dev, {})
        self.assertNotIn("channelRange", cfg["wirelessBasic_5G"])
        with self.assertRaises(APIError):
            self.ctl.api_omada_radio(self.mac, "2g", dfs=False)
        self.assertEqual(ctlconfig.no_dfs_channels({}, 1), [])

    def test_increment(self):
        from unicli.drivers.omada_eap.ctlconfig import increment
        o = {"ssid_2G": {"radioId": 0, "ssid": [{"id": 1, "n": "a"}, {"id": 2, "n": "b"}]}, "x": 1, "dst": 1}
        n = {"ssid_2G": {"radioId": 0, "ssid": [{"id": 1, "n": "a2"}, {"id": 3, "n": "c"}]}, "x": 1, "dst": 2}
        self.assertEqual(increment(o, n), {"ssid_2G": {"radioId": 0, "ssid": [
            {"id": 2, "n": "b", "operation": 2}, {"id": 1, "n": "a2", "operation": 3},
            {"id": 3, "n": "c", "operation": 1}]}})
        self.assertEqual(increment(o, {**o, "dst": 5}), {})          # the clock is no change
        self.assertIsNone(increment(o, {"ssid_2G": o["ssid_2G"]}))  # a key gone: not incremental
        self.assertEqual(increment(o, {**o, "x": 2}), {"x": 2})

    def test_untagged_clients_are_not_vlan1(self):
        from unicli.drivers.omada_eap.controlled import Controlled
        raw = {"ecsp": {"clients": [{"mac": "02-00-00-00-FA-03", "vlan": 0}, {"mac": "02-00-00-00-FA-04", "vlan": 20}]}}
        self.assertEqual([c["vlan"] for c in Controlled.clients(raw)], [0, 20])

    def test_rebuild(self):
        """An AP that already belongs to UniCLI comes back with REBUILD_REQUEST:
        the answer carries its whole configuration (and its login)."""
        import hashlib
        import socket
        import uuid
        from unicli.drivers.omada_eap import ecsp
        self.store.set_setting(f"eap_negotiation:{self.mac}", {"radioCap": [
            {"radioId": 0, "maxPow": 25, "supportSsidNum": 8}, {"radioId": 1, "maxPow": 28, "supportSsidNum": 8}]})
        self.ctl.api_omada_mode(self.mac, "controller")
        self.assertEqual(self.announce()["header"]["type"], 2)
        ap = ecsp.Channel(socket.create_connection(("127.0.0.1", self.srv.manage_port), timeout=5), None)
        self.addCleanup(ap.close)
        ap.send({"header": self.H(3, seq=0), "body": {}})
        r = ap.recv()
        pwh = ecsp.password_hash("admin", None, None)   # it fell back to its factory login
        ap.send({"header": self.H(1048577), "body": {
            "auth": ecsp.legacy_auth("admin", pwh, r["body"]["randomKeyForDeviceVerify"]),
            "randomKeyForSystemVerify": str(uuid.uuid4())}})
        self.assertEqual(ap.recv()["header"]["error"], 0)
        ap.send({"header": self.H(1048579)})
        ap.recv()
        ap.send({"header": self.H(36864, seq=7), "body": {"configVersion": 0}})
        rb = ap.recv()
        self.assertEqual((rb["header"]["type"], rb["header"]["seq"]), (40960, 7))
        b = rb["body"]
        self.assertEqual((b["errorCode"], b["reset"], b["needResult"], b["configVersion"]), (0, 0, 1, 1))
        self.assertEqual(b["ssid_5G"]["ssid"][0]["ssidName"], "home")
        self.assertEqual(b["wirelessBasic_5G"]["txPower"], 28)       # from the stored negotiation
        _, pw = self.drv.controlled.account(self.mac)
        self.assertEqual((b["userAccount"]["curPassword"], b["userAccount"]["newPassword"]),
                         (hashlib.md5(b"admin").hexdigest().upper(), hashlib.md5(pw.encode()).hexdigest().upper()))
        self.assertEqual(set(b["dst"]), {"enable", "start", "end", "offset"})
        self.assertEqual(b["ssh"], {"sshenable": "off", "sshserverPort": 22})
        ap.send({"header": self.H(86016, seq=7), "body": {"errcode": 0, "ssid_5G": {"errcode": 0}}})
        # the login went with the configuration: no SET follows
        import socket as _s
        ap.sock.settimeout(1.5)
        with self.assertRaises((_s.timeout, TimeoutError)):
            ap.recv()
        ap.sock.settimeout(5)
        def in_sync():
            dev = self.store.get_device(self.mac)
            return dev["cfgversion"] == self.drv.desired_version(dev) and not dev["provision_error"]
        self.assertTrue(self.wait(in_sync))
        # and it reports as usual; a frame it garbles is skipped, not fatal
        import struct
        bad = b'{"header": {"type": 256} "body": {}}'
        ap.sock.sendall(struct.pack(">I", len(bad)) + bad)
        ap.send({"header": self.H(256, seq=8), "body": {"deviceInfo": {"name": "ap", "firmwareVersion": "1.3.13"}}})
        self.assertEqual(ap.recv()["header"]["type"], 512)
        ap.close()
        self.assertTrue(self.wait(lambda: self.mac not in self.srv.sessions))
        # back again with the version it took, but its factory login: the short
        # answer, nothing resent, then the login as a SET of its own
        ap2 = self.verified_channel("admin")
        ap2.send({"header": self.H(36864, seq=9), "body": {"configVersion": 1}})
        r = ap2.recv()
        self.assertEqual((r["header"]["type"], r["header"]["seq"], r["body"]), (40960, 9, {"errorCode": 0, "reset": 1}))
        login = ap2.recv()
        self.assertEqual(login["header"]["type"], 4096)
        self.assertEqual((login["body"]["userAccount"]["curPassword"], login["body"]["userAccount"]["newPassword"]),
                         (hashlib.md5(b"admin").hexdigest().upper(), hashlib.md5(pw.encode()).hexdigest().upper()))
        ap2.send({"header": self.H(8192), "body": {"sequenceId": login["body"]["sequenceId"], "errcode": 0}})
        self.assertTrue(self.wait(lambda: self.store.get_device(self.mac)["adopt_pass"] == pw))
        # reboot: a SET without version fields; then the connection is closed
        import threading
        t = threading.Thread(target=self.drv.expand, args=(self.store.get_device(self.mac), {"action": "reboot"}))
        t.start()
        rb = ap2.recv()
        self.assertEqual((rb["header"]["type"], sorted(rb["body"]), rb["body"]["system"]),
                         (4096, ["sequenceId", "system"], {"action": 0}))
        ap2.send({"header": self.H(8192, seq=rb["header"]["seq"]), "body": {"sequenceId": rb["body"]["sequenceId"],
                                                                           "errcode": 0}})
        t.join(10)
        self.assertTrue(self.wait(lambda: self.mac not in self.srv.sessions))
        self.assertIn("reboot", self.store.events(1, self.mac)[0]["message"])
        # back with UniCLI's login but a version that is not ours: the whole
        # configuration, the login from admin/admin (a rebuild resets it first)
        ap3 = self.verified_channel(pw)
        ap3.send({"header": self.H(36864, seq=11), "body": {"configVersion": 42}})
        b3 = ap3.recv()["body"]
        self.assertEqual((b3["reset"], b3["userAccount"]["curPassword"], b3["userAccount"]["newPassword"]),
                         (0, hashlib.md5(b"admin").hexdigest().upper(), hashlib.md5(pw.encode()).hexdigest().upper()))

    def verified_channel(self, pw):
        """A connection from the AP through verification (it knows pw)."""
        import socket
        import uuid
        from unicli.drivers.omada_eap import ecsp
        self.srv._invited.clear()
        ap = ecsp.Channel(socket.create_connection(("127.0.0.1", self.srv.manage_port), timeout=5), None)
        self.addCleanup(ap.close)
        ap.send({"header": self.H(3, seq=0), "body": {}})
        r = ap.recv()
        ap.send({"header": self.H(1048577), "body": {
            "auth": ecsp.legacy_auth("admin", ecsp.password_hash(pw, None, None), r["body"]["randomKeyForDeviceVerify"]),
            "randomKeyForSystemVerify": str(uuid.uuid4())}})
        self.assertEqual(ap.recv()["header"]["error"], 0)
        ap.send({"header": self.H(1048579)})
        ap.recv()
        return ap

    def answer(self, ap, req, errcode=0):
        ap.send({"header": self.H(8192), "body": {"sequenceId": req["body"]["sequenceId"], "errcode": errcode,
                                                  "configVersion": req["body"].get("configVersion")}})

    def wait(self, cond):
        import time
        for _ in range(250):
            if cond():
                return True
            time.sleep(0.02)
        return False

    def test_standalone_ap_is_not_invited(self):
        self.assertIsNone(self.announce())

    def test_no_ssids_no_controller_mode(self):
        from unicli.errors import APIError
        self.ctl.api_network_set(20, ssids=[], merge=False, name="corp", subnet="10.20.0.1/24")
        self.ctl.api_network_remove("untagged")
        with self.assertRaisesRegex(APIError, "no SSIDs"):
            self.ctl.api_omada_mode(self.mac, "controller")
        self.assertFalse(self.drv.controlled.is_controlled(self.mac))

    def test_controller_mode(self):
        self.assertEqual(self.ctl.api_login(self.mac)["password"], "pw")        # standalone: its web login
        r = self.ctl.api_omada_mode(self.mac, "controller")
        self.assertEqual(r["mode"], "controller")
        login = self.ctl.api_login(self.mac)
        self.assertEqual((login["username"], login["password"]), self.drv.controlled.account(self.mac))
        self.assertIn("login_shown", [e["kind"] for e in self.store.events(10, self.mac)])
        self.assertEqual(self.announce()["header"]["type"], 2)
        ap = self.connect()
        # UniCLI gives the AP its own login
        user, pw = self.drv.controlled.account(self.mac)
        self.assertEqual(self.neg["userAccount"]["newPassword"], __import__("hashlib").md5(pw.encode()).hexdigest().upper())
        self.assertNotEqual(pw, "pw")
        import hashlib
        self.assertEqual((self.neg["userAccount"]["curUsername"], self.neg["userAccount"]["curPassword"]),
                         ("admin", hashlib.md5(b"pw").hexdigest().upper()))  # the login it proved, not admin/admin
        full = ap.recv()
        home, corp = full["body"]["ssid_5G"]["ssid"]
        self.assertEqual((home["ssidName"], home["vlanId"], home["pskVer"]), ("home", 0, 4))
        self.assertEqual((corp["ssidName"], corp["vlanId"], corp["wpaVer"], corp["pmfMode"], corp["dyVlanMode"]),
                         ("corp", 20, 4, 1, 1))
        self.answer(ap, full)
        def in_sync():
            dev = self.store.get_device(self.mac)
            return dev["cfgversion"] == self.drv.desired_version(dev) and not dev["provision_error"]
        self.assertTrue(self.wait(in_sync))
        # status comes from its reports
        self.drv._run(self.mac, False)
        dev = self.store.get_device(self.mac)
        self.assertEqual((dev["version"], self.drv.info(dev)["mode"], self.drv.info(dev)["wifi_clients"]),
                         ("1.3.13", "controller", 1))
        self.assertEqual(self.drv.clients(dev, [])[0]["vlan"], 20)
        self.assertEqual(self.drv.info(dev)["radios"], [{"band": "5 GHz", "channel": "120 (80MHz)", "clients": 1,
                                                         "tx_power": "28dBm"}])
        self.assertEqual(self.drv.caps(dev), frozenset({"locate", "reboot", "upgrade"}))
        self.assertEqual([self.ctl.api_network_status()[v]["devices"][0]["state"] for v in ("0", "20")], ["ok", "ok"])
        # a changed site network: only what changed, as an incremental SET (the
        # new SSID with operation 1 on both bands), the AP's version one on
        import threading
        from unicli.drivers.omada_eap import ecsp
        t = threading.Thread(target=self.ctl.api_network_set, args=(20,),
                             kwargs={"ssids": [{"name": "corp2", "security": "wpa2", "passphrase": "p" * 10}]})
        t.start()
        inc = ap.recv()
        self.assertEqual((inc["header"]["type"], inc["body"]["configVersionInc"], sorted(inc["body"])),
                         (4096, 1, ["configVersionInc", "sequenceId", "ssid_2G", "ssid_5G"]))
        self.assertEqual([(e["ssidName"], e["id"], e["operation"]) for e in inc["body"]["ssid_2G"]["ssid"]],
                         [("corp2", 3, 1)])
        self.assertEqual(inc["body"]["ssid_5G"]["radioId"], 1)
        self.answer(ap, inc)
        t.join(20)
        self.assertFalse(t.is_alive())
        self.assertTrue(self.wait(in_sync))
        self.assertEqual(self.store.get_setting(f"eap_applied:{self.mac}")["version"], 2)
        # a change the AP refuses: UniCLI drops the connection; the AP comes back
        # with a rebuild request and gets the whole configuration (login included)
        t = threading.Thread(target=self.ctl.api_network_set, args=(20,),
                             kwargs={"ssids": [{"name": "corp3", "security": "wpa2", "passphrase": "p" * 10}]})
        t.start()
        self.answer(ap, ap.recv(), errcode=100)
        with self.assertRaises((OSError, ConnectionError, ecsp.ECSPError)):
            ap.recv()
        ap = self.verified_channel(pw)
        ap.send({"header": self.H(36864, seq=5), "body": {"configVersion": 2}})
        again = ap.recv()
        self.assertEqual((again["header"]["type"], again["body"]["configVersion"], again["body"]["reset"]),
                         (40960, 3, 0))
        self.assertEqual(sorted(s["ssidName"] for s in again["body"]["ssid_2G"]["ssid"]),
                         ["corp", "corp2", "corp3", "home"])
        self.assertEqual(again["body"]["userAccount"]["curPassword"], hashlib.md5(b"admin").hexdigest().upper())
        ap.send({"header": self.H(86016, seq=5), "body": {"errcode": 0}})
        t.join(20)
        self.assertFalse(t.is_alive())
        self.assertTrue(self.wait(in_sync))
        # applying again with only the clock moved on: nothing sent
        self.drv.controlled.apply(self.store.get_device(self.mac))
        # daylight saving moves on: the new block as an incremental SET; unchanged: nothing
        sess = self.srv.sessions[self.mac]
        sess.dst = {"enable": 1, "start": 1, "end": 2, "offset": 3600}   # an old period
        t = threading.Thread(target=self.drv.controlled.check_clock, args=(sess,))
        t.start()
        upd = ap.recv()
        self.assertEqual((upd["header"]["type"], upd["body"]["configVersionInc"], sorted(upd["body"])),
                         (4096, 1, ["configVersionInc", "dst", "sequenceId", "timeSetting"]))
        self.assertEqual(set(upd["body"]["dst"]), {"enable", "start", "end", "offset"})
        self.answer(ap, upd)
        t.join(10)
        self.assertEqual(sess.dst, upd["body"]["dst"])
        self.assertFalse(self.drv.controlled.check_clock(sess))
        self.assertEqual(self.store.get_setting(f"eap_applied:{self.mac}")["version"], 4)
        # locate: the led key, one version on; the timer turns it off again
        dev = self.store.get_device(self.mac)
        t = threading.Thread(target=self.drv.expand, args=(dev, {"action": "locate", "on": True}))
        t.start()
        loc = ap.recv()
        self.assertEqual((loc["body"]["led"], loc["body"]["configVersionInc"]), ({"enable": "on", "locate": True}, 1))
        self.answer(ap, loc)
        t.join(10)
        self.assertIn(self.mac, self.drv.controlled._locate)
        self.assertEqual(self.store.get_setting(f"eap_applied:{self.mac}")["version"], 5)
        self.assertEqual(self.store.events(1, self.mac)[0]["kind"], "command")
        # upgrade: the AP is given a link and downloads the image over HTTPS itself
        import os
        import ssl
        import urllib.request
        os.makedirs(self.ctl.s.firmware_dir, exist_ok=True)
        image = os.urandom(1 << 20) + b"img"
        with open(os.path.join(self.ctl.s.firmware_dir, "EAP670v1.bin"), "wb") as f:
            f.write(image)
        self.drv.controlled.fw.port = 0
        self.drv.controlled.fw.bind_ip = "127.0.0.1"
        out = []
        t = threading.Thread(target=lambda: out.append(self.drv.controlled.command(
            dev, {"action": "upgrade", "url": "http://10.0.0.1:8080/firmware/EAP670v1.bin"})))
        t.start()
        up = ap.recv()
        self.assertEqual(up["header"]["type"], 69632)
        self.assertEqual((up["body"]["rebootAfterUpgrade"], up["body"]["maxDownloadTime"]), (True, 600))
        link = up["body"]["downloadLink"]
        self.assertRegex(link, r"^https://127\.0\.0\.1:\d+/upgrade/files/[0-9a-f]{32}/"
                         + __import__("hashlib").md5(image).hexdigest() + "$")
        nov = ssl.create_default_context()
        nov.check_hostname, nov.verify_mode = False, ssl.CERT_NONE
        with urllib.request.urlopen(link, context=nov, timeout=5) as r:
            self.assertEqual(r.read(), image)
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(link.rsplit("/", 2)[0] + "/0/0", context=nov, timeout=5)
        ap.send({"header": self.H(73728, seq=up["header"]["seq"]),
                 "body": {"errcode": 0, "estimateUpgradeTime": 120, "estimateRebootTime": 90}})
        # its verdict: refused -> the command fails with the reason
        ap.send({"header": self.H(77824, seq=99), "body": {"needReply": True, "content": {
            "errcode": 50002, "stage": "DOWNVAL", "reboot": False}}})
        self.assertEqual(ap.recv()["header"]["type"], 81920)
        t.join(10)
        self.assertEqual(out, [])
        self.assertTrue(self.wait(lambda: "already runs this firmware" in self.store.events(1, self.mac)[0]["message"]))
        from unicli.errors import APIError
        with self.assertRaises(APIError) as cm:
            t2 = None
            self.drv.controlled.UPGRADE_VERDICT_WAIT = 5
            def answer_refused():
                up2 = ap.recv()
                ap.send({"header": self.H(73728, seq=up2["header"]["seq"]), "body": {"errcode": 0}})
                ap.send({"header": self.H(77824, seq=100), "body": {"needReply": False, "content": {
                    "errcode": 50002, "stage": "DOWNVAL"}}})
            t2 = threading.Thread(target=answer_refused)
            t2.start()
            self.drv.controlled.command(dev, {"action": "upgrade", "url": "http://10.0.0.1:8080/firmware/EAP670v1.bin"})
        t2.join(10)
        self.assertIn("already runs this firmware", str(cm.exception))
        # accepted and validated: the command says so
        def answer_ok():
            up3 = ap.recv()
            ap.send({"header": self.H(73728, seq=up3["header"]["seq"]), "body": {"errcode": 0, "estimateUpgradeTime": 120,
                                                                                 "estimateRebootTime": 90}})
            ap.send({"header": self.H(77824, seq=101), "body": {"needReply": False, "content": {
                "errcode": 0, "stage": "DOWNVAL"}}})
        t3 = threading.Thread(target=answer_ok)
        t3.start()
        msg = self.drv.controlled.command(dev, {"action": "upgrade", "url": "http://10.0.0.1:8080/firmware/EAP670v1.bin"})
        t3.join(10)
        self.assertIn("downloaded and validated", msg)
        self.assertIn("about 4 minutes", msg)
        # back to standalone: the AP is told to reset
        self.ctl.api_omada_mode(self.mac, "standalone")
        self.assertEqual(ap.recv()["header"]["type"], 16384)
        self.assertFalse(self.drv.controlled.is_controlled(self.mac))


class ReadOnlySocketTest(unittest.TestCase):
    """The read-only socket serves only methods that change nothing."""

    def test_readonly_socket(self):
        import socket as so
        import tempfile
        from unicli import controller, server
        from unicli.settings import Settings
        from unicli.store import Store
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        ctl = controller.Controller(Settings(state_dir=tmp, inform_host="127.0.0.1"), Store(os.path.join(tmp, "s.db")))
        path = os.path.join(tmp, "ro.sock")
        srv = server.ControlServer(path, ctl, "", readonly=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)       # no group given: root only

        def call(method, **params):
            s = so.socket(so.AF_UNIX)
            s.connect(path)
            with s, s.makefile("rwb") as f:
                f.write(json.dumps({"method": method, "params": params}).encode() + b"\n")
                f.flush()
                return json.loads(f.readline())
        self.assertTrue(call("status")["ok"])
        self.assertTrue(call("alerts")["ok"])
        self.assertTrue(call("mesh")["ok"])
        for m, p in (("ssh_creds", {}), ("networks", {}), ("alert_config", {"show": True}),
                     ("mesh", {"action": "on"}), ("rename", {"device": "x", "name": "y"}),
                     ("alert_ack", {"all": True}), ("raw", {"device": "x"})):
            r = call(m, **p)
            self.assertFalse(r["ok"], m)
            self.assertIn("read-only access", r["error"])
        # every read-only method exists, and nothing that changes things is in the list
        for m in server.READ_ONLY:
            self.assertTrue(hasattr(ctl, "api_" + m), m)
        self.assertFalse({m for m in server.READ_ONLY if re.search(
            r"(^|_)(set|add|remove|ack|adopt|forget|reboot|upgrade|apply|creds|config|raw|probe|discover|kick)(_|$)",
            m)})


class RouterKeyTest(unittest.TestCase):
    """A router is kept under a MAC of its own hardware, not its bridge's."""

    def test_router_moves_to_a_hardware_mac(self):
        import tempfile
        from unicli import backup, controller
        from unicli.drivers.opnsense import _hardware_mac
        from unicli.settings import Settings
        from unicli.store import Store
        nics = [{"device": "igc0", "is_physical": True, "macaddr": "02:00:00:00:fa:b2"},
                {"device": "igc1", "is_physical": True, "macaddr": "02:00:00:00:fa:b1"},
                {"device": "lo0", "is_physical": False, "macaddr": "00:00:00:00:00:00"},
                {"device": "bridge0", "is_physical": False, "macaddr": "02:00:00:00:fa:bb"}]
        self.assertEqual(_hardware_mac(nics, "02:00:00:00:fa:bb"), "02:00:00:00:fa:b1")   # the lowest NIC
        self.assertEqual(_hardware_mac(nics, "02:00:00:00:fa:b2"), "02:00:00:00:fa:b2")   # a NIC: kept
        self.assertEqual(_hardware_mac([], "02:00:00:00:fa:bb"), "02:00:00:00:fa:bb")     # nothing known
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        st = Store(os.path.join(tmp, "s.db"))
        ctl = controller.Controller(Settings(state_dir=tmp, inform_host="127.0.0.1", drivers=["unifi", "opnsense"]), st)
        old, new, sw = "02:00:00:00:fa:bb", "02:00:00:00:fa:b1", "02:00:00:00:fa:c1"
        st.upsert_device(old, driver="opnsense", state="adopted", name="gw", ip="192.0.2.1",
                         last_inform=json.dumps({"interfaces": nics}))
        st.upsert_device(sw, driver="unifi", state="adopted", name="sw")
        st.event(old, "adopted", "router")
        st.execute("INSERT INTO port_stats(ts, mac, port, up) VALUES (?,?,?,?)", (time.time(), old, 1, 1))
        st.execute("INSERT INTO clients(mac, device, port, first_seen, last_seen) VALUES (?,?,?,?,?)",
                   ("02:00:00:00:fa:d1", old, None, time.time(), time.time()))
        st.set_setting(f"identity:{old}", ["02:00:00:00:fa:b1", "02:00:00:00:fa:b2"])
        st.set_setting("drift_last", {old: [], sw: []})
        bdir = os.path.join(tmp, "backups")
        st.set_setting("backup", {"dir": bdir})
        run = os.path.join(bdir, "20261220-033001")
        os.makedirs(run)
        backup.write(os.path.join(run, "manifest.json"), json.dumps(
            {"id": "20261220-033001", "devices": [{"mac": old, "files": ["gw.xml"]}, {"mac": sw, "files": []}]}).encode())
        ctl._stable_keys()
        self.assertIsNone(st.get_device(old))
        d = st.get_device(new)
        self.assertEqual((d["name"], d["driver"], d["ip"]), ("gw", "opnsense", "192.0.2.1"))
        self.assertEqual(st.query("SELECT mac FROM port_stats")[0]["mac"], new)
        self.assertEqual(st.query("SELECT device FROM clients")[0]["device"], new)
        self.assertEqual({e["kind"] for e in st.events(limit=50) if e["mac"] == new}, {"adopted", "rekeyed"})
        self.assertEqual(st.get_setting(f"identity:{new}"), ["02:00:00:00:fa:b1", "02:00:00:00:fa:b2"])
        self.assertIsNone(st.get_setting(f"identity:{old}"))
        self.assertEqual(st.get_setting("drift_last"), {new: [], sw: []})
        with open(os.path.join(run, "manifest.json")) as f:
            self.assertEqual([x["mac"] for x in json.load(f)["devices"]], [new, sw])
        ctl._stable_keys()                                  # once: now it is fine
        self.assertEqual(len([e for e in st.events(limit=50) if e["kind"] == "rekeyed"]), 1)
