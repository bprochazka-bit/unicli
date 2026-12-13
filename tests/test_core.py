import json
import os
import unittest

from unifi_native import devcfg, discovery, inform
from unifi_native.sshutil import sha512_crypt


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


class ConfigTest(unittest.TestCase):
    INFORM = {"hostname": "sw1", "port_table": [{"port_idx": i, "port_poe": i <= 4} for i in range(1, 9)]}

    def test_default_render(self):
        cfg = devcfg.default_config(self.INFORM)
        text = devcfg.render_system_cfg(cfg, None, "admin", "$6$x$y")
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
        cfg = devcfg.default_config(self.INFORM)
        cfg["vlans"]["20"] = {"name": "iot"}
        cfg["ports"]["3"].update(native_vlan=20, tagged="none")
        cfg["ports"]["8"].update(tagged=[20])
        text = devcfg.render_system_cfg(cfg, None, "admin", "h")
        # VLAN 20 is list entry 2
        self.assertIn("switch.vlan.2.id=20", text)
        self.assertIn("switch.vlan.2.port.3.mode=untagged", text)
        self.assertNotIn("switch.vlan.1.port.3.mode", text)
        self.assertIn("switch.port.3.pvid=20", text)
        self.assertIn("switch.vlan.2.port.8.mode=tagged", text)
        self.assertIn("switch.vlan.2.port.1.mode=tagged", text)  # "all"

    def test_poe_spelling(self):
        cfg = devcfg.default_config(self.INFORM)
        cfg["ports"]["2"]["poe"] = "off"
        text = devcfg.render_system_cfg(cfg, None, "admin", "h")
        self.assertIn("switch.port.2.poe=shutdown", text)

    def test_validation(self):
        cfg = devcfg.default_config(self.INFORM)
        cfg["ports"]["1"]["native_vlan"] = 99
        with self.assertRaises(devcfg.ConfigError):
            devcfg.validate(cfg)

    def test_version_stable(self):
        cfg = devcfg.default_config(self.INFORM)
        a = devcfg.render_system_cfg(cfg, None, "u", "h")
        self.assertEqual(devcfg.cfg_version(a, cfg), devcfg.cfg_version(devcfg.render_system_cfg(cfg, None, "u", "h"), cfg))


class CryptTest(unittest.TestCase):
    def test_known_hash(self):  # factory ubnt/ubnt hash from the device
        self.assertEqual(sha512_crypt("ubnt", "9f.islzc"),
                         "$6$9f.islzc$hbiqKhBL0GLVy6ZsQYDGVVfdzQX8KKgo4sRa.er6vOz.lOwaL/"
                         "sdQ7nsNo1xUAt7Z2pDsay1Oq.xGQFlIXZU30")


if __name__ == "__main__":
    unittest.main()
