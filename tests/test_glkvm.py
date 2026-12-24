"""The GL.iNet KVM driver against a fake kvmd over HTTPS."""
import http.server
import json
import os
import shutil
import ssl
import tempfile
import threading
import time
import unittest
import unittest.mock
import urllib.parse

from unicli.drivers import glkvm

MAC = "02:00:00:00:fa:41"
STATE = {
    "/api/auth/check": {},
    "/api/info": {"health": {"cpu": {"percent": 12}, "mem": {"percent": 14.1}, "temp": {"cpu": 56.9}},
                  "system": {"kvmd": {"version": "4.82"}, "platform": {"serial": "ABC123"}}},
    "/api/streamer": {"streamer": {"hdmi": {"signal": True}, "sinks": {"h264": {"has_clients": True}},
                                   "source": {"online": True, "real_resolution": "1920x1080", "captured_fps": 60}}},
    "/api/hid": {"connected": True, "keyboard": {"online": True}, "mouse": {"online": True},
                 "jiggler": {"active": False}},
    "/api/atx": {"enabled": True, "power": "off", "leds": {"power": False, "hdd": False}},
    "/api/msd": {"enabled": True, "drive": {"connected": False, "image": None, "cdrom": True},
                 "storage": {"images": {"installer.iso": {"complete": True},
                                        "System Volume Information/IndexerVolumeGuid": {"complete": True}}}},
    "/api/system/get_network_config": {"config": {"mac_address": MAC.upper(), "ip_address": "127.0.0.1",
                                                  "is_dhcp": True}, "success": True},
    "/api/upgrade/version": {"model": "RM1", "version": "V1.10.3 release1"},
    "/api/upgrade/compare": {"local_version": "V1.10.3 release1", "server_version": "V1.11.0 release1",
                             "release_note": "fixes", "error": None},
    "/api/system/get_config": {"keymap": "en-us"},
    "/api/system/get_hostname": {"hostname": "kvm-lab", "success": True},
}


class FakeKVM(http.server.BaseHTTPRequestHandler):
    calls: list = []
    signal = True

    def log_message(self, *a):
        pass

    def answer(self, method):
        path, _, q = self.path.partition("?")
        self.calls.append((method, path, dict(urllib.parse.parse_qsl(q))))
        if self.headers.get("X-KVMD-User") != "admin" or self.headers.get("X-KVMD-Passwd") != "secret-pw":
            return self.send_json(403, {"ok": False, "result": {"error": "ForbiddenError"}})
        if path == "/api/streamer/snapshot":
            if not self.signal:
                return self.send_json(503, {"ok": False, "result": {"error": "UnavailableError",
                                                                     "error_msg": "Service Unavailable"}})
            body = b"\xff\xd8\xff\xe0fake-jpeg"
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return self.wfile.write(body)
        if method == "POST" and path in ("/api/atx/click", "/api/upgrade/reboot", "/api/hid/set_params",
                                         "/api/msd/set_params", "/api/msd/set_connected"):
            return self.send_json(200, {"ok": True, "result": {}})
        if path in STATE:
            return self.send_json(200, {"ok": True, "result": STATE[path]})
        self.send_json(404, {"ok": False, "result": {"error": "NotFound"}})

    def send_json(self, code, doc):
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.answer("GET")

    def do_POST(self):
        self.answer("POST")


class GLKVMTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from unicli_web.server import self_signed
        cls.tmp = tempfile.mkdtemp()
        cert, key = self_signed(os.path.join(cls.tmp, "tls"))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeKVM)
        cls.srv.socket = ctx.wrap_socket(cls.srv.socket, server_side=True)
        cls.srv.handle_error = lambda *a: None     # the pinning test hangs up on purpose
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.tmp, True)

    def setUp(self):
        from unicli import controller
        from unicli.settings import Settings
        from unicli.store import Store
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.ctl = controller.Controller(Settings(state_dir=self.dir, inform_host="127.0.0.1", drivers=["unifi", "glkvm"]),
                                         Store(os.path.join(self.dir, "s.db")))
        self.drv = self.ctl.drivers["glkvm"]
        fake_port = self.port
        orig = glkvm.KVM.__init__

        def init(kvm, host, password, user="admin", pin=None, port=443, timeout=15):
            orig(kvm, host, password, user=user, pin=pin, port=fake_port, timeout=timeout)
        p = unittest.mock.patch.object(glkvm.KVM, "__init__", init)
        p.start()
        self.addCleanup(p.stop)
        FakeKVM.calls = []
        FakeKVM.signal = True

    def adopt(self):
        return self.ctl.api_adopt("127.0.0.1", password="secret-pw", driver="glkvm")

    def test_adopt_and_status(self):
        with self.assertRaises(Exception) as e:
            self.ctl.api_adopt("127.0.0.1", password="wrong", driver="glkvm")
        self.assertIn("not the KVM's login", str(e.exception))
        r = self.adopt()
        self.assertEqual(r["mac"], MAC)
        d = self.ctl.store.get_device(MAC)
        self.assertEqual((d["model_display"], d["version"], d["state"]), ("GL.iNet Comet (GL-RM1)", "V1.10.3 release1", "adopted"))
        self.assertEqual(d["name"], "kvm-lab")                     # its own host name
        self.assertEqual(self.ctl.api_kvm(MAC)["model"], "GL.iNet Comet (GL-RM1)")
        self.assertTrue(self.drv.vault(MAC)["cert"])
        st = self.ctl.api_kvm(MAC)
        self.assertEqual(st["hdmi"], {"signal": True, "resolution": "1920x1080", "watched": True, "fps": 60})
        self.assertEqual(st["usb"]["connected"], True)
        self.assertEqual(st["atx"], {"power": "off", "hdd": False})
        self.assertEqual(st["media"]["images"], ["installer.iso"])
        self.assertEqual((st["cpu"], st["temperature"]), (12, 56.9))
        self.assertEqual(self.drv.identity(json.loads(d["last_inform"])), {MAC, "serial:abc123"})
        # nothing but reads, and never a session
        self.assertTrue(all(m == "GET" for m, _, _ in FakeKVM.calls))
        self.assertNotIn("/api/auth/login", [p for _, p, _ in FakeKVM.calls])
        raw, fields = self.drv.poll(d)
        self.assertEqual(fields["version"], "V1.10.3 release1")

    def test_pinned_certificate(self):
        self.adopt()
        self.ctl.store.set_setting(glkvm.SECRET_KEY.format(MAC), {"cert": "0" * 64})
        with self.assertRaises(Exception) as e:
            self.drv.poll(self.ctl.store.get_device(MAC))
        self.assertIn("certificate changed", str(e.exception))

    def test_snapshot_power_firmware(self):
        self.adopt()
        import base64
        self.assertTrue(base64.b64decode(self.ctl.api_kvm_snapshot(MAC)["jpeg"]).startswith(b"\xff\xd8"))
        FakeKVM.signal = False
        with self.assertRaises(Exception) as e:
            self.ctl.api_kvm_snapshot(MAC)
        self.assertIn("no HDMI signal", str(e.exception))
        self.assertEqual(self.ctl.api_kvm_power(MAC, "off")["note"], "it is off already")
        self.assertEqual(self.ctl.api_kvm_power(MAC, "on")["pressed"], "power")
        self.assertIn(("POST", "/api/atx/click", {"button": "power"}), FakeKVM.calls)
        with self.assertRaises(Exception):
            self.ctl.api_kvm_power(MAC, "explode")
        fw = self.drv.firmware_check(self.ctl.store.get_device(MAC))
        self.assertEqual((fw["latest"], fw["available"]), ("V1.11.0 release1", True))
        with self.assertRaises(Exception):
            self.drv.validate({"jiggler": True}, self.ctl.store.get_device(MAC))   # nothing but the name

    def test_media_and_jiggler(self):
        self.adopt()
        unittest.mock.patch.object(glkvm.GLKVMDriver, "_settle", staticmethod(lambda c, on, wait=8: None)).start()
        self.addCleanup(unittest.mock.patch.stopall)
        FakeKVM.calls = []
        with self.assertRaises(Exception) as e:
            self.ctl.api_kvm_media(MAC, image="nope.iso")
        self.assertIn("no image", str(e.exception))
        self.assertEqual(self.ctl.api_kvm_media(MAC, image="installer.iso")["connected"], True)
        posts = [(p, q) for m, p, q in FakeKVM.calls if m == "POST"]
        self.assertEqual(posts, [("/api/msd/set_params", {"image": "installer.iso", "cdrom": "1"}),
                                 ("/api/msd/set_connected", {"connected": "1"})])
        self.assertEqual(self.ctl.api_kvm_media(MAC)["note"], "nothing is connected")   # the fake stays ejected
        self.assertEqual(self.ctl.api_kvm_jiggler(MAC, True), {"mac": MAC, "jiggler": True})
        self.assertIn(("POST", "/api/hid/set_params", {"jiggler": "true"}), FakeKVM.calls)

    def test_no_atx_board(self):
        raw = {"atx": {"enabled": False}, "info": {}}
        self.assertIsNone(self.drv.state(raw)["atx"])
        self.assertIsNone(self.drv.state(raw)["hdmi"])
        nosig = {"streamer": {"streamer": {"source": {"real_resolution": "no_signal"}, "hdmi": {}}}}
        self.assertEqual(self.drv.state(nosig)["hdmi"]["signal"], False)
        idle = {"streamer": {"features": {}, "streamer": None}}       # after a restart, before any viewer
        self.assertEqual(self.drv.state(idle)["hdmi"], {"signal": None, "resolution": None, "watched": False,
                                                         "fps": None, "idle": True})

if __name__ == "__main__":
    unittest.main()
