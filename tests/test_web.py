"""unicli-web: passwords, login throttling, sessions, and the HTTPS server in
front of a real controller's control and read-only sockets."""
import http.client
import json
import os
import shutil
import ssl
import tempfile
import threading
import time
import unittest

from unicli_web import auth
from unicli_web import server as web


class PasswordTest(unittest.TestCase):
    def test_hash_and_check(self):
        h = auth.hash_password("correct horse battery")
        self.assertTrue(h.startswith("scrypt$"))
        self.assertNotIn("correct", h)
        self.assertTrue(auth.check_password("correct horse battery", h))
        self.assertFalse(auth.check_password("correct horse batterY", h))
        self.assertFalse(auth.check_password("x", None))          # unknown user: no error, just no
        self.assertNotEqual(h, auth.hash_password("correct horse battery"))   # salted

    def test_users_file(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        u = auth.Users(os.path.join(d, "users.json"))
        self.assertEqual(u.all(), {})
        u.set("alice", "a-long-password", "admin")
        self.assertEqual(os.stat(u.path).st_mode & 0o777, 0o640)
        self.assertEqual(u.get("alice")["role"], "admin")
        u.set("bob", "short", "readonly")                         # no password rules by default
        with self.assertRaises(ValueError):
            u.set("carol", "", "readonly")                         # but never an empty one
        with self.assertRaises(ValueError):
            u.set("bob", "short", min_length=12)
        with self.assertRaises(Exception):
            u.set("bob", "a-long-password", "root")                # no such role
        u.set("alice", role="readonly")
        self.assertEqual(u.get("alice")["role"], "readonly")
        self.assertTrue(u.remove("alice"))
        self.assertIsNone(u.get("alice"))


class PolicyTest(unittest.TestCase):
    def test_rules(self):
        auth.check_policy("a")                                     # off by default
        with self.assertRaises(ValueError):
            auth.check_policy("")
        with self.assertRaises(ValueError):
            auth.check_policy("abcdefghijk", min_length=12)
        auth.check_policy("abcdefghijkl", min_length=12)
        with self.assertRaises(ValueError):
            auth.check_policy("alllowercase", min_classes=2)
        auth.check_policy("Mixed-case", min_classes=3)             # upper, lower, symbol
        with self.assertRaises(ValueError):
            auth.check_policy("Mixedcase", min_classes=3)

    def test_config(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "web.toml")
        with open(p, "w") as f:
            f.write('control_socket = "/x"\nreadonly_socket = "/y"\n')
        c = web.load_config(p)
        self.assertEqual((c.password_min_length, c.password_min_classes), (0, 0))
        with open(p, "a") as f:
            f.write("password_min_classes = 5\n")
        with self.assertRaises(ValueError):
            web.load_config(p)


class ThrottleTest(unittest.TestCase):
    def test_backoff(self):
        t = auth.Throttle()
        for _ in range(t.FREE):
            t.failed("ip:1")
        self.assertEqual(t.wait("ip:1"), 0)
        t.failed("ip:1")
        self.assertGreater(t.wait("ip:1"), 0)
        self.assertEqual(t.wait("ip:2"), 0)
        t.ok("ip:1")
        self.assertEqual(t.wait("ip:1"), 0)


class SessionsTest(unittest.TestCase):
    def test_lifecycle(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        users = auth.Users(os.path.join(d, "u.json"))
        users.set("alice", "a-long-password", "admin")
        s = auth.Sessions(idle=60, absolute=3600)
        tok, sess = s.new("alice", "admin", users.get("alice")["password"])
        self.assertEqual(s.get(tok, users)["user"], "alice")
        self.assertIsNone(s.get(tok + "x", users))
        self.assertNotIn(tok, json.dumps(list(s._s)))             # only a hash of the token is kept
        users.set("alice", "another-long-password")               # a new password ends the session
        self.assertIsNone(s.get(tok, users))
        tok, _ = s.new("alice", "admin", users.get("alice")["password"])
        users.set("alice", role="readonly")                       # so does a new role
        self.assertIsNone(s.get(tok, users))
        tok, sess = s.new("alice", "readonly", users.get("alice")["password"])
        sess["seen"] -= 61                                         # idle too long
        self.assertIsNone(s.get(tok, users))
        tok, _ = s.new("alice", "readonly", users.get("alice")["password"])
        s.drop(tok)
        self.assertIsNone(s.get(tok, users))


class WebServerTest(unittest.TestCase):
    """The web server against a real controller's two sockets."""

    @classmethod
    def setUpClass(cls):
        from unicli import controller, server
        from unicli.settings import Settings
        from unicli.store import Store
        cls.tmp = tempfile.mkdtemp()
        ctl = controller.Controller(Settings(state_dir=cls.tmp, inform_host="127.0.0.1"),
                                    Store(os.path.join(cls.tmp, "s.db")))
        cls.servers = []
        for name, ro in (("control.sock", False), ("readonly.sock", True)):
            srv = server.ControlServer(os.path.join(cls.tmp, name), ctl, "", readonly=ro)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            cls.servers.append(srv)
        cfg = web.Config(listen="127.0.0.1:0", users_file=os.path.join(cls.tmp, "users.json"),
                         state_dir=os.path.join(cls.tmp, "web"),
                         control_socket=os.path.join(cls.tmp, "control.sock"),
                         readonly_socket=os.path.join(cls.tmp, "readonly.sock"))
        users = auth.Users(cfg.users_file)
        users.set("admin", "admin-password-1", "admin")
        users.set("viewer", "viewer-password-1", "readonly")
        cls.web = web.make_server(cfg)
        cls.port = cls.web.server_address[1]
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()
        cls.web.server_close()
        for s in cls.servers:
            s.shutdown()
            s.server_close()
        shutil.rmtree(cls.tmp, True)

    def req(self, method, path, body=None, headers=None, cookie=None):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=30)
        hd = {"Content-Type": "application/json", **(headers or {})}
        if cookie:
            hd["Cookie"] = cookie
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=hd)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data

    def login(self, user, password):
        st, hd, data = self.req("POST", "/api/login", {"user": user, "password": password})
        self.assertEqual(st, 200, data)
        return hd["set-cookie"].split(";")[0], json.loads(data)["csrf"], hd["set-cookie"]

    def call(self, cookie, csrf, method, **params):
        st, _, data = self.req("POST", "/api/call", {"method": method, "params": params}, {"X-CSRF-Token": csrf}, cookie)
        return st, json.loads(data)

    def test_pages_and_headers(self):
        st, hd, data = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("default-src 'self'", hd["content-security-policy"])
        self.assertNotIn("unsafe-inline", hd["content-security-policy"].split("style-src")[0])
        self.assertEqual(hd["x-frame-options"], "DENY")
        self.assertIn("max-age", hd["strict-transport-security"])
        self.assertEqual(self.req("GET", "/static/js/app.js")[0], 200)
        for bad in ("/static/../server.py", "/static/js/../../auth.py", "/static/%2e%2e/server.py", "/static/x.py"):
            self.assertEqual(self.req("GET", bad)[0], 404, bad)
        self.assertEqual(self.req("GET", "/api/session")[0], 401)
        self.assertEqual(self.req("GET", "/api/methods")[0], 401)

    def test_login(self):
        st, _, _ = self.req("POST", "/api/login", {"user": "admin", "password": "wrong-password"})
        self.assertEqual(st, 401)
        st, _, _ = self.req("POST", "/api/login", {"user": "nobody", "password": "wrong-password"})
        self.assertEqual(st, 401)
        cookie, csrf, raw = self.login("admin", "admin-password-1")
        self.assertTrue(cookie.startswith("__Host-"))
        for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, raw)
        st, _, data = self.req("GET", "/api/session", cookie=cookie)
        self.assertEqual(json.loads(data)["role"], "admin")
        self.assertEqual(self.req("POST", "/api/logout", {}, {"X-CSRF-Token": csrf}, cookie)[0], 200)
        self.assertEqual(self.req("GET", "/api/session", cookie=cookie)[0], 401)

    def test_csrf_and_origin(self):
        cookie, csrf, _ = self.login("admin", "admin-password-1")
        st, _, _ = self.req("POST", "/api/call", {"method": "status"}, cookie=cookie)
        self.assertEqual(st, 403)                                 # no CSRF token
        st, _, _ = self.req("POST", "/api/call", {"method": "status"}, {"X-CSRF-Token": "x" + csrf}, cookie)
        self.assertEqual(st, 403)
        st, _, _ = self.req("POST", "/api/call", {"method": "status"},
                            {"X-CSRF-Token": csrf, "Origin": "https://elsewhere.example"}, cookie)
        self.assertEqual(st, 403)                                 # cross-site
        st, r = self.call(cookie, csrf, "status")
        self.assertEqual(st, 200)
        self.assertEqual(r["result"]["devices"], 0)
        st, r = self.call(cookie, csrf, "no_such_method")
        self.assertEqual(st, 400)

    def test_roles(self):
        cookie, csrf, _ = self.login("admin", "admin-password-1")
        st, r = self.call(cookie, csrf, "ssh_creds")
        self.assertEqual(st, 200)
        self.assertIn("username", r["result"])
        st, _, data = self.req("GET", "/api/methods", cookie=cookie)
        all_methods = json.loads(data)
        self.assertIn("reboot", {m["name"] for m in all_methods})
        cookie, csrf, _ = self.login("viewer", "viewer-password-1")
        st, r = self.call(cookie, csrf, "devices")
        self.assertEqual(st, 200)
        for m in ("ssh_creds", "networks", "alert_ack", "reboot"):
            st, r = self.call(cookie, csrf, m)
            self.assertEqual(st, 403, m)
            self.assertIn("read-only", r["error"])
        st, _, data = self.req("GET", "/api/methods", cookie=cookie)
        names = {m["name"] for m in json.loads(data)}
        self.assertIn("devices", names)
        self.assertNotIn("ssh_creds", names)
        self.assertEqual(self.req("GET", "/api/camera/picture?device=x&start=1&end=2", cookie=cookie)[0], 403)

    def test_readonly_uses_readonly_socket(self):
        """Even if the web server's own check were missing, a read-only user's
        calls go to the read-only socket, which refuses changes."""
        os.rename(self.web.cfg.readonly_socket, self.web.cfg.readonly_socket + ".moved")
        try:
            cookie, csrf, _ = self.login("viewer", "viewer-password-1")
            st, r = self.call(cookie, csrf, "devices")
            self.assertEqual(st, 400)
            self.assertIn("not running", r["error"])
            cookie, csrf, _ = self.login("admin", "admin-password-1")
            self.assertEqual(self.call(cookie, csrf, "devices")[0], 200)
        finally:
            os.rename(self.web.cfg.readonly_socket + ".moved", self.web.cfg.readonly_socket)

    def test_methods_describe_params(self):
        ms = {m["name"]: m for m in web.methods()}
        self.assertTrue(ms["devices"]["readonly"])
        self.assertFalse(ms["reboot"]["readonly"])
        p = {x["name"]: x for x in ms["camera_download"]["params"]}
        self.assertTrue(p["device"]["required"])
        self.assertEqual(p["track"]["default"], True)

    def test_redact(self):
        r = web.redact({"name": "x", "password": "p", "ssids": [{"name": "n", "passphrase": "q"}], "token": "t"})
        self.assertEqual(r["password"], "***")
        self.assertEqual(r["ssids"][0]["passphrase"], "***")
        self.assertEqual(r["token"], "***")
        self.assertEqual(r["name"], "x")


class CameraTrackTest(unittest.TestCase):
    def test_passing_copy_not_recorded(self):
        from unittest import mock
        from unicli import controller
        c = controller.Controller.__new__(controller.Controller)
        c._cam_locks = {}
        c.store = mock.Mock()
        c._clip_downloads = mock.Mock()
        drv = mock.Mock()
        drv.download.return_value = {"file": "/x/a.ts"}
        d = {"mac": "02:00:00:00:fa:01", "name": "cam"}
        c._camera_save(d, drv, 100, 160, "/x", track=False)
        c._clip_downloads.assert_not_called()
        c._camera_save(d, drv, 100, 160, "/x")
        c._clip_downloads.assert_called_once()


if __name__ == "__main__":
    unittest.main()
