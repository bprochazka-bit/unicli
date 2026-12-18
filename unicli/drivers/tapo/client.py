"""TP-Link Tapo camera local API ("encrypt_type 3", HTTPS port 443).

The protocol as the open-source projects document it (pytapo, MIT;
kennedn/tapo-onboarding, Unlicense; themacadocious/tapo-cloudless-setup, MIT):

  login 1   {"method":"login","params":{"cnonce":C,"encrypt_type":"3","username":"admin"}}
            -> error_code -40413, result.data {nonce N, device_confirm, key, encrypt_type ["3"]}
            device_confirm = SHA256(C + H(pw) + N) + N + C, H = SHA256 (or MD5), uppercase hex:
            the client can tell whether a password is right before sending anything.
  login 2   {..., "digest_passwd": SHA256(H(pw) + C + N) + C + N} -> stok, start_seq, user_group
  requests  POST /stok=STOK/ds  {"method":"securePassthrough","params":{"request": B64(AES-128-CBC(
            {"method":"multipleRequest","params":{"requests":[...]}}))}}
            key = SHA256("lsk"+C+N+HK)[:16], iv = SHA256("ivb"+C+N+HK)[:16], HK = SHA256(C+H(pw)+N)
            headers Tapo_tag = SHA256(SHA256(H(pw)+C) + body + seq), Seq = seq (from start_seq, +1 per call)

Newer firmware with a SPAKE2+ login (error -40211) is not supported: it
needs the TP-Link cloud password, which a cloud-free camera does not have.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import time
import secrets
import socket
import ssl
import threading

# TP-Link's public key for the third (RTSP/ONVIF) account password
# (kennedn/tapo-onboarding pubkey_third_account.pem, Unlicense)
THIRD_ACCOUNT_KEY = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC4D6i0oD/Ga5qb//RfSe8MrPVI
rMIGecCxkcGWGj9kxxk74qQNq8XUuXoy2PczQ30BpiRHrlkbtBEPeWLpq85tfubT
UjhBz1NPNvWrC88uaYVGvzNpgzZOqDC35961uPTuvdUa8vztcUQjEZy16WbmetRj
URFIiWJgFCmemyYVbQIDAQAB
-----END PUBLIC KEY-----
"""
# The admin password of a factory-fresh camera with encrypt v3 firmware
# (from the Tapo app; kennedn/tapo-onboarding, tapo-cloudless-setup)
FACTORY_PASSWORD = "TPL075526460603"
SETUP_HOST = "192.168.191.1"     # the camera on its own setup Wi-Fi (Tapo_Cam_XXXX)

ERRORS = {-40401: "session expired", -40210: "not available now (setup mode?)", -40209: "invalid parameters",
          -40101: "invalid parameters", -40211: "this firmware uses the newer (cloud) login",
          -40404: "too many failed logins: the camera blocks logins for a while", -40413: "login rejected"}


class TapoError(Exception):
    pass


class TapoAuthError(TapoError):
    pass


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest().upper()


def md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest().upper()


def rsa_encrypt(pem_or_b64: str, text: str) -> str:
    """RSA PKCS#1 v1.5, base64: how the camera takes passwords."""
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    k = pem_or_b64.strip()
    if "BEGIN" not in k:
        k = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(k[i:i + 64] for i in range(0, len(k), 64)) + \
            "\n-----END PUBLIC KEY-----\n"
    key = load_pem_public_key(k.encode())
    return base64.b64encode(key.encrypt(text.encode(), padding.PKCS1v15())).decode()


def _aes(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    if encrypt:
        p = padding.PKCS7(128).padder()
        e = c.encryptor()
        return e.update(p.update(data) + p.finalize()) + e.finalize()
    d = c.decryptor()
    u = padding.PKCS7(128).unpadder()
    return u.update(d.update(data) + d.finalize()) + u.finalize()


def check_confirm(password: str, cnonce: str, nonce: str, device_confirm: str) -> str | None:
    """The hash method ("sha256"/"md5") if password matches device_confirm."""
    for name, h in (("sha256", sha256), ("md5", md5)):
        if sha256(cnonce + h(password) + nonce) + nonce + cnonce == device_confirm:
            return name
    return None


class Tapo:
    """One camera; logs in on first use and again when the session expires."""

    def __init__(self, host: str, password: str, username: str = "admin", port: int = 443,
                 timeout: float = 10, pin: str | None = None):
        self.host, self.port, self.username, self.password, self.timeout = host, port, username, password, timeout
        self.pin = pin            # expected SHA-256 of the camera's certificate (None: accept any)
        self.cert: str | None = None
        self.stok = None
        # one exchange at a time: two logins at once overwrite each other's nonce and the
        # camera refuses both (failed logins count against its lockout); seq is shared too
        self.lock = threading.RLock()

    # -- transport --------------------------------------------------------------
    def _post(self, path: str, body: str, headers: dict | None = None) -> dict:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE          # self-signed; pinned by fingerprint instead
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")   # older camera TLS stacks
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
        try:
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True)
            fp = hashlib.sha256(der).hexdigest() if der else None
            if self.pin and fp != self.pin:
                raise TapoError(f"{self.host}: the camera's certificate changed (expected {self.pin[:16]}..., "
                                f"got {(fp or '?')[:16]}...): a different device, or the camera was reset; "
                                "adopt it again if that is expected")
            self.cert = fp
            conn.request("POST", path, body=body.encode(), headers={
                "Content-Type": "application/json; charset=UTF-8", "Accept": "application/json",
                "User-Agent": "Tapo CameraClient Android", "Referer": f"https://{self.host}:{self.port}",
                **(headers or {})})
            r = conn.getresponse()
            data = r.read(4 << 20)
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise TapoError(f"{self.host}: {e}") from None
        finally:
            conn.close()
        try:
            return json.loads(data)
        except ValueError:
            raise TapoError(f"{self.host}: not a Tapo answer (HTTP {r.status})") from None

    # -- login ------------------------------------------------------------------
    def handshake(self) -> dict:
        """Login step 1: the camera's nonce, without any password."""
        cnonce = secrets.token_hex(8).upper()
        r = self._post("/", json.dumps({"method": "login", "params": {
            "cnonce": cnonce, "encrypt_type": "3", "username": self.username}}))
        data = (r.get("result") or {}).get("data") or {}
        if r.get("error_code") == -40211 or (data.get("encrypt_type") and "3" not in data["encrypt_type"]):
            raise TapoError(f"{self.host}: {ERRORS[-40211]} (encrypt_type {data.get('encrypt_type')}): "
                            "not supported without the TP-Link cloud")
        if not data.get("nonce") or not data.get("device_confirm"):
            raise TapoError(f"{self.host}: unexpected login answer (error {r.get('error_code')})")
        return {"cnonce": cnonce, **data}

    def password_ok(self, password: str | None = None) -> bool:
        """Whether a password is right, told by the camera's own confirm hash:
        nothing is sent, so a wrong guess is never a failed login."""
        with self.lock:
            h = self.handshake()
        return check_confirm(password if password is not None else self.password,
                             h["cnonce"], h["nonce"], h["device_confirm"]) is not None

    def login(self) -> None:
        with self.lock:
            self._login()

    def _login(self) -> None:
        h = self.handshake()
        cnonce, nonce = h["cnonce"], h["nonce"]
        method = check_confirm(self.password, cnonce, nonce, h["device_confirm"])
        if method is None:
            raise TapoAuthError(f"{self.host}: wrong password for {self.username} (checked against the camera's "
                                "confirm hash; nothing was sent)")
        hp = sha256(self.password) if method == "sha256" else md5(self.password)
        digest = sha256(hp + cnonce + nonce) + cnonce + nonce
        r = self._post("/", json.dumps({"method": "login", "params": {
            "cnonce": cnonce, "encrypt_type": "3", "digest_passwd": digest, "username": self.username}}))
        res = r.get("result") or {}
        if r.get("error_code") not in (0, None) or not res.get("stok"):
            code = r.get("error_code")
            raise TapoAuthError(f"{self.host}: login refused ({ERRORS.get(code, code)})")
        hk = sha256(cnonce + hp + nonce)
        self.key = hashlib.sha256(("lsk" + cnonce + nonce + hk).encode()).digest()[:16]
        self.iv = hashlib.sha256(("ivb" + cnonce + nonce + hk).encode()).digest()[:16]
        self.tag_base = sha256(hp + cnonce)
        self.seq = int(res.get("start_seq") or 0)
        self.stok = res["stok"]
        self.user_group = res.get("user_group")
        self.hashed = hp

    # -- requests ---------------------------------------------------------------
    def multi(self, requests: list[dict], _retry: bool = True) -> list[dict]:
        """Run requests in one multipleRequest; returns the camera's answers
        ({"method", "result", "error_code"}), one per request."""
        with self.lock:
            return self._multi(requests, _retry)

    def _multi(self, requests: list[dict], _retry: bool = True) -> list[dict]:
        if not self.stok:
            self.login()
        inner = json.dumps({"method": "multipleRequest", "params": {"requests": requests}})
        body = json.dumps({"method": "securePassthrough", "params": {
            "request": base64.b64encode(_aes(self.key, self.iv, inner.encode(), True)).decode()}})
        seq = self.seq
        self.seq += 1
        r = self._post(f"/stok={self.stok}/ds", body, {"Tapo_tag": sha256(self.tag_base + body + str(seq)),
                                                       "Seq": str(seq)})
        if r.get("error_code") in (-40401, -1) and _retry:
            self.stok = None
            return self._multi(requests, _retry=False)
        if r.get("error_code") not in (0, None) or "response" not in (r.get("result") or {}):
            code = r.get("error_code")
            raise TapoError(f"{self.host}: request refused ({ERRORS.get(code, code)})")
        try:
            out = json.loads(_aes(self.key, self.iv, base64.b64decode(r["result"]["response"]), False))
        except (ValueError, TypeError) as e:
            raise TapoError(f"{self.host}: undecodable answer ({e})") from None
        if out.get("error_code") in (-40401,) and _retry:
            self.stok = None
            return self._multi(requests, _retry=False)
        return (out.get("result") or {}).get("responses") or []

    def call(self, method: str, params: dict | None = None) -> dict:
        """One request; its result, or TapoError with the camera's error."""
        req = {"method": method, **({"params": params} if params is not None else {})}
        res = self.multi([req])
        r = res[0] if res else {}
        if r.get("error_code", 0) != 0:
            code = r.get("error_code")
            raise TapoError(f"{method}: {ERRORS.get(code, f'error {code}')}")
        return r.get("result") or {}

    def legacy(self, method: str, params: dict) -> dict:
        """An unauthenticated request (some setup-mode firmware)."""
        return self._post("/", json.dumps({"method": method, "params": params}))

    # -- what UniCLI uses ---------------------------------------------------------
    def read(self) -> dict:
        """Status and settings in one round trip; failed parts are left out."""
        reqs = [("info", "getDeviceInfo", {"device_info": {"name": ["basic_info"]}}),
                ("led", "getLedStatus", {"led": {"name": ["config"]}}),
                ("lens_mask", "getLensMaskConfig", {"lens_mask": {"name": ["lens_mask_info"]}}),
                ("timezone", "getTimezone", {"system": {"name": ["basic"]}}),
                ("clock", "getClockStatus", {"system": {"name": "clock_status"}}),
                ("connection", "getConnectionType", {"network": {"get_connection_type": []}}),
                ("third_account", "getThirdAccount", {"user_management": {"name": ["third_account"]}}),
                ("motion", "getDetectionConfig", {"motion_detection": {"name": ["motion_det"]}}),
                ("record_plan", "getRecordPlan", {"record_plan": {"name": ["chn1_channel"]}}),
                ("sd", "getSdCardStatus", {"harddisk_manage": {"table": ["hd_info"]}}),
                ("loop", "getCircularRecordingConfig", {"harddisk_manage": {"name": "harddisk"}})]
        res = self.multi([{"method": m, "params": p} for _, m, p in reqs])
        out: dict = {"errors": {}}
        for (key, m, _), r in zip(reqs, res):
            if r.get("error_code", 0) == 0:
                out[key] = r.get("result") or {}
            else:
                out["errors"][key] = r.get("error_code")
        return out

    # -- SD card recordings ----------------------------------------------------------
    def user_id(self, fresh: bool = False) -> int:
        """The id the camera wants in recording searches (it expires: -71103/-71105)."""
        if fresh or getattr(self, "_uid", None) is None:
            self._uid = self.call("getUserID", {"system": {"get_user_id": "null"}}).get("user_id")
        return self._uid

    def _search(self, method: str, params: dict) -> dict:
        key = next(iter(params))
        for fresh in (False, True):
            try:
                return self.call(method, {"playback": {key: {**params[key], "id": self.user_id(fresh)}}})
            except TapoError as e:
                if fresh or not any(c in str(e) for c in ("-71103", "-71105")):
                    raise
        raise TapoError(method)   # not reached

    def recording_days(self, start: str = "20000101", end: str | None = None) -> list[str]:
        """Days (YYYYMMDD) with recordings on the SD card. The camera fails
        (-71105) a search ending after 2037 (32-bit time): end a year ahead."""
        end = end or time.strftime("%Y%m%d", time.gmtime(min(time.time() + 366 * 86400, 2145830400)))
        r = self.call("searchDateWithVideo", {"playback": {"search_year_utility": {
            "channel": [0], "start_date": start, "end_date": end}}})
        return sorted(d["date"] for x in (r.get("playback") or {}).get("search_results") or []
                      for d in x.values() if isinstance(d, dict) and d.get("date"))

    SEARCH_SPAN = 86400   # the camera fails (-71105) a search over more than a day

    def recordings(self, start: int, end: int) -> list[dict]:
        """Clips between two Unix times: [{"start", "end", "type"}] (type 1 continuous, 2 motion).
        Searched a day at a time; a clip across two searches is listed once."""
        out = {}
        t = int(start)
        while t < int(end):
            t1 = min(t + self.SEARCH_SPAN, int(end))
            r = self._search("searchVideoWithUTC", {"search_video_with_utc": {
                "channel": 0, "start_time": t, "end_time": t1, "start_index": 0, "end_index": 99999}})
            for x in (r.get("playback") or {}).get("search_video_results") or []:
                for v in x.values():
                    if isinstance(v, dict) and "startTime" in v:
                        c = {"start": int(v["startTime"]), "end": int(v["endTime"]),
                             "type": int(v.get("vedio_type", v.get("video_type", 0)) or 0)}
                        out[c["start"]] = c
            t = t1
        return sorted(out.values(), key=lambda c: c["start"])

    def detections(self, start: int, end: int) -> list[dict]:
        """What the camera's detection log says about [start, end]: [{"start", "end",
        "alarm_type", "events"}] (events: a bit mask of what it detected). A day per search."""
        out = {}
        t = int(start)
        while t < int(end):
            t1 = min(t + self.SEARCH_SPAN, int(end))
            r = self._search("searchDetectionList", {"search_detection_list": {
                "channel": 0, "start_time": t, "end_time": t1, "start_index": 0, "end_index": 999}})
            for v in (r.get("playback") or {}).get("search_detection_list") or []:
                if isinstance(v, dict) and "start_time" in v:
                    out[int(v["start_time"])] = {"start": int(v["start_time"]), "end": int(v.get("end_time") or 0),
                                                 "alarm_type": v.get("alarm_type"), "events": v.get("events_1")}
            t = t1
        return sorted(out.values(), key=lambda c: c["start"])

    def format_sd(self) -> None:
        self.call("formatSdCard", {"harddisk_manage": {"format_hd": "1"}})

    def set_third_account(self, username: str, password: str, enabled: bool = True) -> None:
        reqs = [{"method": "setAccountEnabled", "params": {"user_management": {"set_account_enabled": {
            "enabled": "on" if enabled else "off", "secname": "third_account"}}}}]
        if enabled:
            reqs.append({"method": "changeThirdAccount", "params": {"user_management": {"change_third_account": {
                "secname": "third_account", "passwd": md5(password), "old_passwd": "",
                "ciphertext": rsa_encrypt(THIRD_ACCOUNT_KEY, password), "username": username}}}})
        for r in self.multi(reqs):
            if r.get("error_code", 0) != 0:
                raise TapoError(f"{r.get('method')}: {ERRORS.get(r['error_code'], r['error_code'])}")

    def change_admin_password(self, new: str, public_key: str) -> None:
        self.call("changeAdminPassword", {"user_management": {"change_admin_password": {
            "encrypt_type": "3", "secname": "root", "passwd": sha256(new), "old_passwd": self.hashed,
            "ciphertext": rsa_encrypt(public_key, new), "username": "admin"}}})
        self.password, self.stok = new, None

    def scan(self) -> tuple[list[dict], str]:
        """(access points the camera sees, its public key for the Wi-Fi password)."""
        try:
            r = self.call("scanApList", {"onboarding": {"scan": {}}})
            ob = r.get("onboarding") or {}
            return ob.get("ap_list") or [], ob.get("public_key") or THIRD_ACCOUNT_KEY
        except TapoError:
            r = self.legacy("scanApList", {"onboarding": {"scan": {}}})
            return ((r.get("result") or {}).get("onboarding") or {}).get("scan", {}).get("ap_list") or [], \
                THIRD_ACCOUNT_KEY

    def connect_ap(self, ap: dict, password: str, public_key: str) -> None:
        """Join a Wi-Fi network; the camera leaves its setup network for it."""
        conn = {**ap, "unique_key": 1, "password": rsa_encrypt(public_key, password)}
        try:
            self.call("connectAp", {"onboarding": {"connect": conn}})
        except (TapoError, socket.timeout):
            # the camera may drop its setup network before it answers
            try:
                self.legacy("connectAp", {"onboarding": {"connect": conn}})
            except TapoError:
                pass
