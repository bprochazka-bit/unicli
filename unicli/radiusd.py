"""Built-in RADIUS server: UniCLI runs FreeRADIUS for its own access points.

The controller keeps three settings:

  * "radius_server": {"enabled", "listen": [IPv4], "secret",
    "ca": PEM, "cert": PEM, "key": PEM}
  * "radius_users":  {name: {"nt": NT hash (hex), "vlan": int | None}}
    -- only the hash PEAP/TTLS with MSCHAPv2 needs, never the password.
  * "radius_macs":   {"aa:bb:cc:dd:ee:ff": {"name": str | None, "vlan": int | None}}
    -- MAC authentication (switch ports in mac_based mode): the switch
    sends the client's MAC as user name and password; a known MAC is
    accepted (with its VLAN), any other rejected.
  * "radius_certs":  {name: {"serial": hex, "expires": epoch, "vlan": int | None}}
    -- EAP-TLS client certificates, signed by the client CA kept in
    radius_server ("client_ca", "client_ca_key"; separate from the server
    certificate, so only certificates UniCLI issued log in); revoked ones
    are in radius_server["revoked"] and the CRL freeradius checks.  The
    client's private key is handed out once and never stored.

`uniclid radius` (the unicli-radius unit) reads them, with the adopted
access points, every few seconds; when the result changes it writes a
small self-contained FreeRADIUS configuration and restarts freeradius.
Logins are recorded as controller events.

Access points use the virtual RADIUS profile "local": each one is sent
this host's address on the route towards it, and the shared secret.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import struct
import subprocess
import threading
import time

from .errors import APIError

log = logging.getLogger("unicli")

LOCAL = "local"  # the profile name of the built-in server
RUN_DIR = "/run/unicli-radius"  # the unit's RuntimeDirectory; freeradius drops to group freerad
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$")
AP_DRIVERS = ("unifi", "omada-eap")  # devices that can be RADIUS clients


# ----------------------------------------------------------------------
# NT hash (MD4 of the UTF-16LE password): OpenSSL 3 hides MD4, so here
# ----------------------------------------------------------------------
def _md4(data: bytes) -> bytes:
    def f(x, y, z): return (x & y) | (~x & z)
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    def h(x, y, z): return x ^ y ^ z
    def rol(v, s): v &= 0xFFFFFFFF; return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for i in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[i:i + 64])
        aa, bb, cc, dd = a, b, c, d
        for k in (0, 4, 8, 12):
            a = rol(a + f(b, c, d) + x[k], 3)
            d = rol(d + f(a, b, c) + x[k + 1], 7)
            c = rol(c + f(d, a, b) + x[k + 2], 11)
            b = rol(b + f(c, d, a) + x[k + 3], 19)
        for k in (0, 1, 2, 3):
            a = rol(a + g(b, c, d) + x[k] + 0x5A827999, 3)
            d = rol(d + g(a, b, c) + x[k + 4] + 0x5A827999, 5)
            c = rol(c + g(d, a, b) + x[k + 8] + 0x5A827999, 9)
            b = rol(b + g(c, d, a) + x[k + 12] + 0x5A827999, 13)
        for k in (0, 2, 1, 3):
            a = rol(a + h(b, c, d) + x[k] + 0x6ED9EBA1, 3)
            d = rol(d + h(a, b, c) + x[k + 8] + 0x6ED9EBA1, 9)
            c = rol(c + h(d, a, b) + x[k + 4] + 0x6ED9EBA1, 11)
            b = rol(b + h(c, d, a) + x[k + 12] + 0x6ED9EBA1, 15)
        a, b, c, d = [(v + w) & 0xFFFFFFFF for v, w in ((a, aa), (b, bb), (c, cc), (d, dd))]
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> str:
    return _md4(password.encode("utf-16-le")).hex()


# ----------------------------------------------------------------------
# users and server settings
# ----------------------------------------------------------------------
def check_user(name: str, password: str | None, vlan) -> None:
    if not USER_RE.match(name or ""):
        raise APIError(f"user name {name!r}: letters, digits and . _ @ + - (max 64)")
    if password is not None and not 8 <= len(password) <= 128:
        raise APIError("the password must be 8-128 characters")
    if vlan is not None and not (isinstance(vlan, int) and 1 <= vlan <= 4094):
        raise APIError("VLAN must be 1-4094")


_MAC_IN = re.compile(r"^([0-9a-f]{2})[-:.]?([0-9a-f]{2})[-:.]?([0-9a-f]{2})[-:.]?"
                     r"([0-9a-f]{2})[-:.]?([0-9a-f]{2})[-:.]?([0-9a-f]{2})$", re.I)


def norm_mac(mac: str) -> str | None:
    """aa:bb:cc:dd:ee:ff from any of the usual spellings, or None."""
    m = _MAC_IN.match(str(mac or "").strip())
    return ":".join(m.groups()).lower() if m else None


def check_mac(mac: str, name: str | None, vlan) -> str:
    m = norm_mac(mac)
    if not m:
        raise APIError(f"{mac!r} is not a MAC address")
    if name is not None and not re.match(r"^[\w .@+-]{1,64}$", name):
        raise APIError("MAC name: letters, digits, spaces and . _ @ + - (max 64)")
    if vlan is not None and not (isinstance(vlan, int) and 1 <= vlan <= 4094):
        raise APIError("VLAN must be 1-4094")
    return m


def new_secret() -> str:
    return secrets.token_urlsafe(24)


def make_certs(name: str = "UniCLI RADIUS") -> dict:
    """A CA (10 years) and a server certificate it signs (5 years), EC P-256."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name} CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    cn = "unicli-radius"
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()  # noqa: E731
    return {"ca": pem(ca), "cert": pem(cert),
            "key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode()}


def _name(cn: str):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_client_ca(name: str = "UniCLI RADIUS client CA") -> dict:
    """The CA that signs EAP-TLS client certificates (20 years)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(_name(name))
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=7300))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False, data_encipherment=False,
                                       key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
          .sign(key, hashes.SHA256()))
    return {"client_ca": ca.public_bytes(serialization.Encoding.PEM).decode(),
            "client_ca_key": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()).decode()}


def issue_client_cert(ca_pem: str, ca_key_pem: str, name: str, days: int) -> tuple:
    """(certificate PEM, private key object, serial hex, expiry epoch)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    ca = x509.load_pem_x509_certificate(ca_pem.encode())
    ca_key = serialization.load_pem_private_key(ca_key_pem.encode(), None)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    serial = x509.random_serial_number()
    cert = (x509.CertificateBuilder().subject_name(_name(name)).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(), key, format(serial, "x"),
            int(cert.not_valid_after_utc.timestamp()))


def make_crl(ca_pem: str, ca_key_pem: str, revoked: list[dict]) -> str:
    """The client CA's revocation list ([{"serial": hex, "at": epoch}]);
    valid for ten years, rewritten whenever the list changes."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    ca = x509.load_pem_x509_certificate(ca_pem.encode())
    ca_key = serialization.load_pem_private_key(ca_key_pem.encode(), None)
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    b = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
         .last_update(now).next_update(now + datetime.timedelta(days=3650)))
    for r in revoked:
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(int(r["serial"], 16))
            .revocation_date(datetime.datetime.fromtimestamp(r["at"], datetime.timezone.utc)).build())
    return b.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


def client_bundle(name: str, cert_pem: str, key, server_ca_pem: str, fmt: str = "p12",
                  password: str | None = None) -> tuple[bytes, str | None]:
    """What the device installs: a PKCS#12 file (certificate, key, the server
    CA) protected by a password, or PEM (certificate + unencrypted key, then
    the server CA)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    server_ca = x509.load_pem_x509_certificate(server_ca_pem.encode())
    if fmt == "pem":
        return (cert_pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()).decode() + server_ca_pem).encode(), None
    password = password or secrets.token_urlsafe(12)
    data = pkcs12.serialize_key_and_certificates(name.encode(), key, cert, [server_ca],
                                                 serialization.BestAvailableEncryption(password.encode()))
    return data, password


def check_certs(cert: str, key: str, ca: str) -> dict:
    """A certificate, its key and the CA that signed it, given as PEM."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    try:
        c = x509.load_pem_x509_certificate(cert.encode())
        x509.load_pem_x509_certificates(ca.encode())
        k = serialization.load_pem_private_key(key.encode(), None)
    except (ValueError, TypeError) as e:
        raise APIError(f"certificate or key: {e}") from None
    if c.public_key().public_numbers() != k.public_key().public_numbers():
        raise APIError("the key does not belong to the certificate")
    return {"cert": cert, "key": key, "ca": ca}


def cert_info(pem: str) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    c = x509.load_pem_x509_certificate(pem.encode())
    return {"subject": c.subject.rfc4514_string(), "expires": c.not_valid_after_utc.strftime("%Y-%m-%d"),
            "sha256": c.fingerprint(hashes.SHA256()).hex(":")}


def route_source(ip: str) -> str | None:
    """This host's address on the route to ip."""
    try:
        out = subprocess.run(["ip", "-j", "route", "get", ip], capture_output=True, text=True, timeout=5).stdout
        return (json.loads(out or "[]") or [{}])[0].get("prefsrc")
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def clients(devices: list[dict]) -> list[dict]:
    """The RADIUS clients: adopted UniFi and Omada devices with an address
    (access points; switches for port 802.1X)."""
    out = []
    for d in devices:
        if d.get("state") == "adopted" and (d.get("driver") or "unifi") in AP_DRIVERS and d.get("ip"):
            try:
                ipaddress.IPv4Address(d["ip"])
            except ValueError:
                continue
            out.append({"mac": d["mac"], "ip": d["ip"], "name": d.get("name") or d["mac"]})
    return out


# ----------------------------------------------------------------------
# FreeRADIUS configuration
# ----------------------------------------------------------------------
def _q(s: str) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _vlan_attrs(vlan) -> str:
    return ("\tTunnel-Type = VLAN,\n\tTunnel-Medium-Type = IEEE-802,\n"
            f"\tTunnel-Private-Group-Id = \"{vlan}\"\n" if vlan else "")


def render(server: dict, users: dict, aps: list[dict], conf_dir: str, macs: dict | None = None,
           certs: dict | None = None) -> dict[str, str]:
    """Every file of the configuration, relative to conf_dir."""
    tls = bool(server.get("client_ca"))  # EAP-TLS: client certificates from UniCLI's client CA
    tls_mod = """
        tls {
            tls = tls-common
        }""" if tls else ""
    tls_check = """
            check_crl = yes
            check_cert_cn = %{User-Name}""" if tls else ""
    listen = "".join(f"""
    listen {{
        type = {t}
        ipaddr = {ip}
        port = {port}
    }}""" for ip in server.get("listen") or [] for t, port in (("auth", 1812), ("acct", 1813)))
    files = {
        "dictionary": "",
        "radiusd.conf": f"""# generated by UniCLI -- do not edit
prefix = /usr
exec_prefix = /usr
sysconfdir = /etc
localstatedir = /var
sbindir = /usr/sbin
logdir = {conf_dir}
raddbdir = {conf_dir}
radacctdir = {conf_dir}
name = freeradius
confdir = {conf_dir}
modconfdir = {conf_dir}
certdir = {conf_dir}/certs
cadir = {conf_dir}/certs
run_dir = {conf_dir}
db_dir = {conf_dir}
libdir = /usr/lib/freeradius
pidfile = {conf_dir}/radiusd.pid
max_request_time = 30
cleanup_delay = 5
max_requests = 16384
hostname_lookups = no
log {{
    destination = stdout
    colourise = no
    auth = yes
    auth_badpass = no
    auth_goodpass = no
}}
security {{
    user = freerad
    group = freerad
    allow_core_dumps = no
    max_attributes = 200
    reject_delay = 1
    status_server = no
}}
thread pool {{
    start_servers = 2
    max_servers = 16
    min_spare_servers = 1
    max_spare_servers = 4
    max_requests_per_server = 0
}}
modules {{
    eap {{
        default_eap_type = peap
        timer_expire = 60
        ignore_unknown_eap_types = no
        max_sessions = 4096
        tls-config tls-common {{
            private_key_file = {conf_dir}/certs/server.key
            certificate_file = {conf_dir}/certs/server.pem
            ca_file = {conf_dir}/certs/{"clients.pem" if tls else "ca.pem"}{tls_check}
            cipher_list = "DEFAULT"
            tls_min_version = "1.2"
            tls_max_version = "1.2"
            ecdh_curve = ""
            cache {{
                enable = no
            }}
        }}
        peap {{
            tls = tls-common
            default_eap_type = mschapv2
            copy_request_to_tunnel = no
            use_tunneled_reply = yes
            virtual_server = "unicli-inner"
        }}
        ttls {{
            tls = tls-common
            default_eap_type = mschapv2
            copy_request_to_tunnel = no
            use_tunneled_reply = yes
            virtual_server = "unicli-inner"
        }}
        mschapv2 {{
        }}{tls_mod}
    }}
    mschap {{
    }}
    expr {{
    }}
    always reject {{
        rcode = reject
    }}
    always ok {{
        rcode = ok
    }}
    files {{
        filename = {conf_dir}/users
        acctusersfile = {conf_dir}/acct_users
    }}
    files certs {{
        key = "%{{TLS-Client-Cert-Common-Name}}"
        postauth_usersfile = {conf_dir}/certs.users
        filename = {conf_dir}/acct_users
        acctusersfile = {conf_dir}/acct_users
    }}
    files macs {{
        key = "%{{Tmp-String-0}}"
        filename = {conf_dir}/macs
        acctusersfile = {conf_dir}/acct_users
    }}
}}
instantiate {{
}}
$INCLUDE {conf_dir}/clients.conf
server unicli {{{listen}
    authorize {{
        eap {{
            ok = return
            updated = return
        }}
        # MAC authentication: no EAP, the client's MAC as user name
        if (!&EAP-Message && &User-Name =~ /{_MAC_IN.pattern}/i) {{
            update request {{
                &Tmp-String-0 := "%{{tolower:%{{1}}:%{{2}}:%{{3}}:%{{4}}:%{{5}}:%{{6}}}}"
            }}
            macs
            if (ok) {{
                update control {{
                    &Auth-Type := Accept
                }}
                return
            }}
            update request {{
                &Module-Failure-Message := "unknown MAC address"
            }}
        }}
        reject
    }}
    authenticate {{
        eap
    }}
    preacct {{
    }}
    accounting {{
        ok
    }}
    post-auth {{
        if (&TLS-Client-Cert-Common-Name) {{
            certs
        }}
        Post-Auth-Type REJECT {{
            eap
        }}
    }}
}}
server unicli-inner {{
    authorize {{
        mschap
        eap {{
            ok = return
        }}
        files
    }}
    authenticate {{
        Auth-Type MS-CHAP {{
            mschap
        }}
        eap
    }}
    post-auth {{
        Post-Auth-Type REJECT {{
        }}
    }}
}}
""",
        "clients.conf": "# generated by UniCLI -- do not edit\n" + "".join(
            f"client ap_{c['mac'].replace(':', '')} {{\n    ipaddr = {c['ip']}\n    secret = {_q(server['secret'])}\n"
            f"    shortname = {_q(c['name'])}\n}}\n" for c in aps),
        "acct_users": "",
        "users": "# generated by UniCLI -- do not edit\n" + "".join(
            f"{_q(name)}\tNT-Password := 0x{u['nt']}\n" + _vlan_attrs(u.get("vlan"))
            for name, u in sorted(users.items())),
        "macs": "# generated by UniCLI -- do not edit\n" + "".join(
            f"{_q(mac)}\n" + _vlan_attrs(m.get("vlan")) for mac, m in sorted((macs or {}).items())),
        "certs/ca.pem": server["ca"],
        "certs/server.pem": server["cert"].rstrip("\n") + "\n" + server["ca"],  # with its chain
        "certs.users": "# generated by UniCLI -- do not edit\n" + "".join(
            f"{_q(name)}\n" + _vlan_attrs(c.get("vlan")) for name, c in sorted((certs or {}).items())),
        "certs/server.key": server["key"],
    }
    if tls:
        files["certs/clients.pem"] = server["client_ca"] + server.get("crl", "")
    return files


# ----------------------------------------------------------------------
# the unicli-radius service
# ----------------------------------------------------------------------
_LOGIN = re.compile(r"Auth: \(\d+\) +(Login OK|Login incorrect)(?: \((.*?)\))?: \[([^\]/]*)[^\]]*\] "
                    r"\(from client (\S+) port (\S+)(?: cli ([^\s)]+))?")


_CN_MISMATCH = re.compile(r"Certificate CN \((.*?)\) does not match specified value \((.*?)\)")


SESSION_DAYS = 30  # accepted logins remembered this long (to end them on removal)


def record_session(store, station: str, kind: str, name: str, device: str, port: str | None) -> None:
    """Remember where a login was accepted: removing the user or MAC can
    then end the session on that device (a switch keeps an authorized port
    open until the link drops; an AP keeps the station)."""
    now = int(time.time())
    sess = {m: x for m, x in (store.get_setting("radius_sessions") or {}).items()
            if now - x.get("ts", 0) < SESSION_DAYS * 86400}
    sess[station] = {"kind": kind, "name": name, "device": device,
                     "port": port if port not in (None, "", "0") else None, "ts": now}
    store.set_setting("radius_sessions", sess)


def sessions_of(store, kind: str, name: str) -> dict[str, dict]:
    """Remembered sessions of one user / MAC / certificate name, by station MAC."""
    return {m: x for m, x in (store.get_setting("radius_sessions") or {}).items()
            if x.get("kind") == kind and x.get("name") == name}


def forget_session(store, station: str) -> None:
    sess = dict(store.get_setting("radius_sessions") or {})
    if sess.pop(station, None) is not None:
        store.set_setting("radius_sessions", sess)


class Supervisor:
    def __init__(self, store, run_dir: str = RUN_DIR, exe: str | None = None):
        self.store = store
        self.dir = os.path.join(run_dir, "raddb")
        self.exe = exe or shutil.which("freeradius") or "/usr/sbin/freeradius"
        self.proc: subprocess.Popen | None = None
        self.version = None
        self.next_start = 0.0
        self.failures = 0
        self.bad = None  # a version freeradius refused

    def wanted(self, conf_dir: str | None = None) -> tuple[str | None, dict]:
        server = self.store.get_setting("radius_server") or {}
        if not server.get("enabled"):
            return None, {}
        files = render(server, self.store.get_setting("radius_users") or {}, clients(self.store.devices()),
                       conf_dir or self.dir, self.store.get_setting("radius_macs") or {},
                       self.store.get_setting("radius_certs") or {})
        return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(), files

    def write(self, files: dict, dest: str | None = None) -> None:
        # readable by freeradius after it drops to group freerad, by no one else
        try:
            import grp
            gid = grp.getgrnam("freerad").gr_gid
        except (ImportError, KeyError):
            gid = -1
        dest = dest or self.dir
        tmp = dest + ".new"
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(os.path.dirname(tmp), exist_ok=True)
        for d in (tmp, os.path.join(tmp, "certs")):
            os.mkdir(d, 0o750)
            os.chown(d, -1, gid)
        for rel, text in files.items():
            fd = os.open(os.path.join(tmp, rel), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            os.fchown(fd, -1, gid)
            with os.fdopen(fd, "w") as f:
                f.write(text)
        old = dest + ".old"
        shutil.rmtree(old, ignore_errors=True)
        if os.path.exists(dest):
            os.rename(dest, old)
        os.rename(tmp, dest)
        shutil.rmtree(old, ignore_errors=True)

    def check_config(self, conf_dir: str | None = None) -> str | None:
        r = subprocess.run([self.exe, "-C", "-d", conf_dir or self.dir], capture_output=True, text=True,
                           timeout=30)
        if r.returncode:
            lines = [ln.split("]: ", 1)[-1].strip() for ln in (r.stdout + r.stderr).splitlines() if ln.strip()]
            return " / ".join(lines[-3:])[-800:] or f"exit {r.returncode}"
        return None

    def trial(self) -> str | None:
        """Check the wanted configuration in a scratch directory, so a
        configuration freeradius refuses never replaces a working one."""
        check = self.dir + ".check"
        _, files = self.wanted(check)
        try:
            self.write(files, check)
            return self.check_config(check)
        finally:
            shutil.rmtree(check, ignore_errors=True)

    def start(self) -> None:
        if not os.path.exists(self.exe):
            log.error("radius: freeradius is not installed (apt install freeradius)")
            self.next_start = time.time() + 60
            return
        err = self.check_config()
        if err:
            log.error("radius: configuration rejected: %s", err)
            self.store.event(None, "radius", f"configuration rejected: {err.splitlines()[-1]}")
            self.next_start = time.time() + 60
            return
        log.info("radius: starting freeradius")
        self.proc = subprocess.Popen([self.exe, "-f", "-l", "stdout", "-d", self.dir], stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()

    def _read(self, proc) -> None:
        names = {c["ip"]: c for c in clients(self.store.devices())}
        inner: dict[str, str] = {}  # user -> why the inner (tunneled) login failed
        inner_ok: tuple[str, str, float] | None = None  # (client, inner user, when): PEAP/TTLS
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                log.info("freeradius: %s", line)
            cn = _CN_MISMATCH.search(line)
            if cn:  # EAP-TLS: the identity is not the certificate's name
                inner[cn.group(2)] = f"the certificate is {cn.group(1)}'s"
                continue
            m = _LOGIN.search(line)
            if not m:
                continue
            ok, why, user, client, port, station = m.groups()
            if "via TLS tunnel" in line:
                if ok != "Login OK" and why:
                    inner[user] = why
                elif ok == "Login OK":
                    inner_ok = (client, user, time.monotonic())
                continue
            if ok != "Login OK":
                why = inner.pop(user, why) or ""
                why = ("unknown user" if "No NT-Password" in why else
                       "wrong password" if "Response is incorrect" in why else
                       "certificate revoked" if "revoked" in why.lower() else why)
            short = client
            # PEAP/TTLS: the outer identity may be anonymous; the inner login just before names the user
            who = user
            if ok == "Login OK" and inner_ok and inner_ok[0] == client and time.monotonic() - inner_ok[2] < 10:
                who = inner_ok[1]
            inner_ok = None
            ap = next((c for c in names.values() if c["name"] == client or f"ap_{c['mac'].replace(':', '')}" == client),
                      None)
            mac = norm_mac(user) if "via TLS tunnel" not in line and norm_mac(user) == norm_mac(station or "") else None
            if mac:  # MAC authentication (switch port)
                known = (self.store.get_setting("radius_macs") or {}).get(mac) or {}
                msg = (f"{'accepted' if ok == 'Login OK' else 'rejected'} MAC {mac}"
                       + (f" ({known['name']})" if known.get("name") else "")
                       + (f" on {ap['name'] if ap else short} port {port}" if port not in ("0", "") else
                          f" via {ap['name'] if ap else short}"))
            else:
                msg = f"{'accepted' if ok == 'Login OK' else 'rejected'} {who}" + (
                    f" (as {user})" if who != user else "") + (
                    f" ({station.lower().replace('-', ':')})" if station else "") + f" via {ap['name'] if ap else short}"
            if why and ok != "Login OK":
                msg += f": {why}"
            if ok == "Login OK" and ap and norm_mac(station or ""):
                try:
                    record_session(self.store, norm_mac(station), "mac" if mac else "user",
                                   mac or who, ap["mac"], port)
                except Exception:  # noqa: BLE001
                    log.exception("radius: could not record session")
            try:
                self.store.event(ap["mac"] if ap else None, "radius", msg)
            except Exception:  # noqa: BLE001 -- the store may be busy; the journal has it
                log.exception("radius: could not record event")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None

    def step(self) -> None:
        version, files = self.wanted()
        if version != self.version and version is not None and os.path.exists(self.exe):
            if version == self.bad:
                return  # refused before; keep what runs
            err = self.trial()
            if err:
                self.bad = version
                log.error("radius: configuration rejected: %s", err)
                self.store.event(None, "radius", "configuration rejected"
                                 + (", the previous one keeps running" if self.proc else "") + f": {err}"[:300])
                return
        if version != self.version:
            self.stop()
            self.version = version
            if version is None:
                log.info("radius: disabled")
                shutil.rmtree(self.dir, ignore_errors=True)
                return
            self.write(files)
            self.next_start = 0.0
        if version is None:
            return
        if self.proc and self.proc.poll() is not None:
            log.warning("radius: freeradius exited with %s", self.proc.returncode)
            self.proc = None
            self.failures += 1
            self.next_start = time.time() + min(300, 5 * 2 ** min(self.failures, 6))
        if self.proc is None and time.time() >= self.next_start:
            self.start()
            if self.proc:
                started = time.time()
                time.sleep(2)
                if self.proc.poll() is None and time.time() - started >= 2:
                    self.failures = 0


def run_foreground(settings) -> int:
    from .store import Store
    os.makedirs(settings.state_dir, mode=0o700, exist_ok=True)
    store = Store(os.path.join(settings.state_dir, "state.db"))
    sup = Supervisor(store)
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    signal.signal(signal.SIGINT, lambda *_: done.set())
    try:
        while not done.is_set():
            try:
                sup.step()
            except Exception:  # noqa: BLE001 -- keep serving; try again
                log.exception("radius: step failed")
            done.wait(5)
    finally:
        sup.stop()
        store.close()
    return 0
