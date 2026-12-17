"""OPNsense access: the REST API (key and secret, HTTPS basic auth) and,
for the one thing the API cannot do in 25.7 (assigning an interface), a
PHP helper run over SSH that does what Interfaces > Assignments does."""

from __future__ import annotations

import base64
import json
import re
import ssl
import urllib.error
import urllib.request

from ...sshutil import DeviceSSH, SSHError


class OPNsenseError(Exception):
    def __init__(self, msg: str, code: int | None = None):
        super().__init__(msg)
        self.code = code  # the HTTP status, for API errors


def read_key_file(path: str) -> tuple[str, str]:
    """The key file OPNsense downloads: key=... and secret=... lines."""
    vals = {}
    try:
        with open(path) as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                vals[k] = v
    except OSError as e:
        raise OPNsenseError(f"{path}: {e.strerror}") from None
    if not vals.get("key") or not vals.get("secret"):
        raise OPNsenseError(f"{path}: expected key= and secret= lines")
    return vals["key"], vals["secret"]


# Runs on the router as root: php reads it from stdin, the JSON request is
# argv[1] (base64).  Only interfaces whose description starts with
# "unicli_" are changed or removed.
ASSIGN_PHP = r"""<?php
require_once("config.inc");
require_once("interfaces.inc");
require_once("util.inc");
require_once("filter.inc");
require_once("system.inc");
global $config;
$a = json_decode(base64_decode($argv[1]), true);
function find_if($dev) {
    global $config;
    foreach ($config['interfaces'] as $n => $i) {
        if (isset($i['if']) && $i['if'] === $dev) { return $n; }
    }
    return null;
}
$out = ['ok' => true];
if ($a['op'] === 'list') {
    $out['interfaces'] = [];
    foreach ($config['interfaces'] as $n => $i) {
        $out['interfaces'][$n] = ['if' => $i['if'] ?? '', 'descr' => $i['descr'] ?? '',
            'enable' => isset($i['enable']), 'ipaddr' => $i['ipaddr'] ?? '', 'subnet' => $i['subnet'] ?? ''];
    }
} elseif ($a['op'] === 'assign') {
    $n = find_if($a['device']);
    if ($n !== null && strpos($config['interfaces'][$n]['descr'] ?? '', 'unicli_') !== 0) {
        $out = ['ok' => false, 'error' => "{$a['device']} is already assigned as $n by someone else"];
    } else {
        if ($n === null) {
            for ($i = 1; !empty($config['interfaces']["opt$i"]); $i++);
            $n = "opt$i";
            $config['interfaces'][$n] = [];
        }
        $c = &$config['interfaces'][$n];
        $c['if'] = $a['device'];
        $c['descr'] = preg_replace('/[^a-z_0-9]/i', '', $a['descr']);
        $c['enable'] = '1';
        $c['ipaddr'] = $a['ipaddr'];
        $c['subnet'] = (string)$a['subnet'];
        unset($c);
        write_config("unicli: {$a['device']} assigned as $n ({$a['ipaddr']}/{$a['subnet']})");
        interface_configure(false, $n, true);
        system_routing_configure(false, [$n]);
        filter_configure();
        $out['name'] = $n;
    }
} elseif ($a['op'] === 'unassign') {
    $n = find_if($a['device']);
    if ($n !== null) {
        if (strpos($config['interfaces'][$n]['descr'] ?? '', 'unicli_') !== 0) {
            $out = ['ok' => false, 'error' => "$n was not assigned by unicli"];
        } else {
            unset($config['interfaces'][$n]['enable']);
            interface_reset($n);
            unset($config['interfaces'][$n]);
            write_config("unicli: {$a['device']} ($n) unassigned");
            filter_configure();
            $out['name'] = $n;
        }
    }
} else {
    $out = ['ok' => false, 'error' => 'unknown op'];
}
echo json_encode($out), "\n";
"""


class OPNsense:
    def __init__(self, host: str, key_file: str, ssh_user: str = "root", ssh_key: str = "", timeout: float = 20):
        self.host = host
        self.key, self.secret = read_key_file(key_file)
        self.ssh_user, self.ssh_key, self.timeout = ssh_user, ssh_key, timeout
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # self-signed web GUI certificate
        self.ctx = ctx

    # -- REST --------------------------------------------------------------
    def call(self, path: str, data: dict | None = None):
        auth = base64.b64encode(f"{self.key}:{self.secret}".encode()).decode()
        body = json.dumps(data).encode() if data is not None else None
        headers = {"Authorization": "Basic " + auth}
        if body is not None:
            headers["Content-Type"] = "application/json"  # OPNsense answers 400 to it on a GET
        req = urllib.request.Request(f"https://{self.host}/api/{path}", data=body,
                                     method="POST" if data is not None else "GET", headers=headers)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            msg = {401: "API key rejected", 403: "API user lacks the privilege for this page"}.get(e.code, "")
            try:  # OPNsense explains errors in the body: {"errorMessage": ...}
                msg = json.loads(e.read()).get("errorMessage") or msg
            except (ValueError, AttributeError, OSError):
                pass
            raise OPNsenseError(f"{path}: HTTP {e.code} {msg}".strip(), e.code) from None
        except (urllib.error.URLError, OSError) as e:
            raise OPNsenseError(f"{self.host}: {getattr(e, 'reason', e)}") from None
        try:
            return json.loads(raw)
        except ValueError:
            raise OPNsenseError(f"{path}: unexpected answer {raw[:80]!r}") from None

    def download(self, path: str) -> bytes:
        """A GET whose answer is a file, not JSON (e.g. core/backup/download/this)."""
        auth = base64.b64encode(f"{self.key}:{self.secret}".encode()).decode()
        req = urllib.request.Request(f"https://{self.host}/api/{path}", headers={"Authorization": "Basic " + auth})
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            msg = {401: "API key rejected", 403: "API user lacks the privilege for this page"}.get(e.code, "")
            raise OPNsenseError(f"{path}: HTTP {e.code} {msg}".strip(), e.code) from None
        except (urllib.error.URLError, OSError) as e:
            raise OPNsenseError(f"{self.host}: {getattr(e, 'reason', e)}") from None

    def change(self, path: str, data: dict | None = None) -> dict:
        """A POST that must report success (OPNsense answers 200 with
        result=failed and validation messages on errors)."""
        r = self.call(path, data if data is not None else {})
        if isinstance(r, dict) and (r.get("result") == "failed" or r.get("status") == "failed"):
            raise OPNsenseError(f"{path}: {r.get('validations') or r}")
        return r

    def rows(self, path: str) -> list[dict]:
        return self.call(path).get("rows", [])

    # -- interface assignment ---------------------------------------------
    _assign_api: bool | None = None

    def has_assignment_api(self) -> bool:
        """OPNsense 26.7 and later assign interfaces through the API."""
        if self._assign_api is None:
            try:
                self.call("interfaces/assignment/search_item")
                self._assign_api = True
            except OPNsenseError as e:
                if "HTTP 404" not in str(e):
                    raise
                self._assign_api = False
        return self._assign_api

    def assign(self, device: str, descr: str, ipaddr: str, subnet: int) -> str:
        """Assign device (e.g. vlan0.99) with a static IPv4 address; returns
        its identifier (optN).  Only interfaces described unicli_* are
        changed.  API on 26.7+, the SSH helper before that."""
        if not self.has_assignment_api():
            return self.php("assign", device=device, descr=descr, ipaddr=ipaddr, subnet=subnet)["name"]
        rows = self.rows("interfaces/assignment/search_item")
        row = next((r for r in rows if r.get("if") == device), None)
        # lock=0: 26.7 locks new interfaces by default, and a locked one cannot be deleted
        body = {"interface": {"if": device, "descr": descr, "enable": "1", "lock": "0", "type4": "staticv4",
                              "ipaddr": f"{ipaddr}/{subnet}"}}
        if row and not str(row.get("descr", "")).startswith("unicli_"):
            raise OPNsenseError(f"{device} is already assigned as {row['identifier']} by someone else")
        if row:
            self.change(f"interfaces/assignment/set_item/{row['identifier']}", body)
        else:
            self.change("interfaces/assignment/add_item", body)
        r = self.change("interfaces/assignment/reconfigure")
        if r.get("status") not in (None, "ok"):
            raise OPNsenseError(f"applying the interface assignment failed: {r}")
        row = next((r for r in self.rows("interfaces/assignment/search_item") if r.get("if") == device), None)
        if not row:
            raise OPNsenseError(f"{device} was not assigned")
        return row["identifier"]

    def unassign(self, device: str) -> None:
        if not self.has_assignment_api():
            self.php("unassign", device=device)
            return
        row = next((r for r in self.rows("interfaces/assignment/search_item") if r.get("if") == device), None)
        if not row:
            return
        if not str(row.get("descr", "")).startswith("unicli_"):
            raise OPNsenseError(f"{row['identifier']} was not assigned by unicli")
        if str(row.get("lock", "0")) != "0":
            self.change(f"interfaces/assignment/set_item/{row['identifier']}", {"interface": {"lock": "0"}})
        self.change(f"interfaces/assignment/del_item/{row['identifier']}")
        self.change("interfaces/assignment/reconfigure")

    # -- SSH ---------------------------------------------------------------
    def shell(self, cmd: str, timeout: float = 30) -> str:
        """Run a read-only command on the router (SSH key login)."""
        if not self.ssh_key:
            raise OPNsenseError("no SSH key configured (opnsense_ssh_key)")
        try:
            with DeviceSSH(self.host, self.ssh_user, None, key_filename=self.ssh_key, timeout=10) as s:
                rc, out, err = s.run_plain(cmd, timeout=timeout)
        except SSHError as e:
            raise OPNsenseError(f"SSH: {e}") from None
        if rc != 0:
            raise OPNsenseError(f"{cmd.split()[0]}: rc {rc}: {(err or out).strip()[:200]}")
        return out

    def bridge_fdb(self) -> list[dict]:
        """Learned MACs of every bridge: [{"bridge", "mac", "member"}].
        Through the UniCLI add-on's API route (contrib/opnsense-addon) when
        it is installed and the key may use it, otherwise over SSH."""
        try:
            r = self.call("unicli/bridge/fdb")
        except OPNsenseError as e:
            if e.code not in (403, 404) or not self.ssh_key:
                raise
        else:
            if not isinstance(r, dict) or r.get("status") != "ok":
                raise OPNsenseError(f"unicli/bridge/fdb: unexpected answer {str(r)[:80]}")
            return [{"bridge": x["bridge"], "mac": x["mac"].lower(), "member": x["member"]}
                    for x in r.get("rows", []) if x.get("mac") and x.get("member")]
        out = self.shell("for b in $(/sbin/ifconfig -g bridge); do echo \"== $b\"; /sbin/ifconfig $b addr; done")
        rows, br = [], None
        for line in out.splitlines():
            if line.startswith("== "):
                br = line[3:].strip()
                continue
            m = re.match(r"\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s+Vlan\d+\s+(\S+)", line)
            if m and br:
                rows.append({"bridge": br, "mac": m.group(1), "member": m.group(2)})
        return rows

    def php(self, op: str, **args) -> dict:
        if not self.ssh_key:
            raise OPNsenseError("no SSH key configured (opnsense_ssh_key)")
        arg = base64.b64encode(json.dumps({"op": op, **args}).encode()).decode()
        try:
            with DeviceSSH(self.host, self.ssh_user, None, key_filename=self.ssh_key, timeout=10) as s:
                rc, out, err = s.run_plain(f"/usr/local/bin/php -- {arg}", stdin=ASSIGN_PHP.encode(), timeout=120)
        except SSHError as e:
            raise OPNsenseError(f"SSH: {e}") from None
        lines = [ln for ln in out.splitlines() if ln.startswith("{")]
        if rc != 0 or not lines:
            raise OPNsenseError(f"assignment helper failed (rc {rc}): {(err or out).strip()[:300]}")
        res = json.loads(lines[-1])
        if not res.get("ok"):
            raise OPNsenseError(res.get("error", "assignment helper failed"))
        return res
