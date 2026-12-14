"""Switch templates: one configuration applied to many switches.

A template is a partial device configuration (see unicli/devcfg.py) stored
by name in the "templates" setting::

    {
      "description": "workgroup switch",
      "model": "USW-24-PoE",          # informational: where it was saved from
      "name": "wg-sw-{n}",            # optional; {n} = next free number,
                                      # {mac} = last 6 hex digits of the MAC
      "config": {
        "vlans": {"1": {"name": "default"}, "20": {"name": "iot"}},
        "stp": {"priority": 32768},
        "ports": {
          "*":     {"native_vlan": 1, "tagged": [20]},
          "1-8":   {"poe": "auto"},
          "24":    {"name": "uplink", "tagged": "all"}
        }
      }
    }

Applying one merges it onto the switch's own configuration: dictionaries
(stp, snmp, vlans, ...) are merged key by key, everything else is
replaced.  Port keys are "*" (every port), "N", "N-M" or "N,M,..." and the
more specific key wins ("*" < ranges < single ports).  Ports the switch
does not have are skipped with a warning, and PoE settings are skipped on
ports without PoE.  A template never carries a static management address,
since every switch needs its own.
"""

from __future__ import annotations

import copy
import re
from collections import Counter

from . import devcfg

TOP_KEYS = ("led", "management_vlan", "ntp", "syslog", "stp", "lldp", "jumbo", "snmp", "vlans", "ports",
            "network", "lags", "mirror", "dot1x", "acl")
PORT_KEYS = ("name", "enabled", "poe", "native_vlan", "tagged", "isolation", "speed", "dot1x")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
_SPEC_RE = re.compile(r"^(\*|\d+(-\d+)?(,\d+(-\d+)?)*)$")


class TemplateError(ValueError):
    pass


def port_spec(spec: str) -> tuple[int, set[int] | None]:
    """(priority, ports) for a port key; ports None means every port."""
    spec = str(spec).replace(" ", "")
    if not _SPEC_RE.match(spec):
        raise TemplateError(f"port key {spec!r}: use *, N, N-M or N,M")
    if spec == "*":
        return 0, None
    ports: set[int] = set()
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        lo_i, hi_i = int(lo), int(hi or lo)
        if not 1 <= lo_i <= hi_i:
            raise TemplateError(f"port key {spec!r}: bad range")
        ports.update(range(lo_i, hi_i + 1))
    return (2 if len(ports) == 1 and "," not in spec and "-" not in spec else 1), ports


def check(tpl: dict) -> dict:
    """Validate a template's shape and that its settings are consistent;
    returns a cleaned copy."""
    if not isinstance(tpl, dict):
        raise TemplateError("a template is a JSON object")
    extra = set(tpl) - {"description", "model", "name", "config"}
    if extra:
        raise TemplateError(f"unknown template keys: {', '.join(sorted(extra))}")
    out = {"description": str(tpl.get("description") or ""), "config": {}}
    if tpl.get("model"):
        out["model"] = str(tpl["model"])
    if tpl.get("name"):
        name = str(tpl["name"])
        if not NAME_RE.fullmatch(name.replace("{n}", "1").replace("{mac}", "aabbcc")):
            raise TemplateError("name may contain letters, digits, '.', '_', '-', {n} and {mac}")
        out["name"] = name
    cfg = tpl.get("config") or {}
    if not isinstance(cfg, dict):
        raise TemplateError("config is a JSON object")
    extra = set(cfg) - set(TOP_KEYS)
    if extra:
        raise TemplateError(f"unknown config keys: {', '.join(sorted(extra))} (a template has no name; "
                            "use the template's own \"name\" pattern)")
    net = cfg.get("network")
    if net and (net.get("mode") or "dhcp") != "dhcp":
        raise TemplateError("a template cannot set a static management address (each switch needs its own)")
    ports = cfg.get("ports") or {}
    if not isinstance(ports, dict):
        raise TemplateError("config.ports is an object keyed by *, N, N-M or N,M")
    highest = 8
    for spec, p in ports.items():
        _, nums = port_spec(spec)
        if not isinstance(p, dict):
            raise TemplateError(f"ports.{spec} is an object")
        bad = set(p) - set(PORT_KEYS)
        if bad:
            raise TemplateError(f"ports.{spec}: unknown settings {', '.join(sorted(bad))}")
        if nums:
            highest = max(highest, max(nums))
    out["config"] = copy.deepcopy(cfg)
    # Try it on a made-up switch with enough PoE ports to catch bad values.
    fake = devcfg.default_config("check", [{"port": i, "poe_capable": True} for i in range(1, highest + 1)])
    merged, _ = merge(fake, out, "x")
    try:
        devcfg.validate(merged)
    except devcfg.ConfigError as e:
        raise TemplateError(str(e)) from None
    return out


def _merge_dict(base: dict, over: dict) -> None:
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict) and k not in ("network", "mirror"):
            _merge_dict(base[k], v)
        else:
            base[k] = copy.deepcopy(v)


def merge(base: dict, tpl: dict, name: str | None) -> tuple[dict, list[str]]:
    """The switch configuration `base` with template `tpl` applied.
    Returns (config, warnings)."""
    cfg = copy.deepcopy(base)
    t = copy.deepcopy(tpl.get("config") or {})
    tports = t.pop("ports", {}) or {}
    _merge_dict(cfg, t)
    if name:
        cfg["name"] = name
    warnings = []
    have = cfg.setdefault("ports", {})
    specs = sorted(((port_spec(s), s) for s in tports), key=lambda x: x[0][0])
    for (_, nums), spec in specs:
        targets = sorted(have, key=int) if nums is None else [str(n) for n in sorted(nums)]
        missing = [x for x in targets if x not in have]
        if missing:
            warnings.append(f"ports {spec}: the switch has no port {', '.join(missing)}")
        for idx in targets:
            if idx not in have:
                continue
            for k, v in tports[spec].items():
                if k == "poe" and have[idx].get("poe") is None:
                    if nums is not None and v is not None:
                        warnings.append(f"port {idx} has no PoE; poe not set")
                    continue
                if k == "name" and nums is None:
                    continue  # one name on every port is never meant
                have[idx][k] = copy.deepcopy(v)
    return cfg, warnings


def device_name(pattern: str, mac: str, taken: set[str]) -> str:
    """Fill in {mac} and {n} (the lowest number giving an unused name)."""
    pattern = pattern.replace("{mac}", mac.replace(":", "")[-6:])
    if "{n}" not in pattern:
        return pattern
    n = 1
    while pattern.replace("{n}", str(n)).lower() in taken:
        n += 1
    return pattern.replace("{n}", str(n))


def from_config(cfg: dict, description: str = "", model: str | None = None,
                top_keys=TOP_KEYS, port_keys=PORT_KEYS) -> dict:
    """A template from a switch's configuration: everything but its name and
    management address, with the most common port setting folded into "*".
    top_keys/port_keys: the settings the switch's driver really manages
    (an Easy Smart switch reports STP off only because UniCLI leaves it
    alone; that must not turn STP off elsewhere)."""
    cfg = devcfg.validate(cfg)
    t = {k: copy.deepcopy(cfg[k]) for k in TOP_KEYS
         if k in cfg and k in top_keys and k not in ("ports", "network")}
    ports = cfg.get("ports", {})

    def body(idx: str, p: dict) -> dict:
        b = {k: v for k, v in p.items() if k in PORT_KEYS and k in port_keys and k != "name"}
        if "name" in port_keys and p.get("name") and p["name"] != f"Port {idx}":
            b["name"] = p["name"]
        return b

    sig = Counter(repr(sorted({k: v for k, v in body(i, p).items() if k not in ("name", "poe")}.items()))
                  for i, p in ports.items())
    out_ports: dict = {}
    if sig:
        common_key = sig.most_common(1)[0][0]
        common = next({k: v for k, v in body(i, p).items() if k not in ("name", "poe")}
                      for i, p in ports.items()
                      if repr(sorted({k: v for k, v in body(i, p).items()
                                      if k not in ("name", "poe")}.items())) == common_key)
        poes = Counter(p.get("poe") for p in ports.values() if p.get("poe") is not None)
        if poes:
            common["poe"] = poes.most_common(1)[0][0]
        out_ports["*"] = common
        for idx in sorted(ports, key=int):
            diff = {k: v for k, v in body(idx, ports[idx]).items()
                    if common.get(k, object()) != v and not (k == "poe" and v is None)}
            if diff:
                out_ports[idx] = diff
    t["ports"] = out_ports
    tpl = {"description": description, "config": t}
    if model:
        tpl["model"] = model
    return check(tpl)
