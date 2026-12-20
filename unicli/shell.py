"""UniCLI interactive shell: `unicli` with no command (on a terminal) or `unicli shell`.

Commands are the same as on the command line, without the leading
`unicli`. Tab completes command names, options, and values taken from
the controller (device names and MACs, port numbers, VLAN ids, LAG ids,
ACL rule numbers). A Tab with nothing to complete shows the syntax of
the argument expected there. The controller connection stays open, so
in on-demand mode the controller keeps running between commands.

`unicli shell --file FILE` (or commands piped into `unicli shell`) runs
a script of commands, one per line; `#` starts a comment.
"""

from __future__ import annotations

import argparse
import os
import shlex
import sys
import textwrap
import time

from . import cli

try:
    import readline
except ImportError:  # pragma: no cover  (no readline: plain input())
    readline = None

HISTORY = os.path.expanduser("~/.unicli_history")
PROMPT = "UniCLI> "
PROMPT_TTY = "\001\033[1;36m\002UniCLI\001\033[0m\002> "  # \001..\002: zero-width for readline
BUILTINS = {"help": "list commands, or `help COMMAND` for its options", "exit": "leave the shell",
            "quit": "leave the shell"}
# returned as completions when there is nothing to insert, so that readline
# lists "matches" and the display hook can show the argument's syntax instead
_SENTINELS = ("\x01", "\x02")

SPEEDS = ["auto", "1000-full", "100-full", "100-half", "10-full", "10-half"]
WINDOWS = ["30m", "1h", "6h", "24h", "7d"]


class Shell:
    def __init__(self, app: cli.App):
        self.app = app
        self.settings = app.settings
        self.parser = cli.build_parser()
        # global options given on the command line become the shell's defaults
        a = app.a
        self.parser.set_defaults(json=a.json, timeout=a.timeout, cached=a.cached, no_wait=a.no_wait,
                                 verbose=a.verbose)
        self.sub = next(x for x in self.parser._actions if isinstance(x, argparse._SubParsersAction))
        self.helps = {c.dest: c.help for c in self.sub._choices_actions}
        self.cache: dict = {}
        self.matches: list[str] = []
        self.desc: dict[str, str] = {}
        self.hint = ""
        self.tty = sys.stdin.isatty() and sys.stdout.isatty()

    # ------------------------------------------------------------------
    # running commands
    # ------------------------------------------------------------------
    @property
    def be(self):
        return self.app.be

    def loop(self) -> int:
        path = getattr(self.app.a, "file", None)
        if path or not sys.stdin.isatty():
            return self.batch(path)
        return self.interactive()

    def batch(self, path: str | None) -> int:
        stop = getattr(self.app.a, "exit_on_error", False)
        f = sys.stdin if path in (None, "-") else open(path)
        rc = 0
        with f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                r = self.execute(line)
                if r not in (0, None):
                    rc = r
                    print(f"unicli: line {n}: exit status {r}: {line}", file=sys.stderr)
                    if stop:
                        break
                if r is None:  # exit/quit
                    break
        return rc

    def interactive(self) -> int:
        self.setup_readline()
        devs = self.devices()
        adopted = sum(1 for d in devs if d["state"] == "adopted")
        print(f"UniCLI {cli.__version__} shell · {self.be.mode} mode · {adopted} adopted device(s) of {len(devs)}")
        print("Tab completes commands and values · `help` lists commands · Ctrl-D or `exit` leaves")
        if self.be.mode == "on-demand":
            print("on-demand: the controller runs inside this shell until you leave it")
        rc = 0
        prompt = PROMPT_TTY if self.tty else PROMPT
        while True:
            try:
                line = input(prompt)
            except EOFError:
                print()
                break
            except KeyboardInterrupt:
                print("^C")
                continue
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            r = self.execute(line)
            if r is None:
                break
            rc = r
            self.cache.pop("devices", None)  # names or states may have changed
        self.save_history()
        return 0 if rc in (0, None) else rc

    def execute(self, line: str) -> int | None:
        """Run one shell line; None means leave the shell."""
        try:
            tokens = shlex.split(line)
        except ValueError as e:
            print(f"unicli: {e}", file=sys.stderr)
            return cli.EXIT_USAGE
        if tokens and tokens[0] == "unicli":  # pasted from the command line
            tokens = tokens[1:]
        if not tokens:
            return 0
        if tokens[0] in ("exit", "quit"):
            return None
        if tokens[0] in ("help", "?"):
            return self.help(tokens[1:])
        try:
            a = self.parser.parse_args(tokens)
        except SystemExit as e:  # argparse printed the usage error or --help
            return e.code if isinstance(e.code, int) else cli.EXIT_USAGE
        if not getattr(a, "fn", None):
            print("give a command (Tab lists them)", file=sys.stderr)
            return cli.EXIT_USAGE
        if a.fn is cli.cmd_shell:
            print("already in the shell", file=sys.stderr)
            return 0
        if a.mode != "auto" or a.config:
            print(f"unicli: -m/-c are fixed for the session ({self.be.mode} mode)", file=sys.stderr)
        self.reconnect_if_needed()
        app = cli.App(a, self.be, self.settings)
        try:
            return cli.run(app)
        except KeyboardInterrupt:
            print("^C (interrupted; a queued change stays queued)", file=sys.stderr)
            return 130

    def reconnect_if_needed(self) -> None:
        """The service may have been restarted while the shell was open."""
        if self.be.mode != "service":
            return
        try:
            self.be.call("status")
        except (cli.APIError, OSError, ValueError):
            try:
                self.be.close()
            except OSError:
                pass
            try:
                self.app.be = cli.ServiceBackend(getattr(self.be, "path", self.settings.socket))
                self.cache.clear()
                print("(reconnected to the service)", file=sys.stderr)
            except OSError as e:
                print(f"unicli: service unavailable: {e}", file=sys.stderr)

    def help(self, args: list[str]) -> int:
        if args:
            p = self.sub.choices.get(args[0])
            if not p:
                print(f"unknown command {args[0]!r}", file=sys.stderr)
                return cli.EXIT_USAGE
            p.print_help()
            return 0
        width = max(len(c) for c in self.helps) + 2
        print("commands (Tab completes; `help COMMAND` or `COMMAND -h` for options):")
        for name, h in self.helps.items():
            print(f"  {name:<{width}}{h}")
        for name, h in BUILTINS.items():
            print(f"  {name:<{width}}{h}")
        print("global options before the command: -j/--json, -t/--timeout SEC, --no-wait, --cached")
        return 0

    # ------------------------------------------------------------------
    # readline
    # ------------------------------------------------------------------
    def setup_readline(self) -> None:
        if readline is None:
            return
        readline.set_completer(self.complete)
        readline.set_completer_delims(" \t\n")
        if "libedit" in (readline.__doc__ or ""):
            readline.parse_and_bind("bind ^I rl_complete")
        else:
            readline.parse_and_bind("tab: complete")
            readline.parse_and_bind("set show-all-if-ambiguous on")
            readline.parse_and_bind("set completion-ignore-case on")
            readline.set_completion_display_matches_hook(self.display)
        try:
            readline.read_history_file(HISTORY)
        except OSError:
            pass
        readline.set_history_length(1000)

    def save_history(self) -> None:
        if readline is not None:
            try:
                readline.write_history_file(HISTORY)
            except OSError:
                pass

    def complete(self, text: str, state: int):
        if state == 0:
            try:
                before = readline.get_line_buffer()[:readline.get_begidx()]
                self.matches = self.candidates(before, text)
            except Exception:  # noqa: BLE001  never break the prompt
                self.matches = []
        return self.matches[state] if state < len(self.matches) else None

    def display(self, substitution, matches, longest) -> None:
        """Show the argument's syntax and the candidates with descriptions."""
        out = sys.stdout
        out.write("\n")
        if self.hint:
            out.write(f"\033[2m{self.hint}\033[0m\n")
        real = [m for m in matches if m not in _SENTINELS]
        if real:
            cols = os.get_terminal_size().columns if self.tty else 80
            if any(self.desc.get(m) for m in real):
                w = min(max(len(m) for m in real) + 2, 32)
                for m in real:
                    line = f"  {m:<{w}}{self.desc.get(m, '')}"
                    out.write(line[:cols - 1] + "\n")
            else:
                w = max(len(m) for m in real) + 2
                per = max(1, (cols - 2) // w)
                for i in range(0, len(real), per):
                    out.write("  " + "".join(f"{m:<{w}}" for m in real[i:i + per]).rstrip() + "\n")
        out.write((PROMPT_TTY.replace("\001", "").replace("\002", "") if self.tty else PROMPT)
                  + readline.get_line_buffer())
        out.flush()

    # ------------------------------------------------------------------
    # completion logic (also used by the tests)
    # ------------------------------------------------------------------
    def candidates(self, before: str, text: str) -> list[str]:
        """Completions for `text`, given the line before it."""
        self.desc, self.hint, self.multi = {}, "", False
        try:
            tokens = shlex.split(before)
        except ValueError:
            tokens = before.split()
        if tokens and tokens[0] == "unicli":
            tokens = tokens[1:]
        # global options, then the command
        i = 0
        top_opts = self._options(self.parser)
        while i < len(tokens) and tokens[i].startswith("-"):
            act = top_opts.get(tokens[i].split("=")[0])
            i += 2 if act and _takes_value(act) and "=" not in tokens[i] else 1
        if i > len(tokens):  # completing a global option's value
            return self._finish(text, self._values(top_opts[tokens[-1]], {}, ""), "")
        if i == len(tokens):
            if text.startswith("-"):
                return self._finish(text, self._opt_names(self.parser, set()), "")
            for name, h in list(self.helps.items()) + list(BUILTINS.items()):
                self.desc[name] = h
            return self._finish(text, list(self.helps) + list(BUILTINS), "")
        cmd = tokens[i]
        if cmd in ("help", "?"):
            for name, h in self.helps.items():
                self.desc[name] = h
            return self._finish(text, list(self.helps) if len(tokens) == i + 1 else [], "")
        p = self.sub.choices.get(cmd)
        if p is None:
            return []
        usage = " ".join(p.format_usage().split())
        usage = usage.replace("usage: ", "").replace(" [-h]", "")
        opts = self._options(p)
        positionals = [x for x in p._actions if not x.option_strings]
        ctx: dict = {"command": p.prog.split()[-1]}
        expecting, pos_i, used = None, 0, set()
        for t in tokens[i + 1:]:
            if expecting is not None:
                ctx[expecting.dest] = t
                expecting = None
                continue
            if t.startswith("-") and not _is_number(t):
                name, eq, val = t.partition("=")
                act = opts.get(name)
                if act is not None:
                    used.add(act.dest)
                    if _takes_value(act):
                        if eq:
                            ctx[act.dest] = val
                        else:
                            expecting = act
                continue
            if pos_i < len(positionals):
                act = positionals[pos_i]
                ctx[act.dest] = t
                if act.nargs not in ("*", "+"):
                    pos_i += 1
        # what is being completed now
        if text.startswith("--") and "=" in text:
            name, _, partial = text.partition("=")
            act = opts.get(name)
            if act is None or not _takes_value(act):
                return []
            self.hint = self._arg_hint(act, usage)
            return self._finish(partial, self._values(act, ctx, partial), name + "=")
        if expecting is not None:
            self.hint = self._arg_hint(expecting, usage)
            return self._finish(text, self._values(expecting, ctx, text), "")
        if text.startswith("-"):
            self.hint = usage
            return self._finish(text, self._opt_names(p, used), "")
        if pos_i < len(positionals):
            act = positionals[pos_i]
            self.hint = self._arg_hint(act, usage)
            vals = self._values(act, ctx, text)
            if not vals and act.nargs in ("?", "*") and not text:
                vals = self._opt_names(p, used)
            return self._finish(text, vals, "")
        self.hint = usage
        return self._finish(text, self._opt_names(p, used) if not text or text.startswith("-") else [], "")

    def _finish(self, text: str, values: list[str], prefix: str) -> list[str]:
        """Filter by what is typed; comma lists complete their last item."""
        head = ""
        if self.multi and "," in text:
            head, _, text = text.rpartition(",")
            head += ","
            done = set(head.rstrip(",").split(","))
            values = [v for v in values if v not in done and v not in ("all", "none")]
        low = text.lower()
        out = [prefix + head + v for v in values if v.lower().startswith(low)]
        if prefix or head:
            self.desc = {prefix + head + k: v for k, v in self.desc.items()}
        if not out and not text and self.hint:
            return list(_SENTINELS)  # nothing to insert: just show the syntax
        if len(out) == 1 and not self.multi and not out[0].endswith(("=", ",", "/")):
            out[0] += " "
        return out

    @staticmethod
    def _options(p: argparse.ArgumentParser) -> dict:
        return {s: act for act in p._actions for s in act.option_strings}

    def _opt_names(self, p: argparse.ArgumentParser, used: set) -> list[str]:
        names = []
        for act in p._actions:
            if not act.option_strings or act.dest in used and act.dest != "radius":
                continue
            if act.dest in ("help", "version"):
                continue
            longs = [s for s in act.option_strings if s.startswith("--")] or act.option_strings
            for s in longs:
                names.append(s)
                meta = _metavar(act)
                self.desc[s] = ((meta + "  ") if meta else "") + (act.help or "")
        return names

    def _arg_hint(self, act: argparse.Action, usage: str) -> str:
        name = "/".join(act.option_strings) or (act.metavar or act.dest).upper()
        meta = _metavar(act)
        line = f"{name}{' ' + meta if act.option_strings and meta else ''}: {act.help or ''}".rstrip(": ")
        return "\n".join(textwrap.wrap(usage, 100, subsequent_indent="    ")) + "\n» " + line

    # -- dynamic values ------------------------------------------------
    def _cached(self, key, fn, ttl: float = 5.0):
        hit = self.cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        try:
            val = fn()
        except (cli.APIError, OSError, ValueError):
            val = None
        self.cache[key] = (time.time(), val)
        return val

    def devices(self) -> list[dict]:
        return self._cached("devices", lambda: self.be.call("devices")) or []

    def _device(self, ref: str | None) -> dict | None:
        if not ref:
            adopted = [d for d in self.devices() if d["state"] == "adopted"]
            return adopted[0] if len(adopted) == 1 else None
        return self._cached(("device", ref), lambda: self.be.call("device", device=ref), ttl=30)

    def _config(self, ref: str | None) -> dict:
        d = self._device(ref)
        if not d or d.get("state") != "adopted":
            return {}
        return self._cached(("config", d["mac"]), lambda: self.be.call("get_config", device=d["mac"])) or {}

    def _vlans(self, ctx) -> list[str]:
        cfg = self._config(ctx.get("device"))
        vl = cfg.get("vlans") or {}
        for v, info in vl.items():
            self.desc[v] = (info or {}).get("name", "")
        return sorted(vl, key=int)

    def _values(self, act: argparse.Action, ctx: dict, text: str) -> list[str]:
        dest = act.dest
        cmd = ctx.get("command")
        if act.choices and not isinstance(act, argparse._SubParsersAction):
            return [str(c) for c in act.choices]
        if dest == "template" or (dest == "name" and cmd == "template"):
            ts = self._cached(("templates",), lambda: self.be.call("templates"), ttl=10) or {}
            for k, t in ts.items():
                self.desc[k] = t.get("description") or ""
            return sorted(ts)
        if dest == "device" or (dest == "more" and cmd == "template"):
            out = []
            for d in self.devices():
                name = d.get("name") or ""
                model = d.get("model_display") or d.get("model") or ""
                label = "  ".join(x for x in (model if model != name else "", d.get("ip") or "", d["state"]) if x)
                if name and " " not in name and sum(1 for x in self.devices() if x.get("name") == name) == 1:
                    out.append(name)
                    self.desc[name] = f"{d['mac']}  {label}"
                out.append(d["mac"])
                self.desc.setdefault(d["mac"], f"{name}  {label}")
            if cmd == "adopt":  # devices waiting for adoption first
                adopted = {v for d in self.devices() if d["state"] == "adopted" for v in (d["mac"], d.get("name"))}
                out.sort(key=lambda v: v in adopted)
            return out
        if dest in ("port", "source", "destination"):
            d = self._device(ctx.get("device"))
            if not d:
                return []
            ports = self._cached(("ports", d["mac"]), lambda: self.be.call("ports", device=d["mac"])) or []
            out = []
            for p in ports:
                s = str(p["port"])
                out.append(s)
                link = "down" if not p.get("up") else f"{p.get('speed')}M"
                self.desc[s] = f"{p.get('name') or ''}  {link}" + ("  uplink" if p.get("uplink") else "")
            return out
        if dest == "driver":
            ds = self._cached(("drivers",), lambda: self.be.call("drivers")) or []
            for d in ds:
                self.desc[d["name"]] = d["title"] + " devices"
            return [d["name"] for d in ds]
        if dest == "vid":
            return self._vlans(ctx) if ctx.get("action") == "remove" else []
        if dest == "native_vlan":
            return ["none"] + self._vlans(ctx)
        if dest == "guest_vlan":
            return ["none"] + self._vlans(ctx)
        if dest == "tagged":
            self.multi = True
            return ["all", "none"] + self._vlans(ctx)
        if dest == "vlan" and cmd == "acl":
            return self._vlans(ctx)
        if dest == "id" and cmd == "lag":
            lags = (self._config(ctx.get("device")).get("lags") or {})
            for k, v in lags.items():
                self.desc[k] = "ports " + ",".join(map(str, v["ports"]))
            if ctx.get("action") == "remove":
                return sorted(lags)
            return [str(i) for i in range(1, 5)]
        if dest == "index" and cmd == "acl":
            kind = ctx.get("kind")
            rules = ((self._config(ctx.get("device")).get("acl") or {}).get(kind) or []) if kind else []
            out = []
            for n, r in enumerate(rules, 1):
                out.append(str(n))
                self.desc[str(n)] = cli._acl_rule_text(kind, r)
            if ctx.get("action") == "add":
                out.append(str(len(rules) + 1))
                self.desc[str(len(rules) + 1)] = "(end)"
            return out
        if dest == "ports" and cmd == "lag":
            self.multi = True
            d = self._device(ctx.get("device"))
            if not d:
                return []
            ports = self._cached(("ports", d["mac"]), lambda: self.be.call("ports", device=d["mac"])) or []
            return [str(p["port"]) for p in ports]
        if act.type is cli.parse_bool:
            return ["on", "off"]
        if dest == "speed":
            return SPEEDS
        if dest == "since":
            return WINDOWS
        if dest == "file":
            return _paths(text)
        if dest == "assignments":
            cfg = self._config(ctx.get("device"))
            flat: dict[str, object] = {}

            def walk(prefix, v):
                if isinstance(v, dict):
                    for k, x in v.items():
                        walk(f"{prefix}.{k}" if prefix else str(k), x)
                else:
                    flat[prefix] = v
            walk("", cfg)
            for k, v in flat.items():
                self.desc[k + "="] = f"now {v!r}"[:60]
            return sorted(k + "=" for k in flat)
        return []


def _takes_value(act: argparse.Action) -> bool:
    return act.nargs != 0 and not isinstance(act, (argparse._StoreTrueAction, argparse._StoreFalseAction,
                                                   argparse._HelpAction, argparse._VersionAction,
                                                   argparse._StoreConstAction, argparse._CountAction))


def _metavar(act: argparse.Action) -> str:
    if not _takes_value(act):
        return ""
    if act.metavar:
        return act.metavar
    if act.choices:
        return "{" + ",".join(map(str, act.choices)) + "}"
    return act.dest.upper()


def _is_number(s: str) -> bool:
    try:
        float(s)
        return True
    except ValueError:
        return False


def _paths(text: str) -> list[str]:
    head = text[:text.rfind("/") + 1]  # directory part as typed, with its slash
    base = text[len(head):]
    root = os.path.expanduser(head) if head else "."
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return []
    out = []
    for n in names:
        if n.startswith(".") and not base.startswith("."):
            continue
        out.append(head + n + ("/" if os.path.isdir(os.path.join(root, n)) else ""))
    return out
