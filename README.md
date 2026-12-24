# UniCLI

A Linux-native replacement for the UniFi Network controller, aimed at
UniFi switches and access points, that also brings an OPNsense router and Omada access points
into the same VLAN plan (see "Site networks"). It adopts devices, provisions their configuration (ports,
VLANs, PoE, STP, LLDP, SNMP, syslog, NTP, SSH login), runs device commands
(locate, reboot, PoE power-cycle, firmware upgrade, factory reset), and
collects status, port statistics, learned client MACs and events.

It is a small Python program (stdlib plus `cryptography` and `paramiko`),
with no Java, MongoDB or web UI.

Tested against a USW-Lite-8-PoE on firmware 7.1.26 and 7.6.11 (upgraded
by this controller): adoption over SSH and over inform alone, provisioning,
VLANs, PoE, locate, reboot, power-cycle, clear-counters, firmware upgrade,
factory reset (forget), and offline/online detection.

## Two ways to run it

| | **service mode** | **on-demand mode** |
|---|---|---|
| What runs | `uniclid` under systemd, always | nothing until you run `unicli` |
| Devices | inform every ~10–30 s; state is always current | inform only while a command runs; between runs they go to *Selfrun* and keep switching traffic |
| Statistics | sampled continuously (default every 60 s, kept 30 days) | one sample per command that contacts the device |
| Events | port up/down, online/offline, provisioning, … | the same, but only while running |
| Changes | applied within one inform interval | `unicli` waits for the device, applies, exits |

`unicli` decides by itself: if the service's control socket answers, it
talks to the service; otherwise it starts the controller in-process for the
duration of the command (`--mode service|on-demand` forces one). Both modes
share the same state in `/var/lib/unicli`, so you can switch between
them at any time. A lock stops both from running at once.

In on-demand mode `unicli` makes devices inform right away (it asks
them to over SSH), so reads take about 1–4 s. A configuration change takes
about 10 s on firmware 7.1 and about 65 s on 7.6, which writes the config
to flash before it confirms.

## Install

As a Debian package (Debian 13 / Ubuntu 24.04 or later; needs only `dpkg-deb`
to build):

```sh
packaging/build-deb.sh                # writes dist/unicli_VERSION_all.deb
sudo apt install ./dist/unicli_*_all.deb
sudoedit /etc/unicli/config.toml
sudo systemctl enable --now unicli    # service mode (skip for on-demand only)
```

The package installs the commands (`/usr/bin/unicli`, `uniclid`), the
program (`/usr/lib/unicli`), the systemd units, an example configuration
and the `unicli` and `unicli-ro` groups. It enables and starts no service:
without one, every `unicli` command runs on demand. An upgrade restarts the
units that are running. Removing the package stops and disables them; the
state in `/var/lib/unicli` (adopted devices, keys, history) stays, also
after a purge.

The web interface is a second package, `unicli-web` (see
[Web interface](#web-interface-unicli-web)).

Or from the source tree:

```sh
sudo ./install.sh                     # installs to /opt/unicli, /usr/local/bin, systemd units
sudoedit /etc/unicli/config.toml
sudo systemctl enable --now unicli   # service mode (skip for on-demand only)
```

`install.sh` installs `python3-cryptography`, `python3-paramiko`,
`python3-lzo` (Omada controller mode: compressed AP reports) and
`dnsmasq-base` with apt if they are missing. Run it again after you update
the source.

### Using it without sudo

With the service running, members of the `unicli` group (`socket_group` in
the config; `install.sh` creates the group, empty) run `unicli` and the TUI
without sudo:

```sh
sudo usermod -aG unicli "$USER"      # then log in again (or: newgrp unicli)
```

Members are UniCLI admins: they can change, reboot and upgrade devices and
read the device SSH login (`unicli ssh-creds`). Only root may add a command
notifier, turn on the metrics listener, choose the backup or clip-archive
directory, onboard or format a camera, or see camera stream passwords.
Camera recordings are saved (and deleted) only in directories the member
owns; the service opens the directory without following links and the files
belong to its owner. On-demand mode (no service) still needs root.

For people who should only look, there is the `unicli-ro` group
(`readonly_group`; a second socket, `readonly_socket`):

```sh
sudo usermod -aG unicli-ro USER
```

Its members can see status, devices, ports, statistics, clients and their
history, alerts, events, the topology, DHCP leases and log, drift and
firmware status, the backup list and camera clip lists, from the CLI and
the TUI. They change nothing and see no secrets: no passphrases, keys,
device configs, notifier addresses or SSH logins. Anything else is refused
with "read-only access".

### Management network

Devices must reach `http://<inform_host>:<inform_port>/inform`. If the
devices are on their own segment (for example a second NIC), let
UniCLI serve DHCP and DNS there:

```sh
sudo nmcli con add type ethernet ifname enp1s0 con-name unifi-mgmt \
     ipv4.method manual ipv4.addresses 10.77.0.1/24 ipv4.never-default yes
sudo systemctl enable --now unicli-dhcp   # dnsmasq on `interface`
```

The DHCP server:

* hands out leases with an `infinite` lifetime by default, so devices keep
  their address while nothing is running (on-demand mode);
* advertises the controller as the **default gateway**. UniFi firmware
  pings its gateway, and if nothing answers it marks itself *isolated* and
  **refuses to apply configuration**. Nothing is routed through this
  host; the gateway only has to answer ping/ARP;
* sends DHCP option 43 (vendor `ubnt`) and resolves the name `unifi` to
  the controller, so factory-reset devices find the controller without
  SSH.

`unicli-dhcp` works in both modes. Alternatively, set
`[dhcp] enabled = true` so that the service runs dnsmasq itself.

## Usage

```sh
unicli discover                       # listen for device announcements (~12 s)
unicli adopt ac:8b:a9:6d:18:07        # or an IP; uses ubnt/ubnt over SSH by default
unicli adopt -t workgroup MAC MAC ... # several at once, with a template (see Switch templates)
unicli devices
unicli show usw                       # MAC, IP, name or unique prefix
unicli ports usw
unicli clients                        # every host on the network, one row per MAC (see Clients)
unicli clients --sightings [usw]      # the raw list: which device saw which MAC on which port

unicli port usw 5 --name printer --poe off
unicli port usw 7 --native-vlan 20 --tagged none      # access port on VLAN 20
unicli port usw 8 --tagged 20,30                      # trunk: native 1 + 20,30 tagged
unicli port usw 3 --disable | --enable | --isolation on | --speed 100-full
unicli vlan add usw 20 --name iot ;  unicli vlan list usw ;  unicli vlan remove usw 20
unicli port usw 5 --dot1x auto                        # 802.1X mode for one port

unicli network usw                                     # show the management address
unicli network usw static 10.77.0.20/24 --gateway 10.77.0.1 --dns 10.77.0.1
unicli network usw dhcp

unicli lag add usw 1 --ports 2,3 ;  unicli lag list usw ;  unicli lag remove usw 1
unicli mirror usw 2 6                                  # copy port 2 (both ways) to port 6
unicli mirror usw --off

unicli dot1x usw --enable --radius local [--guest-vlan 30] [--dynamic-vlan on]   # a RADIUS profile
unicli dot1x usw --enable --radius 10.77.0.5,secret=S [--radius ...]               # or servers
unicli dot1x usw                                       # status and port modes
unicli dot1x usw --disable

unicli acl add usw ip --action deny --proto tcp --src 10.99.0.0/16 --dst 10.77.0.0/24 --dst-port 22
unicli acl add usw ip 1 --action permit --src 10.77.0.5     # insert as rule 1
unicli acl add usw mac --action deny --src 00:11:22:33:44:55 [--ethertype 0x86dd] [--vlan 20]
unicli acl list usw ;  unicli acl remove usw ip 2 ;  unicli acl clear usw

unicli config show usw > sw.json ; $EDITOR sw.json ; unicli config load usw -f sw.json
unicli config set usw stp.priority=4096 syslog.host='"10.77.0.1"' led=false
unicli rename usw Core switch                # any adopted device; UniFi and RTLPlayground take it as hostname
unicli config provision usw           # force a re-push

unicli locate usw [--off] | reboot usw | power-cycle usw 2 | clear-counters usw [port]
unicli upgrade usw --file US.rtl838x.bin   # served by the controller, or --url
unicli upgrade ap1 ap2 ap3 --url URL --sha256 SUM   # several devices, one download (see Firmware updates)
unicli forget usw                     # factory-resets the device and removes it

unicli tui [usw]                      # full-screen view and editor (see below)
unicli stats usw [--port 1] [--since 6h]
unicli events [usw] [-n 100]
unicli ssh-creds [--username admin --password ...]   # login pushed to devices
unicli raw usw                        # last inform payload (JSON)
unicli -j <command>                   # JSON output
```

Changes go to the device's *desired configuration* in the controller and
are pushed as one `system_cfg`. Commands wait until the device has the
change (`-t` sets the timeout, `--no-wait` returns at once in service mode).
If a device cannot be reached in on-demand mode, the change stays queued
and is delivered the next time the controller runs.

802.1X port modes: `force_authorized` (the default: no authentication),
`auto`, `multi_host`, `mac_based` (802.1X with MAC authentication
fallback) and `force_unauthorized` (blocked). Every port is written with
an explicit mode, because the firmware treats a port without one as
`auto`, which would lock out the uplink as soon as 802.1X is switched on.
`--radius PROFILE` uses a RADIUS profile (`unicli radius`): its first two
authentication servers, each with the accounting server in the same
place. `local` is UniCLI's [built-in server](#built-in-radius-server),
which then also answers the switch; a profile in use cannot be removed.

ACLs are global, as on the stock controller: the rules are checked in
order on every port, and anything that no rule matches is permitted.

The full JSON format of every section is documented at the top of
`unicli/devcfg.py`; it is the same for every vendor. `tools/ubntconf_dryrun.py` shows the switch
commands a configuration would produce, using the device's own
translator, without applying anything.

### Interactive shell

`unicli` with no command, run in a terminal, starts a shell (`unicli shell`
does the same). Type commands without the leading `unicli`. Tab completes:

* command names, each with a one-line description;
* options, with their syntax;
* values from the controller: device names and MACs (pending devices first
  for `adopt`), port numbers with their names and link state, VLAN ids with
  names (also inside comma lists such as `--tagged 10,`), LAG ids, ACL rule
  numbers with the rule text, `config set` keys with current values, and
  file paths.

At every Tab the shell also prints the command's usage and a description
of the argument expected at that point. For a free-text value such as
`--name`, Tab only shows that syntax. Other shell features:

* `help` lists the commands, and `help port` (or `port -h`) shows one
  command's options.
* History is kept in `~/.unicli_history`.
* Ctrl-C interrupts the running command; Ctrl-D or `exit` leaves the shell.
* Global options given when starting it (`unicli -j shell`) become the
  session defaults, and each line can still set its own (`-j devices`).
* In on-demand mode the controller keeps running inside the shell between
  commands, so the devices keep informing it.

### Scripting

Every command except `tui` and the interactive shell works without a
terminal:

* **Output:** `-j`/`--json` prints one JSON document on stdout for every
  command. Read commands print the data. Changes and device commands
  (`port`, `vlan`, `lag`, `locate`, `reboot`, `upgrade`, `forget`, ...)
  print the API result plus `"result": "done" | "queued" | "unconfirmed"`.
* **stdout and stderr:** progress messages, hints and warnings go to
  stderr, so stdout holds only data, in a table or as JSON.
* **Errors** go to stderr as `unicli: ...`, with stdout left empty. Nothing
  prompts for input; destructive commands run as given.
* **Exit status:**

  | status | meaning |
  |---|---|
  | 0 | success (the device confirmed the change, or with `--no-wait` it is queued) |
  | 1 | error (unknown device, invalid configuration, service not running, ...) |
  | 2 | bad usage: unknown command or option, or an invalid value such as `--tagged 1,x` |
  | 3 | the change was accepted, but the device did not confirm it within `-t/--timeout`; it stays queued |
  | 130 | interrupted |

  If the reader of a pipe goes away (`unicli events usw | head`), UniCLI
  stops quietly with status 141.
* **Batches:** `unicli shell -f FILE` (or `... | unicli shell`) runs a file
  of commands, one per line, with `#` comments. The exit status is that of
  the last failing line; `-e` stops at the first failure.

```sh
unicli -j devices | jq -r '.[] | select(.state=="adopted") | .mac'
unicli -j ports usw | jq '.[] | select(.up) | .port'
unicli -t 300 port usw 5 --poe off || echo "not confirmed (status $?)"
```

### Terminal interface

`unicli tui` draws the switch's front panel: an RJ45 jack per port, with
the link LED coloured by speed (green 1G, amber 100M, orange 10M, grey
down, red disabled), a PoE LED that lights when the port is powering
something, and a blinking activity LED. The chassis status LED is blue
when the switch is managed and in sync, and blinks while it is locating or
applying configuration. Below the panel are a port table (VLANs as coloured
chips, the native VLAN solid; live RX/TX rates with sparkline history; LAG,
mirror and 802.1X roles), details and connected clients for the selected
port, and recent events.

Everything the CLI can change can also be done from the TUI. It is
organised in tabs (Tab / Shift-Tab, or F1-F12): first the whole network
(F1-F7: Devices, Map, Clients, Networks, Templates, Events, Backups), then,
after a `│` in the tab bar, the selected device (F8-F12: Ports, VLANs, Device,
Security, Stats). It opens on Devices, or on Ports with `unicli tui
DEVICE`.

| Tab | Shows | Does |
|---|---|---|
| Devices | every device the controller knows, adopted or not | Enter manages an adopted device (its Ports tab, or the Device tab for one without ports, such as most access points) or adopts a new one (optionally with a template); `n` renames it; `s` scans the network |
| Map | the topology map, as `unicli topology --map` (reloaded every 30 s) | arrows / PgUp / PgDn / Home / End scroll, `t` layout (auto / across / down), `f` fits the window width or shows full size, `r` reloads |
| Clients | every host on the site networks, as `unicli clients` (reloaded every 15 s) | `s` / `S` sort column / reverse, `/` filter, `o` online only, `w` all / Wi-Fi / wired, `u` unmanaged only, `a` only hosts at one access point or switch (port), picked from a list (again to clear), `n` only hosts new this week, `!` only hosts with an open alert (marked `!`); Enter shows a host's details and recent changes, `h` its history, `e` sets its friendly name, `x` acknowledges its alerts; `d` reserves its address, `D` removes the reservation, `m` allows it by MAC authentication (or changes its VLAN), `M` removes that |
| Networks | every site VLAN and each router, switch and access point's part of it | read-only; change site VLANs with `unicli site` |
| Templates | the switch templates and what each one sets | Enter applies the template to the selected switch after showing what would change; `s` saves the selected switch as a template; `e` edits the description and name pattern; `x` deletes |
| Events | the full event log, or the open alerts | `a` toggles this device / all devices; `!` toggles the open alerts (`A` opens them from any tab), where `x` acknowledges one and `X` all |
| Backups | the schedule and the backups kept, with what each holds | `b` backs up now, `u` restores a device's configuration from the selected backup (picked from a list, then confirmed), `c` sets the schedule, how many to keep, which devices and whether UniCLI's database is included |
| Ports | front panel, port table, details, events | Enter edits the port: name, enabled, PoE, speed, isolation, 802.1X mode, and VLANs (per VLAN untagged / tagged / not a member, or "tag all"). `L` locate, `p` PoE power-cycle, `c` clear counters, `i` details on small screens |
| VLANs | VLAN list and a VLAN × port membership grid | `a` add, Enter rename, `x` delete, `m` move management to the VLAN |
| Device | the device's actions, and a switch's settings with their current values | switches: edit name/LEDs, management address (DHCP/static), STP, LLDP/jumbo, SNMP, syslog/NTP, LAGs, mirroring; every device: the actions it supports (locate, re-send configuration, reboot, firmware upgrade (file or URL), show the SSH login, forget) |
| Security | 802.1X and the ACL rules | edit 802.1X and its RADIUS profile or servers; `a` add an IP or MAC rule, Enter edit, `x` delete, `+`/`-` reorder |
| Stats | stored history for 1h/6h/24h/7d (←→) | CPU, memory, PoE, and per-port uptime, average/peak rates, errors |

VLANs and Security are switch settings: with a router or an access point
selected they point to the Networks tab instead. The Device tab shows only
the actions for them. An access point or router with ports still shows them
on the Ports tab; their VLANs follow the site networks.

**Several devices.** The TUI shows one device at a time; its name is on the
second line, with `(2/3 [ ])` when more are adopted. Press `[` and `]` on
any tab to go to the previous/next one. Or open the Devices tab, pick one
with ↑↓ and press Enter. `unicli tui NAME` starts on a given device.

Changes are made in pop-up forms. Enter saves, Esc cancels, ←→ or space
cycles a choice, and typing edits text (^U clears it). The controller
validates the change exactly as it does for the CLI. If something is wrong
the form stays open with the reason. Otherwise the footer shows
"applying..." until the switch confirms ("applied ✓"). Destructive actions
ask first; changing the management VLAN and forgetting a device need a
typed word. `?` lists the keys for the current tab, `r` refreshes, `q`
quits. The layout adapts down to 80×24. It uses only the standard library
(curses). In on-demand mode the controller runs inside the TUI, so the
devices keep informing it for as long as it is open.

On adoption the controller creates a random SSH password for the devices
(`unicli ssh-creds` shows it). After that the factory `ubnt/ubnt` login
no longer works.

### Web interface (unicli-web)

`unicli-web` is a separate package: a web interface for everything the CLI
does. It has these pages:

* a dashboard: devices, clients, internet traffic and alerts, with the topology map
* devices, with their ports, configuration and actions
* clients and their history
* site networks and Wi-Fi
* DHCP and RADIUS
* alerts, the event log and camera recordings
* backups, firmware and drift, and templates
* "All actions": a form for every API call

It is self-contained. The server uses only Python's standard library and
`python3-cryptography`. The page's JavaScript, CSS and icons ship in the
package, with no third-party libraries and no requests to other sites.

```sh
packaging/build-deb.sh && packaging/build-web-deb.sh    # both from the same tree
sudo apt install ./dist/unicli_*_all.deb ./dist/unicli-web_*_all.deb
sudo unicli-web user add alice --role admin             # asks for a password
sudo systemctl enable --now unicli unicli-web
# then https://127.0.0.1:8443/ (or ssh -L 8443:127.0.0.1:8443 HOST)
```

* **Service mode.** It talks to the UniCLI service, so the service must run
  (`systemctl enable --now unicli`).
* **System user.** It runs as the `unicli-web` system user, in the `unicli`
  and `unicli-ro` groups, under a hardened systemd unit.
* **Web users** are kept in `/etc/unicli/web-users.json` as scrypt hashes.
  Manage them with `unicli-web user list|add|passwd|role|remove NAME`.
  By default any non-empty password is accepted. To require more, set
  `password_min_length` and `password_min_classes` in `/etc/unicli/web.toml`.
  `password_min_classes` counts how many of these a password must mix:
  lower case, upper case, digits and symbols.
  There are two roles:
  * `admin` uses the control socket, with the same rights as the `unicli`
    group.
  * `readonly` uses the read-only socket. Its pages hide every change and
    secret, and the server refuses them as well.
* **Listening.** By default it listens on 127.0.0.1:8443 only. Set `listen`
  in `/etc/unicli/web.toml` to reach it from the network.
* **Certificate.** Without `cert` and `key`, it makes a self-signed
  certificate. `sudo unicli-web cert` prints its fingerprint, to check
  against the browser's warning.
* **Security.** Sessions use a `__Host-` cookie (Secure, HttpOnly,
  SameSite=Strict) and end after 30 minutes idle or 12 hours. Every change
  carries a CSRF token and must come from the page's own origin. The page
  runs under a strict Content-Security-Policy. Failed logins slow down
  exponentially. Every change is logged to the journal with the user's name
  and secrets masked.
* **Cameras.** The camera page shows the recordings by day. It shows a
  recording's picture, plays it in the browser (remuxed to MP4 if `ffmpeg`
  is installed) and downloads the camera's MPEG-TS.

## Configuration (`/etc/unicli/config.toml`)

See `packaging/config.toml`. Key settings: `inform_host`, `inform_port`,
`interface`, `inform_interval`, `stats_interval`, `stats_retention_days`, `history_retention_days`,
`socket_group` (lets non-root users use the service), `site_key_file` /
`site_adopt` (below), `drivers` (below) and `[dhcp]`.

### Drivers

Everything vendor-specific lives in a driver under `unicli/drivers/`;
the rest of UniCLI (device list, configuration model, command queue,
statistics, events, CLI, shell and TUI) is the same for every vendor.
`drivers` in the config file lists the drivers to run (default
`["unifi"]`); `unicli drivers` shows them with what each supports, and
`unicli show DEVICE` shows a device's driver and capabilities. Commands
and settings a device's driver does not support are refused with a clear
error before anything is queued.

A driver either answers devices that contact the controller (UniFi's
inform) or connects to the devices itself and polls them. `unicli/drivers/base.py`
describes the interface. `unicli adopt --driver NAME IP` adopts a device
that has not been discovered yet with a driver other than the default one.

| Driver | Devices | How | Site role |
|---|---|---|---|
| `unifi` | UniFi switches and access points (tested USW-Lite-8-PoE, U6-Pro fw 6.6) | inform protocol, SSH for adoption | switch or access point, per device |
| `opnsense` | OPNsense routers (tested 25.7, 26.7) | REST API; before 26.7, SSH to assign interfaces | router |
| `omada-eap` | TP-Link Omada access points in standalone mode (tested EAP670, fw 1.0.9) | the web interface's JSON API | access point |
| `easysmart` | TP-Link Easy Smart switches (TL-SG1024DE, TL-SG108E, ...) | the web interface (HTTP) | switch |
| `rtlplayground` | Realtek RTL837x switches running the [RTLPlayground](https://github.com/RTLPlayground/firmware) firmware (tested SWTG018AS, 8×2.5G + SFP+, and Binardat 2G06-04210GSM, 4×2.5G + 2×SFP+, flashed from its stock firmware through the loader-mode web upload) | its JSON API and console commands (HTTP) | switch |
| `tapo` | TP-Link Tapo cameras (tested C125) | the local API, no cloud | none (a client) |
| `glkvm` | GL.iNet IP KVMs (tested Comet GL-RM1, fw V1.10.3) | kvmd's HTTPS API, login per request | none (a client) |

**OPNsense.** Create an API key (System > Access > Users, a user with
rights for Interfaces, VLANs, Firewall, Dnsmasq and Diagnostics) and put
the downloaded file at `opnsense_api_file` (default
`/etc/unicli/opnsense-api.txt`, mode 600). On OPNsense 26.7 and later
UniCLI assigns VLAN interfaces through the API (Interfaces > Assignments).
Earlier versions have no API for that, so there UniCLI assigns them over
SSH with OPNsense's own PHP functions, as the Assignments page does. SSH
is also how UniCLI reads the bridges' MAC tables for the topology
(optional on 26.7). For SSH: enable Secure
Shell with root login and key-only authentication, and add the public half
of `opnsense_ssh_key` (default `/etc/unicli/opnsense_ssh`; create it with
`ssh-keygen -t ed25519 -N "" -f /etc/unicli/opnsense_ssh`) to root's
authorized keys. Then `unicli adopt --driver opnsense ROUTER-IP` and
`unicli config set ROUTER trunk=PORT` (the port VLANs are carried on).
UniCLI only touches objects it created (marked "unicli"); every change is
in OPNsense's configuration history.

**Omada access points** must be in standalone mode (not managed by an
Omada controller): `unicli adopt --driver omada-eap AP-IP -u admin -p PASSWORD`.
UniCLI manages only the SSIDs of the site networks; other SSIDs and
settings are left alone. Changing SSIDs restarts the radios, so Wi-Fi
clients reconnect for a few seconds.

**Easy Smart switches** answer `unicli discover` (TP-Link's UDP discovery,
which finds them whatever their IP address, even in another subnet); adopt
with `unicli adopt MAC-OR-IP --driver easysmart -u admin -p PASSWORD`.
UniCLI must be able to reach the switch's address: if it is in another
subnet, add an address in that subnet to this machine for a moment and
move the switch with `unicli network SWITCH dhcp` (or `static
ADDRESS/PREFIX --gateway GW`); UniCLI finds it again by its MAC.
UniCLI sets their 802.1Q VLANs, PVIDs and management address, and reads port status and packet
counters; other settings stay as they are, and a configuration that asks
for more is refused. Adopting imports the switch's current VLANs, so it
changes nothing. These switches have no MAC table or LLDP UniCLI can read:
they are placed in the topology from the other devices' data, by traffic
matching, or with `unicli link add`. Lock-out guard: the port leading to
the controller keeps VLAN 1 untagged, and while UniCLI does not know which
port that is, it will not take VLAN 1 off any port that is up. The web
protocol follows the open-source clients for these switches (TL-SG108E/
108PE/105E); the DE models are not verified yet, and adoption fails with a
clear message, before changing anything, if the switch's pages differ.

**RTLPlayground switches** (cheap RTL8372/RTL8373 2.5G switches flashed
with the open RTLPlayground firmware): `unicli adopt SWITCH-IP --driver
rtlplayground` (the factory password 1234 is tried; give another with
`-p`). Adopting imports the switch's state, so the only change is the
login. Firmware with signed requests (it answers `GET /auth`) gets an API
key of its own: UniCLI sets a random 256-bit key over the password login,
then signs every request with it (keyed BLAKE2s with a counter, so a
request seen on the network cannot be replayed) and switches password
login off. From then on no password or session cookie crosses the network,
and the switch's startup configuration holds no password; `unicli show`
says `login API key (signed requests)`. Switches already adopted move to a
key at the next poll after their firmware is upgraded. If the switch loses
its key (factory reset by its button, `apikey off` on its console), UniCLI
logs in with a password again, gives it a new key and applies its
configuration again; a key UniCLI does not know is reported, not
overwritten. The button: held 4 to 10 s it restarts the switch, over 10 s it
restores the factory configuration, which puts the switch at
192.168.10.247. UniCLI looks for a switch that stopped answering at the
addresses this host's ARP table and DHCP leases have for its MAC, so it
finds it there if this host can reach that subnet (for example
`ip addr add 192.168.10.1/24 dev LAB-NIC` for the duration); it then moves
the switch back to its configured management address. Otherwise
`unicli adopt ADDRESS --driver rtlplayground` with the address it is at:
for a switch UniCLI already has, nothing is imported and UniCLI's
configuration is applied again. A signed firmware upgrade takes about
three minutes, as the switch hashes the image while writing it. With older
firmware the password becomes the site's device password. UniCLI sets the
hostname, management address and VLAN, VLANs, PVIDs, port names, enable
and speed, isolation, LACP LAGs, one mirror, STP, LLDP, jumbo frames
(the firmware's default; off limits every port to 1536-byte frames), NTP
and syslog;
it reads link state, 64-bit counters, the MAC table and LLDP neighbours
(so these switches join the topology by themselves). A change is sent as
the firmware's own console commands, only for what differs, then written
to the switch's startup configuration and read back, so it survives a
reboot; if someone changes the switch by hand, UniCLI applies its
configuration again. `unicli reboot`, `unicli upgrade` (the plain 512 KiB
`rtlplayground-*.bin` built for the switch's board, checked before sending)
and `unicli forget` (factory reset) work. Not supported by the firmware:
PoE, 802.1X, ACLs, SNMP; SFP+ ports stay enabled at automatic speed (the
firmware has no PHY to set for them). Firmware that reports each port's
ingress filter in `ports.json` lets UniCLI send it only when it differs;
with older builds it is sent with every change.
Lock-out guard as for Easy Smart switches, with the management VLAN.

### Physical topology

`unicli topology` shows which port of which device is cabled to which,
and a tree from the router. `unicli topology --map` (and the TUI's Map
tab) draws it as boxes and lines, left to right from the router:

```
┌─────────────────────┐              ┌────────────────────────┐
│ ● gw                │   igc1     p8│ ● core                 │
│ router · OPNsense   ├──┬───────────┤ switch · USL8LPB       │
│ 192.168.1.1         │  │           │ 192.168.1.2            │
│ 3 wired             │  │           │ 5 wired                │
└─────────────────────┘  │           └────────────────────────┘
                         │
                         │           ┌────────────────────────┐
                         │igc2       │ ● ap-hall              │
                         └───────────┤ ap · UAP6MP            │
                                     │ 192.168.1.3            │
                                     │ 12 Wi-Fi               │
                                     └────────────────────────┘
```

Each box shows the device (● online, ○ offline), its role and model, its
address, and how many hosts that aren't UniCLI devices are on it (wired
on its ports, or Wi-Fi clients). Each line carries the port at each end;
`┄` is a wireless mesh uplink and `╌` a guessed link. The map fits the
terminal width (`-W N` for another, e.g. when piping; boxes narrow
first, port names are kept); groups not connected to the router and
devices not placed yet come below. When left to right would need boxes
too narrow to read (a deep network), the map goes top to bottom instead:
each device's box indented under its parent, with the link's ports on
the box's top edge (`igc0 → p10`, `mesh`), so any depth fits a narrow
window. `--layout across|down` picks one; in the TUI `t` cycles auto /
across / down.

A switch without a readable MAC table (TP-Link Easy Smart) can't show
which of its ports this host is on. `unicli link probe IFACE` finds it:
it reads every device's port counters, sends a burst of pings (200/s,
about 25 s) out of that interface of this host to its gateway (or the
router or a UniCLI device on its subnet; `--target IP` for another),
reads the counters again, and lists every port the burst crossed. The
one that no known link explains is where the interface is cabled; the
probe declares that link (`--dry-run`: only show it). If that port also
carries traffic that isn't this host's, it says so: probably an
unmanaged switch in between. It takes under a minute (UniFi devices
report counters with each inform, the others are asked).

```sh
$ unicli link probe enp2s0
sent ~203 pings/s to 192.168.1.1 from enp2s0; the burst crossed:
PORT                    MATCH               OTHER TRAFFIC
TL-SG1024DE port 4      0.97   unexplained  35/s
OPNsense.internal igc0  1.05   known link   -
TL-SG1024DE port 10     1.00   known link   -

enp2s0 is cabled to TL-SG1024DE port 4
link controller enp2s0 ── TL-SG1024DE port 4 declared
``` Links come from (most trusted first):

| From | How |
|---|---|
| declared | `unicli link add A:PORT B:PORT` (e.g. `OPNsense.internal:igc1 EAP670:1`, `controller:enp1s0 USW:1`); `unicli link list`, `unicli link remove A:PORT` |
| LLDP | the neighbour announced itself on the port |
| MAC table | the device was learned on the port with no managed device in between (UniFi switches; OPNsense's ARP table on routed ports and, over SSH, its bridge tables) |
| traffic match | one port sent what the other received, window after window (needs ~10 minutes of counters) |
| guess (speed) | the only unexplained pair of ports linking at the same speed: shown, never acted on |

A port where several devices are learned with nothing managed in between
is shown as an unmanaged switch. The controller host is part of the map
("controller").

The topology is what makes trunks right: for each site network with
SSIDs, `unicli site status` shows the path from the router to every access
point and checks that each switch port on it carries the VLAN tagged and
that the access point is behind the router's trunk port. When the path is
made of trusted links, UniCLI tags the VLAN on those switch ports itself
(ports set to "all" already carry every VLAN). It only adds; it never
takes a VLAN off a port on its own.

OPNsense's ARP table only lists hosts with an address on the port, so a
bridge in between (an access point, an unmanaged switch) never shows
there; UniCLI takes it as evidence for what it lists, never against a
traffic match on the same port.

For OPNsense's bridge tables (which bridge member each MAC sits behind)
there is a small read-only add-on in `contrib/opnsense-addon`: one fixed
configd action and the API route `GET /api/unicli/bridge/fdb`, behind its
own privilege. Copy it to the router and run `sh opnsense-addon/install.sh`
there, then give the API key's user the privilege "UniCLI: bridge
forwarding tables (read-only)". Without it UniCLI falls back to SSH
(`opnsense_ssh_key`), then to ARP only. `uninstall.sh` removes it.

An access point (UniFi or Omada) broadcasts a site network's SSIDs only
once it is told to, so a newly adopted one, perhaps on a lab segment, does
not put the site's SSIDs on the air:

```
unicli serve ap-hall              # what it serves
unicli serve ap-hall all          # every site network, present and future
unicli serve ap-hall untagged,20  # these only
unicli serve ap-hall none
```

The networks it does not serve are left off it, and its path is not checked
for them. Access points adopted before this rule keep serving all networks.

### Switch templates

A template is one switch configuration (VLANs, port settings, STP, SNMP,
NTP, ...) applied to many switches. Build one switch the way you want it,
save it as a template, and adopt the others with it:

```sh
unicli template save workgroup wg-proto --names wg-sw-{n} -d "workgroup switch"
unicli template show workgroup                     # the JSON; edit and reload with:
unicli template load workgroup -f workgroup.json
unicli adopt --template workgroup 10.0.0.31 10.0.0.32 ac:8b:a9:00:00:33 ...
unicli template apply workgroup wg-sw-4 --dry-run  # to a switch already adopted
unicli template list ;  unicli template remove workgroup
```

Port rules are keyed `"*"` (every port), `"N"`, `"N-M"` or `"N,M"`, and
the more specific key wins:

```json
{"description": "workgroup switch", "name": "wg-sw-{n}",
 "config": {"vlans": {"1": {"name": "default"}, "20": {"name": "iot"}},
            "stp": {"priority": 32768},
            "ports": {"*": {"native_vlan": 1, "tagged": [20], "poe": "auto"},
                      "21-24": {"native_vlan": 20, "tagged": "none"},
                      "26": {"name": "uplink", "tagged": "all"}}}}
```

The template is merged onto the switch's own configuration. Settings it
leaves out stay as they are, and so does a switch's management address,
since a template never sets a static one. `{n}` in the name pattern is the
next unused number and `{mac}` is the end of the MAC. A UniFi switch gets
the template on its first full status report, so its first
provisioning is already the template. Easy Smart switches get it at
adoption. Ports a switch doesn't have are skipped with a warning (in
`unicli events`), so one template can also serve a smaller model.

### UniFi access points

A UniFi AP is adopted like a switch (`unicli adopt <ap>`). Its
configuration is small. Its SSIDs come from the site networks, plus any it
has of its own (for a lab AP or an untagged SSID, which site networks,
VLAN 2 and up, cannot express):

```
{"name": "ap-hall", "led": true, "network": {"mode": "dhcp"},
 "ntp": ["0.ubnt.pool.ntp.org"], "syslog": {"host": "", "port": 514},
 "radios": {"2g": {"channel": "auto", "power": "auto", "width": "auto"},
            "5g": {"channel": 36, "power": 20, "width": 80}},
 "ssids": [{"name": "lab", "passphrase": "...", "vlan": 1, "bands": ["2g", "5g"],
            "hidden": false, "security": "wpa2/wpa3"}]}
```

* `security`: `wpa2` (default), `wpa2/wpa3` (transition: WPA3 clients use
  SAE with optional management-frame protection, older ones WPA2) or `wpa3`
  (SAE only, protection required). Site network SSIDs take the same
  setting: `unicli site set 20 --ssid home-iot --security wpa2/wpa3`.
  For WPA-Enterprise see [RADIUS](#radius-wpa-enterprise).
* `isolation`: keep the SSID's clients from reaching each other, on the
  same band or across bands (always on for a guest network's SSIDs).
* `width`: channel width in MHz: 20 or 40 on 2.4 GHz; 20, 40, 80 or 160
  on 5 GHz (160 only where the radio reports it). `auto` keeps the model's
  factory setting (U6-Pro: 20 MHz and 40 MHz). Wi-Fi 6 radios run HE
  modes at that width. 160 MHz on channel 36 covers channels 36-64 and
  waits for the radar check (DFS) after each change.

```
unicli config set ap-hall radios.5g.channel=36
unicli show ap-hall            # radios, SSIDs and clients per SSID
unicli clients ap-hall         # its Wi-Fi clients: SSID, band, signal, VLAN
```

Management stays untagged on the AP's uplink, and tagged SSIDs ride on
VLANs over the same cable, so the switch port must carry them (the default
"all" does). Adoption removes the factory setup SSID and the factory
logins.

#### Wireless mesh

```
unicli mesh on      # site-wide; the backhaul SSID and key are made once
unicli mesh         # each access point: taking part, wired or wireless (via which AP)
unicli config set ap-hall mesh=false   # leave one out
unicli mesh pin ap-attic ap-hall       # preferred parent ('auto' to clear)
unicli mesh adopt ac:8b:a9:12:34:56    # adopt a factory-default AP over the air
unicli mesh off
```

With mesh on, every UniFi access point that takes part offers a hidden,
WPA2-protected backhaul on its 5 GHz radio (it counts as one of that
radio's 8 SSIDs) and keeps a station ready on the same radio. When its
Ethernet link goes down, the firmware joins the nearest backhaul and keeps
working over it, and goes back to the cable when the link returns. This is
UniFi's own mesh (meshv3), set up with the same configuration keys UniFi
Network uses.

- Tagged VLANs cross the mesh: every access point that takes part carries
  the tagged VLANs of all of them over its mesh link, so a parent passes on
  what its children serve.
- A preferred parent is tried first; any other parent still serves when it
  is gone.
- `unicli topology` shows mesh links, and the VLAN path check of `unicli
  site` runs through the parent.
- A factory-default access point with no cable (only power) can be adopted
  over the air. `unicli mesh` lists the ones the meshing access points
  hear. `unicli mesh adopt MAC [PARENT]` has the parents (by default, those
  that hear it) put the mesh SSID, key and this controller's address, for
  that access point only, in their backhaul beacons for 5 minutes (renewed
  while it waits). The access point joins, informs, and is adopted. This
  takes a few minutes: 4.5 and 6.5 minutes in tests.

Tested with two U6-Pros (6.6.73), the child's switch port shut: it came
back over the other within about 90 s (3 ms away), its VLAN 20 SSID reached
the VLAN 20 network behind the parent's cable, and with a pin it joined
the preferred parent's network block. A factory-reset U6-Pro with its port
shut was adopted over the air through the other one.

### Site networks

A site network is a VLAN defined once for the whole site. UniCLI gives
every adopted device its part:

* **router:** a VLAN interface on the trunk port with the router address,
  a DHCP range (dnsmasq or Kea, see DHCP below) and a firewall rule letting the VLAN's clients
  out (to anywhere; tighten it in OPNsense if needed)
* **switches:** the VLAN in their configuration; ports whose tagged
  setting is "all" (the default) carry it
* **access points:** the network's SSIDs, on that VLAN

A **guest network** (`--guest on`) reaches the internet only. On the
router, rules ahead of its pass rule let clients use the router's DNS and
DHCP, then block the router itself (`(self)`: web UI, SSH, every address)
and the private ranges 10/8, 172.16/12 and 192.168/16, which covers the LAN
and the other VLANs. UniFi APs isolate its clients from each other.
`--isolation on` isolates the clients of any one SSID.

```
unicli site add 20 iot --subnet 10.20.0.1/24            # DHCP .100-.199 by default
unicli site set 20 --ssid home-iot                     # move an existing SSID onto VLAN 20
unicli site add 99 test --subnet 10.99.0.1/24 --ssid test-ssid --passphrase -   # create one ('-' asks)
unicli site set 20 --dhcp 10.20.0.50-10.20.0.99
unicli site add 30 guest --subnet 10.30.0.1/24 --guest on --ssid visitors --passphrase -
unicli site list
unicli site status            # per VLAN: each device's part, "converged" when all are in place
unicli site remove 99 --ssid test-ssid                   # take one SSID off
unicli site remove 99         # take the network down everywhere
```

`untagged` is a site network of its own: traffic without an 802.1Q tag,
whatever VLAN each switch port carries it in natively (it is not "VLAN 1").

* **access points:** its SSIDs go out untagged
* **router:** the interface that gets the trunk port's untagged traffic,
  the port's own or the bridge it is a member of (e.g. OPNsense's LAN
  bridge). `--subnet` must be the address that interface already has:
  UniCLI checks it and never changes it, since that could cut the router
  off. `--dhcp` adds a UniCLI range there, and is refused while another
  DHCP range serves that interface (`unicli dhcp takeover` replaces it).
  No firewall rules are added.
* **switches:** not involved (status n/a)

It cannot be a guest network.

```
unicli site add untagged lan --ssid home --security wpa2/wpa3 --passphrase -
unicli site set untagged --subnet 192.168.1.1/24 --dhcp 192.168.1.100-192.168.1.199
```

A UniFi access point generates its whole wireless configuration, so it
serves only SSIDs that have a passphrase; one without is reported as
pending in `site status`. `--security` and isolation per access point:

| | UniFi | Omada EAP (EAP670, fw 1.0.9) |
|---|---|---|
| `wpa2/wpa3` | yes | yes (`psk_version` 4, AES) |
| `wpa3` only | yes | no such mode: reported as pending |
| guest network | isolated SSIDs | the EAP's Guest Network flag (clients isolated, private subnets blocked; DNS and DHCP at the gateway still work) |
| `--isolation` on a normal SSID | yes | not offered by the firmware: reported as pending |
| `wpa2-enterprise` | yes | yes (`wpa_version` 2, AES) |
| `wpa2/wpa3-enterprise` | yes | yes: the firmware's "WPA3-Enterprise" (`wpa_version` 4) is 802.1X with PMF optional, i.e. transition mode |
| `wpa3-enterprise` only | yes | no such mode: set up as transition mode and reported as pending |
| RADIUS servers | up to four of each | the first auth and the first accounting server of the profile |
| `--radius-vlan` | yes | not in standalone mode: reported as pending |
| `--mac-auth` | yes | not in standalone mode: the SSID stays WPA-Personal, reported as pending |

UniCLI turns the EAP's guest flag off again only on SSIDs it created or
turned it on for. A `wpa2` SSID in WPA/WPA2 mode is left as it is.

Omada EAPs can be rebooted and upgraded like the other devices:

```
unicli upgrade EAP670-… --file EAP670v1_1.x.y_….bin [--sha256 …]   # the .bin from TP-Link's zip
unicli reboot EAP670-…
```

The image goes to the access point as its web page sends it (System >
Firmware Upgrade); the access point checks it, refuses another model's
image, the version it runs or an older one, then writes it and reboots
(3-5 minutes, Wi-Fi down meanwhile).
Tested on an EAP670 from 1.0.9 through 1.1.1 and 1.3.6 to 1.3.13, the
path TP-Link's release notes require (1.3.6 cannot be skipped and cannot
be downgraded from); the SSID settings came through each step unchanged.

#### Clients

`unicli clients` lists every host on the site networks, managed by
UniCLI or not, one row per MAC address. It merges:

* the switches' MAC tables (the edge port a host is on; uplinks ignored),
* the access points' client lists (SSID, band, signal, host name),
* the routers' ARP tables (IP address, manufacturer; only on site
  network interfaces, so the WAN and the router's own addresses are left
  out),
* the routers' DHCP leases (IP, host name, dynamic or fixed, expiry),
* the site networks' DHCP reservations and the built-in RADIUS server's
  MAC list (`MAC AUTH`: accepted, and the VLAN it assigns).

Hosts seen in the last day are listed, plus leases, reservations and
MAC-auth entries for hosts not seen; `--max-age` changes the day.
`SEEN` is `now` for a host seen in the last 5 minutes. A host seen only by
the router (behind a switch UniCLI does not manage) shows `via ROUTER`.
`NAME` is the UniCLI device name, else the reservation or MAC-auth name,
else the DHCP or Wi-Fi host name. `VENDOR` comes from the router; a
locally administered (randomized) MAC shows `(random MAC)`; without one
from the router, UniCLI looks the MAC up in the system's IEEE lists if
installed (Debian: `ieee-data`), by the longest registered prefix: the
small MA-M (28-bit) and MA-S (36-bit) blocks name the maker where the
OUI alone only says "IEEE Registration Authority".

```sh
unicli clients --sort vendor,ip          # sort keys: ip (default), mac, name, vendor, vlan,
unicli clients -s signal -r --wifi       #   network, where, link, signal, dhcp, seen, first, expire
unicli clients -n 20 --online            # one site network, hosts seen in the last 5 minutes
unicli --json clients --unmanaged        # leave out UniCLI's own devices; JSON for scripts
unicli clients usw                       # hosts one device saw
unicli clients --at ap-hall              # hosts connected to it now (e.g. before decommissioning it)
unicli clients --at usw:5                # the host(s) on one switch port
```

Hosts without a value for a sort key come last, also with `-r`. `usw`
lists every MAC that device saw (also through its uplink); `--at` lists
only the hosts whose current place is that access point, switch or port.

### Client history

The service records how each host changes, every two minutes (and also
whenever someone opens the full clients view): first seen, address,
moved (access point / SSID or switch port), network (VLAN), name, online
and offline (not seen for 15 minutes, so dozing phones don't flap). The
first snapshot is only a baseline. History is kept for
`history_retention_days` (365).

```sh
unicli clients history                   # every change of the last day (--days N)
unicli clients history 02:00:00:00:fa:01 # one host's changes, the last year
unicli clients new                       # hosts first seen in the last 7 days (--days N), also gone ones
```

### Alerts

Rules turn what UniCLI notices into alerts; an alert stays open until it
is acknowledged, and the same open alert (kind and MAC) is not raised
twice. Every alert goes to the event log, the service log and `unicli
alerts`, and to each notifier. `device-offline`, `backup-failed`,
`firmware-available`, `host-moved` and `config-drift` are on from the
start (`unicli alerts disable KIND` turns one off); the others are off
until enabled:

| Rule | Alerts when |
|---|---|
| `new-host` | a host UniCLI has never seen joins and nothing makes it known: no friendly name, DHCP reservation or MAC authentication entry. Hosts seen before the rule was enabled are known. Options: `--no-random` (leave out private / random MACs), `--network VLAN\|untagged` (repeat; `all` clears) |
| `device-offline` | a device UniCLI manages (switch, access point, router) stops reporting; clients coming and going are in the client history, not alerts. Not while a reboot, firmware upgrade or factory reset UniCLI started is under way. When it reports again, the notifiers get "NAME is back online (offline about N min)" and the alert is acknowledged by itself (`--recovery off`: no message, the alert stays open) |
| `backup-failed` | a configuration backup could not save everything (see Backups) |
| `firmware-available` | newer firmware is out for a device (see Firmware updates); while on, the service checks once a day |
| `rogue-dhcp` | a DHCP server UniCLI does not know answers on a site network. The service runs `unicli dhcp probe` every `--interval` minutes (default 15, 5-1440) on the site networks this host has an address on; any offer from a server that isn't the network's expected one is an alert (with its MAC, vendor, the address and router it offered) |
| `dhcp-down` | the DHCP server a site network should have doesn't answer that check |
| `host-moved` | a host UniCLI has known for a while changes network (VLAN), or a wired host moves to another switch port. Options: `--network-change on\|off`, `--wired on\|off`, `--wifi on\|off` (roaming between access points; off by default, it is normal), `--settle MIN` (default 60): a host that arrived at its old place less than this long ago (or that UniCLI first saw less than this long ago) is not reported, so a laptop moving between docks, or flapping between two ports, does not alert each time. Not for UniCLI's own devices or mesh links |
| `config-drift` | a device's running configuration no longer matches UniCLI's: someone changed it on the device itself (see Configuration drift). Checked every `--interval` minutes (default 60); with `--fix on` UniCLI sends its own configuration again right away |

New hosts are found by the client history snapshot, so an alert comes
within about two minutes (in service mode).

```sh
unicli alerts enable new-host [--no-random] [--network 20]
unicli alerts enable rogue-dhcp [--interval 15]     # and dhcp-down
unicli alerts disable device-offline
unicli alerts enable host-moved --wifi on --settle 30
unicli alerts enable config-drift --interval 30 --fix on
unicli alerts rules                      # rules, notifiers, open count
unicli alerts                            # open alerts (--all: also acknowledged)
unicli alerts ack 3 4 | all | --mac 02:00:00:00:fa:01
unicli alerts notify add webhook https://ntfy.example/unicli --text   # plain text body
unicli alerts notify add webhook https://hooks.example/abc            # JSON (below)
unicli alerts notify add command /usr/local/sbin/unicli-alert         # root only
unicli alerts notify remove 2
unicli alerts test                       # sends a test alert through each notifier now
```

A webhook gets a POST with JSON `{"id", "kind", "message", "text", "mac",
"time", "data", "controller"}` (`text` is the message with a "UniCLI:"
prefix; `data` has the host's IP, own name, vendor, VLAN, network, place
and SSID; `title` is a plain heading for the kind, e.g. "Device offline"),
or with `--text` the text alone with that `Title` header. An ntfy server
also gets a priority (a person on camera or an unknown DHCP server
buzzes most, a firmware notice least) and an icon per kind. Webhook URLs are shown without their path, which often holds a
token; `unicli alerts notify list --show` (or `n` on the TUI Events tab)
shows them in full, with the ntfy server and topic to subscribe to in the
ntfy app, for anyone who may use UniCLI (root and `socket_group`). The
topic is like a password: whoever has it reads the alerts. A command runs as root without a shell, with the same JSON on
stdin and in `UNICLI_ALERT_JSON`, plus `UNICLI_ALERT_KIND`,
`UNICLI_ALERT_MESSAGE` and `UNICLI_ALERT_MAC`; it must be an absolute path
owned by root and not writable by others, and only root may add one
(members of `socket_group` may not). A failed delivery is logged as an
event. Alerts are kept for `history_retention_days`.

In the TUI the top bar shows `! N alerts · A` on every tab while any are
open: `A` (from any tab) lists them, `x` acknowledges the selected one,
`X` all of them, and `!` goes back to the event log.

#### Tapo cameras (no cloud)

TP-Link Tapo cameras (C125, C2xx and others with the "encrypt_type 3"
local login) can be set up and run without the Tapo app, a TP-Link
account or internet access. UniCLI uses the camera's local HTTPS API, as
the open-source projects pytapo, tapo-onboarding and
tapo-cloudless-setup document it.

```sh
# 1. reset the camera (hold its reset button ~5 s): it opens Wi-Fi "Tapo_Cam_XXXX"
# 2. a Wi-Fi card in an isolated network namespace joins it; UniCLI sets the camera up:
unicli camera onboard --ssid iot-ssid [--netns unicli-wifi] [--camera Tapo_Cam_XXXX] [Front door]
unicli camera rtsp "Front door"            # stream URLs + the RTSP/ONVIF account (root)
unicli camera rtsp "Front door" --rotate   # a new RTSP password
unicli config set "Front door" led=off privacy=on motion=on rtsp=on timezone=America/Chicago
unicli reboot "Front door"
```

Setup logs in with the factory password, creates the RTSP/ONVIF account,
sets a random admin password of UniCLI's own, and sends the camera to the
SSID of a site network (WPA2, 2.4 GHz; UniCLI knows its passphrase). It
never binds the camera to a TP-Link account. UniCLI then finds the camera
on the LAN by its MAC and adopts it (if it takes too long: `unicli camera
adopt-onboarded MAC [--ip IP]`). The camera's certificate is pinned at
adoption. A password is checked against the camera's own confirm hash
before it is sent, so a wrong one never counts as a failed login.

Recording to the camera's microSD card:

```sh
unicli config set CAM recording=motion          # off | motion | continuous | schedule
unicli config set CAM motion_sensitivity=high loop_recording=on
unicli config set CAM recording=schedule \
    record_schedule='{"all": ["0000-0700 continuous", "0700-2400 motion"], "sunday": []}'
unicli camera clips CAM [--date 2026-12-17 | --since 3h]   # the recordings on the card
unicli camera download CAM [--since 3d] [--clip N]... [--all] [--dir DIR]   # default: the latest clip
unicli camera delete CAM [--since 3d] --clip N... | --all  # delete downloaded copies (.ts + .wav)
unicli camera sd CAM [--format --yes]                       # card status; format it (erases it)
```

`camera clips` numbers the recordings; `camera download` (root, or a `unicli` group member into a directory they own) saves them
from the camera's media port (8800) as `NAME-YYYYMMDD-HHMMSS.ts` (MPEG-TS
as the camera sends it, H.264) and `.wav` (the G.711 audio, which the
camera puts in the `.ts` under a stream type players skip): `mpv FILE.ts
--audio-file=FILE.wav`. A download runs at about 15x real time over Wi-Fi.
In the TUI: Device tab, Recordings (↑↓ pick, ⏎ download, `a` all not
saved yet, `x` delete a downloaded copy, `p` period: 24 hours, 3 or 7
days); downloads run one after another. UniCLI remembers what it saved
(`camera clips` shows it). The camera cannot delete single recordings
from its card, only format it.

A schedule gives periods per day (`all` or `monday`..`sunday`; a day with
`[]` records nothing). Recording on motion needs motion detection on.
`loop_recording` overwrites the oldest recordings when the card is full.
A new card must be formatted by the camera first. The camera needs a
correct clock to record usefully, and it sets it only by NTP: a camera
cut off from the internet needs the router to answer its NTP requests.
Recording settings UniCLI has not read from the camera yet are left as
they are on it.

Motion alerts and the clip archive (service mode; also in the TUI:
Device tab, "Motion alerts & archive"):

```sh
unicli alerts enable camera-motion --cooldown 10   # on by default: an alert per new motion clip
unicli alerts enable camera-motion --person on     # only clips in which the camera saw a person
unicli alerts enable camera-motion --image on      # send a picture with the alert (needs ffmpeg)
unicli camera picture CAM [--clip N] [--dir DIR]   # the picture an alert would send, as a .jpg here
sudo unicli camera archive on [--dir /var/lib/unicli/clips] [--keep 30] [--min-free 2]
unicli camera archive                              # settings, clips and GB per camera
```

Every 30 seconds the service reads each camera's recordings list. A new motion
clip raises a `camera-motion` alert, sent to the alert notifiers (at most
one per camera every `cooldown` minutes; clips that were there before are
not news). The camera must record on motion. The camera's detection log
tells which clips had a person in view: `camera clips` and the TUI show
them as `person` instead of `motion`, the alert says "person at", and
`--person on` alerts only for those (person detection must be on in the
camera; it is by default).

With `--image on` the service fetches the first 20 seconds of the clip and
sends the frame that differs most from the scene's background (where
someone walks through, not the empty room the clip ends on): to ntfy as an
attachment, to JSON webhooks as base64 in `image`, and to a command as a
file named in `UNICLI_ALERT_IMAGE`. Other text webhooks get the text only,
and so does any notifier when the picture fails. It needs `ffmpeg` on the
controller, which the root service runs as `nobody` with the clip on a pipe.
The picture leaves your network: on ntfy.sh, anyone with the topic can
open it while the server keeps it (a few hours). With the archive on, each
finished clip is downloaded to `DIR/CAMERA/YYYY-MM-DD/` (from the day before
it was turned on; after a service outage it catches up to 7 days back),
and deleted after `--keep` days. It pauses while the disk has less than
`--min-free` GB free; a clip that fails 3 times is given up. Both raise
`archive-failed`. A clip downloaded by hand stays the copy `camera clips`
shows, and the archive never deletes it.

Managed: the status LED, privacy mode, motion detection, time zone, the
RTSP/ONVIF account, recording and reboot (also in the TUI: Device tab). Status: model,
firmware, Wi-Fi signal. Streams: `rtsp://USER:PASS@IP:554/stream1` (high
quality), `/stream2` (low); ONVIF on port 2020. Drift checks compare the
camera's settings with UniCLI's.

Notes: firmware updates come only through TP-Link's cloud (the camera
fetches them itself). A camera set up by HomeKit or the Tapo app has an
admin password UniCLI cannot know: reset it first. Newer firmware with
the SPAKE2+ login (error -40211) needs the TP-Link cloud and is not
supported. Keep the camera off the internet with a router rule if it must
never reach it.

#### GL.iNet KVMs

The `glkvm` driver (add it to `drivers`) manages GL.iNet IP KVMs such as the
Comet (GL-RM1). Their firmware is PiKVM's kvmd with GL.iNet additions.

```sh
sudo unicli adopt 192.168.1.50 --driver glkvm --password -     # its web password
unicli kvm status glkvm-62e3        # HDMI signal, USB link, ATX power, virtual media, health
unicli kvm snapshot glkvm-62e3 -o screen.jpg
unicli kvm media glkvm-62e3 connect installer.iso [--flash]   # or: eject
unicli kvm jiggler glkvm-62e3 on|off
unicli kvm power glkvm-62e3 on|off|force-off|reset            # with the ATX board only
unicli reboot glkvm-62e3
unicli firmware check               # asks the KVM whether GL.iNet has newer firmware
```

* **Login.** UniCLI sends the login with every request (kvmd's
  `X-KVMD-User` / `X-KVMD-Passwd` headers) and never opens a session, so
  someone using the KVM's own page is not disturbed.
* **Certificate.** The KVM's self-signed certificate is pinned at adoption.
* **Status.** It is polled every minute and shown in `unicli kvm status`
  and on the device's page in the web interface. It covers:
  * the HDMI capture: signal, resolution, and whether someone is watching
  * the USB link to the computer: keyboard and mouse
  * the ATX power board, if fitted
  * the virtual media images
  * CPU, memory and temperature
* **The KVM's settings stay its own.** UniCLI changes none of them, so
  there is no configuration drift to check.
* **Screenshots.** A screenshot needs an HDMI signal. With the computer
  off or asleep, the KVM has no picture to give.
* **Firmware.** Upgrades are done on the KVM's own page.
* **Virtual media and jiggler.** `unicli kvm media DEVICE connect IMAGE
  [--flash] | eject` presents an image already stored on the KVM to the
  computer, as a USB CD-ROM or a flash drive. `unicli kvm jiggler DEVICE
  on|off` makes small mouse moves that keep the computer awake. Both have
  buttons on the web page.
* **Capture idle.** kvmd starts the HDMI capture for its first viewer, so
  after the KVM restarts the signal shows as unknown until someone opens
  the stream.
* **Restarts.** The KVM reports no uptime, so only reboots done through
  UniCLI appear in its events.

#### Configuration drift

UniCLI knows the configuration it sent; drift is a device that runs
something else because it was changed on the device itself (its web page,
SSH, a factory reset of one setting). `unicli drift` reads each device's
running configuration back and compares:

| Devices | What is compared |
|---|---|
| UniFi switches and access points | the running `/tmp/system.cfg` (over SSH) with the one UniCLI renders, key by key; secrets (passwords, keys, PSKs) are never shown, only that they changed |
| RTLPlayground, Easy Smart | the polled VLANs, port membership, PVIDs, LAGs, mirroring and other settings UniCLI sets, with UniCLI's plan |
| OPNsense, Omada EAP | the site networks' state on the device (VLAN interfaces, addresses, DHCP ranges, firewall rules; SSIDs, security, VLANs) |

```sh
unicli drift                     # every adopted device (or: unicli drift DEVICE)
unicli drift --last              # what the last check found, asking no device
unicli drift DEVICE --fix        # send UniCLI's configuration again (= unicli config provision)
```

A device still applying UniCLI's own change is not checked ("applying"),
nor is an offline one. To keep a change made on the device, make it in
UniCLI too; otherwise UniCLI puts its own back at the next provisioning.
The service checks every hour (the `config-drift` alert rule; `--fix on`
re-sends automatically); one alert per new difference. In the TUI: Device
tab, "Check for drift". `unicli drift` exits with 3 when a device drifted.

#### Metrics (Prometheus)

```sh
unicli metrics                                   # the metrics, once (service or on-demand)
unicli metrics config --listen 127.0.0.1:9131    # the service serves http://127.0.0.1:9131/metrics
unicli metrics config --token "$(openssl rand -hex 16)"   # then require Authorization: Bearer TOKEN
unicli metrics config --listen off               # stop (the default)
```

Off by default; only root may turn it on (it opens a network port).
`:9131` listens on every address: use a token then. The metrics: per
device `unicli_device_up`, `_uptime_seconds`, `_cpu_percent`,
`_memory_percent`, `_temperature_celsius`, `_poe_used_watts`, `_in_sync`,
`_firmware_update_available`, `_config_drift` (labels device, mac, model,
role); per port `unicli_port_up`, `_speed_mbps`, `_poe_watts` and the
counters `_{rx,tx}_{bytes,packets,errors,dropped}_total` (labels device,
port, name); `unicli_ap_clients` (device, band), `unicli_network_hosts_online`
(network, vlan), `unicli_alerts_open` (kind),
`unicli_backup_last_timestamp_seconds`, `unicli_backup_last_ok` and
`unicli_info`. No client MACs, addresses or host names are exported.
A Prometheus job:

```yaml
scrape_configs:
  - job_name: unicli
    scrape_interval: 30s
    authorization: {credentials: TOKEN}     # when a token is set
    static_configs: [{targets: ["127.0.0.1:9131"]}]
```

#### Firmware updates

```sh
unicli firmware check            # look it up now (or: unicli firmware check DEVICE)
unicli firmware                  # the last check
unicli alerts enable firmware-available   # check daily and alert
```

In the TUI a `↑` after the version on the Devices tab marks newer
firmware, the Device tab's "Upgrade firmware" shows the version, and its
form comes with the download URL and SHA-256 filled in. A device
upgraded since the last check counts as up to date (and its alert is
acknowledged). It lists each device's running and latest firmware, and for each device
with newer firmware the `unicli upgrade ... --url ... --sha256 ...`
command that installs it. It installs nothing itself. Where it looks:

| Devices | Source |
|---|---|
| UniFi | Ubiquiti's public firmware list (fw-update.ubnt.com, release channel): one request for all models, kept 6 hours |
| OPNsense | the router's own update status (System > Firmware); the router checks its mirror itself, on its schedule or with its Check button, and UniCLI only reads the answer |
| Omada, Easy Smart | none: TP-Link publishes no machine-readable list; see TP-Link's support page for the model |
| RTLPlayground | none: a local build |

**Who downloads the image.** With `--url`, by default the controller
downloads the image once, checks its SHA-256 (when given), keeps it and
serves it to the devices from its own HTTP server. The same file goes to
any number of devices, so ten identical access points cost one download
upstream, and devices without internet access (a lab network) can still
be upgraded from a vendor URL. Only the controller needs internet access.

```sh
unicli upgrade ap1 ap2 ap3 --url URL --sha256 SUM   # one download, then all three
unicli upgrade ap1 --url URL --fetch device         # this time the device downloads it itself
unicli firmware config                     # who downloads (controller|device), images kept
unicli firmware config --fetch device      # devices download URLs themselves (the old behaviour)
unicli firmware config --keep 10           # downloaded images kept (default 5, least recently used go first)
unicli firmware cache                      # the downloaded images: size, when, from where
```

Images are reused by SHA-256 (or, without one, by URL). Concurrent
upgrades of the same image wait for one download. With several devices
`unicli upgrade` queues them all at once, so they flash at the same time;
upgrade in batches if they must not all be down together. The TUI's
upgrade form has the same "downloaded by" choice, preset from this setting.

UniCLI looks things up online only when you run `unicli firmware check`
or the `firmware-available` rule is on (it is by default: `unicli alerts
disable firmware-available` keeps UniCLI offline), and sends nothing about the
network (a plain GET of the public list). Tested: it found 8.8.16 for the
lab's U6-Pros (running 6.6.73) and the USW-Lite-8-PoE up to date.

#### Backups

The service backs up every adopted device's configuration on a schedule
you set (by default daily at 03:30, keeping the last 14), and
`unicli backup now` does it at once. Each backup is a folder
`YYYYmmdd-HHMMSS` holding, per device:

- `NAME.unicli.json`: UniCLI's configuration of the device (what
  `unicli config load` takes), for every device, even an offline one;
- what the device itself gives: the router's whole `config.xml` (the
  same file as System > Configuration > Backups), a UniFi device's
  `system.cfg`, an Easy Smart switch's `config.cfg` (what its web page's
  Backup button saves and Restore takes), an RTLPlayground switch's
  `startup.cfg` (its startup configuration), an Omada access point's
  `controller-config.json` (in controller mode: the configuration UniCLI
  sends it) or `settings.json` (standalone: device, radio and SSID
  settings as its web interface shows them);

plus `unicli-state.db.gz`, a gzipped, consistent copy of UniCLI's
database (device keys, RADIUS users, site networks, history, settings) and
`manifest.json`. They hold secrets: the folders are 0700 and the files
0600, root's.

```sh
unicli backup                                 # the schedule and the backups kept
unicli backup now [DEVICE...]                 # back up now (default: as configured)
unicli backup show [BACKUP]                   # what one holds (default: the latest)
unicli backup restore DEVICE [BACKUP] --yes   # put UniCLI's configuration of it back and send it
unicli backup config --schedule daily --at 02:15 --keep 30
unicli backup config --schedule hourly --every 6
unicli backup config --schedule off           # only unicli backup now
unicli backup config --devices USW-Lite-8-PoE,OPNsense   # or --devices all
unicli backup config --state no               # leave UniCLI's database out
unicli backup config --dir /srv/backups/unicli   # root only
```

A daily backup that the service missed by more than 6 hours (it was not
running) waits for the next day rather than running at an odd hour. Once
more than `--keep` backups exist, the oldest are removed. `restore`
restores UniCLI's configuration of a device, which it then sends to the
device as any change. A device reset to factory defaults has its
default name again; the name it had in the backup still finds it
(`unicli backup restore lab-ap`). The device's own files (`config.xml`,
`system.cfg`) are for reference or a manual restore on the device. To
restore the whole controller: stop the service, `gunzip` the database
copy in place of `/var/lib/unicli/state.db`, start it. A backup that
could not save everything (a device offline or unreachable) is an event
and, with the `backup-failed` alert rule enabled, an alert. Tested: a
backup of the lab devices and the router takes 2 s and 5 MB, nearly all
of it the database with its client history. Restore drill, done live on
a lab U6-Pro: backup, factory reset (`unicli forget`), adopt it again,
`unicli backup restore`: name, SSIDs and mesh settings back, identical
configuration, a client joined.

Actions on one host, by MAC; UniCLI looks the rest up in the same view:

```sh
unicli clients reserve 02:00:00:00:fa:01            # its current address, on its network, named after it
unicli clients reserve 02:00:00:00:fa:01 192.168.1.50 --name printer -n untagged
unicli clients unreserve 02:00:00:00:fa:01          # from whichever network has it
unicli clients internet 02:00:00:00:fa:01 off       # no internet (needs a reservation); on: again
unicli clients mac-auth 02:00:00:00:fa:01 [--vlan 20|none] [--name NAME]   # RADIUS MAC rule
unicli clients no-mac-auth 02:00:00:00:fa:01        # also ends its sessions
unicli clients name 02:00:00:00:fa:01 Living room TV  # a friendly name
unicli clients unname 02:00:00:00:fa:01
```

A host without internet (an OPNsense router) may still ask the router for
DNS, DHCP and the time, and reach its own network and multicast (service
announcements such as mDNS, which HomeKit uses; on a bridged LAN the
router filters between its ports too); the rest is blocked. Its time queries
to any server are redirected to the router's ntpd, so a camera that only
sets its clock from internet time servers keeps the right time. The rules
go by the host's reserved address (`unicli clients reserve` first; a new
reserved address moves the rules), and the block is IPv4 only: the
router's status turns to an error if the host gets an IPv6 address.

A friendly name is UniCLI's own label for a MAC (up to 64 characters,
spaces allowed): it is shown instead of the host's own name in the
clients view, its history, alerts and the TUI, and the host's own name
stays visible in its details. It isn't sent to DHCP or DNS (use
`reserve --name` for that). Naming a host makes it known: its open
new-device alert is acknowledged. UniCLI's own devices are named in their
configuration instead.

`reserve` uses the DHCP reservations of the site networks (as `unicli dhcp
reserve`), so the router serving that network gets it; the address must be
in the network's subnet and not reserved for another MAC, and the name is
made a valid host name. `mac-auth` adds or changes the host's entry in the
built-in RADIUS server's MAC list (as `unicli radius mac`), named after the
host; changing its VLAN ends its current sessions so it gets the new one.

#### DHCP

```
unicli dhcp                          # every site network: its DHCP servers, warnings
unicli dhcp reserve 20 02:00:00:00:fa:01 10.20.0.20 printer   # a fixed address
unicli dhcp unreserve 20 02:00:00:00:fa:01
unicli dhcp probe                    # which DHCP servers actually answer on each site network
unicli dhcp probe 20                 # one network; or any interface of this host: --interface enp1s0.20
unicli dhcp takeover untagged        # show how UniCLI would take over the router's own range
unicli dhcp takeover untagged --yes  # ... and do it
unicli config set ROUTER dhcp_server=kea   # or dnsmasq (the default): move UniCLI's ranges
```

UniCLI reads every DHCP range on the router, in dnsmasq and in Kea, its
own and the router's own, and maps them to the site networks. `unicli
dhcp` (and `site status`) warns when a network has no DHCP server it
knows of, several, or one that is configured but not running (service
stopped or disabled, or Kea not listening on that interface).

That is what the routers are configured to do; `unicli dhcp probe` checks
what actually answers. From this host's interface on each site network
it sends one DHCPDISCOVER from a made-up, locally administered MAC (the
same one each time, so switches learn one MAC; it is left out of the
clients view) and
lists every offer (server, its MAC, the address, router, DNS and lease
time) for 5 seconds (`--wait`). It never sends a REQUEST, so no lease is
taken. It warns about a server UniCLI does not know of (a forgotten or
rogue one), several answering, an expected one that stays silent, no
answer at all, and networks this host has no address on (probe those
with `--interface`, e.g. a VLAN interface). Exit status 3 with warnings.
Tested on the home LAN (only the router answered) and the lab interfaces. The
`rogue-dhcp` and `dhcp-down` alerts run it on a schedule. Tested live with
a throwaway dnsmasq on this host answering only the probe's MAC: alerted
on the first check.

`dhcp_server` picks the router's DHCP server for UniCLI's ranges and
fixed addresses. Changing it migrates them: UniCLI removes its own from
the old server first, then makes them on the new one, so two servers
never hand out the same pool: UniCLI first saves its ranges on the new
server, so if the router refuses them the old one keeps serving. Then it
stops the old server and starts the new one, a gap of a few seconds. Kea
subnets offer the router's address as gateway and DNS, as dnsmasq does,
and ping an address before offering it. Leases are not copied, and the
ping keeps Kea from offering an address a client still holds from
dnsmasq. Kea's lease time is its own setting (4000 s by default; UniCLI's
dnsmasq ranges use dnsmasq's default of one day). UniCLI enables Kea when
it first needs it, and disables it again only if UniCLI enabled it and no
subnet is left. Only Kea and dnsmasq are supported. ISC DHCP is
end-of-life.

`unicli dhcp leases [VLAN|untagged]` lists every lease the routers hand
out now, from dnsmasq and Kea alike: site network, IP, MAC, hostname,
the UniCLI device with that MAC, where UniCLI last saw it (access point,
or switch and port), time left, and whether it is a fixed address.
`unicli dhcp log [MAC|IP|TEXT] [--follow] [--limit N]` shows the
servers' recent activity (discover, offer, request, ack, nak, release,
...) as one timeline in local time; `--follow` keeps printing new
events. Both only read from the router; how far back the log goes
depends on the router's log rotation.

Tested on OPNsense 26.7 with the LAN: takeover on dnsmasq, then to Kea
(offers with gateway and DNS, fixed addresses, a full lease) and back.

`takeover` brings a range the router serves on a site network under
UniCLI, keeping its pool (clients keep their addresses) and its fixed
addresses. A fixed address with settings UniCLI does not model (a domain,
aliases, tags, its own lease time) is left as it is on the router. DNS-only
host entries are not touched.

#### Omada controller mode (in development)

Instead of editing an EAP's standalone settings, UniCLI can adopt it the
way TP-Link's Omada controller does and send it its whole configuration.
That brings what standalone mode lacks: `wpa3-enterprise` only (CCMP-128,
PMF required), `--radius-vlan optional`, `--mac-auth`, per-SSID
`--isolation`, and every server of the RADIUS profile.

```
# /etc/unicli/config.toml (above any [section])
omada_controller = true
omada_cert_dir = "/etc/unicli/omada"   # controller-chain.pem, controller-key.pem

unicli omada-mode EAP670-… controller --yes
unicli omada-mode EAP670-… standalone --yes   # releases it: it resets to factory settings
```

The access points accept only a controller certificate chain signed by
TP-Link's CA; UniCLI does not ship one. `omada_cert_dir` must hold one you
are entitled to use (as TP-Link's own controller software installs it).

Only access points switched to controller mode are invited (UDP 29810);
they connect back over TLS (TCP 29814), prove they know the AP's login
and check UniCLI's, then take the configuration. **Adoption resets the
access point's own settings**: from then on it runs only what UniCLI sends,
and its local login is a random one UniCLI keeps for it (`unicli login
DEVICE` shows it; every device's own login is shown the same way, and
each showing is logged as an event). Any change to
the site networks or RADIUS profiles reaches the access point as TP-Link's
controller resynchronises one: UniCLI drops the connection, the access
point comes back within a few seconds asking to rebuild, and gets the whole
configuration in the answer (about a minute in all; radios restart, clients
reconnect). Status, clients and their VLANs come
from the reports the access point sends every few seconds. SSH on a managed access point is kept off. An access point that
loses its connection (a UniCLI restart, a network blip) comes back on its
own and keeps running; if its configuration has changed meanwhile it gets
the new one, otherwise nothing is resent. Locate, reboot and upgrade work as usual (`unicli locate|reboot|upgrade`):
locate turns itself off after 10 minutes, and for an upgrade the access
point downloads the image itself from UniCLI over HTTPS (TCP 8044, a random
link per upgrade, with the same certificate as the manage port).
`unicli omada-radio DEVICE 5g --dfs off` keeps the automatic 5 GHz
channel off radar-detection (DFS) channels, which otherwise stay silent for
1-10 minutes after every radio restart (the allowed list comes from the
access point's own channel report). Daylight-saving changes reach the access point without a restart, and
`unicli show` counts its Wi-Fi clients per band. `wpa3` personal
(SAE only) and `--radius-vlan required` have no setting on these access
points and are refused.

Built from TP-Link's protocol (Omada Network Application 6.4); tested
against a simulated access point and an EAP670 (firmware 1.3.13), which was
moved from standalone to controller mode with its SSIDs and clients kept.

### RADIUS (WPA-Enterprise)

An enterprise SSID has no passphrase. The access points send each client
to the servers of a RADIUS profile:

```
unicli radius add office --auth 10.0.0.5 --auth 10.0.0.6 --acct 10.0.0.5 --secret -
unicli radius list
unicli site add 40 corp --subnet 10.40.0.1/24 --ssid corp --security wpa2/wpa3-enterprise --radius office
unicli site set 40 --ssid corp --radius-vlan optional     # the server may move a client to another VLAN
unicli radius set office --auth 10.0.0.7 --secret -      # new servers/secret reach every AP using it
```

* `--security`: `wpa2-enterprise` (802.1X, WPA-EAP), `wpa2/wpa3-enterprise`
  (WPA-EAP and WPA-EAP-SHA256, management-frame protection optional) or
  `wpa3-enterprise` (WPA-EAP-SHA256, protection required).
* `--auth`/`--acct`: up to four servers each, tried in order (ports 1812
  and 1813 unless given). The APs talk to them from their own management
  address, so each server needs the APs (or their subnet) as clients with
  the same secret. The AP's name is sent as NAS-Identifier.
* `--radius-vlan`: `off` (default) keeps every client on the SSID's VLAN;
  `optional` puts a client on the VLAN the server returns
  (`Tunnel-Type = VLAN`, `Tunnel-Medium-Type = IEEE-802`,
  `Tunnel-Private-Group-Id = 20`); `required` rejects clients the server
  gives no VLAN. Those VLANs must reach the AP (make them site networks).
  `unicli clients` shows the VLAN the client actually got.
* `--mac-auth on` (with `--radius PROFILE`) makes the AP check each
  client's MAC address with the RADIUS server before it may join (on
  WPA-Personal SSIDs as well as enterprise ones). The server can put the
  client on a VLAN, as above. With the built-in server the accepted MACs
  are `unicli radius mac add`. `--mac-auth off` drops the profile of a
  WPA-Personal SSID again.
* An AP's own SSIDs take `"security"`, `"radius"`, `"radius_vlan"` and
  `"mac_auth"` too.
* A profile in use cannot be removed. Secrets are stored like SSID
  passphrases and never listed.

With PEAP or TTLS the VLAN attributes are in the inner reply; the server
has to copy them to the outer Access-Accept (FreeRADIUS:
`use_tunneled_reply = yes` in the `peap`/`ttls` sections of `mods-enabled/eap`).
Omada EAPs use only the first server of each kind (the firmware has room
for one); accounting sends interim updates every 10 minutes. The EAP's
NAS-Identifier is its own (`TP-Link:<mac>`).

### Built-in RADIUS server

UniCLI can run FreeRADIUS itself, so enterprise SSIDs need no separate
server (`apt install freeradius`; leave the package's own `freeradius`
service disabled):

```
unicli radius server enable [--listen 192.168.1.10,10.77.0.1]
unicli radius user add alice                  # asks for the password
unicli radius user add bob --vlan 20          # the server puts bob on VLAN 20
unicli site add 40 corp --subnet 10.40.0.1/24 --ssid corp --security wpa2/wpa3-enterprise \
    --radius local --radius-vlan optional
unicli radius mac add 00:11:22:33:44:55 --name printer [--vlan 30]   # MAC authentication
unicli site set 30 --ssid iot --radius local --mac-auth on               # ... on Wi-Fi
unicli radius cert issue laptop [--vlan 20]   # EAP-TLS: writes laptop.p12 and prints its password
unicli radius cert revoke laptop
unicli dot1x usw --enable --radius local --dynamic-vlan on
unicli port usw 5 --dot1x mac_based
unicli radius server                          # status, clients, recent logins
unicli radius ca > unicli-radius-ca.pem       # for devices that check the server
```

* `enable` starts the `unicli-radius` unit (`uniclid radius`). It reads
  UniCLI's state every few seconds, writes a FreeRADIUS configuration to
  `/run/unicli-radius` (group `freerad`, which freeradius drops to) and
  restarts freeradius when it changes.
* The profile `local` points each access point at this host's address on
  the route to it, with a secret UniCLI generated. The RADIUS clients are
  the adopted UniFi and Omada devices, each from its own address; nothing
  else gets an answer. `--listen` defaults to this host's addresses towards
  them; `unicli radius server` shows a device the server does not listen
  for.
* Users log in with PEAP or TTLS and MSCHAPv2. UniCLI stores only the NT
  hash of the password (what MSCHAPv2 needs), never the password itself.
  `user set NAME --password` changes it; `--vlan none` drops the VLAN.
* The server certificate comes from UniCLI's own CA (EC P-256, valid 5
  years; the CA 10). `server new-cert` replaces both; `server --cert F
  --key F --ca F` installs your own. Devices either trust the CA
  (`unicli radius ca`) or must be told not to validate the server.
* EAP-TLS: `cert issue NAME` makes a client certificate (EC P-256, 730
  days or `--days`) for the device to log in with, identity NAME. It is
  written as `NAME.p12`, a PKCS#12 file protected by the printed password
  that also holds the server's CA (`--format pem` writes PEM instead).
  UniCLI does not keep the private key. The certificates come from a
  separate client CA, created on first use, whose key stays in UniCLI's
  database; the server accepts no other client certificate, even with a
  server certificate of your own. The identity must be the certificate's
  name. `cert revoke` puts the certificate on the revocation list the
  server checks; issuing again for the same name revokes the old one.
  `--vlan` and `cert set NAME --vlan` work as for users. Tested with
  wpa_supplicant (checking the server against `unicli radius ca`):
  accepted with its VLAN, rejected after revocation, and rejected with
  another identity.
* Switch ports: users log in with 802.1X (PEAP/TTLS as above) on ports in
  `auto` or `multi_host` mode. Tested on a USW-Lite-8-PoE (7.6.11) with a
  wired wpa_supplicant client (PEAP/MSCHAPv2, server checked against
  `unicli radius ca`): blocked (no DHCP) until it logged in, accepted,
  rejected with a wrong password, and moved to its RADIUS VLAN with
  `--dynamic-vlan on`. Right after 802.1X is switched on, the switch's
  authenticator can take a minute before it forwards logins; the first
  attempt may fail and the client's retry succeeds. On `mac_based` ports the switch
  authenticates the client's MAC address at once (UniFi switches send it
  as user name and password, `AABBCCDDEEFF`, with PAP): a MAC added with
  `radius mac add` is accepted, with its VLAN if it has one (and the
  switch has `--dynamic-vlan on`); any other is rejected and the port
  stays closed to it. Tested on a USW-Lite-8-PoE (7.6.11) with an access
  point on the port: accepted, moved to VLAN 20, and rejected once removed.
* Removing a user or MAC, revoking a certificate, or changing its VLAN
  ends its sessions: UniCLI remembers where each login was accepted (for
  30 days) and clears it there over device SSH: on a UniFi switch the
  port's authentication session (`clear authentication sessions mac`),
  so the port closes to the client until it logs in again; on a UniFi AP
  the station's cached key is dropped (hostapd `pmksa_flush` on the
  interfaces that hold one: other stations there just log in fully next
  time) and it is deauthenticated, so it must log in again instead of
  rejoining with PMKSA caching. The command reports it
  ("ended the session of bob (aa:bb:…) on usw port 6 (user removed)"),
  and so do the events. Without that (no SSH, or other vendors) the switch
  keeps the client in until its link drops or it is idle for 5 minutes,
  as port re-authentication is off. A changed password does not end
  sessions. Tested on the USW-Lite-8-PoE: a MAC and a PEAP user were cut
  off within two seconds of removal; and on a U6-Pro (WPA2-Enterprise,
  PEAP): disconnected within a second, its reconnects rejected. With PEAP/TTLS the events name the
  inner user ("accepted bob (as anonymous) …").
* Also tested through an Omada EAP670 (firmware 1.0.9, WPA2/WPA3-Enterprise
  pointed at the built-in server): PEAP and EAP-TLS clients accepted.
* Wi-Fi MAC authentication (`--mac-auth`, see above) uses the same list.
  Tested on a U6-Pro with a WPA2-Personal SSID: rejected when unknown,
  accepted onto VLAN 20, and onto the SSID's VLAN without one.
* Logins are controller events (`unicli events`): "accepted bob
  (aa:bb:…) via lab-ap", "rejected eve …: wrong password", "accepted MAC
  00:11:22:33:44:55 (printer) on usw port 5", "rejected MAC … via lab-ap:
  unknown MAC address", "rejected laptop …: certificate revoked".
* A configuration freeradius refuses is checked before it replaces the
  running one, so a bad change leaves the server running as before (an
  event says why).
* `server disable` stops it; not while an SSID uses `local`.
* Not yet: 802.1X on Omada or Easy Smart switches; MAC authentication on
  the Omada EAP (not in its standalone mode).

`site add/set/remove` wait until every device has applied the change and
then print the status; the exit status is 3 if something did not converge.
The TUI's Networks tab shows the same status.

### Shared site key (optional)

By default each controller makes its own secrets: a random key per device
at adoption (every inform is encrypted with it), and a random SSH login
pushed to its devices. A switch adopted by one controller is then
unreadable to every other controller until it is factory reset.

With a site key, both are derived from one shared secret instead (HMAC of
the key and the device MAC, and of the key alone for the SSH login).
Every controller holding the same key file can then read and manage any
device adopted by any of them, with no database syncing. This is for
setups like identical, self-contained pods whose switches get swapped
around:

```sh
sudo uniclid site-key generate            # once: writes /etc/unicli/site.key (mode 600)
# copy that file to every pod controller, keeping it mode 600, and add to each config.toml:
#   site_key_file = "/etc/unicli/site.key"
sudo systemctl restart unicli
sudo unicli status                        # site_key fingerprint: must match on all pods
```

* **A switch that arrives from another pod** informs with the site key.
  The pod takes it over ("uses the site key: taken over") and provisions
  its *own* configuration: the one it has stored for that switch, or a
  fresh default for a switch it has never seen. With `site_adopt = false`
  it is listed as pending until you run `unicli adopt`.
* **The controller address must be the same on every pod** (for example
  `inform_host = "10.77.0.1"` on each pod's own management network). A
  switch keeps informing the address it was given, so a moved switch can
  only reach the new pod if that pod has the same address.
* **Switches adopted before the key was enabled** are moved to it
  automatically while they are connected ("rekeyed"). Their old key keeps
  working until the switch confirms. The SSH login also changes to the one
  derived from the key, which reprovisions each switch once.
* **Changing the key** works the same way: connected switches are re-keyed
  to the new one. A switch that is off during the change still has the old
  key and needs a factory reset.
* **Turning the option off** leaves switches on the derived key. That keeps
  working, because the controller stores each device's key. The SSH login
  goes back to this controller's own random one.
* **Security:** the key file is the master key for every device of every
  controller that shares it. Anyone holding it, or root on any of those
  machines, can control them all. uniclid refuses to start if the file is
  readable by group or others. `unicli ssh-creds --password` is disabled
  while a site key is in use, because the login comes from the key.

## How it works

Devices are known by their MAC, not their address. Each status a polled
device sends must name an identifier it named before (its MAC, its NICs'
hardware MACs for a router, whose bridge MAC is made up and can change, a
camera's hardware ID); an answer from another device at the address is not
taken as the device's (event "another device answers at …"). A device that
stopped reporting is followed by its MAC: when a sighting with an address
(a device's client list, the router's ARP table or DHCP leases) shows it
somewhere new, it is polled there and taken only if it proves the same.
A router is kept under one of its own NICs' MACs: a bridge's MAC (often
the LAN's) is made up and can change. A router adopted under one is moved,
with its history and backups, when the service starts.

* **Inform protocol**: HTTP POST of a `TNBU` packet (40-byte header, then
  AES-128-CBC or AES-GCM encrypted JSON, zlib- or snappy-compressed).
  Factory devices use the key `md5("ubnt")`. The controller replies with
  `noop`, `setparam` (`mgmt_cfg` / `system_cfg`), `cmd`, `reboot`,
  `upgrade` or `setdefault`. See `unicli/drivers/unifi/inform.py`.
* **Adoption**: SSH in with the factory login, save the device's factory
  `default.cfg` and a full `mca-dump`, then `mca-cli-op set-inform`. On the
  first inform the device gets a new random authkey (it switches to
  AES-GCM). Once it uses that key, it is provisioned.
* **Provisioning**: `unicli/drivers/unifi/syscfg.py` renders the desired
  configuration (`unicli/devcfg.py`) over the factory baseline. The config version is a hash
  of the rendered config. The device reports the new version even when it
  rejects `system_cfg`, so after every push the controller checks over SSH
  that the device stored exactly what was sent. If not, it logs a
  `provision_failed` event and does not loop.
  `mgmt_cfg` announces the controller's `capability=notif,fastapply-bg`:
  with `fastapply-bg` the device's `mcad` runs the apply in the
  background. Without it, `mcad` waits for `syswrapper.sh apply-config`,
  which itself waits on `mcad` (`mca-ctrl -t clear-safe-mode`) until that
  gives up: a change took ~65 s on a USW-Lite-8-PoE (applied after 5 s,
  then no inform for a minute); with it, 8-11 s, and 6 s on a U6-Pro.
* **Discovery**: devices broadcast on UDP 10001. Firmware 7.x does not
  answer discovery probes, so `discover` listens instead.

### Firmware behaviour found while building this

These are not documented anywhere; they were found with the device and by
disassembling `mcad`/`ubntconf` (MIPS16):

* Controller responses must be **encrypted but not compressed**. The
  firmware ignores the compression flags on replies.
* `mcad` rejects any `system_cfg` that lacks `users.1.status`,
  `netconf.1.status` **or `sshd.status`**. Even the factory default config
  fails this check. The log only says "Unable to write system.cfg or its
  contents are invalid".
* `switch.vlan.<n>` is a **list index**. The VLAN id is
  `switch.vlan.<n>.id`, and entries without `.id` are ignored.
  `switch.port.<p>.pvid` takes the VLAN id.
* PoE values are `auto`, `shutdown` (off), `passive24v` and
  `passthrough`. Anything else silently means `auto`.
* `ubntconf` applies config as a diff against `/tmp/running.cfg`. The PVID
  command is only generated when the PVID itself changes.
* Notification informs (`inform_as_notif`) carry no port table. They are
  merged over the last full inform.
* **Access points** (U6-Pro, 6.6) keep management on `br0`, not `eth0`, so
  a switch-style `system.cfg` (`dhcpc.1.devname=eth0`) would cut them off.
  A VAP is `wireless.N` (its radio is `.parent`) plus `aaa.N` (hostapd).
  The first VAP of a radio is `radio.N.devname`; further ones must be
  listed as `radio.N.virtual.M.devname`, or `ubntconf` cannot find their
  radio. A tagged SSID is `vlan.K` (`eth0` + id) and bridge `br0.VID`, with
  `aaa.N.br.devname=br0.VID`; hostapd then puts the VAP in that bridge
  through its own `athX.VID` device. WPA3 is `aaa.N.wpa3.support`,
  `wpa3.transition` and `pmf.status`/`pmf.mode` (1 optional, 2 required);
  the generator writes `sae_password` and `wpa_key_mgmt=WPA-PSK SAE` or
  `SAE`. Width is `radio.N.ieee_mode` (`11nght20/40`,
  `11naht20/40/80/160`); on 11ax radios the firmware runs these as
  `11GHE*`/`11AHE*`. WPA-Enterprise is `aaa.N.wpa.key.1.mgmt=WPA-EAP`
  plus `aaa.N.radius.auth.M.{ip,port,secret,status}` (and `acct`),
  `aaa.N.dynamic_vlan` (0/1/2) and `aaa.N.nas_identifier`. The generator
  writes `ieee8021x=1` and the server lines only when key 1 is `WPA-EAP`:
  WPA3-Enterprise is key 1 `WPA-EAP`, key 2 `WPA-EAP-SHA256`, transition off
  and PMF required, which comes out as `wpa_key_mgmt=WPA-EAP-SHA256`. With
  `WPA-EAP-SHA256` as key 1, clients associate and are dropped at once
  (reason 2). Dynamic VLANs use `vlan_file` `* athX.#` and `vlan_bridge br0.`,
  so a client on VLAN 20 joins `br0.20` through `athX.20`; the inform's
  `sta_table` reports it as `vlan_id`. Client isolation is `wireless.N.l2_isolation`
  (the driver's `ap_bridge 0` and `isolation 1`). `ubntconf -c FILE -o DIR` compiles a
  config offline, but it still writes `/etc/passwd` and `/etc/hostapd`
  live.
* A device with no reachable gateway considers itself isolated and will
  not apply configuration (see above).
* Device commands that act on a port (`power-cycle`, `clear-counters`)
  read the key `port`, not `port_idx`. `clear-all-counters` fails inside
  the firmware (`api fail: ubnt_clear_counters_all`), so the controller
  clears each port in turn. Counters in the inform payload catch up on the
  device's next stats cycle (20–40 s).
* `upgrade` accepts `url`, `md5sum` and `sha256sum`. The device verifies
  the download before flashing.
* Firmware 7.6 applies `system_cfg` in the background, then writes it to
  flash (`cfgmtd`). It does not inform for about 60 s, so the controller
  does not mark it offline or resend during that window.
* A factory-reset device on the management network informs the controller
  by itself (DHCP option 43 / DNS `unifi`) and can be adopted without SSH.
* **Static → DHCP strands the device.** In fast-apply mode the firmware's
  DHCP plugin only kills `udhcpc` and relies on `init` to respawn it, but
  the earlier change to a static address deleted its `/etc/inittab`
  entry. The device ends up with no IPv4 address (IPv6 link-local still
  works) until it reboots. Before sending such a change, the controller
  uses SSH to start a short-lived guard on the device. Once the new config
  is running, the guard runs the plugin's non-fast start (which restores
  the inittab entry) and `init -q`. If SSH fails, the change is held, and
  an event says why.
* ACL rules need a `.name` key or they are skipped. TCP/UDP rules need
  **both** a source and a destination port (`port` or `port_range`; the
  range `1-65535` means any), or `ubntconf` aborts the whole apply with
  "wrong port format". All rules go into one global list
  (`global_ip_acl` / `global_mac_acl`) applied to every port.
  `switch.port.N.ipacl.in` is parsed but has no effect.
* `switch.lag.N.lacp` accepts `active`, `passive` and `disabled`, but the
  generator only ever emits `lag N mode active`. The LAG takes its VLAN
  settings from its member ports.
* Mirroring is one session; `mirror_port` takes a single source port.
* With `switch.dot1x.status=enabled`, ports without
  `switch.port.N.dot1x.mode` default to `auto` (authentication required).
* After about 90 s without a controller, an adopted device moves to
  *Selfrun* and keeps working. A reboot takes a few minutes when the
  device has no internet, because it first tries `ping.ui.com` and a trace
  upload.
* Omada EAP670 (standalone, fw 1.0.9): SSID edits must look exactly like
  the web page's own (every value a string in the `new` row JSON; numbers
  or booleans crash its web server until a power cycle). WPA-Enterprise is
  `securityMode` 2 with `wpa_version`, `wpa_cipher`, `server`, `port`,
  `wpa_key` and, when `acct_enable` is 1, the `acct_*` fields (left out of
  the form otherwise). Its "WPA3-Enterprise" (`wpa_version` 4) advertises
  only the 802.1X AKM with PMF capable, so WPA2-Enterprise clients still
  join and WPA-EAP-SHA256-only clients find no match.

## Limitations

* Tested on USW-Lite-8-PoE and U6-Pro (clients: RTL8821CE and MT7921AU).
  UniFi APs get WPA2/WPA3 personal and enterprise SSIDs (RADIUS, with
  RADIUS-assigned VLANs; tested with FreeRADIUS and PEAP/MSCHAPv2), VLANs,
  channel, width and power, client isolation. There is no captive portal or
  band steering. The built-in RADIUS server (FreeRADIUS 3.2) does
  PEAP/TTLS with MSCHAPv2, EAP-TLS with its own client certificates, and
  MAC authentication for switch ports and SSIDs.
  UniFi gateways are not supported.
* Link aggregation always uses LACP active mode (the firmware's only
  option). There is one mirror session with one source port.
* 802.1X was verified with real clients (wired and Wi-Fi) against the
  built-in RADIUS server. ACLs were verified against real traffic.
* Going from a static address back to DHCP needs working device SSH (see
  above).
* The control socket is local only; there is no web UI or remote API.
* The inform listener is plain HTTP, as on the stock controller. Payloads
  are encrypted per device, but keep the management network private.

## Layout

```
unicli/controller.py  vendor-neutral core: devices, command queue, stats, API
unicli/devcfg.py      vendor-neutral configuration model and validation
unicli/networks.py    site networks (VLANs for router, switches and APs at once)
unicli/topology.py    physical links between devices and the paths over them
unicli/drivers/       vendor drivers; base.py is the interface
  unifi/__init__.py   UniFi driver: inform handling, adoption, provisioning
  unifi/inform.py     inform packet codec (AES-CBC/GCM, zlib, snappy)
  unifi/discovery.py  UDP 10001 discovery
  unifi/syscfg.py     configuration -> system_cfg / mgmt_cfg
  unifi/ssh.py        UniFi SSH helpers (set-inform, DHCP guard)
  opnsense/           OPNsense driver: REST client, SSH assignment helper
  omada_eap/          Omada access point driver: web API client
  easysmart/          TP-Link Easy Smart switch driver: web interface client
  glkvm/              GL.iNet KVM driver: kvmd HTTPS API client
unicli/server.py      inform HTTP server, control socket, uniclid
unicli/cli.py         unicli (service client / on-demand runtime)
unicli/shell.py       interactive shell and tab completion
unicli/tui/           unicli tui: app.py (tabs, main loop), model.py (polling),
                      ports.py, views.py (tabs), forms.py (dialogs), common.py
unicli/dhcp.py        dnsmasq for the management network
unicli/store.py       SQLite state (/var/lib/unicli/state.db)
unicli/sshutil.py     SSH client, SHA-512 crypt
unicli/sitekey.py     optional shared site key
unicli_web/           unicli-web: server.py (HTTPS, sessions, socket proxy), auth.py,
                      static/ (the page: js/app.js, js/pages/*.js, js/ui.js, app.css)
packaging/                  systemd units, example configs, build-deb.sh, build-web-deb.sh
tools/ubntconf_dryrun.py    preview the switch commands for a config change (no apply)
tests/                      unit tests: python3 -m unittest discover -s tests
```
