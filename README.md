# routertasks

A command-line tool for day-to-day management of a **TP-Link Archer GX90**
(AX6600 Wi-Fi 6 tri-band gaming router), written in Python. It logs into the
router's web interface and performs real actions: listing clients, blocking
and unblocking devices, reading the system log, and rebooting.

Tested against an Archer GX90 v1.0 running firmware 1.2.3. Other TP-Link
routers with the same LuCI-style web UI (Archer AX/GX family) may work but
are not guaranteed.

## Features / commands

| Command | What it does |
|---|---|
| `clients` | List all connected devices: NAME, TYPE, MAC, IP |
| `dd <target>` | Disable (block) a device by IP, MAC, or name |
| `enable <target>` | Unblock a device by MAC or name |
| `sl [--tail N]` | Show the router system log, newest first |
| `reboot [-y]` | Reboot the router (asks for confirmation unless `-y`) |
| `help [command]` | List all commands or show detailed help for one |

`dd` target matching is case-insensitive: exact device-name match first,
then substring (which must be unambiguous). MACs are accepted in any
separator style (`D4-0A-DC-D9-B9-9A`, `d4:0a:dc:d9:b9:9a`,
`d40adcd9b99a`, ...) and normalized.

## Requirements

- Python 3.10+ (developed on 3.14)
- `requests` and `pycryptodome`

## Install

```bash
pip install -e .
```

Then either use the `routertasks` command, or run it as a module
(`python -m routertasks ...`) — handy if pip's Scripts directory is not on
your PATH.

## Configuration

| Environment variable | Meaning | Default |
|---|---|---|
| `ROUTER_PASSWORD` | **Required.** Router admin password | — |
| `ROUTER_HOST` | Router IP or URL | `192.168.0.99` |

The password is read from the environment only; it is never hardcoded,
printed, or written to any file by this tool.

## Examples

```bash
export ROUTER_PASSWORD=your-router-password

routertasks clients
routertasks dd android-2            # block by (substring of) device name
routertasks dd 192.168.0.104        # block by IP
routertasks dd d4:0a:dc:d9:b9:9a    # block by MAC
routertasks enable D4-0A-DC-D9-B9-9A
routertasks sl --tail 10
routertasks reboot                  # asks for confirmation
```

## Scheduling

The commands are well suited to cron / Windows Task Scheduler. For example,
a task that blocks a device every night at 9:15 PM (9:45 PM on Friday
and Saturday) and unblocks it at midnight only needs:

```
python -m routertasks dd <device>
python -m routertasks enable <device>
```

(On this machine that is two Windows Task Scheduler entries: `python -m routertasks dd <mac>` at 9:15 PM Sun-Thu and 9:45 PM
Fri-Sat, and `python -m routertasks enable <mac>` at midnight — no
wrapper script or saved-state file needed.)

## How it works

The GX90's web UI is a single-page app over a LuCI-derived JSON API. Login
is a three-step RSA/AES handshake (the password is RSA-encrypted; request
bodies are AES-128-CBC under a random key, signed with an RSA key the router
hands out), after which reads work as plain GETs with a `sysauth` cookie and
a `;stok=` URL token, and writes use the encrypted envelope. One session is
active at a time — a new login invalidates the previous token.

The full reverse-engineered endpoint spec is in
[`docs/router_api.md`](docs/router_api.md).

## Project layout

```
routertasks/
├── router.py        # Gx90Session: login crypto, request envelope, endpoints
├── cli.py           # argument parsing, target matching, command handlers
├── __main__.py      # python -m routertasks entry point
└── __init__.py
docs/
└── router_api.md    # reverse-engineered GX90 web API reference
pyproject.toml
```

## Extending

New commands are two small additions: a method on `Gx90Session` in
`routertasks/router.py` (see the existing endpoint wrappers) and an argparse
subcommand + handler in `routertasks/cli.py`. Add the help text to
`_COMMAND_HELP` and the command appears in `help` automatically.

## Disclaimer

Unofficial tool; not affiliated with TP-Link. It drives the router's admin
web interface, so a firmware update could break it — the API spec in
`docs/router_api.md` is the starting point for fixes.
