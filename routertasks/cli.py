"""routertasks command-line interface."""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import sys
import traceback
from typing import List, NamedTuple, Optional, Tuple

from .router import (
    DEFAULT_HOST,
    Gx90Session,
    RouterConnectionError,
    RouterError,
    RouterLoginError,
    RouterResponseError,
    RouterSessionTimeout,
)

PASSWORD_ENV_VAR = "ROUTER_PASSWORD"
USAGE_ERROR_EXIT = 2
RUNTIME_ERROR_EXIT = 1

PROG = "routertasks"


class UsageError(Exception):
    """Bad CLI usage or target resolution failure (exit 2)."""


class Client(NamedTuple):
    name: str
    type: str
    mac: str
    ip: str


_WIRE_TYPES = {"2.4G": "2.4GHz WiFi", "5G": "5GHz WiFi", "5G_2": "5GHz-2 WiFi"}

_COMMAND_HELP = {
    "clients": {
        "brief": "List all devices currently connected to the router.",
        "detail": """
usage: routertasks clients

List every device currently connected to the router as an aligned table
with NAME, TYPE, MAC and IP columns. Connection types are shown as
'2.4GHz WiFi', '5GHz WiFi', '5GHz-2 WiFi' or 'Wired', with '(Guest)'
appended for guest-network clients.

Prints "No clients connected." when the router reports no clients.

examples:
  routertasks clients
  routertasks --host 192.168.0.99 clients
""",
    },
    "dd": {
        "brief": "Disable (block) a device by adding it to the access-control black list.",
        "detail": """
usage: routertasks dd <target>

Disable (block) a device: ensure access control is enabled in black-list
mode, then add the device's MAC to the black list so it can no longer
use the network.

<target> may be:
  - an IP address, e.g. 192.168.0.104
  - a MAC address in any separator style or none, e.g.
    D4-0A-DC-D9-B9-9A, d4:0a:dc:d9:b9:9a, d40a.dcd9.b99a, d40adcd9b99a
  - a device name, matched case-insensitively: exact match first, then
    substring (the substring match must be unambiguous)

The target is resolved against the router's current online-client list.
A MAC address can be blocked even when the device is offline. If the
device is already blacklisted, the command says so and exits 0.

examples:
  routertasks dd 192.168.0.104
  routertasks dd d4:0a:dc:d9:b9:9a
  routertasks dd android-2
""",
    },
    "enable": {
        "brief": "Re-allow (unblock) a device by removing it from the black list.",
        "detail": """
usage: routertasks enable <target>

Re-allow (unblock) a device by removing its entry from the access-control
black list.

<target> may be:
  - a MAC address in any separator style or none, e.g.
    D4-0A-DC-D9-B9-9A, d4:0a:dc:d9:b9:9a, d40adcd9b99a
  - a device name as stored in the black list, matched case-insensitively
    (exact match first, then substring; the match must be unambiguous)

examples:
  routertasks enable D4-0A-DC-D9-B9-9A
  routertasks enable android-2
""",
    },
    "sl": {
        "brief": "Show the router system log, newest entries first.",
        "detail": """
usage: routertasks sl [--tail N]

Fetch the router system log and print one entry per line as:

  [time] [LEVEL] [type] content

Entries are printed newest first, as returned by the router.

options:
  --tail N    print only the newest N entries

Prints "System log is empty." when there are no entries.

examples:
  routertasks sl
  routertasks sl --tail 5
""",
    },
    "reboot": {
        "brief": "Reboot the router (asks for confirmation unless -y is given).",
        "detail": """
usage: routertasks reboot [-y]

Reboot the router. This drops every connection and takes the router
offline for about a minute. The command asks for confirmation unless
-y is given.

options:
  -y, --yes    skip the confirmation prompt

examples:
  routertasks reboot
  routertasks reboot -y
""",
    },
    "help": {
        "brief": "List all commands, or show detailed help for one command.",
        "detail": """
usage: routertasks help [command]

Without arguments, list every command with a one-line description.
With a command name, show that command's detailed usage, arguments
and examples.

examples:
  routertasks help
  routertasks help dd
""",
    },
}

_COMMAND_ORDER = ["clients", "dd", "enable", "sl", "reboot", "help"]


# ---- helpers -------------------------------------------------------------


def _normalize_mac(value: str) -> Optional[str]:
    hexpart = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(hexpart) != 12:
        return None
    return "-".join(hexpart[i:i + 2].upper() for i in range(0, 12, 2))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _rich_type(device: dict) -> str:
    raw = (device.get("raw_conn_type") or "").strip().upper()
    conn = (device.get("conn_type") or "").strip().lower()
    if conn == "wired":
        t = "Wired"
    elif raw in _WIRE_TYPES:
        t = _WIRE_TYPES[raw]
    elif conn == "wireless":
        t = "WiFi"
    else:
        t = "Unknown"
    if (device.get("guest") or "").strip().upper() == "GUEST":
        t += " (Guest)"
    return t


def _status_type(section: str, row: dict) -> str:
    wire = (row.get("wire_type") or "").strip().upper()
    if wire in _WIRE_TYPES:
        t = _WIRE_TYPES[wire]
    elif "wired" in section.lower() or wire == "WIRED":
        t = "Wired"
    else:
        t = wire or "Unknown"
    if "guest" in section.lower():
        t += " (Guest)"
    return t


def _fetch_clients(session: Gx90Session) -> List[Client]:
    """Connected clients, preferring the rich black_devices endpoint."""
    try:
        devices = session.online_devices().get("data")
        if not isinstance(devices, list):
            raise RouterResponseError("unexpected black_devices payload (data is not a list)")
        return [
            Client(
                name=(d.get("name") or d.get("mac") or "").strip(),
                type=_rich_type(d),
                mac=(d.get("mac") or "").strip().upper(),
                ip=(d.get("ipaddr") or "").strip(),
            )
            for d in devices if isinstance(d, dict)
        ]
    except RouterError:
        payload = session.client_status()
        data = payload.get("data")
        if not isinstance(data, dict):
            raise RouterResponseError("unexpected client_status payload (data is not an object)")
        clients = []
        for section, rows in data.items():
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                mac = (row.get("macaddr") or "").strip().upper()
                clients.append(Client(
                    name=(row.get("hostname") or mac).strip(),
                    type=_status_type(section, row),
                    mac=mac,
                    ip=(row.get("ipaddr") or "").strip(),
                ))
        return clients


def _blacklist_entries(session: Gx90Session) -> List[dict]:
    data = session.black_list().get("data")
    if isinstance(data, list):
        return [e for e in data if isinstance(e, dict)]
    return []  # the empty black list is {} rather than []


def _resolve_target(target: str, clients: List[Client],
                    allow_ip: bool) -> Tuple[List[Client], str]:
    """Match target (MAC / IP / name) against clients; returns (matches, kind)."""
    mac = _normalize_mac(target)
    if mac:
        return [c for c in clients if c.mac == mac], "MAC"
    if allow_ip and _is_ip(target):
        return [c for c in clients if c.ip == target], "IP"
    t = target.lower()
    exact = [c for c in clients if c.name.lower() == t]
    if exact:
        return exact, "name"
    return [c for c in clients if t in c.name.lower()], "name"


def _format_clients(clients: List[Client]) -> str:
    if not clients:
        return "  (none)"
    widths = [
        max(len(c.name) for c in clients),
        max(len(c.mac) for c in clients),
    ]
    return "\n".join(f"  {c.name.ljust(widths[0])}  {c.mac.ljust(widths[1])}  {c.ip}"
                     for c in clients)


def _format_entries(entries: List[dict]) -> str:
    if not entries:
        return "  (blacklist is empty)"
    rows = [(e.get("name") or e.get("mac") or "", e.get("mac") or "") for e in entries]
    w = max(len(n) for n, _ in rows)
    return "\n".join(f"  {n.ljust(w)}  {m}" for n, m in rows)


def _entry_mac(entry: dict) -> str:
    return (entry.get("mac") or "").strip().upper()


# ---- commands ------------------------------------------------------------


def _cmd_clients(session: Gx90Session, args) -> int:
    clients = _fetch_clients(session)
    if not clients:
        print("No clients connected.")
        return 0
    headers = ("NAME", "TYPE", "MAC", "IP")
    rows = [tuple(c) for c in clients]
    widths = [max(len(headers[i]), max(len(r[i]) for r in rows)) for i in range(4)]
    print("  ".join(headers[i].ljust(widths[i]) for i in range(4)).rstrip())
    print("  ".join("-" * widths[i] for i in range(4)).rstrip())
    for r in rows:
        print("  ".join(r[i].ljust(widths[i]) for i in range(4)).rstrip())
    return 0


def _cmd_dd(session: Gx90Session, args) -> int:
    clients = _fetch_clients(session)
    matches, _kind = _resolve_target(args.target, clients, allow_ip=True)
    if matches:
        if len(matches) > 1:
            raise UsageError(
                f"'{args.target}' is ambiguous; it matches:\n"
                + _format_clients(matches))
        target = matches[0]
        mac = target.mac
        name = target.name or mac
    else:
        mac = _normalize_mac(args.target)
        if not mac:
            raise UsageError(
                f"no online client matches '{args.target}'. Online clients:\n"
                + _format_clients(clients))
        name = mac

    if any(_entry_mac(e) == mac for e in _blacklist_entries(session)):
        print(f"'{name}' ({mac}) is already blocked.")
        return 0

    if session.access_control_enable().get("enable") != "on":
        session.set_access_control_enable(True)
    if session.access_control_mode().get("access_mode") != "black":
        session.set_access_control_mode("black")

    session.add_blacklist_entry(name=name, mac=mac)

    if not any(_entry_mac(e) == mac for e in _blacklist_entries(session)):
        raise RouterResponseError(f"block of '{name}' ({mac}) could not be confirmed")
    print(f"Blocked '{name}' ({mac})")
    return 0


def _cmd_enable(session: Gx90Session, args) -> int:
    entries = _blacklist_entries(session)
    if not entries:
        raise UsageError("blacklist is empty; nothing to unblock")

    mac = _normalize_mac(args.target)
    if mac:
        matches = [e for e in entries if _entry_mac(e) == mac]
    else:
        t = args.target.lower()
        matches = [e for e in entries if (e.get("name") or "").lower() == t]
        if not matches:
            matches = [e for e in entries if t in (e.get("name") or "").lower()]
    if not matches:
        raise UsageError(
            f"no black-list entry matches '{args.target}'. Current blacklist:\n"
            + _format_entries(entries))
    if len(matches) > 1:
        raise UsageError(
            f"'{args.target}' is ambiguous; it matches:\n"
            + _format_entries(matches))
    target_mac = _entry_mac(matches[0])
    target_name = matches[0].get("name") or target_mac

    entries = _blacklist_entries(session)  # re-load immediately before remove
    index = next((i for i, e in enumerate(entries) if _entry_mac(e) == target_mac), None)
    if index is None:
        raise RouterResponseError(f"entry for {target_mac} disappeared before it could be removed")
    session.remove_blacklist_entry(key=target_mac, index=index)

    if any(_entry_mac(e) == target_mac for e in _blacklist_entries(session)):
        raise RouterResponseError(f"unblock of '{target_name}' ({target_mac}) could not be confirmed")
    print(f"Unblocked '{target_name}' ({target_mac})")
    return 0


def _cmd_sl(session: Gx90Session, args) -> int:
    payload = session.syslog()
    entries = payload.get("data")
    if not isinstance(entries, list):
        entries = []
    if args.tail is not None:
        if args.tail < 0:
            raise UsageError("--tail requires N >= 0")
        entries = entries[:args.tail]
    if not entries:
        print("System log is empty.")
        return 0
    for e in entries:
        time = e.get("time", "")
        level = str(e.get("level", "")).upper()
        etype = e.get("type", "")
        content = e.get("content", "")
        print(f"[{time}] [{level}] [{etype}] {content}")
    return 0


def _cmd_reboot(session: Gx90Session, args) -> int:
    session.reboot()
    print("Reboot command sent.")
    return 0


_HANDLERS = {
    "clients": _cmd_clients,
    "dd": _cmd_dd,
    "enable": _cmd_enable,
    "sl": _cmd_sl,
    "reboot": _cmd_reboot,
}


# ---- help output ----------------------------------------------------------


def _print_command_list(out=sys.stdout) -> None:
    print(f"{PROG} - CLI for day-to-day tasks on a TP-Link Archer GX90 router", file=out)
    print(file=out)
    print(f"usage: {PROG} [--host HOST] [--debug] <command> ...", file=out)
    print(file=out)
    print("commands:", file=out)
    for name in _COMMAND_ORDER:
        print(f"  {name.ljust(8)}{_COMMAND_HELP[name]['brief']}", file=out)
    print(file=out)
    print("global options:", file=out)
    print(f"  --host HOST   router host or URL (default: {DEFAULT_HOST} or the "
          f"ROUTER_HOST env var)", file=out)
    print("  --debug       print full tracebacks on errors", file=out)
    print(file=out)
    print(f"the router admin password is read from the {PASSWORD_ENV_VAR} "
          f"environment variable", file=out)
    print(f"see '{PROG} help <command>' for detailed usage and examples", file=out)


def _print_help(topic: Optional[str]) -> int:
    if topic is None:
        _print_command_list()
        return 0
    if topic not in _COMMAND_HELP:
        print(f"error: unknown command '{topic}'", file=sys.stderr)
        _print_command_list(out=sys.stderr)
        return USAGE_ERROR_EXIT
    print(_COMMAND_HELP[topic]["detail"].strip("\n"))
    return 0


# ---- argument parsing & entry point ----------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="CLI for day-to-day tasks on a TP-Link Archer GX90 router.",
    )
    parser.add_argument("--host", metavar="HOST",
                        default=os.environ.get("ROUTER_HOST", DEFAULT_HOST),
                        help="router host or URL (default: %(default)s; or the "
                             "ROUTER_HOST env var)")
    parser.add_argument("--debug", action="store_true",
                        help="print full tracebacks on errors")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    sub.add_parser("clients", help=_COMMAND_HELP["clients"]["brief"])

    p = sub.add_parser("dd", help=_COMMAND_HELP["dd"]["brief"])
    p.add_argument("target", help="IP, MAC, or device name to block")

    p = sub.add_parser("enable", help=_COMMAND_HELP["enable"]["brief"])
    p.add_argument("target", help="MAC or device name to unblock")

    p = sub.add_parser("sl", help=_COMMAND_HELP["sl"]["brief"])
    p.add_argument("--tail", metavar="N", type=int, default=None,
                   help="print only the newest N log entries")

    p = sub.add_parser("reboot", help=_COMMAND_HELP["reboot"]["brief"])
    p.add_argument("-y", "--yes", action="store_true",
                   help="skip the confirmation prompt")

    p = sub.add_parser("help", help=_COMMAND_HELP["help"]["brief"])
    p.add_argument("topic", metavar="command", nargs="?", default=None,
                   help="command to show detailed help for")

    return parser


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        _print_command_list()
        return 0
    if args.command == "help":
        return _print_help(args.topic)

    if args.command == "reboot" and not args.yes:
        try:
            answer = input("This will reboot the router and drop all connections. "
                           "Continue? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("Aborted.")
            return 0

    password = os.environ.get(PASSWORD_ENV_VAR)
    if not password:
        print(f"error: {PASSWORD_ENV_VAR} is not set. Set it to the router's "
              f"admin password, for example:\n"
              f"  Git Bash:    export {PASSWORD_ENV_VAR}=<password>\n"
              f"  cmd.exe:     set {PASSWORD_ENV_VAR}=<password>\n"
              f"  PowerShell:  $env:{PASSWORD_ENV_VAR}=\"<password>\"",
              file=sys.stderr)
        return USAGE_ERROR_EXIT

    try:
        with Gx90Session(args.host, password) as session:
            return _HANDLERS[args.command](session, args)
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        if isinstance(exc, UsageError):
            print(f"error: {exc}", file=sys.stderr)
            return USAGE_ERROR_EXIT
        if isinstance(exc, RouterLoginError):
            print(f"error: login failed: {exc}", file=sys.stderr)
            return RUNTIME_ERROR_EXIT
        if isinstance(exc, RouterSessionTimeout):
            print(f"error: session timed out: {exc}", file=sys.stderr)
            return RUNTIME_ERROR_EXIT
        if isinstance(exc, RouterConnectionError):
            print(f"error: router unreachable: {exc}", file=sys.stderr)
            return RUNTIME_ERROR_EXIT
        if isinstance(exc, RouterError):
            print(f"error: {exc}", file=sys.stderr)
            return RUNTIME_ERROR_EXIT
        hint = "" if args.debug else " (re-run with --debug for a traceback)"
        print(f"error: unexpected {type(exc).__name__}: {exc}{hint}", file=sys.stderr)
        return RUNTIME_ERROR_EXIT


if __name__ == "__main__":
    raise SystemExit(main())
