#!/usr/bin/env python3
"""Inspect and disconnect authenticated OpenSSH connections on Linux."""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import sys
import termios
import time
import tty


SSHD_NAMES = {"sshd", "sshd-session"}
SOCKET_OWNER = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')
SESSION_TITLE = re.compile(r"sshd(?:-session)?: ([^\s\[\]]+)")


@dataclass(frozen=True)
class Session:
    pid: int
    started: int
    user: str
    terminal: str
    local: str
    peer: str

    @property
    def identity(self):
        return self.pid, self.started, self.local, self.peer


def sockets(*options):
    output = subprocess.run(
        ["ss", *options],
        check=True,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=3,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout

    for line in output.splitlines():
        fields = line.split(maxsplit=4)
        if len(fields) == 5:
            yield fields[2], fields[3], SOCKET_OWNER.findall(fields[4])


def endpoint(value):
    address, _, port = value.rpartition(":")
    return address.strip("[]").removeprefix("::ffff:"), port


def process_stat(pid):
    # The parenthesized comm field can contain spaces and parentheses.
    fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[1]), int(fields[19])


def session_process(pid):
    directory = Path("/proc") / str(pid)
    try:
        parent, started = process_stat(pid)
        executable = directory / "exe"
        executable_name = os.path.basename(os.readlink(executable)).removesuffix(" (deleted)")
        if executable_name not in SSHD_NAMES or executable.stat().st_uid != 0:
            return None
        title = (directory / "cmdline").read_bytes().split(b"\0", 1)[0].decode(errors="replace")
        match = SESSION_TITLE.fullmatch(title.strip())
        if match is None:
            return None
        name = match[1]
        user, separator, terminal = name.rpartition("@")
        if not separator or not (
            terminal == "notty" or re.fullmatch(r"pts/\d+(?:,pts/\d+)*", terminal)
        ):
            # Forwarding-only connections can retain a bare username title.
            monitor = (Path("/proc") / str(parent) / "cmdline").read_bytes()
            monitor_title = monitor.split(b"\0", 1)[0].decode(errors="replace").strip()
            if monitor_title not in {
                f"{daemon}: {name} [{state}]"
                for daemon in SSHD_NAMES
                for state in ("priv", "postauth")
            }:
                return None
            user, terminal = name, "notty"
        if process_stat(pid) != (parent, started):
            return None
    except (OSError, ValueError, IndexError):
        return None
    return started, user, terminal


def scan(extra_ports):
    listeners = {
        endpoint(local)
        for local, _, owners in sockets("-Htnp", "state", "listening")
        if any(name == "sshd" for name, _ in owners)
    }
    candidates = {}
    for local, peer, owners in sockets("-Htnp", "state", "established"):
        address, port = endpoint(local)
        if port not in extra_ports and not listeners.intersection(
            {(address, port), ("*", port), ("0.0.0.0", port), ("::", port)}
        ):
            continue
        for owner in {int(pid) for name, pid in owners if name in SSHD_NAMES}:
            candidates.setdefault(owner, set()).add((local, peer))

    sessions = []
    for pid, connections in candidates.items():
        if len(connections) != 1:
            continue
        process = session_process(pid)
        if process is not None:
            local, peer = next(iter(connections))
            sessions.append(Session(pid, *process, local, peer))
    return sorted(sessions, key=lambda session: (session.user, session.peer, session.pid))


def disconnect(session, extra_ports):
    fd = os.pidfd_open(session.pid)
    try:
        if not any(item.identity == session.identity for item in scan(extra_ports)):
            raise RuntimeError("The selected connection has changed or closed.")
        signal.pidfd_send_signal(fd, signal.SIGTERM)
    finally:
        os.close(fd)


def error_message(error):
    if isinstance(error, subprocess.CalledProcessError):
        return error.stderr.strip() or "ss could not read socket metadata."
    if isinstance(error, subprocess.TimeoutExpired):
        return "Timed out reading socket metadata."
    return str(error)


class InlineTerminal:
    def __init__(self):
        self.fd = sys.stdin.fileno()
        self.lines = 0
        self.keys = bytearray()

    def __enter__(self):
        self.settings = termios.tcgetattr(self.fd)
        tty.setcbreak(self.fd)
        return self

    def __exit__(self, *_):
        termios.tcsetattr(self.fd, termios.TCSADRAIN, self.settings)

    def draw(self, rows):
        previous = self.lines
        total = max(previous, len(rows))
        output = ["\r"]
        if previous > 1:
            output.append(f"\x1b[{previous - 1}A")
        for index in range(total):
            if index:
                output.append("\r\n")
            output.append("\x1b[2K")
            if index < len(rows):
                output.append(rows[index])
        if total > len(rows):
            output.append(f"\x1b[{total - len(rows)}A\r")
        sys.stdout.write("".join(output))
        sys.stdout.flush()
        self.lines = len(rows)

    def read_key(self):
        if not self.keys and not self.read_input(0.25):
            return ""
        if self.keys[0] == 27:
            while len(self.keys) < 3 and self.read_input(0.03):
                pass
            for sequence, key in ((b"\x1b[A", "up"), (b"\x1b[B", "down"),
                                  (b"\x1bOA", "up"), (b"\x1bOB", "down")):
                if self.keys.startswith(sequence):
                    del self.keys[:len(sequence)]
                    return key
        return chr(self.keys.pop(0))

    def read_input(self, timeout):
        if not select.select([self.fd], [], [], timeout)[0]:
            return False
        data = os.read(self.fd, 64)
        if not data:
            raise EOFError
        self.keys.extend(data)
        return True


def run_tui(terminal, extra_ports):
    sessions = []
    selected = 0
    first = 0
    next_refresh = 0
    scan_error = ""
    notice = ""
    pending = None
    previous_rows = previous_size = None

    while True:
        if time.monotonic() >= next_refresh:
            previous = sessions[selected].identity if sessions else None
            try:
                sessions = scan(extra_ports)
                scan_error = ""
            except (OSError, subprocess.SubprocessError) as error:
                sessions = []
                scan_error = error_message(error)
            selected = next(
                (index for index, session in enumerate(sessions) if session.identity == previous),
                min(selected, max(0, len(sessions) - 1)),
            )
            next_refresh = time.monotonic() + 2

        size = shutil.get_terminal_size()
        width = size.columns
        footer_rows = 3 if pending is not None else 2
        rows = [f" SSH Session Manager  |  {len(sessions)} active"]

        if size.lines >= 7 and width >= 30:
            visible = size.lines - 3 - footer_rows
            first = min(first, selected, max(0, len(sessions) - visible))
            first = max(first, selected - visible + 1)
            full_table = width >= 74
            user_width = min(16, max(8, width // 8))
            if full_table:
                address_width = (width - user_width - 30) // 2
                headings = (
                    f" {'User':<{user_width}}  {'Client':<{address_width}}  "
                    f"{'IP':<{address_width}}  {'PID':<7}  {'TTY':<8}"
                )
            else:
                address_width = width - user_width - 9
                headings = f" {'User':<{user_width}}  IP"
            rows.append(headings)
            for index, session in enumerate(sessions[first : first + visible], first):
                client_ip, _ = endpoint(session.peer)
                row = f" {session.user[:user_width]:<{user_width}}  "
                if full_table:
                    local_ip, _ = endpoint(session.local)
                    row += f"{local_ip[:address_width]:<{address_width}}  "
                row += f"{client_ip[:address_width]:<{address_width}}"
                if full_table:
                    row += f"  {session.pid:<7}  {session.terminal[:8]:<8}"
                marker = "(x)" if index == selected else "()"
                rows.append(f"{row}  {marker}")
            if not sessions and not scan_error:
                rows.append(" No active SSH connections found.")
        else:
            rows.append(" Increase terminal size.")

        if pending is not None:
            rows.extend([
                f" Are you sure you want to disconnect {pending.user}?",
                f" {pending.peer}  PID {pending.pid}",
                " y Confirm   n / Esc Cancel",
            ])
        else:
            status = scan_error or notice
            if not status and os.geteuid() != 0:
                status = " Limited visibility. Run with sudo to manage all sessions."
            if status:
                rows.append(status)
            rows.append(" ↑/↓ Select   Enter / d Disconnect   r Refresh   q Quit")
        rendered = [
            "".join(char if char.isprintable() else "?" for char in row)[:width - 1]
            for row in rows
        ]
        if rendered != previous_rows or size != previous_size:
            terminal.draw(rendered)
            previous_rows, previous_size = rendered, size

        key = terminal.read_key()
        if key in ("q", "Q"):
            return
        if pending is not None:
            if key in ("y", "Y"):
                try:
                    disconnect(pending, extra_ports)
                    notice = f"Disconnect requested for {pending.user} ({pending.peer})."
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    notice = f"Disconnect failed. {error_message(error)}"
                pending = None
                next_refresh = 0
            elif key in ("n", "N", "\x1b"):
                pending = None
            continue

        if key == "up":
            selected = max(0, selected - 1)
        elif key == "down":
            selected = min(max(0, len(sessions) - 1), selected + 1)
        elif key in ("r", "R"):
            notice = ""
            next_refresh = 0
        elif key in ("\n", "\r", "d", "D") and sessions:
            pending = sessions[selected]


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return str(port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--port", action="append", type=port_number, default=[],
        help="also inspect this SSH server port (repeatable)",
    )
    args = parser.parse_args()
    if sys.platform != "linux" or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        parser.error("Linux and Python 3.9+ with pidfd support are required.")
    if shutil.which("ss") is None:
        parser.error("ss is required. Install your distribution's iproute2 package.")
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        parser.error("run this program in an interactive terminal.")
    try:
        with InlineTerminal() as terminal:
            try:
                run_tui(terminal, set(args.port))
            finally:
                if terminal.lines:
                    sys.stdout.write("\n")
                    sys.stdout.flush()
    except (EOFError, KeyboardInterrupt):
        pass
    except (OSError, termios.error) as error:
        parser.exit(1, f"Could not run the terminal interface. {error}\n")


if __name__ == "__main__":
    main()
