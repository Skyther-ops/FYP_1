import datetime
import http.server
import json
import logging
import os
import socket
import sys
import threading
import time
import urllib.parse

import paramiko

HOST = "127.0.0.1"
HTTP_PORT = 8080
SSH_PORT = 2222
TELNET_PORT = 2323
LOG_FILE = "honeypot_logs.json"
HOST_KEY_FILE = "honeypot_host_key"

SSH_VERSION = "SSH-2.0-OpenSSH_9.9p1 Arch Linux"
IDLE_TIMEOUT = 60
MAX_CAPTURE = 4096
MAX_BODY = 64 * 1024
# The first password is refused so an attacker reveals at least two guesses.
ACCEPT_ON_ATTEMPT = 2

log_lock = threading.Lock()


def append_log(entry: dict) -> None:
    """Thread-safe append of a log entry to the JSON log file."""
    # shortcut: rewrites the whole file per event, move to SQLite or JSON Lines past a few MB
    with log_lock:
        logs = []
        if os.path.exists(LOG_FILE):
            try:
                with open(LOG_FILE, "r") as f:
                    logs = json.load(f)
            except ValueError:
                os.replace(LOG_FILE, f"{LOG_FILE}.corrupt-{time.time_ns()}")
        logs.append(entry)
        # Replace in one step so a crash mid-write cannot destroy earlier evidence.
        with open(LOG_FILE + ".tmp", "w") as f:
            json.dump(logs, f, indent=2)
        os.replace(LOG_FILE + ".tmp", LOG_FILE)


def record(service, event, addr, summary, raw=None, **details) -> None:
    """Log one event. Summaries use !r so attacker input cannot inject terminal codes."""
    entry = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "service": service,
        "event": event,
        "source_ip": addr[0],
        "source_port": addr[1],
        "summary": summary,
        **details,
    }
    if raw is not None:
        entry["payload_hex"] = raw.hex()
        entry["payload_text"] = raw.decode("utf-8", errors="replace")
    append_log(entry)
    print(f"[{entry['timestamp']}] {service:<6} {addr[0]}:{addr[1]}  |  {summary}")


def record_login(service, addr, username, password, attempt) -> bool:
    accepted = attempt >= ACCEPT_ON_ATTEMPT
    record(
        service, "login_attempt", addr,
        f"Login attempt {attempt}: username {username!r}, password {password!r} "
        f"({'let into fake shell' if accepted else 'refused'})",
        username=username, password=password, attempt=attempt, accepted=accepted,
    )
    return accepted


# --- Terminal handling shared by SSH and Telnet ---

class Tap:
    """Socket wrapper that keeps the first MAX_CAPTURE raw bytes received."""

    def __init__(self, sock):
        self._sock = sock
        self.captured = b""

    def recv(self, size):
        data = self._sock.recv(size)
        self.captured += data[:MAX_CAPTURE - len(self.captured)]
        return data

    def __getattr__(self, name):
        return getattr(self._sock, name)


def received_bytes(recv):
    """Yield bytes until the client disconnects or goes idle."""
    while True:
        try:
            data = recv(1024)
        except OSError:
            return
        if not data:
            return
        yield from data


def strip_telnet(stream):
    """Remove Telnet IAC negotiation, leaving only what the user typed."""
    for byte in stream:
        if byte != 255:
            yield byte
            continue
        command = next(stream, None)
        if command == 255:
            yield 255
        elif command in (251, 252, 253, 254):  # WILL, WONT, DO, DONT + option
            next(stream, None)
        elif command == 250:  # subnegotiation, ends with IAC SE
            previous = None
            for byte in stream:
                if previous == 255 and byte == 240:
                    break
                previous = byte


def read_lines(stream, send, echo):
    """Yield each typed line, including an unfinished one at disconnect."""
    line = bytearray()
    previous = None
    for byte in stream:
        after_cr = previous == 13
        previous = byte
        if after_cr and byte in (0, 10):  # second half of CR LF / CR NUL
            continue
        if byte in (10, 13):
            if echo:
                send(b"\r\n")
            yield line.decode("utf-8", errors="replace")
            line.clear()
        elif byte in (8, 127):
            if line:
                line.pop()
                if echo:
                    send(b"\b \b")
        elif byte == 4 and not line:  # Ctrl+D
            return
        else:
            line.append(byte)
            if echo and byte >= 32:
                send(bytes([byte]))
            if len(line) >= MAX_CAPTURE:
                yield line.decode("utf-8", errors="replace")
                line.clear()
    if line:
        yield line.decode("utf-8", errors="replace")


def run_command(service, addr, command) -> bytes:
    """Log a command and return a fake reply. Nothing is ever executed."""
    record(service, "command", addr, f"Command typed: {command!r}", command=command)
    name = command.split()[0] if command.split() else ""
    return f"-bash: {name}: command not found\r\n".encode() if name else b""


def fake_shell(service, addr, lines, send, username) -> None:
    prompt = f"[{username}@archlinux ~]$ ".encode("utf-8", errors="replace")
    send(b"Last login: Mon Dec 14 09:12:44 on tty1\r\n" + prompt)
    for command in lines:
        if command.strip():
            reply = run_command(service, addr, command)
            if command.strip() in ("exit", "logout"):
                return
            send(reply)
        send(prompt)


# --- Telnet ---

def handle_telnet(conn, addr) -> None:
    conn.settimeout(IDLE_TIMEOUT)
    lines = read_lines(strip_telnet(received_bytes(conn.recv)), conn.sendall, echo=False)
    conn.sendall(b"Arch Linux\r\n\r\n")
    for attempt in range(1, 4):
        conn.sendall(b"archlinux login: ")
        username = next(lines, None)
        if username is None:
            return
        conn.sendall(b"Password: \xff\xfb\x01")  # IAC WILL ECHO: client hides typing
        password = next(lines, None)
        if password is None:
            record("telnet", "username_only", addr,
                   f"Username {username!r} entered, left before password", username=username)
            return
        conn.sendall(b"\xff\xfc\x01\r\n")  # IAC WONT ECHO
        if record_login("telnet", addr, username, password, attempt):
            fake_shell("telnet", addr, lines, conn.sendall, username)
            return
        conn.sendall(b"Login incorrect\r\n\r\n")


# --- SSH ---

class SSHSession(paramiko.ServerInterface):
    def __init__(self, addr):
        self.addr = addr
        self.attempts = 0
        self.username = ""
        self.pty = False
        self.command = None
        self.ready = threading.Event()

    def get_allowed_auths(self, username):
        return "publickey,password"

    def check_auth_password(self, username, password):
        self.attempts += 1
        self.username = username
        if record_login("ssh", self.addr, username, password, self.attempts):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        record("ssh", "public_key_offered", self.addr,
               f"Username {username!r} offered a {key.get_name()} key (refused)",
               username=username, key_type=key.get_name(), key_fingerprint=key.fingerprint)
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, *args):
        self.pty = True
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode("utf-8", errors="replace")
        self.ready.set()
        return True


def load_host_key():
    """Keep one key across restarts: ssh blocks passwords when a host key changes."""
    if not os.path.exists(HOST_KEY_FILE):
        paramiko.RSAKey.generate(3072).write_private_key_file(HOST_KEY_FILE)
    return paramiko.RSAKey(filename=HOST_KEY_FILE)


def handle_ssh(conn, addr, host_key) -> None:
    transport = paramiko.Transport(conn)
    try:
        transport.local_version = SSH_VERSION
        transport.banner_timeout = 5
        transport.add_server_key(host_key)
        session = SSHSession(addr)
        try:
            transport.start_server(server=session)
        except (paramiko.SSHException, EOFError):
            return  # not an SSH client; its raw bytes are logged at disconnect
        channel = transport.accept(IDLE_TIMEOUT)
        if channel is None or not session.ready.wait(10):
            return
        channel.settimeout(IDLE_TIMEOUT)
        if session.command is not None:
            channel.sendall(run_command("ssh", addr, session.command))
            channel.send_exit_status(127)
        else:
            lines = read_lines(received_bytes(channel.recv), channel.sendall, echo=session.pty)
            fake_shell("ssh", addr, lines, channel.sendall, session.username)
            channel.send_exit_status(0)
        channel.close()
        transport.join(2)  # let the client hang up first, or it reports a connection reset
    finally:
        transport.close()


# --- Website ---

PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - Staff Portal</title>
<style>
body{{font-family:system-ui,sans-serif;background:#eef1f5;color:#1c2733;margin:0}}
header{{background:#1d3b5c;padding:1rem 2rem}}
header a{{color:#fff;margin-right:1.5rem}}
main{{background:#fff;max-width:22rem;margin:3rem auto;padding:2rem;border-radius:8px}}
label{{display:block;margin-top:1rem}}
input,textarea{{width:100%;box-sizing:border-box;padding:.6rem;margin-top:.3rem;font:inherit}}
button{{margin-top:1.5rem;width:100%;padding:.7rem;background:#1d3b5c;color:#fff;border:0;font:inherit}}
</style></head><body>
<header><nav><a href="/login">Sign in</a><a href="/contact">Contact IT</a></nav></header>
<main><h1>{title}</h1>{message}{form}</main></body></html>"""

LOGIN_FORM = """<form method="post" action="/login">
<label>Username<input name="username" autocomplete="username" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button></form>"""

CONTACT_FORM = """<form method="post" action="/contact">
<label>Name<input name="name" autocomplete="name" required></label>
<label>Email<input name="email" type="email" autocomplete="email" required></label>
<label>Message<textarea name="message" rows="5" required></textarea></label>
<button>Send</button></form>"""

PAGES = {
    "/": ("Sign in", LOGIN_FORM),
    "/login": ("Sign in", LOGIN_FORM),
    "/contact": ("Contact IT", CONTACT_FORM),
}


class WebHandler(http.server.BaseHTTPRequestHandler):
    timeout = 10

    def version_string(self):
        return "nginx"

    def log_message(self, *args):
        pass  # record() already prints every request

    def send_error(self, code, *args, **kwargs):
        raw = getattr(self, "raw_requestline", b"")
        record("http", "bad_request", self.client_address,
               f"Malformed or unsupported request: {raw[:200]!r}", raw=raw[:MAX_CAPTURE])
        super().send_error(code, *args, **kwargs)

    def reply(self, status, title, message="", form=""):
        body = PAGE.format(title=title, message=message, form=form).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def request_details(self):
        return {"method": self.command, "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "headers": dict(self.headers)}

    def do_GET(self):
        record("http", "page_request", self.client_address,
               f"{self.command} {self.path!r}", **self.request_details())
        page = PAGES.get(urllib.parse.urlsplit(self.path).path)
        if page:
            self.reply(200, page[0], form=page[1])
        else:
            self.reply(404, "Page not found")

    do_HEAD = do_GET

    def do_POST(self):
        try:
            length = max(0, int(self.headers.get("Content-Length", 0)))
        except ValueError:
            length = 0
        try:
            body = self.rfile.read(min(length, MAX_BODY))
        except OSError:
            body = b""
        try:
            fields = dict(urllib.parse.parse_qsl(
                body.decode("utf-8", errors="replace"), keep_blank_values=True, max_num_fields=100))
        except ValueError:
            fields = {}  # the raw body below still has everything

        path = urllib.parse.urlsplit(self.path).path
        details = {**self.request_details(), "body_length": length, "fields": fields}
        if path in ("/", "/login"):
            username, password = fields.get("username", ""), fields.get("password", "")
            record("http", "login_attempt", self.client_address,
                   f"Website login: username {username!r}, password {password!r} (refused)",
                   raw=body, username=username, password=password, accepted=False, **details)
            self.reply(401, "Sign in", '<p role="alert">Incorrect username or password.</p>', LOGIN_FORM)
        else:
            record("http", "form_submission", self.client_address,
                   f"Form sent to {self.path!r}: {fields!r}", raw=body, **details)
            if path == "/contact":
                self.reply(200, "Contact IT", '<p role="status">Thank you. We will reply by email.</p>')
            else:
                self.reply(404, "Page not found")


# --- Startup ---

def handle_client(service, handler, conn, addr) -> None:
    """Run one SSH or Telnet session, logging its start, end and raw bytes."""
    started = time.monotonic()
    tap = Tap(conn)
    try:
        record(service, "connect", addr, "Connection opened")
        handler(tap, addr)
    except OSError:
        pass  # client vanished; the disconnect entry below covers it
    except Exception as exc:
        print(f"[!] {service} error from {addr}: {exc!r}", file=sys.stderr)
    finally:
        conn.close()
        seconds = round(time.monotonic() - started, 1)
        record(service, "disconnect", addr, f"Connection closed after {seconds}s",
               raw=tap.captured, duration_seconds=seconds)


def accept_loop(service, handler, server) -> None:
    while True:
        conn, addr = server.accept()
        threading.Thread(
            target=handle_client, args=(service, handler, conn, addr), daemon=True
        ).start()


def start() -> None:
    """Bind every port, then serve each one from a background thread."""
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    host_key = load_host_key()
    ssh = socket.create_server((HOST, SSH_PORT))
    telnet = socket.create_server((HOST, TELNET_PORT))
    web = http.server.ThreadingHTTPServer((HOST, HTTP_PORT), WebHandler)

    def ssh_handler(conn, addr):
        handle_ssh(conn, addr, host_key)

    for target, args in (
        (accept_loop, ("ssh", ssh_handler, ssh)),
        (accept_loop, ("telnet", handle_telnet, telnet)),
        (web.serve_forever, ()),
    ):
        threading.Thread(target=target, args=args, daemon=True).start()


def main() -> None:
    start()
    print(f"[*] Website  http://{HOST}:{HTTP_PORT}")
    print(f"[*] SSH      {HOST}:{SSH_PORT}")
    print(f"[*] Telnet   {HOST}:{TELNET_PORT}")
    print(f"[*] Logging to: {os.path.abspath(LOG_FILE)}")
    print("[*] Press Ctrl+C to stop.\n")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n[*] Honeypot stopped.")


if __name__ == "__main__":
    main()
