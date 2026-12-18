import datetime
import html
import http.server
import json
import logging
import os
import socket
import sqlite3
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


# --- Website: a fictional freight company with a deliberately injectable database ---

FAKE_DATABASE = """
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT,
                    full_name TEXT, role TEXT, email TEXT);
INSERT INTO users VALUES
  (1, 'admin',     'Kb#Winter2024', 'Daniel Hart',    'Administrator',   'd.hart@kestrelbay.internal'),
  (2, 's.okafor',  'Okafor!1987',   'Sarah Okafor',   'Finance Manager', 's.okafor@kestrelbay.internal'),
  (3, 'm.tan',     'Shipment42',    'Marcus Tan',     'Operations Lead', 'm.tan@kestrelbay.internal'),
  (4, 'j.lee',     'Jlee@2025',     'Jasmine Lee',    'HR Officer',      'j.lee@kestrelbay.internal'),
  (5, 'svc_backup','backup123',     'Backup Service', 'Service Account', 'it@kestrelbay.internal');
CREATE TABLE staff (name TEXT, department TEXT, email TEXT, phone TEXT);
INSERT INTO staff VALUES
  ('Daniel Hart',   'IT',         'd.hart@kestrelbay.internal',   'ext. 2101'),
  ('Sarah Okafor',  'Finance',    's.okafor@kestrelbay.internal', 'ext. 2214'),
  ('Marcus Tan',    'Operations', 'm.tan@kestrelbay.internal',    'ext. 2330'),
  ('Jasmine Lee',   'HR',         'j.lee@kestrelbay.internal',    'ext. 2412'),
  ('Ahmad Rahman',  'Warehouse',  'a.rahman@kestrelbay.internal', 'ext. 2505'),
  ('Priya Nair',    'Customs',    'p.nair@kestrelbay.internal',   'ext. 2618'),
  ('Tom Whitfield', 'Sales',      't.whitfield@kestrelbay.internal', 'ext. 2720');
"""

SQL_ALLOWED = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}


def run_sql(sql, params=()):
    """Run one query against a fresh in-memory copy of the fake data.

    Attackers can read anything but change nothing that outlives the request.
    """
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(FAKE_DATABASE)
        # Only reads: no ATTACH, PRAGMA or writes, even if an injection gets that far.
        db.set_authorizer(lambda action, *args: sqlite3.SQLITE_OK if action in SQL_ALLOWED else sqlite3.SQLITE_DENY)
        db.set_progress_handler(lambda: 1, 200_000)  # aborts runaway queries
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 100_000)  # stops huge randomblob() strings
        return db.execute(sql, params).fetchmany(50), None
    except (sqlite3.Error, ValueError) as exc:
        return [], str(exc)
    finally:
        db.close()


def run_injectable(template, values):
    """Run the query the unsafe way, and compare with the safe way to see if injection worked."""
    rows, error = run_sql(template.replace("?", "'{}'").format(*values))
    expected, _ = run_sql(template, values)
    if error:
        result = f"database error: {error}"
    elif rows != expected:
        result = f"INJECTION WORKED: {len(rows)} rows returned instead of {len(expected)}"
    else:
        result = f"{len(rows)} rows, same as a safe query would return"
    typed = "".join(values)
    suspected = bool(error) or rows != expected or any(m in typed for m in ("'", "--", "/*", ";"))
    details = {"sql_query": template.replace("?", "'{}'").format(*values),
               "sql_result": result, "sqli_suspected": suspected}
    return rows, error, details


PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} | Kestrel Bay Logistics</title>
<style>
body{{font-family:system-ui,sans-serif;background:#f4f6f8;color:#1c2733;margin:0;line-height:1.5}}
header{{background:#12324f;color:#fff;padding:1rem 2rem;display:flex;flex-wrap:wrap;gap:1rem;align-items:center;justify-content:space-between}}
header strong{{font-size:1.2rem}}
nav a{{color:#cfe0f0;margin-left:1.2rem;text-decoration:none}}
nav a:hover,nav a:focus{{color:#fff;text-decoration:underline}}
main{{max-width:56rem;margin:2rem auto;padding:0 1.5rem}}
.card{{background:#fff;border-radius:8px;padding:1.5rem 2rem;margin-bottom:1.5rem;box-shadow:0 1px 3px #0002}}
.narrow{{max-width:24rem;margin:2rem auto}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(14rem,1fr));gap:1.5rem}}
label{{display:block;margin-top:1rem}}
input,textarea{{width:100%;box-sizing:border-box;padding:.6rem;margin-top:.3rem;font:inherit;border:1px solid #9aa8b5;border-radius:4px}}
button{{margin-top:1.5rem;padding:.7rem 1.5rem;background:#12324f;color:#fff;border:0;border-radius:4px;font:inherit;cursor:pointer}}
table{{width:100%;border-collapse:collapse}}
th,td{{text-align:left;padding:.5rem;border-bottom:1px solid #dde3e8}}
.alert{{background:#fdecea;color:#8a1c12;padding:.8rem 1rem;border-radius:4px}}
.ok{{background:#e7f5ea;color:#1d5c2c;padding:.8rem 1rem;border-radius:4px}}
footer{{text-align:center;color:#5a6b7a;font-size:.9rem;padding:2rem}}
</style></head><body>
<header><strong>Kestrel Bay Logistics</strong>
<nav aria-label="Main"><a href="/">Home</a><a href="/staff">Staff directory</a><a href="/contact">Contact</a><a href="/login">Staff login</a></nav></header>
<main>{body}</main>
<footer>Kestrel Bay Logistics Sdn. Bhd. &middot; Lot 12, Jalan Pelabuhan, Port Klang &middot; +60 3-3100 4400</footer>
</body></html>"""

HOME = """<div class="card"><h1>Freight and warehousing across Southeast Asia</h1>
<p>Since 2009 we have moved sea, air and road cargo for manufacturers and retailers from Port Klang,
Penang and Singapore. Track a shipment, reach our team, or sign in to the staff portal.</p></div>
<div class="grid">
<div class="card"><h2>Sea freight</h2><p>Full and shared container loads with weekly sailings to 40 ports.</p></div>
<div class="card"><h2>Warehousing</h2><p>120,000 sq ft of bonded storage with same-day dispatch.</p></div>
<div class="card"><h2>Customs</h2><p>Licensed brokers handle clearance, permits and duties for you.</p></div>
</div>
<div class="card"><h2>Company news</h2><ul>
<li>December 2026: New cold-chain facility opens in Penang.</li>
<li>October 2026: Staff portal moved to single sign-on. Contact IT if you cannot log in.</li></ul></div>"""

LOGIN = """<div class="card narrow"><h1>Staff login</h1>{message}
<form method="post" action="/login">
<label>Username<input name="username" autocomplete="username" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button></form></div>"""

CONTACT = """<div class="card narrow"><h1>Contact us</h1>{message}
<form method="post" action="/contact">
<label>Name<input name="name" autocomplete="name" required></label>
<label>Email<input name="email" type="email" autocomplete="email" required></label>
<label>Message<textarea name="message" rows="5" required></textarea></label>
<button>Send</button></form></div>"""

STAFF = """<div class="card"><h1>Staff directory</h1>
<form method="get" action="/staff"><label>Search by name or department
<input name="q" value="{query}"></label><button>Search</button></form></div>
<div class="card">{results}</div>"""

DASHBOARD = """<div class="card"><h1>Welcome back, {name}</h1><p>Signed in as {role}. <a href="/login">Sign out</a></p></div>
<div class="card"><h2>Shipments awaiting approval</h2><table>
<tr><th scope="col">Reference</th><th scope="col">Route</th><th scope="col">Status</th></tr>
<tr><td>KBL-48213</td><td>Port Klang to Rotterdam</td><td>Customs hold</td></tr>
<tr><td>KBL-48227</td><td>Penang to Shenzhen</td><td>Awaiting invoice</td></tr>
<tr><td>KBL-48240</td><td>Singapore to Jakarta</td><td>Ready to load</td></tr></table></div>"""


def html_table(headers, rows):
    head = "".join(f'<th scope="col">{h}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in row) + "</tr>"
                   for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def alert(text, kind="alert"):
    return f'<p class="{kind}" role="{"alert" if kind == "alert" else "status"}">{html.escape(text)}</p>'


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

    def reply(self, status, title, body):
        page = PAGE.format(title=title, body=body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(page)

    def request_details(self):
        return {"method": self.command, "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                # Set by the client, so it can be faked: a lead, not proof.
                "forwarded_for": self.headers.get("X-Forwarded-For", ""),
                "headers": dict(self.headers)}

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/staff":
            return self.staff_search(urllib.parse.parse_qs(url.query).get("q", [""])[0])
        record("http", "page_request", self.client_address,
               f"Visited {self.path!r}", **self.request_details())
        if url.path == "/":
            self.reply(200, "Home", HOME)
        elif url.path == "/login":
            self.reply(200, "Staff login", LOGIN.format(message=""))
        elif url.path == "/contact":
            self.reply(200, "Contact", CONTACT.format(message=""))
        else:
            self.reply(404, "Page not found", '<div class="card"><h1>Page not found</h1></div>')

    do_HEAD = do_GET

    def staff_search(self, query):
        rows, error, sql = run_injectable(
            "SELECT name, department, email, phone FROM staff "
            "WHERE name LIKE '%' || ? || '%' OR department LIKE '%' || ? || '%'", (query, query))
        record("http", "staff_search", self.client_address,
               f"Staff search {query!r}: {sql['sql_result']}", query=query, **sql, **self.request_details())
        if error:
            results = alert(f"Database error: {error}")
        elif rows:
            results = html_table(["Name", "Department", "Email", "Phone"], rows)
        else:
            results = "<p>No staff found.</p>"
        self.reply(200, "Staff directory", STAFF.format(query=html.escape(query), results=results))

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
            self.login(fields, body, details)
        elif path == "/contact":
            record("http", "form_submission", self.client_address,
                   f"Contact form: {fields!r}", raw=body, **details)
            self.reply(200, "Contact", CONTACT.format(message=alert("Thank you. We will reply by email.", "ok")))
        else:
            record("http", "form_submission", self.client_address,
                   f"Form sent to unknown page {self.path!r}: {fields!r}", raw=body, **details)
            self.reply(404, "Page not found", '<div class="card"><h1>Page not found</h1></div>')

    def login(self, fields, body, details):
        username, password = fields.get("username", ""), fields.get("password", "")
        rows, error, sql = run_injectable(
            "SELECT full_name, role FROM users WHERE username = ? AND password = ?", (username, password))
        stolen = not sql["sqli_suspected"] and bool(rows)
        if stolen:
            outcome = "used a real fake-account password (probably stolen earlier through SQL injection)"
        elif rows:
            outcome = f"got in as {rows[0][0]!r}"
        else:
            outcome = "refused"
        record("http", "login_attempt", self.client_address,
               f"Website login: username {username!r}, password {password!r}: {outcome}. SQL: {sql['sql_result']}",
               raw=body, username=username, password=password, accepted=bool(rows),
               honeytoken_used=stolen, **sql, **details)
        if error:
            self.reply(500, "Staff login", LOGIN.format(message=alert(f"Database error: {error}")))
        elif rows:
            name, role = (html.escape(str(v)) for v in (rows[0] + ("", ""))[:2])
            self.reply(200, "Portal", DASHBOARD.format(name=name, role=role))
        else:
            self.reply(401, "Staff login", LOGIN.format(message=alert("Incorrect username or password.")))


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
