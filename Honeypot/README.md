# Multi-Service Honeypot — FYP Demo

A Python honeypot that pretends to be a company website, an SSH server and a Telnet server.
It records every login, form, command and SQL injection in `honeypot_logs.json`, and `report.py` turns that
log into a plain-English account of each attacker. Nothing a visitor sends is ever executed on your machine.

| Service | Address | What it records |
|---|---|---|
| Website | `http://127.0.0.1:8080` | Page visits, logins, SQL injection, form submissions, malformed requests |
| SSH | `127.0.0.1:2222` | Usernames, passwords, offered public keys, commands |
| Telnet | `127.0.0.1:2323` | Usernames, passwords, commands |

---

## Running

Requires Python 3.8+ and `paramiko` (SSH encrypts passwords, so capturing them needs a real SSH handshake).

```bash
sudo pacman -S python-paramiko   # or: pip install paramiko
cd ~/Documents/Projects/FYP_1/Honeypot
python honeypot.py
```

Press `Ctrl+C` to stop. Run the end-to-end test, which uses a temporary log, with:

```bash
python test_honeypot.py
```

---

## Trying it

Use made-up passwords: everything typed is stored in plain text.

```bash
xdg-open http://127.0.0.1:8080     # website: login page and contact form
ssh -p 2222 root@127.0.0.1
telnet 127.0.0.1 2323
```

- **Website**: a fictional company, *Kestrel Bay Logistics*, with a home page, staff directory, contact
  form and staff login. The login and the directory search are **deliberately vulnerable to SQL injection**
  (see below). A normal wrong password gets "Incorrect username or password".
- **SSH and Telnet**: the first password is refused and the second is accepted, so an attacker
  reveals at least two guesses. They then reach a fake shell that logs each command and
  answers `command not found`.

---

## The SQL injection trap

The login and the staff search build their SQL by pasting in what the visitor typed, the classic mistake.
They run it against a small fake database:

| Table | Contents |
|---|---|
| `users` | 5 fake accounts with passwords: these are **honeytokens**, bait for attackers to steal |
| `staff` | 7 fake employees shown by the directory search |

Try it yourself:

| Type this | Where | What happens |
|---|---|---|
| `admin' --` | Login username | Logs in as Daniel Hart without a password |
| `x' UNION SELECT username, password, role, email FROM users --` | Staff search | Lists every account and password |
| `'` | Either | Shows a database error, as a real vulnerable site would |
| `s.okafor` / `Okafor!1987` | Login | Logs in with a stolen password: flagged as `honeytoken_used` |

Every query is logged with the exact SQL that ran (`sql_query`), what happened (`sql_result`) and whether it
looks like an attack (`sqli_suspected`). The honeypot works out whether an injection *worked* by also running
the safe version of the query and comparing the results.

**Why this is safe:** every request gets a brand-new copy of the database held only in memory, so nothing an
attacker changes survives. On top of that, SQLite only allows reading (no `DROP`, `ATTACH` or `PRAGMA`, and only
one statement at a time), queries are stopped after 200,000 steps, and text is limited to 100 KB.

---

## Understanding what happened: the report

```bash
python report.py
```

Example output:

```
ATTACKER 2: 8.8.8.8
------------------------------------------------------------
  Where:      Ashburn, Virginia, United States
  Network:    Google LLC / Google Public DNS (AS15169 Google LLC)
  Warning:    VPN, proxy or rented server: the real person is probably elsewhere
  Seen:       2026-12-17T22:27:50Z to 2026-12-17T22:27:50Z (1 events)
  Services:   http x1
  SQL injection attempts (1):
    - staff_search: "x' UNION SELECT username,password,role,email FROM users --"
      SQL ran: SELECT name, department, email, phone FROM staff WHERE name LIKE '%' || 'x' UNION ...
      Result:  INJECTION WORKED: 5 rows returned instead of 0
  Browser or tool (1):
    - sqlmap/1.9 (https://sqlmap.org)
  Next step:  run `whois 8.8.8.8` to find the network's abuse contact
```

For each IP address it shows where it is, who owns the network, every password tried, every command typed,
every SQL injection with its result, and the browser or hacking tool used (`sqlmap`, `curl`, ...).
Locations come from the free ip-api.com service, so the report sends the attackers' public IP addresses there.

---

## Tracing an attacker's IP address

What an IP address can and cannot tell you:

| You can find | How |
|---|---|
| Country and city (roughly) | `report.py` |
| The internet provider or hosting company | `report.py`, or `whois <ip>` |
| Whether it is a VPN, proxy or rented server | The **Warning** line in the report |
| Who to report abuse to | `whois <ip>`, look for `abuse-mailbox` or `OrgAbuseEmail` |

An IP address does **not** identify a person. Most attacks come from hacked computers, VPNs, Tor or rented
servers. Only the provider (usually with a court order) can link an IP to a customer. The normal next step is
to report it to the abuse contact, or to share it on AbuseIPDB. Do not attack back: that is illegal.

The `X-Forwarded-For` value is shown separately because the attacker can type anything into it.

---

## Catching real attackers

As shipped, the honeypot only listens on `127.0.0.1`, so the only "attacker" is you. To catch real ones:

1. Run it on a separate machine with nothing important on it, ideally a cheap cloud VM.
2. Change `HOST = "127.0.0.1"` to `HOST = "0.0.0.0"` in `honeypot.py`.
3. Open ports 8080, 2222 and 2323 in the VM's firewall. Bots scan port 22 for SSH and 23 for Telnet more than
   2222 and 2323, so you can forward 22 to 2222 and 23 to 2323 with the firewall.

Do not do this on your own laptop or home network.

---

## Reading the logs

`honeypot_logs.json` is one JSON list with one entry per event. `summary` explains the event in plain English:

```json
{
  "timestamp": "2026-12-16T23:29:20.925216Z",
  "service": "ssh",
  "event": "login_attempt",
  "source_ip": "127.0.0.1",
  "source_port": 43900,
  "summary": "Login attempt 1: username 'root', password 'toor' (refused)",
  "username": "root",
  "password": "toor",
  "attempt": 1,
  "accepted": false
}
```

| Event | Service | Extra fields |
|---|---|---|
| `connect` | SSH, Telnet | |
| `login_attempt` | all | `username`, `password`, `accepted`; `attempt` on SSH and Telnet; `sql_query`, `sql_result`, `sqli_suspected`, `honeytoken_used` on the website |
| `username_only` | Telnet | `username` |
| `public_key_offered` | SSH | `username`, `key_type`, `key_fingerprint` |
| `command` | SSH, Telnet | `command` |
| `disconnect` | SSH, Telnet | `duration_seconds`, first 4096 raw bytes as `payload_hex` and `payload_text` |
| `page_request` | Website | `method`, `path`, `user_agent`, `forwarded_for`, `headers` |
| `staff_search` | Website | `query`, `sql_query`, `sql_result`, `sqli_suspected` |
| `form_submission` | Website | `fields`, `headers`, raw body (up to 64 KiB) |
| `bad_request` | Website | raw request line |

Entries with the same `source_ip` and `source_port` belong to the same SSH or Telnet session.
Entries from the first version of the honeypot have only the timestamp, source and payload fields.

Show only login attempts:

```bash
python -c "import json; [print(e['service'], e['summary']) for e in json.load(open('honeypot_logs.json')) if e.get('event') == 'login_attempt']"
```

---

## Security notes

| Property | Detail |
|---|---|
| **No commands executed** | The shell is fake: input is only logged |
| **Database is disposable** | Fake data in memory, rebuilt per request, read-only, time and size limits |
| **Localhost only** | `127.0.0.1` binding means other machines cannot connect |
| **No root required** | All ports are above 1024 |
| **Logs are sensitive** | Passwords are stored in plain text; check the log before committing it |

> **For a real deployment**, use an isolated VM, add connection limits, and replace the JSON file with
> a database: the whole file is rewritten on every event, which gets slow as it grows.
