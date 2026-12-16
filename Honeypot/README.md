# Multi-Service Honeypot — FYP Demo

A Python honeypot that pretends to be a company website, an SSH server and a Telnet server.
It records every login, form and command in `honeypot_logs.json`. Nothing a visitor sends is ever executed.

| Service | Address | What it records |
|---|---|---|
| Website | `http://127.0.0.1:8080` | Page requests, login attempts, form submissions, malformed requests |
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

- **Website**: the login always answers "Incorrect username or password".
- **SSH and Telnet**: the first password is refused and the second is accepted, so an attacker
  reveals at least two guesses. They then reach a fake shell that logs each command and
  answers `command not found`.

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
| `login_attempt` | all | `username`, `password`, `accepted`; `attempt` on SSH and Telnet |
| `username_only` | Telnet | `username` |
| `public_key_offered` | SSH | `username`, `key_type`, `key_fingerprint` |
| `command` | SSH, Telnet | `command` |
| `disconnect` | SSH, Telnet | `duration_seconds`, first 4096 raw bytes as `payload_hex` and `payload_text` |
| `page_request` | Website | `method`, `path`, `user_agent`, `headers` |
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
| **Localhost only** | `127.0.0.1` binding means other machines cannot connect |
| **No root required** | All ports are above 1024 |
| **Logs are sensitive** | Passwords are stored in plain text; check the log before committing it |

> **For a real deployment**, use an isolated VM, add connection limits, and replace the JSON file with
> a database: the whole file is rewritten on every event, which gets slow as it grows.
