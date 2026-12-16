# SSH Honeypot — FYP Demo

A lightweight Python honeypot that mimics an SSH server on localhost.  
It captures and logs every connection attempt — including the raw payload — without ever accepting real credentials or executing any commands.

---

## Purpose

A **honeypot** is a security decoy designed to look like a real service.  
Attackers (or automated scanners) connect to it thinking it is legitimate; the honeypot silently records everything they send.

This demo shows the core mechanics:

| Concept | Implementation |
|---|---|
| Network deception | Realistic SSH banner (`OpenSSH_9.9p1 Arch Linux`) |
| Passive capture | Reads up to 4 096 bytes from each client |
| Structured logging | JSON file with timestamp, IP, port, raw payload |
| Safe isolation | Binds **only** to `127.0.0.1` — never exposed to the network |

---

## Project Structure

```
Honeypot/
├── honeypot.py          # Main honeypot script
├── honeypot_logs.json   # Created automatically on first connection
└── README.md            # This file
```

---

## How It Works — Code Walkthrough

### 1 · Socket setup

```python
HOST = "127.0.0.1"   # loopback only — never your LAN or the internet
PORT = 2222           # non-privileged port (no sudo needed)

server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((HOST, PORT))
server.listen(10)
```

`SO_REUSEADDR` lets you restart the script immediately without hitting "Address already in use".

---

### 2 · Realistic SSH banner

```python
SSH_BANNER = b"SSH-2.0-OpenSSH_9.9p1 Arch Linux\r\n"
conn.sendall(SSH_BANNER)
```

The SSH protocol requires the server to send a version string first.  
Real SSH clients (and scripts) read this line to decide how to proceed — sending a genuine-looking banner makes the honeypot harder to fingerprint.

---

### 3 · Payload capture

```python
conn.settimeout(5.0)
data = conn.recv(4096)
```

A 5-second timeout prevents idle connections from hanging the thread forever.  
Up to 4 096 bytes are captured — enough to record SSH client banners, login attempts, or any plaintext commands a simple scanner might send.

---

### 4 · Structured JSON logging

```python
entry = {
    "timestamp":    "2026-12-16T10:30:00Z",   # UTC ISO-8601
    "source_ip":    "127.0.0.1",
    "source_port":  54321,
    "payload_hex":  "5353482d322e302d...",     # exact bytes, hex-encoded
    "payload_text": "SSH-2.0-OpenSSH_8.9...", # human-readable attempt
}
```

`payload_hex` preserves every byte (including non-printable binary).  
`payload_text` is a UTF-8 decode with replacement characters — easier to read in the log file.

---

### 5 · Thread-per-connection

```python
t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
t.start()
```

Each connection gets its own thread so the honeypot never blocks waiting for a slow client.  
Threads are `daemon=True` so they stop automatically when the main process exits.

---

## Running the Honeypot

### Requirements

- Python 3.8 or newer (no third-party packages needed)

### Start the server

```bash
cd ~/Documents/Projects/FYP_1/Honeypot
python honeypot.py
```

Expected output:

```
[*] SSH Honeypot listening on 127.0.0.1:2222
[*] Logging to: /home/<you>/Documents/Projects/FYP_1/Honeypot/honeypot_logs.json
[*] Press Ctrl+C to stop.
```

---

## Testing Locally

Open a **second terminal** while the honeypot is running.

### Option A — netcat (simplest)

```bash
nc 127.0.0.1 2222
```

You will immediately see the SSH banner printed in your terminal:

```
SSH-2.0-OpenSSH_9.9p1 Arch Linux
```

Type anything and press Enter — it will be captured.  
Press `Ctrl+C` to disconnect.

### Option B — SSH client

```bash
ssh -p 2222 -o StrictHostKeyChecking=no root@127.0.0.1
```

The real SSH client will send its own version banner after receiving ours.  
The honeypot captures that banner, logs it, then drops the connection.  
(The handshake never completes — that is intentional.)

### Option C — curl (shows raw TCP behaviour)

```bash
curl -v telnet://127.0.0.1:2222
```

---

## Reading the Logs

```bash
cat honeypot_logs.json
```

Example entry after an `nc` connection where "hello" was typed:

```json
[
  {
    "timestamp": "2026-12-16T10:30:12Z",
    "source_ip": "127.0.0.1",
    "source_port": 54812,
    "payload_hex": "68656c6c6f0a",
    "payload_text": "hello\n"
  }
]
```

---

## Security Notes

| Property | Detail |
|---|---|
| **No credentials accepted** | The script never parses or validates usernames/passwords |
| **No commands executed** | Received data is only stored — never passed to a shell |
| **Localhost only** | `127.0.0.1` binding means no external machine can reach port 2222 |
| **No root required** | Port 2222 is above 1024; no elevated privileges needed |

> **For a real deployment** you would run this on a dedicated VM/VPS, bind to `0.0.0.0`, use a proper database instead of a flat JSON file, and add alerting.

---

## Stopping the Honeypot

Press `Ctrl+C` in the terminal running `honeypot.py`.

```
^C
[*] Honeypot stopped.
```
