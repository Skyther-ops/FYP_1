import socket
import json
import datetime
import threading
import os
import sys

HOST = "127.0.0.1"
PORT = 2222
LOG_FILE = "honeypot_logs.json"

# Realistic SSH banner for Arch Linux (OpenSSH version current as of 2025)
SSH_BANNER = b"SSH-2.0-OpenSSH_9.9p1 Arch Linux\r\n"

log_lock = threading.Lock()


def append_log(entry: dict) -> None:
    """Thread-safe append of a log entry to the JSON log file."""
    with log_lock:
        logs = []
        if os.path.exists(LOG_FILE):
            try:
                with open(LOG_FILE, "r") as f:
                    logs = json.load(f)
            except (json.JSONDecodeError, IOError):
                logs = []
        logs.append(entry)
        with open(LOG_FILE, "w") as f:
            json.dump(logs, f, indent=2)


def handle_client(conn: socket.socket, addr: tuple) -> None:
    """
    Handle a single honeypot connection:
      1. Send the SSH banner immediately.
      2. Wait up to 5 s for the client to send data.
      3. Record and log everything, then close cleanly.
    """
    source_ip, source_port = addr
    try:
        conn.sendall(SSH_BANNER)

        conn.settimeout(5.0)
        try:
            data = conn.recv(4096)
        except socket.timeout:
            data = b""

        entry = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
            "source_ip": source_ip,
            "source_port": source_port,
            "payload_hex": data.hex(),
            "payload_text": data.decode("utf-8", errors="replace"),
        }

        append_log(entry)

        print(
            f"[{entry['timestamp']}] "
            f"{source_ip}:{source_port}  |  "
            f"payload: {entry['payload_text']!r}"
        )

    except Exception as exc:
        print(f"[!] Error from {addr}: {exc}", file=sys.stderr)
    finally:
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        conn.close()


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(10)

        print(f"[*] SSH Honeypot listening on {HOST}:{PORT}")
        print(f"[*] Logging to: {os.path.abspath(LOG_FILE)}")
        print("[*] Press Ctrl+C to stop.\n")

        while True:
            try:
                conn, addr = server.accept()
                t = threading.Thread(
                    target=handle_client, args=(conn, addr), daemon=True
                )
                t.start()
            except KeyboardInterrupt:
                print("\n[*] Honeypot stopped.")
                break


if __name__ == "__main__":
    main()
