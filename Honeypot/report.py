"""Plain-English summary of honeypot_logs.json, one section per attacker IP.

Usage: python report.py [path/to/honeypot_logs.json]
"""
import collections
import ipaddress
import json
import sys
import urllib.request

LOOKUP_URL = ("http://ip-api.com/batch?fields="
              "status,query,country,regionName,city,isp,org,as,reverse,proxy,hosting")
SHOW = 10  # list items shown per attacker before "and N more"


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def lookup(ips):
    """Location and network owner for public IPs from ip-api.com (free, no account)."""
    # shortcut: one batch of 100 IPs, loop in batches if you collect more attackers
    public = [ip for ip in ips if is_public(ip)][:100]
    if not public:
        return {}
    request = urllib.request.Request(LOOKUP_URL, data=json.dumps(public).encode(),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            results = json.load(response)
    except (OSError, ValueError) as exc:
        print(f"(IP location lookup unavailable: {exc})\n")
        return {}
    return {r["query"]: r for r in results if r.get("status") == "success"}


def listing(label, items):
    if not items:
        return []
    lines = [f"  {label} ({len(items)}):"] + [f"    - {item}" for item in items[:SHOW]]
    if len(items) > SHOW:
        lines.append(f"    ... and {len(items) - SHOW} more")
    return lines


def where(ip, info):
    if not is_public(ip):
        return ["  Where:      private or local address (this computer or your own network)"]
    if not info:
        return ["  Where:      unknown (lookup failed)"]
    place = ", ".join(p for p in (info.get("city"), info.get("regionName"), info.get("country")) if p)
    lines = [f"  Where:      {place}",
             f"  Network:    {info.get('isp')} / {info.get('org')} ({info.get('as')})"]
    if info.get("reverse"):
        lines.append(f"  Hostname:   {info['reverse']}")
    if info.get("proxy") or info.get("hosting"):
        lines.append("  Warning:    VPN, proxy or rented server: the real person is probably elsewhere")
    return lines


def build_report(entries, geo):
    by_ip = collections.defaultdict(list)
    for entry in entries:
        by_ip[entry["source_ip"]].append(entry)

    logins = [e for e in entries if e.get("event") == "login_attempt"]
    out = ["HONEYPOT REPORT", "=" * 60,
           f"{len(entries)} events from {len(by_ip)} IP addresses, {len(logins)} login attempts.",
           "Most tried usernames: " + ", ".join(
               f"{u!r} x{n}" for u, n in collections.Counter(e["username"] for e in logins).most_common(5)),
           "Most tried passwords: " + ", ".join(
               f"{p!r} x{n}" for p, n in collections.Counter(e["password"] for e in logins).most_common(5)),
           ""]

    ordered = sorted(by_ip.items(), key=lambda item: min(e["timestamp"] for e in item[1]))
    for number, (ip, events) in enumerate(ordered, 1):
        times = sorted(e["timestamp"] for e in events)
        services = collections.Counter(e.get("service", "ssh (old log format)") for e in events
                                       if e.get("event") in (None, "connect", "page_request",
                                                             "staff_search", "login_attempt",
                                                             "form_submission", "bad_request"))
        pages = collections.Counter(e["path"] for e in events if e.get("event") == "page_request")
        tools = sorted({e["user_agent"] for e in events if e.get("user_agent")})
        forwarded = sorted({e["forwarded_for"] for e in events if e.get("forwarded_for")})

        out += [f"ATTACKER {number}: {ip}", "-" * 60, *where(ip, geo.get(ip)),
                f"  Seen:       {times[0]} to {times[-1]} ({len(events)} events)",
                "  Services:   " + ", ".join(f"{s} x{n}" for s, n in services.most_common())]
        out += listing("Logins tried", [
            f"{e['service']}: {e['username']!r} / {e['password']!r} -> "
            + ("got in" if e.get("accepted") else "refused")
            + (" (used a honeytoken password)" if e.get("honeytoken_used") else "")
            for e in events if e.get("event") == "login_attempt"])
        out += listing("Commands typed", [
            f"{e['service']}: {e['command']!r}" for e in events if e.get("event") == "command"])
        out += listing("SQL injection attempts", [
            f"{e['event']}: {e.get('query', e.get('username'))!r}\n"
            f"      SQL ran: {e['sql_query']}\n      Result:  {e['sql_result']}"
            for e in events if e.get("sqli_suspected")])
        out += listing("Forms sent", [
            f"{e['path']}: {e['fields']}" for e in events if e.get("event") == "form_submission"])
        out += listing("Pages visited", [f"{p} x{n}" for p, n in pages.most_common()])
        out += listing("Browser or tool", tools)
        out += listing("X-Forwarded-For header (claimed by the client, may be fake)", forwarded)
        if is_public(ip):
            out.append(f"  Next step:  run `whois {ip}` to find the network's abuse contact")
        out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "honeypot_logs.json"
    with open(path) as f:
        entries = json.load(f)
    print(build_report(entries, lookup({e["source_ip"] for e in entries})))
