#!/usr/bin/env python3
"""
Passive exposure fingerprinting for CVE-2026-142748 (NemesIIS).

Sends only ordinary requests: GET / and GET /.well-known/security.txt.
It does NOT exploit or probe the vulnerability, so it can NOT confirm that a
host is vulnerable or patched. It only flags hosts that run IIS with classic
ASP.NET (.NET Framework) as CANDIDATES for the owner to verify.

Usage:  python nemesiis-detector.py hosts.txt -o results.csv [--delay 2]
hosts.txt: one host or URL per line; '#' starts a comment.
"""
import argparse, csv, os, re, ssl, sys, time, urllib.request, urllib.error
from urllib.parse import urlparse

UA = "nemesiis-exposure-check/1.0 (passive fingerprint; contact via your report)"
TIMEOUT = 10


EXAMPLES = """\
examples:
  # 1. Create hosts.txt (one per line, '#' = comment):
  #      example.com
  #      https://www.example.org
  #      http://203.0.113.10:8080

  # 2. Scan with defaults (2s delay, writes results.csv):
  python nemesiis-detector.py hosts.txt

  # 3. Custom output file and slower rate:
  python nemesiis-detector.py hosts.txt -o report.csv --delay 5

  # 4. Show only candidates (PowerShell):
  Import-Csv results.csv | Where-Object risk -eq CANDIDATE

risk values: CANDIDATE (IIS + ASP.NET indicator, owner must verify patch),
             IIS_ONLY, NOT_INDICATED, UNREACHABLE
Only scan hosts you are permitted to test; send reports to the security_contact column.
"""


def fetch(url, max_bytes=65536):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # fingerprinting only; no data is sent
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
            return r.status, dict(r.headers), r.read(max_bytes).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:   # 4xx/5xx still carry useful headers
        return e.code, dict(e.headers), ""
    except Exception as e:
        return None, {}, str(e)


def normalize(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if "://" not in line:
        line = "https://" + line
    p = urlparse(line)
    return f"{p.scheme}://{p.netloc}"


def classify(h):
    h = {k.lower(): v for k, v in h.items()}
    server = h.get("server", "")
    aspnet = h.get("x-aspnet-version", "")
    powered = h.get("x-powered-by", "")
    iis = re.search(r"Microsoft-IIS/([\d.]+)", server)
    is_aspnet = bool(aspnet) or "asp.net" in powered.lower()
    if iis and is_aspnet:
        risk = "CANDIDATE"   # IIS + ASP.NET Framework indicator; owner must verify
    elif iis:
        risk = "IIS_ONLY"    # IIS, no ASP.NET indicator visible (may be stripped)
    else:
        risk = "NOT_INDICATED"
    return iis.group(1) if iis else "", aspnet, powered, risk


def security_contact(base):
    status, _, body = fetch(base + "/.well-known/security.txt")
    if status == 200:
        m = re.findall(r"(?im)^contact:\s*(\S+)", body)
        return "; ".join(m)
    return ""


def die(msg, code=2):
    print(f"error: {msg}\n(run with -h for usage examples)", file=sys.stderr)
    sys.exit(code)


HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:\d{1,5})?$|^\[[0-9A-Fa-f:]+\](:\d{1,5})?$")


def valid_target(base):
    try:
        p = urlparse(base)
        if p.scheme not in ("http", "https") or not p.netloc:
            return False
        p.port  # raises ValueError on a bad port
        return bool(HOST_RE.match(p.netloc))
    except ValueError:
        return False


def load_targets(arg):
    """arg is a file of hosts, or a single host/URL if no such file exists."""
    if os.path.isdir(arg):
        die(f"'{arg}' is a directory, not a file or host.")
    if os.path.isfile(arg):
        try:
            with open(arg, encoding="utf-8-sig") as f:
                lines = f.read().splitlines()
        except (OSError, UnicodeDecodeError) as e:
            die(f"Cannot read '{arg}': {getattr(e, 'strerror', None) or e}")
    else:
        looks_like_path = any(c in arg for c in ("\\", " ")) or arg.lower().endswith((".txt", ".csv", ".lst"))
        if looks_like_path or not valid_target(normalize(arg) or ""):
            die(f"'{arg}' is not an existing file or a valid host name.")
        print(f"note: '{arg}' is not a file; scanning it as a single host.", file=sys.stderr)
        lines = [arg]
    targets, seen = [], set()
    for n, line in enumerate(lines, 1):
        try:
            t = normalize(line)
        except ValueError:
            t = None
        if t is None:
            if line.strip() and not line.strip().startswith("#"):
                print(f"warning: line {n} skipped (invalid): {line.strip()[:60]}", file=sys.stderr)
            continue
        if not valid_target(t):
            print(f"warning: line {n} skipped (invalid host): {line.strip()[:60]}", file=sys.stderr)
        elif t not in seen:
            seen.add(t)
            targets.append(t)
    return targets


def main():
    ap = argparse.ArgumentParser(
        description="Passive CVE-2026-142748 (NemesIIS) exposure fingerprinting. "
                    "Candidates only; does not confirm vulnerability.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("hosts", help="file with one host/URL per line, or a single host (e.g. example.com)")
    ap.add_argument("-o", "--out", default="results.csv", help="output CSV (default: results.csv)")
    ap.add_argument("--delay", type=float, default=2.0, help="seconds between hosts (default: 2)")
    if len(sys.argv) == 1:
        ap.print_help(sys.stderr)
        sys.exit(1)
    a = ap.parse_args()

    if a.delay < 0:
        die("--delay must be 0 or greater.")

    targets = load_targets(a.hosts)
    if not targets:
        die("No valid hosts found. Provide a host like example.com or a file with one host per line.")

    try:
        f = open(a.out, "w", newline="", encoding="utf-8")
    except OSError as e:
        die(f"Cannot write output file '{a.out}': {e.strerror or e}")

    print("[*] NemesIIS detector initialized (CVE-2026-142748)", file=sys.stderr)
    print("[*] Mode: passive check, no exploit is sent", file=sys.stderr)
    print(f"[*] Loaded {len(targets)} host(s). Scan started...", file=sys.stderr)
    done = 0
    try:
        with f:
            w = csv.writer(f)
            w.writerow(["host", "http_status", "iis_version", "x_aspnet_version",
                        "x_powered_by", "risk", "security_contact", "note"])
            for i, base in enumerate(targets):
                try:
                    status, hdrs, err = fetch(base + "/")
                    if status is None:
                        risk = "UNREACHABLE"
                        w.writerow([base, "", "", "", "", risk, "", err])
                    else:
                        iis, asp, pw, risk = classify(hdrs)
                        contact = security_contact(base) if risk == "CANDIDATE" else ""
                        note = ("Candidate only: version/patch state NOT verified."
                                if risk == "CANDIDATE" else "")
                        w.writerow([base, status, iis, asp, pw, risk, contact, note])
                except Exception as e:   # one bad host must not stop the run
                    risk = "ERROR"
                    w.writerow([base, "", "", "", "", risk, "", f"{type(e).__name__}: {e}"])
                f.flush()
                done += 1
                print(f"[{done}/{len(targets)}] {base} -> {risk}", file=sys.stderr)
                if i < len(targets) - 1:
                    time.sleep(a.delay)
    except KeyboardInterrupt:
        print(f"\nInterrupted after {done}/{len(targets)} hosts. Partial results in {a.out}", file=sys.stderr)
        sys.exit(130)
    except OSError as e:
        die(f"Error writing '{a.out}': {e.strerror or e}")
    print(f"Done. Results written to {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
