# NemesIIS Detector

A small Python tool that checks public websites for signs of **CVE-2026-142748 (NemesIIS)**.

NemesIIS is a serious bug in classic ASP.NET (.NET Framework) running on Microsoft IIS.
An attacker can run code on the server without logging in. Microsoft has released a fix.

## Important: what this tool can and cannot do

- It **can** find servers that *might* be affected. We call them **CANDIDATE**.
- It **cannot** prove a server is vulnerable or patched. From the outside, that is not possible.
- It does **not** attack anything. It never sends exploit code.
- Only scan servers you own or have permission to test.

## How the detector works (detection method)

For each host, the tool sends normal web requests, like a browser does:

1. `GET /` - reads the response headers.
2. It looks for these clues:
   - `Server: Microsoft-IIS/x.x` means the site runs on IIS.
   - `X-AspNet-Version` or `X-Powered-By: ASP.NET` means classic ASP.NET is used.
3. It gives a result:

| Result | Meaning |
|---|---|
| `CANDIDATE` | IIS + ASP.NET clues found. The owner should check the patch. |
| `IIS_ONLY` | IIS found, but no ASP.NET clue (the clue may be hidden). |
| `NOT_INDICATED` | No IIS clue found. |
| `UNREACHABLE` | Could not connect. |
| `ERROR` | Something went wrong with this host. |

4. For `CANDIDATE` hosts only, it also reads `/.well-known/security.txt`
   to find the owner's security contact. This helps you report the problem.

## Requirements

- Python 3.8 or newer
- No extra packages needed

## How to use

Scan one host:

```
python nemesiis-detector.py example.com
```

Scan many hosts from a file (one host per line, `#` starts a comment):

```
python nemesiis-detector.py hosts.txt -o report.csv --delay 5
```

Show help and examples:

```
python nemesiis-detector.py -h
```

Options:

- `-o`, `--out` : output file (default `results.csv`)
- `--delay` : seconds to wait between hosts (default `2`)

When it starts, you will see:

```
[*] NemesIIS detector initialized (CVE-2026-142748)
[*] Mode: passive check, no exploit is sent
[*] Loaded 1 host(s). Scan started...
```

## Output

A CSV file with these columns: host, http_status, iis_version, x_aspnet_version,
x_powered_by, risk, security_contact, note.

Show only candidates in PowerShell:

```
Import-Csv results.csv | Where-Object risk -eq CANDIDATE
```

## If you find a CANDIDATE

1. Do not say "you are vulnerable". Say "your server shows IIS and ASP.NET.
   Please check that the CVE-2026-142748 patch is installed."
2. Send the report to the `security_contact`. If none, try `security@` or `abuse@`
   at their domain, or a national CERT.
3. Do not share the host name publicly until they have time to fix it.

## How to fix (for server owners)

Install the Microsoft security update for CVE-2026-142748 and restart if needed.
See the Microsoft advisory for the exact update. Also check logs and files for signs
of an earlier attack, because the bug was already used in the wild.

## Limits

- Hidden or removed headers can cause missed or wrong results.
- Many scans of unrelated hosts may be illegal in some countries. Keep your list small and allowed.
