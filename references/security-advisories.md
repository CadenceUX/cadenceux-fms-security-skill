# FileMaker security advisories

Published security issues in FileMaker Server and FileMaker Pro, which releases fix them, and
how to match them to a version. Checked **2026-11-19**. The data lives in `advisories.json` (next to
this file) and is refreshed live from NVD by `scripts/fms_advisories.py`.

## Contents
- Refreshing the list
- Matching a server's version
- Latest releases
- CVEs
- Security fixes in the release notes
- Component advisories without a fix on every line
- FileMaker Pro clients
- FileMaker Cloud
- Rules for reporting

## Refreshing the list

`fms_scan.py --version <version>` looks the version up live (one request to NVD's public CVE API,
merged with the bundled list), so there's no separate refresh at intake. Run
`python3 scripts/fms_advisories.py` with no version only when the user asks for every published
issue: the full list is long. If NVD can't be reached the script uses the bundled list and says how
old it is. Without code execution, fetch
`https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=FileMaker` and read the newest
entries, or use the tables below and state their date.

NVD's API answers without a key, limited to 5 requests in 30 seconds, and is often slow or busy (503).
With a free key from `https://nvd.nist.gov/developers/request-an-api-key` in the `NVD_API_KEY`
environment variable, `fms_advisories.py` and `fms_service_advisories.py` send it, to NVD only, and the
limit is 50 in 30 seconds. Both scripts try NVD once more after a 403, 429 or 5xx. Never write the key
into a report, a file the user shares, or a command line.

When several servers are checked in one go, set `NVD_CACHE` to a file path: `fms_advisories.py`
keeps NVD's FileMaker list there for 6 hours (NVD returns the same list whatever the version), so
the batch asks NVD once. Its Source line then says when the list was fetched.

Also check Claris's release notes
(https://help.claris.com/en/server-release-notes/content/) for a release newer than those
below; the script flags it when NVD names a fixed version newer than the bundled latest.

## Matching a server's version

`fms_scan.py` does this when it has the version. On its own, as soon as intake gives the version
(or the admin review reports it):

```bash
python3 scripts/fms_advisories.py <version>
```

It lists every published issue that version is still exposed to, highest CVSS first, with
the fixed release and the Claris source. Put each FileMaker Server issue in the report: CVSS 7 or
more is High (9 or more, and reachable from the internet, Critical); the rest Medium. FileMaker
Pro issues follow their own rule below, whatever their CVSS. Release-note fixes have no CVSS:
remote code execution or an authorisation bypass is High, anything else Medium.

## Latest releases

| Line | Latest at 2026-12-04 | Notes |
|---|---|---|
| 26 | 26.1.1 | Current line (December 2026). A server newer than this is ahead of Claris's public release notes (a pre-release): report it as such, not as unknown. FileMaker Pro 26.1.2 is the ADK Developer Preview client, not a server version |
| 22 | 22.0.7 | Several 2026 CVEs list a fix only in 26.0.x |
| 21 | 21.1.8 | Oldest line still receiving fixes |
| 20 and older | — | Unsupported: no security fixes |

## CVEs

From NVD; the source is Claris's own article where NVD links one. Fixed versions are NVD's
affected ranges.

| CVE | CVSS | Issue | Fixed in |
|---|---|---|---|
| CVE-2026-86930 | 9.1 | Linux: out-of-bounds read from an image uploaded to a container field | 26.0.3 (KB 000049218) |
| CVE-2026-86934 | 9.1 | Web Publishing Engine: an extended-privilege header bypasses **disabled** XML publishing | 26.0.3 (KB 000049217) |
| CVE-2026-86926 | 7.8 | Heap overflow from a crafted .fmp12 file | 26.0.3 (KB 000049219) |
| CVE-2026-43752 | 4.9 | Authenticated administrator code execution through the Open Source LLM setup upload | 26.0.1 |
| CVE-2025-46320 | 6.1 | XSS in a WebDirect custom homepage | 22.0.4, 21.1.7 (KB 000049123) |
| CVE-2025-46295 | 9.8 | Apache Commons Text remote code execution | 22.0.4 (KB 000049059) |
| CVE-2025-46296 | 5.4 | Admin Console: minimal admin roles reach administrative functions | 22.0.4 (KB 000049056) |
| CVE-2025-46294 | 5.3 | Windows: IIS short-filename enumeration (installer option) | 22.0.4 (KB 000048450) |
| CVE-2024-27790 | 7.5 | Unauthorised access to records | 20.3.2 |
| CVE-2024-27794 | 6.1 | Reflected XSS | 20.3.2 |
| CVE-2023-42955 | 4.9 | Admin role passwords exposed in the Admin Console | 20.3.1 |
| CVE-2023-42954 | 4.9 | Privilege escalation exposing information to front-end users | 20.3.1 |
| CVE-2021-44147 | 5.5 | XML external entity issue (Pro and Server, including WebDirect) | 19.4.1 |

## Security fixes in the release notes

Claris lists these in its release notes without their own CVE. They're matched only on the
lines Claris names.

| Fix | Fixed in |
|---|---|
| Security updates: Apache Tomcat 10.1.61 (KB 000049229), Node.js 22.23.4, OpenSSL 3.5.8 LTS, libcurl 8.22.0, Admin Console Node packages | 26.1.1 |
| Path traversal to remote code execution through system-level script schedules; Admin Console tokens moved out of local storage | 22.0.6, 21.1.8 |
| Security updates: Apache Tomcat 10.1.54, Node.js 22.23.1 | 22.0.7 |
| Tomcat CVE-2025-31650, -55752, -55754, -61795; Admin Console path traversal | 22.0.5, 21.1.7 |
| Two further authenticated-administrator code-execution fixes; SameSite cookies | 26.0.1 |
| Linux: ImageMagick CVE-2025-55004 | 26.0.3 |
| Denial-of-service hardening; clients older than 21.0.1 blocked | 22.0.1 |
| Admin roles could exceed their privileges | 21.1.5 |
| Admin Console Restrict Access bypass with a forged X-Forwarded-For header | 21.0.1 |

## Component advisories without a fix on every line

Claris articles on components bundled with FileMaker Server (`component_advisories` in
`advisories.json`). They're listed, never matched to a version. Once a release fixes one on a
line, a release-note fix matches it there, and `lines_without_fix` names the lines still
waiting: the advisory is listed only for servers on those lines. Remove it when every supported
line has a fix.

| Advisory | Applies to | Fixed | What to do |
|---|---|---|---|
| Node.js, KB 000049227 | The Admin Console, Admin API and Data API (not FileMaker Pro, Go or WebDirect's core). Claris rates the risk low | 26.1.1 ships Node.js 22.23.4 (release notes; the article wasn't readable to confirm, 2026-12-04). No 22.x or 21.x fix listed | Restrict the Admin Console (ports 16000 and 443) to trusted networks and VPNs; strong Admin Console and Admin API passwords; 26.x to 26.1.1 |
| Apache Tomcat, KB 000049229 | The bundled Web Publishing Engine. No known exploitable exposure in recommended deployments | 26.1.1 (Tomcat 10.1.61). No 22.x or 21.x fix listed | 26.x to 26.1.1. On 22.x and 21.x, don't replace the bundled Tomcat files by hand; keep XML and PHP publishing off; plan the move to 26.1.1 |

Claris's attack article, KB 000049228 ("Protecting FileMaker Server from automated attacks"),
and its guide "Lock Down Your FileMaker Server" (2026-11-06) are the sources for the server
and file checks, not for version matching.

## FileMaker Pro clients

Every client that connects is in Access.log with its build (for example `Pro 26.0.3 [fmapp]`).
The log check lists each FileMaker Pro and Go build that connected and flags Pro builds with a
published issue; `python3 scripts/fms_advisories.py <version> --pro` gives the detail.

| CVE | CVSS | Issue | Fixed in |
|---|---|---|---|
| CVE-2026-86938 | 7.3 | Windows: DLL hijacking in the FileMaker Pro **installer** lets a local user run code with administrator rights | 26.0.3 (KB 000049220) |
| Release notes | — | macOS: files downloaded through a web viewer skipped Gatekeeper and XProtect (no quarantine attribute); 26.1.1 asks before downloading | 26.1.1 |
| Release notes | — | Windows: Sign In to Claris ID kept browser session data after use | 26.1.1 |
| CVE-2023-42920 | 7.8 | macOS: dylib hijacking in the FileMaker Pro / Claris Pro app | 20.2 |
| CVE-2021-44147 | 5.5 | XML external entity issue (FileMaker Pro and Server) | 19.4.1 |

These run on staff computers, not the server: report them as "clients to update", Medium
whatever their CVSS (they need local access to the machine), in their own section of the report.
High only when the client is a shared machine or a server. The log shows the build but not the platform, so ask which
machines are Windows or macOS before applying a platform-only CVE. A client running FileMaker
Pro on a server (a machine name like a server's) carries both the client and the server risk.

## Windows: IIS platform advisories

On Windows, FileMaker Server's web ports (80 and 443) run on Microsoft IIS, so an IIS or HTTP.sys flaw is a
way into the FileMaker server even though it isn't a FileMaker CVE. IIS 10.0 answers the same on Windows
Server 2016 to 2025, so its patch level can't be seen from outside. These are kept in
`references/platform-advisories.json` and listed by `fms_service_advisories.py` for every server whose
services answer as Microsoft IIS, or (since 1.11.0) that the services show is Windows, from Remote Desktop,
file sharing or another greeting, with port 80 or 443 open: FileMaker Server on Windows always serves its
web ports through IIS, but IIS can hide its name and a proxy in front replaces its header, so those are
reported as probably IIS. One finding each to confirm on the server (`OS-PATCH-EXPLOITED` when
attacks are reported, otherwise `OS-PATCH`), flagged by its CVE. Once the fix is confirmed, record that
as an accepted risk for that CVE with a review day.

| CVE | CVSS | Issue | Fixed by | Attacks |
|---|---|---|---|---|
| CVE-2026-142748 (NemesIIS) | 9.8 | Code runs from one request with no sign-in on IIS wherever ASP.NET (.NET Framework) is installed | The 8 Dec 2026 .NET Framework update, installed separately from the cumulative update, then a restart | Since 9 Dec 2026; in CISA's KEV |
| CVE-2026-105519 | 8.1 | IIS path handling gets past a site's access restrictions | The 10 Dec 2026 out-of-band Windows update (Server 2022 KB5143584, Server 2025 KB5143580) | Since 10 Dec 2026 |
| CVE-2026-145705 (iis2bleed) | 7.5 | HTTP.sys returns server memory, including web.config, on HTTP/2 and HTTP/3 | The December 2026 Windows cumulative update | None reported |

Whether ASP.NET is installed: Server Manager > Web Server (IIS) > Application Development > ASP.NET 4.x.
After patching an exposed server, look for files in the web folders nobody put there and programs the IIS
worker process (w3wp.exe) started, and change the ASP.NET machine keys. Claris hadn't published anything on
these by 11 December 2026.

## Linux: nginx's HTTP/2 issues (since 1.12.0)

On Linux, FileMaker Server's web ports run on nginx unless it was switched to Apache, and Ubuntu patches
nginx without changing its version, so FileMaker Server's nginx (which shows no version) can't be matched.
The nginx entries in `platform-advisories.json` need HTTP/2 (`when.needs`), so the exposure check offers
HTTP/2 when it connects to an HTTPS port, as any browser does (one TLS handshake, nothing sent), and records
whether the port accepts it. They're listed for a port that answers as nginx and didn't turn HTTP/2 down; a
port showing an upstream nginx version NVD can match is left to the NVD lookup.

| CVE | CVSS | Issue | Fixed by | Attacks |
|---|---|---|---|---|
| CVE-2026-123007 (NGINX2Root) | 8.1 | Memory corruption in HTTP/2 flow control runs code as nginx's worker; a public exploit exists | nginx 1.30.7 / 1.31.9; Ubuntu USN-9159-1 (24.04: 1.24.0-2ubuntu7.20, 22.04: 1.18.0-6ubuntu14.23) | None reported by 10 Dec 2026; not in CISA's KEV |
| CVE-2026-123633 | 8.1 | HTTP/2 use-after-free when nginx passes requests on to other services | The same | None reported |

On the server, `apt list --installed nginx` shows the package to compare with the fixed one for its Ubuntu
release. nginx.org lists later fixes too (1.30.8 and 1.30.9); Ubuntu's later notices carry them.

## macOS: Screen Sharing (since 1.13.0)

A FileMaker Server on a Mac often has Screen Sharing on for remote support. The exposure check names it from its VNC
greeting on port 5900 (Apple's own security types or RFB 003.889), and its greeting gives no macOS version, so the
issue is listed for the server to confirm, never matched.

| CVE | CVSS | Issue | Fixed by | Attacks |
|---|---|---|---|---|
| CVE-2026-65400 | 9.8 | An authentication flaw lets someone on the network sign in to Screen Sharing without valid credentials | macOS Tahoe 26.6.1, Sequoia 15.7.9, Sonoma 14.8.9, Golden Gate 27 | On CISA's KEV since 18 Aug 2026 |

Port 5900 shouldn't be open to the internet at all (`ports.json`): reach the Mac through a VPN.

Left out on purpose, checked 11 Dec 2026: OpenSSH's CVE-2026-123158 (on CISA's KEV since 9 Nov 2026) affects only
OpenSSH built on musl libc without PAM, such as Alpine Linux, not Ubuntu, which FileMaker Server runs on, and Ubuntu's
own records (through OSV) don't list it. The Linux kernel's entries on CISA's list need a sign-in first, so a scan
from outside can't speak to them.

## FileMaker Cloud

CVE-2026-43680 and CVE-2026-43685 (CVSS 7.2, remote code execution by an Admin Console user,
fixed in 2.22.0.5). Claris patches FileMaker Cloud itself: mention them only if the user runs
Cloud, and never match them to a FileMaker Server.

## Rules for reporting

- **Confirmed** means published by NVD or Claris. Mark anything seen only on third-party sites
  "unconfirmed", and never report it as a finding on its own.
- When NVD lists a fix only on a newer line (for example "before 26.0.3" for a 22.x server),
  say exactly that: no fix is listed for the server's line, so upgrade, or confirm in the
  Claris article whether that line is affected.
- Platform-specific issues (Linux, Windows IIS, macOS) apply only to servers on that platform. The IIS, nginx
  and Screen Sharing ones in `platform-advisories.json` are listed, never matched: confirm them on the server.
- Always give the date of the data used. When adding a release, update `latest` in
  `advisories.json` and the tables here.
