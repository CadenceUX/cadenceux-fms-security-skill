# Changelog

## [1.13.1] — 2026-12-11

### Fixed

- **The Sweep's Admin Console sign-ins count only failures at the Admin Console.** Beside each address that signed in
  to the Admin Console, the Sweep gave every failed sign-in from that address through any route (FileMaker Pro,
  WebDirect, the Data API, OData), with the names tried. An office address whose staff had mistyped their own
  FileMaker passwords showed their account names, a count many times the Admin Console's own, and a What to do line
  asking who signs in to the Admin Console from it. It now gives the failures at the Admin Console and the names typed
  there, and What to do asks only about those.
- The summary cache is version 9: a folder swept before reads its logs again. A summary kept from an older version
  without its logs shows the count alone, unless every failure from the address was at the Admin Console.

## [1.13.0] — 2026-12-11

### Added

- **macOS Screen Sharing: CVE-2026-65400**, CVSS 9.8, on CISA's list of exploited flaws since 18 August 2026:
  someone on the network can sign in to Screen Sharing without valid credentials. Fixed in macOS Tahoe 26.6.1,
  Sequoia 15.7.9 and Sonoma 14.8.9. Listed for a server whose port 5900 greets as Apple's Screen Sharing, and raised
  as `OS-PATCH-EXPLOITED` to confirm on the server, like the IIS and nginx issues.

### Changed

- `OS-PATCH` and `OS-PATCH-EXPLOITED` are titled for the server's operating system, not only its web server, and
  name macOS Screen Sharing beside IIS and nginx.

### Checked and left out

- OpenSSH's CVE-2026-123158, on CISA's list since 9 November, affects only OpenSSH on musl libc without PAM (Alpine
  Linux), not Ubuntu, and Ubuntu's records don't list it. The Linux kernel's entries need a sign-in first.

## [1.12.0] — 2026-12-11

### Added

- **nginx's HTTP/2 issues: NGINX2Root (CVE-2026-123007) and CVE-2026-123633.** Fixed by nginx on
  18 November 2026 (1.30.7 and 1.31.9) and by Ubuntu in USN-9159-1. FileMaker Server on Linux serves its
  web ports through nginx by default and shows no version, and Ubuntu patches nginx without changing
  it, so they're listed as platform advisories to confirm on the server, like IIS's: `OS-PATCH`, one
  per CVE. Both need HTTP/2, so `when.needs: "http2"` lists them only where the port accepts it.
- **The exposure check says whether each HTTPS port accepts HTTP/2** (`fms_service_scan.alpn`): one
  TLS handshake offering HTTP/2 and HTTP/1.1, as a browser's does, with nothing sent. The service
  line reads "HTTP/2 on" or "no HTTP/2".

### Changed

- A platform advisory now leaves a service whose upstream version NVD can match to the NVD lookup,
  which says whether that version is fixed.
- `OS-PATCH` and `OS-PATCH-EXPLOITED` name nginx on Linux beside IIS on Windows.

## [1.11.0] — 2026-12-11

### Changed

- **The IIS platform advisories reach Windows servers that hide IIS.** FileMaker Server on Windows
  always serves its web ports through IIS, but IIS can be told not to name itself, and a proxy or
  CDN in front replaces its `Server` header. A server the services show is Windows, from Remote
  Desktop, file sharing or another greeting, with port 80 or 443 open, now gets the advisories too,
  each finding saying how Windows was seen and that the web server is probably IIS. A server whose
  web server names itself as IIS is reported as before. `when` in `platform-advisories.json` now
  also names the operating system and the ports.

## [1.10.0] — 2026-12-11

Microsoft's December 2026 updates fixed three flaws in IIS and HTTP.sys, two of them already used in
attacks. On Windows, FileMaker Server's web ports run on IIS, so they're a way into the server, but
they aren't FileMaker CVEs and IIS doesn't show its patch level.

### Added

- **`references/platform-advisories.json`:** published issues in the operating system's own web
  server, each with when it applies, what fixes it and whether attacks are reported. It starts with
  CVE-2026-142748 (NemesIIS, 9.8, attacks since 9 December), CVE-2026-105519 (8.1, attacks since 10
  December) and CVE-2026-145705 (iis2bleed, 7.5).
- **`fms_service_advisories.py` lists them** for every server whose services answer as Microsoft IIS,
  in its report and its JSON (`platform`), newest attacks first. Listed, never matched.
- **`OS-PATCH-EXPLOITED` (Critical) and `OS-PATCH` (High):** one finding per advisory, flagged by its
  CVE, saying the patch level can't be seen from outside and what fixes it. Once the fix is
  confirmed on the server, an accepted risk for that CVE settles it, and the next advisory is a new
  finding.
- `references/security-advisories.md` has a Windows section with the three and how to check for ASP.NET.

## [1.9.0] — 2026-12-08

Reports of automated attacks on easy account names, some through Tor. No list of the names is
published, so the skill checks the attack's method: its names, from one list, and its pace.

### Added

- **`TOOL-PACED`:** two or more account names, each failing again on the same file within a
  second, from one address. Claris's lockdown guide shows the attack trying each name twice about
  half a second apart. People don't retry that fast, and a saved password retrying stays on one
  name, so it fires even when the names are random. A name the address also signed in with
  doesn't count: on a real office network, two staff's clients retried their own accounts that
  fast. A High finding with its own wording.
- **`references/account-names.json`:** one list of the names attack tools try first, each with
  where it came from, read through `scripts/fms_account_names.py`.

### Changed

- **The log check, the file audit (F3) and the Admin Console review use that one list.** Each had
  its own (about 36, 14 and 9 names) and they disagreed. The file audit and the Admin Console
  review now check every name the log check did, so F3 can name more accounts than before.
  `boomer`, from Claris's example, is new. An email address matches by the part before the @.

## [1.8.0] — 2026-12-04

What a sweep and scan of several servers, with logs downloaded in a browser and no SSH, showed
the skill missing.

### Fixed

- **`fms_log_sweep.py` no longer claims "✓ None of the attacking addresses ever signed in" when
  a server's Access log starts after the attacks there began.** The top now says it can't tell
  for that server and gives both dates, and What to do asks for Access-old.log first. Only the
  Access log decides this, because Data API and OData sessions open the files too.
- **`fms_log_sweep.py --help`, or no arguments, prints the usage.** Before, it ran fms-sweep's job
  form: it read the app's logs folder, looked up owners by default and wrote
  `sweep-logs-result.json` beside the script. The job form now needs a `.json` job file (as
  fms-sweep's runner passes), and an unknown option is refused.
- **A browser's copy of a log is read.** `Event (1).log` is read as `Event.log`, and the sweep
  says so. With both present, the real one is read and the copy named. A `.log` it doesn't read
  is named rather than skipped silently.
- **A server's own public address is no longer an attacker.** A tool on the server calling its
  public name fails like one, and had headed the timeline and landed on the block list. New
  `--server-addresses` counts those addresses with the servers themselves, and `--lookups` also
  resolves folders named for hostnames.
- **An address that signs in to the Admin Console is never a probe to block.** It knows the admin
  password, so it's listed under the new **Admin Console sign-ins**, with any failures, and What
  to do asks who it is. A real sweep had put an administrator's address on Block now for its
  mistyped Admin Console passwords.

### Added

- **Logs read**: the sweep's summary lists each server's logs with their first and last dates,
  and names a server with no Access.log. `global-review.json` carries `logs_read`,
  `summary.coverage_gaps` and `staged` (files renamed or not read).
- **Verified staff in the scan**: `fms_scan.py` and `fms_logcheck.py` take
  `--verified-addresses` and `--verified-computers`, matching the sweep, so a mistyped password
  from the office no longer keeps the verdict at "Possible compromise".
- **Verified staff are one line in "failed, then signed in"**, not a row per sign-in. When
  attackers failed on the same account first, What to do says to rename it: the password staff
  use is the one being guessed.
- **How an attacker got the file list**: a sustained attack's row says how many times, which
  request (`GET /fmi/data/…/databases` or OData) and when it was first answered.
- `references/log-review.md`: **Getting the logs**, for people with only the Admin Console or
  OttoFMS. Which files to take, a folder per server, browser copy names, and why a password
  manager's browser sign-in can't feed a terminal.
- `references/report-format.md`: **Several servers in one report**, for a sweep followed by
  scans of the same servers.
- Six evals: Event logs alone, an Access log that starts too late, a server's own address on the
  block list, logs without SSH, the file list after the Data API is off, and verified staff in a
  scan.

### Changed

- `SKILL.md`:
  - Intake asks for staff computer names and points to Getting the logs.
  - With no intended services, it proposes them from what verified staff use.
  - A reported fix is re-tested from outside at once, and stays "reported fixed, not yet
    re-tested" until it is.
- The sweep's cache version is 8: each download is read again once, for its log dates and Admin
  Console sign-ins.

## [1.7.0] — 2026-12-04

FileMaker Server 26.1.1 (December 2026) and FileMaker Pro 26.1.1, from Claris's release notes.

### Changed

- **Latest 26.x release is 26.1.1**:
  - Updated in `advisories.json`, `security-advisories.md`, `server-config.md` and `LATEST` in
    `fms_admin_review.py`.
  - A 26.1.1 server is no longer reported as a pre-release.
  - FileMaker Pro 26.1.2 is noted as the ADK Developer Preview client, not a server version.
- **The Tomcat and Node.js advisories are fixed on the 26 line.**
  - New release-note fix `RN-26.1.1-components` covers Tomcat 10.1.61, Node.js 22.23.4,
    OpenSSL 3.5.8 LTS, libcurl 8.22.0 and the Admin Console's Node packages. It matches 26.0.x
    servers.
  - Component advisories take a new `lines_without_fix` field. `fms_advisories.py` lists an
    advisory only for servers on those lines (22.x and 21.x here) and heads the section
    "without a fix on every line".
  - The Node.js entry says the article itself couldn't be read to confirm it names 26.1.1.
- `exposure-check.md`:
  - Let's Encrypt DNS validation (26.1.1) needs no port 80 and allows wildcards, so a VPN-only
    server keeps automatic renewal.
  - Certificates import without a restart.

### Added

- FileMaker Pro release-note fixes, both in 26.1.1:
  - macOS web viewer downloads skipped Gatekeeper and XProtect.
  - Windows Sign In to Claris ID kept session data.
- `server-config.md`:
  - Automatic Standby switchover.
  - The Remote Backup behind-schedule warning.
  - Exclude external container data, and what it means for a full restore.
  - The Windows KB5126646 known issue: 0-byte remote backups for names outside the code page.
    Check with `tar --version` = `bsdtar 3.8.9`.
- `log-review.md`:
  - Admin Console password changes now appear in Event.log (26.1.1). They're read by hand; the
    check doesn't match them yet because the message text isn't confirmed.
  - The macOS in-place update that dropped `fmsadmin` group members.
- Evals `fms-2611-current` and `letsencrypt-vpn-port80`.


## [1.6.0] — 2026-12-03

### Added

- The workflow opens by offering three checks, scan one server, sweep several servers' logs
  together, or scan each server then sweep, with what each needs and which steps it runs. A sweep
  alone asks only the intake it needs and saves its own report, `FMS sweep - <date>.md`.
- One mention of fms-sweep, CadenceUX's paid app, for users sweeping many servers on a schedule;
  the same in the README.
- Eval `choose-scan-or-sweep`: the three checks are offered before anything starts.

### Changed

- The FMS Scanner app is now fms-sweep everywhere outside this changelog, and its Global Report
  the Sweep: `scripts/fms_log_sweep.py` (the printed report opens `# Sweep:`), its test and
  `references/scripts.md`. Step 7 is now "Sweep: several servers together", and the description
  names the sweep; "(live from NVD)" left the description to keep it under 1,024 characters (the
  body still says it).
- `fms_log_sweep.py`'s default logs folder for fms-sweep's job form is
  `~/Library/Application Support/fms-sweep/logs`, where the app has kept them since 29 Nov 2026.
  The `--logs` form is unchanged.

### Not carried

- The runner's newer judging rules (a week's grace after a Server Update, deleting logs after a
  sweep): they belong to fms-sweep.

## [1.5.0] — 2026-11-30

The FMS Scanner app's (fms-sweep runner 1.0.184) changes to the shared scripts, carried into the
skill so the two read the same again.

### Added

- `scripts/fms_admin_review.py`: a "Hosted files" INFO line listing every file the server hosts,
  closed ones marked. The review asks the Admin API for all its paths at once, six at a time,
  then reports in the same order as before; 18 calls one after another took 2 to 3.5 s.
- `references/finding-templates.json` and `scripts/fms_findings.py`: FILE-LIST-HIDDEN, for files
  hidden from FileMaker Pro's Open Remote File list that the Data API, OData or XML publishing
  still lists without sign-in. `hidden_file_findings()` raises it for a program that knows which
  files are meant to show; the one-command scan doesn't.
- `scripts/fms_logcheck.py`: each failed-sign-in address now carries `from=` and `to=`, when its
  failures began and ended. `fms_findings.py` reads them when they're there and still reads
  output without them.
- `scripts/fms_advisories.py`: the optional `NVD_CACHE` variable keeps NVD's answer for 6 hours,
  so a batch of servers asks once. Added to Requirements and `references/security-advisories.md`.

### Changed

- `scripts/fms_exposure_check.py`: the web checks run while the ports are tried, and print after
  them as before. The port list waits 1.5 s for a silent port rather than 4 s, 32 at a time
  rather than 8. A file list answering without sign-in now names every file, not the first five.
- FILE-LIST-OPEN's what to do: Filter Databases, or block `/fmi/data/*/databases` (and
  `/fmi/odata/v4`) at the web server or firewall.

### Not carried

- The runner's own `fms_log_sweep.py`: it's the app's Global Report (job and result files, the
  app's own folders), not this skill's `--logs` command. The skill's copy is unchanged.
- The runner copy's "ADT" wording in `file-security.md` and `fms_file_audit.py`: it predates
  1.3.1's rename to ADK.

### Verified

- `test_fms_scan.py` 59 of 59 (one new: Hosted files, closed ones marked); `test_service_scan.py`
  74 of 74; `test_fms_log_sweep.py` 54 of 54.

## [1.4.2] — 2026-11-22

### Fixed

- `scripts/fms_log_sweep.py`: each line of the report's top now has a blank line after it. Copied
  into a markdown report as SKILL.md says, the lines ran into one paragraph.

### Verified

- `test_fms_log_sweep.py` 54 of 54 (one new: the blank lines); `test_fms_scan.py` 58 of 58;
  `test_service_scan.py` 74 of 74.

## [1.4.1] — 2026-11-22

The several-servers review now opens the way the FMS Scanner app's Global Report does.

### Changed

- `scripts/fms_log_sweep.py`: the printed summary starts with the report's top (servers, the
  period the logs cover, when attacks started and were last seen, the counts, and whether any
  attacking address signed in) and a numbered What to do, worst first, in the app's own wording.
  The lists follow. On a 53-server report the summary is about 8 KB.
- SKILL.md step 7, `references/log-review.md` and `references/scripts.md`: put the top and What
  to do at the top of the report as printed.

### Verified

- `test_fms_log_sweep.py` 53 of 53 (three new: the top, What to do and its order, the times);
  `test_fms_scan.py` 58 of 58; `test_service_scan.py` 74 of 74.
- Run on a stored 53-server Global Report: the same counts and the same seven steps as the app.
- Evals not re-run: the analysis is unchanged, and the new text is checked by the tests.

## [1.4.0] — 2026-11-22

Several servers' logs read together, for the attacks no one server shows, and a sign-in counts
before or after the failures there too. The log check now judges every door the same way and
looks at the whole server as well as each address. Server settings, file security and incident
response follow Claris's "Lock Down Your FileMaker Server" guide (2026-11-06).

### Added

- `scripts/fms_log_sweep.py`: several servers' logs together, from a folder holding one folder or
  .zip per server. Lists attackers that also signed in, sustained attacks, rotating-address
  campaigns, probes, accounts that failed then signed in, Guest sign-ins, file lists given to
  addresses that never signed in, and a block list. Prints about 3 KB and writes everything to
  `--out`. Nothing leaves the machine unless `--lookups` is given. SKILL.md step 7 and "Several
  servers together" in `references/log-review.md`.
- An address that signed in with an admin-type name and tried two or more other attack names is
  listed as attacked, then signed in, whether the sign-in came before or after its failures.
- One address working file after file (3+ files in 3+ separate attempts, never signed in, with a
  name nobody on those servers uses) is listed and blocked, whatever the names. One wrong
  password across a multi-file solution is one attempt, and a device retrying a real person's
  saved password isn't counted.
- Log check: `MANY-DOORS` (3+ connection types from one address); a server-wide section with
  `SPIKE`, `SPREAD` and `FILE-TARGETED` for rotating-address attacks that stay under every
  per-address flag; the Data API and OData logs (`fmdapi.log`, `fmodata.log`) for Guest
  sign-ins, mapping, paging, bursts, file lists and generic accounts, with their findings.
- Exposure check: `--origin <IP>` and `WAF-BYPASS`, for a server whose own address answers
  around the WAF, CDN or proxy in front of it.
- Admin review: the Secure database folder, each script engine's plug-in switch, plug-ins that
  can run operating-system commands, and idle session timeouts.
- File audit: extended privileges on [Full Access], integration accounts, re-authentication
  (`fmreauthenticate10`) and the minimum client version.
- Published issues: component advisories with no fixed release yet; an NVD API key in
  `NVD_API_KEY` raises NVD's limit, and a busy NVD is tried once more. Checked 2026-11-19.
- `references/guides.json`: the pages behind each check, for programs that show them.

### Changed

- More generic account names (fmadmin, root, sa, demo, dataapi and the like): admin failed on
  49 of 53 of our servers, fmadmin on 32.
- Server configuration S6, S10, S16 to S18; file security F6, F8, F13, external authentication
  and replacing Guest and auto-login; incident response: Deny Guest and auto-login server-wide,
  and the server-side plug-in kill switch.
- Test logs use made-up names, dates and documentation addresses only.

### Verified

- `validate_skill.py` clean; `cadenceux-github` scanners clean.
- `test_fms_scan.py` 58 of 58 (four new: signed in before the failures, and file after file with
  ordinary names); `test_fms_log_sweep.py` 50 of 50; `test_service_scan.py` 74 of 74.
- Evals: see `evals/results-2026-11-22-v1.4.0.md`.

## [1.3.1] — 2026-11-19

`cadenceux-dx` replaces the retired `fmp-dev-orchestrator`, and Claris's public FileMaker
Agentic Development Kit (ADK) replaces the ADT preview name. No change to what the skill does.

### Changed

- The skill update self-check skips when `cadenceux-dx` is installed (its stack check covers
  every CadenceUX skill), in place of `fmp-dev-orchestrator`.
- Claris ADK (optional) in place of the ADT preview name throughout.
- ADT is now ADK in the instructions, README and evals.

### Verified

- `validate_skill.py` clean; `cadenceux-github` scanners clean.
- Evals not re-run: names only, no change to instructions or reference data.

## [1.3.0] — 2026-11-13

A scan now costs far less of a usage limit, and sees what an attacker sees. One command runs every
automated check and prints a short summary instead of each check's full output; the skill reads a
reference only for the step at hand. The exposure check now covers every common service on a Mac,
Windows or Unix server, what each one gives away before sign-in, and the published issues for those
versions. No sign-in, no SSH account, no exploit.

### Token use

Before 1.3.0 a full scan of one server used about 5% of a weekly usage limit (8 November 2026). The
conversation carried every check's raw output, about 100 to 170 KB (81 KB from the log check alone
on a server with 288 addresses), and re-read it on every one of 25 to 40 turns.

- `scripts/fms_scan.py`: one command for the exposure check, services, published issues and the log
  review. Saves each full output, writes `findings.json` and `report-draft.md` (the report layout
  with what only the user can supply marked TODO), and prints a summary of about 5 KB. On a busy
  that replaced about 110 KB of check output.
- `scripts/fms_findings.py`: the code that turns check output into findings, shared with the FMS
  FileMaker solution that runs these checks without a model, so a finding reads the same in both. `references/finding-templates.json`
  gives each its priority, title, why and what to do.
- `scripts/fms_logcheck.py --brief` (the busiest and new connections, the failed sign-ins that matter
  most, counts for the rest) and `--save <file>` for the full output. 81 KB became 16 KB on a busy
  server. Without either flag the output is unchanged.
- `SKILL.md`: from 16 KB to 11 KB. A "Keep the context small" section; references read per step; the
  scripts table moved to `references/scripts.md` and the attack pattern to `references/log-review.md`.
- No published-issues list at intake: the version is looked up when the scan has it. The no-version
  list (3.8 KB) runs only when asked for.
- Without code execution, the user shares `summary.txt` and `report-draft.md` (about 15 KB) instead
  of every output.

### Added

- `references/ports.json`: 56 more ports (82 in all), grouped: remote access, file sharing,
  databases, mail, directory and DNS, web apps and admin panels, containers and monitoring,
  messaging and printing. The FileMaker 26 keep their order and wording.
- `scripts/fms_service_scan.py`, run by the exposure check on every open port: SSH, FTP, mail and
  MySQL greetings, web server headers, VNC security types (macOS Screen Sharing, no password),
  and the first NTLM answer from Remote Desktop and SMB (Windows build, NLA, names given away).
  macOS's and Samba's placeholder NTLM version is never read as Windows.
- `scripts/fms_exposure_check.py`: a `## Services` section, an `## OS` line with its evidence,
  FileMaker Server's version from the Data API's product information (no sign-in), a
  `## Not visible from outside` line, and `--services-json`.
- `scripts/fms_service_advisories.py`: Ubuntu SSH packages checked against Ubuntu's security data
  for their release (fixed package versions compared as dpkg does), through OSV.dev (one request,
  about 2 seconds) with Ubuntu's own API as the fallback; other versions against NVD by CPE, kept
  only when NVD lists the version as vulnerable; the operating system's support. Checked against
  Ubuntu's API on 13 November 2026: the same 31 CVEs, fixes and scores for one OpenSSH package.
- `references/os-lifecycle.json`: Windows builds, Ubuntu LTS and Debian releases with their support
  end dates, checked 12 November 2026.
- `scripts/test_service_scan.py`: 74 tests on recorded greetings, answers and lookups, no network.
- `references/exposure-check.md`: Services and operating system, Published issues for the
  services, What can't be seen from outside, and new severity rows. `SKILL.md`: the two commands,
  and what to say when asked about an OS or kernel CVE.

### Changed

- The ports `scripts/fms_exposure_check.py` tries now live in `references/ports.json` (port, group,
  what uses it, expectation), so other tools can show exactly what's scanned.
- Ports are tried 8 at a time, printed in list order. 82 ports against this Mac took about 9
  seconds; a firewalled server waits up to 4 seconds per filtered port.

## [1.2.2] — 2026-11-08

Two more checks Claris's Security Guide recommends, and a way for a program that has already signed
in to run the settings review. Tested in scans of three servers on 8 November 2026.

### Added

- `scripts/fms_exposure_check.py`: an `HSTS (443)` line from the `Strict-Transport-Security`
  header, and an `Old TLS (443)` line from one TLS 1.0 and one TLS 1.1 handshake. A version the
  scanning Mac can't offer is reported as not tested, so macOS's own Python (LibreSSL) and newer
  OpenSSL both give a true answer.
- `scripts/fms_admin_review.py`: a Perform Script on Server check (script sessions above 0 is to
  review), and `--token-stdin`, which reads an Admin API token from stdin, skips the sign-in and
  sign-out, and runs the same GET-only checks. The checks are now in `review(api)`.

### Fixed

- `scripts/fms_admin_review.py`: a connection error on one endpoint is reported as not read,
  instead of stopping the review.

## [1.2.1] — 2026-11-03

Wording corrections in the changelog and eval notes. No change to the checks.

## [1.2.0] — 2026-11-03

Log patterns for attacks through ODBC/JDBC, and checks for PHP and XML publishing. Built with
`cadenceux-skill-creator` 2.2.0.

### Added

- `scripts/fms_logcheck.py`:
  - `SIGNED-IN`: an address with failed sign-ins that also signed in, at any date, before or after
    the failures, with the account, time and connection type.
  - `POSSIBLE-COMPROMISE`: that sign-in was over ODBC/JDBC or as a generic account, or a new address
    tried 3+ account names. `SIGNED-IN` alone is often staff mistyping, so it's a question for the
    user, not a verdict.
  - An ODBC/JDBC connections section, because an attacker who gets in first time leaves no failure.
  - `RATE`: 20+ failures from one address in 10 minutes, and `SERVER-ITSELF` for failures from
    127.0.0.1, which are usually scripts and don't count towards `RATE`.
  - PHP and XML requests by status, with any page that was served marked `ANSWERED`, and XML record
    calls counted in `BURST`.
- `scripts/fms_exposure_check.py`: requests FileMaker Server's PHP test page, reports an
  `X-Powered-By` header that names PHP, and says when XML publishing is on.
- `scripts/fms_admin_review.py`: reports PHP on its own line, and a service whose setting couldn't
  be read as not read rather than off.
- `references/server-config.md`: S15, a PHP engine on the machine, checked on the server. FileMaker
  Server no longer installs PHP, but an upgrade may leave an older engine in place.
- Intake and Recovery readiness ask when passwords were last reset: the date only, never the
  password. A restored file brings back its accounts' passwords from the day of that backup.
- Evals: `signed-in-before-failures`, `signed-in-staff-typo`, `php-installed`, `last-password-reset`
  (`evals/results-2026-11-03-v1.2.0.md`).

### Changed

- `references/log-review.md`: the breach test is a success at any time, before or after the
  failures.
- Failed sign-ins show the full count of account names, and more of the names. More generic account
  names are recognised.

### Fixed

- `Event-old.log` wasn't read, so older failed sign-ins were missed.
- Rotated `nginx-access.log-YYYY-MM-DD` files, gzipped or not, weren't read, although the guide says
  to collect them.
- `NEVER-SUCCEEDED` was given to failures older than the Access log, where a sign-in can't be ruled
  out. They're now `BEFORE-ACCESS-LOG`.
- An account name that looks like a typed password is hidden in the output, so it doesn't reach a
  report.
- `references/incident-response.md` and `references/log-review.md` named only port 443 where 2399
  belongs too.
- `references/server-config.md`: the "Versions and security fixes" heading was missing.

### Verified

- The `[fmxdbc]` tag in Event.log, left unverified in 1.1.2, is confirmed, along with
  `JDBC [fmxdbc]` as the connection type in Access.log.

## [1.1.2] — 2026-11-02

ODBC/JDBC (port 2399) as an attack route.

### Added

- `scripts/fms_logcheck.py`: failed sign-ins that came through ODBC/JDBC (`[fmxdbc]` in
  Event.log) get an `XDBC` flag, and the section opens with how many failures came through port
  2399 and from how many addresses.
- `references/log-review.md`: what `XDBC` means and how to weigh it, and that a web rate
  limiter or WAF doesn't see port 2399.
- `references/exposure-check.md`: where a BI or reporting tool needs ODBC/JDBC, allow 2399 only
  from that tool's addresses. 2399 open to any address while in use is High.
- SKILL.md: the attack pattern sprays ODBC/JDBC on 2399 as well as 443, and the defences
  allow-list both.
- Evals: `xdbc-port-2399` added (`evals/results-2026-11-02-v1.1.2.md`).

### Not verified

- The `[fmxdbc]` tag in Event.log: forum posts show the bracket naming the connection type
  (`[fmapp]`, `[fmxml]`), but no real ODBC/JDBC failure line was available to test against.

## [1.1.1] — 2026-10-31

Correction: FileMaker does lock file accounts.

### Fixed

- SKILL.md and `references/server-config.md` said FileMaker Server has no account lockout. The
  Claris FileMaker Security Guide ("Authenticate users") says five failed sign-ins within five
  minutes lock an internal file account for five minutes. The attack pattern now says password
  spraying stays under that limit, which is why a low failure count proves nothing, and the
  server review neither reports the lockout as missing nor counts it as protection.
- `references/log-review.md`: the breach test (a failing address that later signed in
  successfully is possible compromise until the user confirms it), and why a low failure count
  per account isn't reassurance. SKILL.md's attack pattern and log review step name the
  defences against spraying and say a low failure count is never reassurance.
- Evals: `lockout-fact` added. Baseline ❌; Haiku, Sonnet and Opus ✅ after the fixes
  (`evals/results-2026-10-31-v1.1.1.md`).

## [1.1.0] — 2026-10-31

Recovery readiness: plan for when, not if. Built with `cadenceux-skill-creator` 2.2.0.

### Added

- Intake asks for the data owner's recovery expectations: whether there's a written Disaster
  Recovery (DR) plan, how much data they could lose, how long the server could be down, and who
  is called. Unknown answers are recorded as "to agree with the owner" and become a finding;
  they never stop the check. New rule in SKILL.md: plan for when, not if.
- `references/server-config.md`: a Recovery readiness section. S10 (backups) is now judged
  against the owner's expectations: the backup interval (including Progressive Backup) against
  the data-loss limit, a copy beyond the server's network (a NAS the server can write to doesn't
  count), a timed test restore against the downtime limit, and enough history to restore from
  before an attack. No copy beyond the network rates High when the files hold personal data.
- `references/report-format.md`: a Recovery readiness table (the owner's expectation, today,
  the gap, what to do), and a next step to agree the DR plan when there isn't one.
- `references/incident-response.md`: open the DR plan alongside containment (never instead of
  it), choose a restore point from before the attacker's earliest activity, weigh the data gap
  against the owner's data-loss limit, and restore onto a fixed server. Also: disconnect the
  attacker's open sessions (Block New Users leaves them running), check backups the server
  could write to for tampering, check Event.log for server settings a file restore doesn't roll
  back, and run the file audit on restored copies.
- Recovery readiness counts rebuilding the server: backups hold the hosted files, not the
  server's settings, schedules, plug-ins or certificate.
- Evals: `recovery-intake`, `backup-vs-expectation` and `restore-point`. Baseline 0/3; every
  model 4/4 after the fixes (`evals/results-2026-10-31-v1.1.0.md`).

### Changed

- "One automated check" now reads "one skill, a set of automated checks written up in one
  report" in SKILL.md, the README and the report's limits note, to match what the skill runs.

## [1.0.0] — 2026-10-31 (updated 2026-10-31, pre-release)

First release, built with `cadenceux-skill-creator` 2.2.0.

### Added

- Six-step interactive check: intake and authorisation, exposure check, server configuration,
  hosted file security, log review, findings report with re-test.
- `scripts/fms_exposure_check.py`: TCP connect to the ports in Claris's port table, TLS
  certificate check, and unauthenticated GETs of the Admin Console, Admin API, Data API, OData,
  XML, WebDirect and third-party admin paths. Reports file lists shown before sign-in.
- `scripts/fms_admin_review.py`: read-only Admin API review the user runs in their own terminal.
  It asks for the password itself and refuses to run without a terminal.
- `scripts/fms_advisories.py` and `references/security-advisories.md`: FileMaker Server CVEs
  fetched live from NVD on the first request of a session, merged with a bundled list
  (`references/advisories.json`: FileMaker Server, Pro and Cloud CVEs from NVD and 7
  release-note security fixes, checked 2026-10-31), and matched to the server's exact version. The admin review reports how many
  published issues affect the version it reads.
- FileMaker Pro advisories: Pro CVEs are matched to the client builds the log check finds in
  Access.log and reported as "clients to update". FileMaker Cloud CVEs are listed for reference
  only, since Claris patches its own hosting.
- `scripts/fms_file_audit.py`: reads Save a Copy as XML exports of the hosted files, with no
  server connection or ADT: Guest, auto-login (including auto-login to an account that doesn't
  exist), generic and [Full Access] accounts, extended privileges, Encryption at Rest, reference
  protection, passwords typed into script steps, and credentials in Insert from URL.
- `scripts/fms_logcheck.py`: log review for password spraying, generic-account attempts, new
  addresses, admin sign-ins, settings changes, Admin API errors, and bursts of record downloads
  (TopCallStats and Data API/OData calls).
- References for exposure, server configuration, file security, log review and incident
  response.

### Verified

- Ports, log locations, Filter databases, Deny Guest and auto-login, secure-files behaviour,
  Block New Users and version facts checked against Claris's FileMaker Server Help, Security
  Guide, installation guide, KB 000026067, KB 000049228 and release notes on 2026-10-31.
- Admin API endpoints and field names checked against the API reference built into FileMaker
  Server 26.
- All three scripts run against a FileMaker Server 26 in Docker on macOS: the exposure check
  found a file list served without sign-in, the admin review confirmed Filter databases was off,
  and the log check ran over the server's whole log history. The exposure check also ran against
  a production-configured FileMaker Server 26, and the log check against real production logs.
- Fixes from those runs: a first-review mode with no NEW flags, a note when every address is
  private (NAT, proxy or container gateway), GENERIC flags on admin sign-ins, the HTTP-to-HTTPS
  redirect check, development-CA certificates, the default web page, a nested version lookup, and
  a warning that port forwarders such as Docker Desktop's report published ports as open.
- File audit run against the Save a Copy as XML exports of a 34-file production solution and a
  synthetic export covering every finding; it streams large exports (183 MB in about 2 seconds).
- Evals: see `evals/` for the no-skill baseline and the three-model results.

### Fixed before release

- Added the limits of the check: README "Before you use it" section, a rule in SKILL.md, and a
  limits note in the report template (one automated check, offered as is with no guarantee or
  support, not a replacement for a professional security assessment).
- `fms_advisories.py`, `fms_file_audit.py` and `fms_logcheck.py` print their usage for `-h` and
  `--help` instead of treating the flag as a version or a path.
- SKILL.md: the no-code-execution line now covers every script.
- Added `LICENSE`, `.claude-plugin/plugin.json`, `.gitignore` and `.gitattributes` for the
  GitHub repo and the `cadenceux` marketplace.
- The log check counted refused Data API and OData calls (401, 403) as record calls. It now
  counts only answered calls, lists refused ones separately, and bases BURST on answered calls.
  Found by running the installed skill against a FileMaker Server in Docker.
- Server configuration S5 notes that `DenyGuestAndAutoLogin` defaults to `false` (confirmed on
  FileMaker Server 26), and gives the Docker form of the command.
- The findings report is now written for the server's owner by default
  (`references/report-format.md`): a summary table, then "What to fix", "What passed", "Staff
  computers to update", "Not checked" and "Next steps" tables in plain English, with commands and
  evidence kept in a closing section for the FileMaker administrator.
