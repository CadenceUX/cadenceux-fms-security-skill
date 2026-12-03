# cadenceux-fms-security

A Claude skill that runs an interactive security check of a Claris FileMaker Server you own or
manage. It checks what the internet can reach, how the server is set up, how the hosted files
are protected, and what the server logs show, then writes a ranked findings report.

It was built from security reviews of production FileMaker Servers during a wave of automated
attacks on FileMaker Server, and from Claris's published guidance.

Built and maintained by [Darrin Southern](https://www.linkedin.com/in/darrin-southern/) from [CadenceUX](https://cadenceux.com.au).

**Learn more:** the post [FileMaker Server Security Check Skill](https://www.cadenceux.com.au/post/filemaker-server-security-check).

## Before you use it

This is **one skill**, not a security audit. It runs a set of automated checks (the host from
outside your network, the server's settings, the hosted files and the server logs) and writes one
report.
It does **not** replace a security assessment by professionals, and a clean report is not a
promise that the server is safe.

The skill is offered **as is**, with no guarantee of any kind and no support. You run it at your
own risk, against servers you're authorised to test.

## What it does

When this skill is active, Claude will:

- Offer three checks: scan one server, sweep several servers' logs together, or scan each server
  then sweep them all
- Confirm you're authorised to test the server, and record which services are meant to be used
- Ask for the data owner's recovery expectations: whether there's a Disaster Recovery (DR) plan,
  how much data they could lose, and how long the server could be down
- Run every automated check in one command (`scripts/fms_scan.py`) and read a short summary, so a
  scan uses far less of your usage limit
- Check from outside your network which ports answer (82, FileMaker's and the common services on
  Mac, Windows and Unix servers), what each one gives away before sign-in, whether the TLS
  certificate is trusted, and which FileMaker web paths respond without signing in, including
  whether the hosted file list is shown to anyone, and whether a WAF or proxy in front can be
  gone around (`scripts/fms_exposure_check.py`)
- Walk you through the Admin Console settings that matter, one area at a time, and judge the
  backups against those expectations: how often they run, a copy beyond the server's network,
  and a timed test restore
- Check your FileMaker Server version, and the FileMaker Pro builds that connect to it, against
  published CVEs and Claris's release-note security fixes, fetched live from NVD, with a dated built-in
  list as the fallback, and the services it shows (OpenSSH, nginx, Apache and others) and its
  operating system against their published issues and support dates
- Audit every hosted file from its Save a Copy as XML export: Guest, auto-login, default and
  generic accounts, extended privileges, Encryption at Rest, reference protection, and passwords
  typed into scripts (`scripts/fms_file_audit.py`). No extra tools needed; Claris ADK, if you
  already have it, adds a blank-password check
- Review the server logs for password spraying through every door (FileMaker Pro, WebDirect, the
  Data API, OData, ODBC/JDBC, the Admin Console), sign-ins from addresses that also failed, before
  or after the failures, one address working file after file, server-wide spikes from rotating
  addresses, attempts on generic accounts, admin sign-ins from new addresses, unexpected changes,
  and bulk record reads through the Data API or OData, which leave no failed sign-in
  (`scripts/fms_logcheck.py`)
- Read several servers' logs together, when you look after more than one: attackers that also got
  in somewhere, one address across several servers, campaigns spread thinly across them, and a
  block list (`scripts/fms_log_sweep.py`)
- Write a plain-English findings report in tables, written for the server's owner: what to fix
  (ranked Critical to Low, with who owns each fix), what passed, and what wasn't checked; then
  re-test after you fix things
- Switch to containment steps if the evidence points to an attack in progress, and help choose
  a backup from before the attack to restore

## fms-sweep

To sweep many servers on a schedule, fms-sweep, CadenceUX's paid app, runs the same checks without a
model: it downloads each server's logs itself, scans and sweeps every server in one run, and keeps
each server's history, accepted risks and blocked addresses.

## What it won't do

- Test a server you aren't authorised to test
- Try passwords, guess accounts, run exploits or aggressive scans
- Ask for your passwords or API keys

## Requirements

- Python 3 for the scripts (standard library only).
- FileMaker Pro and a [Full Access] account, to export each hosted file with
  Tools > Save a Copy as XML for the file audit.
- Nothing else. Claris ADK is **not required**; if you already have it, Claude uses it to add a
  blank-password check.

In Claude Code, Claude runs the scripts. In Claude.ai or Claude Desktop, Claude gives you the
command and reads the short summary and draft report it saves. A scan runs well on Sonnet. The admin review always runs in your own terminal,
because it asks for the Admin Console password. Run the exposure check from outside the server's
network.

## Install

**Claude Code** (from the `cadenceux` plugin marketplace):

```bash
claude plugin marketplace add https://github.com/CadenceUX/cadenceux-skills.git
claude plugin install cadenceux-fms-security@cadenceux
```

**claude.ai and Cowork:** Customize → Plugins → Add marketplace from GitHub →
`CadenceUX/cadenceux-skills`, then install **cadenceux-fms-security**.

**Claude desktop app (macOS):** download [`cadenceux-fms-security.skill`](https://github.com/CadenceUX/cadenceux-fms-security-skill/releases/latest/download/cadenceux-fms-security.skill) and
double-click it.

**Claude.ai in a browser, as a single skill:** Customize → Skills → upload
[`cadenceux-fms-security.zip`](https://github.com/CadenceUX/cadenceux-fms-security-skill/releases/latest/download/cadenceux-fms-security.zip).

> Both files are attached to the latest [release](https://github.com/CadenceUX/cadenceux-fms-security-skill/releases).
> Don't use GitHub's green **Code → Download ZIP** button or a release's **Source code (zip)**:
> those are snapshots of the repository, not a packaged skill, and Claude won't install them
> as one.

## A note on the report

The findings report lists addresses, account names and weaknesses. Keep it private.

## Licence

[CC BY 4.0](LICENSE). Use it, fork it, adapt it. Attribute it. As the licence says, it comes
with no warranties.

Built and maintained by [Darrin Southern](https://www.linkedin.com/in/darrin-southern/) from [CadenceUX](https://cadenceux.com.au).
