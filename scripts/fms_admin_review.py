#!/usr/bin/env python3
"""FMS admin review: read a FileMaker Server's security settings through the Admin API.

Run this YOURSELF, in your own terminal. It asks for an Admin Console account and
password, signs in to the Admin API, reads settings with GET requests only, signs out,
and prints PASS / REVIEW / FAIL lines. It never stores, prints or sends the password
anywhere except to your server, and changes nothing.

Usage:
    python3 fms_admin_review.py <hostname> [--insecure]

    --insecure  accept an untrusted certificate (the default Claris test certificate,
                or a self-signed one). The certificate is still reported as a finding.
    --token-stdin  for a program that has already signed in: read its Admin API token from
                stdin, skip the sign-in and sign-out, and only read settings.

Needs FileMaker Server 21 or later (some checks need 21.0.1+) and Python 3, standard
library only. Paste the output, not the password, back into the conversation.
"""
import base64
import getpass
import concurrent.futures
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

TIMEOUT = 20      # seconds per request; Admin API calls on a busy server can take several seconds

# Latest patched release per supported line, from Claris's FileMaker Server release notes,
# checked 2026-12-04. Newer releases may exist: check
# https://help.claris.com/en/server-release-notes/content/ before relying on this.
LATEST = {26: (26, 1, 1), 22: (22, 0, 7), 21: (21, 1, 8)}
OLDEST_SUPPORTED = 21
RISKY_EXTPRIV = {"fmrest": "Data API", "fmodata": "OData", "fmxml": "XML", "fmxdbc": "ODBC/JDBC",
                 "fmphp": "PHP"}
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fms_account_names import is_easy  # noqa: E402  The names attack tools try first (1.9.0)
# Plug-ins that can run operating-system commands, so a compromised file can reach the machine through them
# (Claris, "Lock Down Your FileMaker Server", section 2): BaseElements (BE_ExecuteSystemCommand), MBS (Shell),
# ScriptMaster (Groovy/Java)
OS_PLUGINS = re.compile(r"baseelements|mbs|monkeybread|scriptmaster|360works", re.I)

results = []


def report(level, area, text):
    results.append((level, area, text))
    print(f"  {level:6} {area:14} {text}")


class Api:
    def __init__(self, host, insecure):
        self.base = f"https://{host}/fmi/admin/api/v2"
        self.ctx = ssl.create_default_context()
        if insecure:
            self.ctx.check_hostname, self.ctx.verify_mode = False, ssl.CERT_NONE
        self.token = None
        self.kept = {}   # path -> (answer, error) from prefetch()

    def prefetch(self, paths, workers=6):
        """Ask for every path at once, a few at a time, and keep the answers for get(). The review then reads them in
        its own order, so its report is the same as asking one at a time; 18 calls one after another took 2 to 3.5 s."""
        def one(path):
            try:
                return path, self.call("GET", path), None
            except (RuntimeError, OSError) as e:
                return path, None, e
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for path, answer, error in pool.map(one, paths):
                self.kept[path] = (answer, error)

    def call(self, method, path, auth=None):
        req = urllib.request.Request(self.base + path, method=method, data=b"" if method == "POST" else None,
                                     headers={"Content-Type": "application/json",
                                              "Authorization": auth or f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=self.ctx) as r:
                body = json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                body = json.loads(e.read() or b"{}")
            except ValueError:
                body = {}
            msgs = body.get("messages") or body.get("message") or []
            text = msgs[0].get("text") if msgs and isinstance(msgs, list) else e.reason
            raise RuntimeError(f"HTTP {e.code}: {text}") from None
        return body.get("response", body)

    def get(self, path):
        try:
            if path in self.kept:
                answer, error = self.kept.pop(path)
                if error:
                    raise error
                return answer
            return self.call("GET", path)
        except (RuntimeError, OSError) as e:
            hint = "; this check may need a newer version" if "HTTP 404" in str(e) else ""
            print(f"  -      {path:14} not read ({e}){hint}")
            return None


def find_key(obj, pattern):
    """Return the first string value whose key matches pattern, searching nested objects."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if re.search(pattern, k, re.I) and isinstance(v, str):
                return v
        for v in obj.values():
            found = find_key(v, pattern)
            if found:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = find_key(v, pattern)
            if found:
                return found
    return ""


def find_value(obj, pattern):
    """Return the first number, string or flag whose key matches pattern, searching nested objects, or None."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if re.search(pattern, k, re.I) and isinstance(v, (str, int, float, bool)):
                return v
        for v in obj.values():
            found = find_value(v, pattern)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = find_value(v, pattern)
            if found is not None:
                return found
    return None


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])


# Every path review() reads, so they can be asked for at once before it starts
REVIEW_PATHS = ['/server/metadata', '/server/certificate/info', '/server/config/security', '/server/restrictaccess', '/fmclients/databasevisibility', '/server/config/blocknewusers', '/databases', '/server/currentfoldersettings', '/clients', '/server/adminrole', '/schedules', '/plugins', '/fmclients/sessiontimeout/progo', '/remotebackup/drives', '/standby/serverrole', '/server/config/general', '/fmdapi/config', '/fmodata/config', '/xdbc/config', '/webdirect/config', '/xml/config', '/php/config', '/plugins/DbsPluginConfig', '/plugins/WpePluginConfig', '/plugins/DAPIPluginConfig']


def review(api):
    """Every settings check, read with GET requests only through a signed-in Api. Changes nothing."""
    if hasattr(api, "prefetch"):   # a stand-in API in the tests answers one at a time
        api.prefetch(REVIEW_PATHS)
    meta = api.get("/server/metadata") or {}
    v = meta.get("serverVersion") or find_key(meta, r"version")
    vt = version_tuple(v)
    if not vt:
        keys = sorted(meta) if isinstance(meta, dict) else type(meta).__name__
        report("REVIEW", "Version", f"version not found in /server/metadata (keys: {keys}); "
               "read it from the Admin Console dashboard")
    elif vt[0] < OLDEST_SUPPORTED:
        report("FAIL", "Version", f"{v}: older than FileMaker Server 2024 (21); upgrade")
    elif vt[0] in LATEST and vt < LATEST[vt[0]]:
        report("FAIL", "Version", f"{v}: behind {'.'.join(map(str, LATEST[vt[0]]))}, which fixes "
               "published security issues")
    else:
        report("PASS", "Version", f"{v} (re-check the release notes for anything newer)")
    if vt:
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import fms_advisories
            adv = fms_advisories.load_bundled()
            hits = [e for e in adv["cves"] + adv["release_note_fixes"] if fms_advisories.affects(e, v)]
            if hits:
                worst = max((e["cvss"] or 0) for e in hits)
                report("FAIL" if worst >= 7 else "REVIEW", "Advisories",
                       f"{len(hits)} published issue(s) affect {v} (highest CVSS {worst or '-'}); details: "
                       f"python3 fms_advisories.py {v}")
        except (ImportError, SystemExit, OSError, KeyError):
            pass

    cert = (api.get("/server/certificate/info") or {}).get("certificate", {})
    if "Claris" in cert.get("issuerName", "") or "Not for Production" in cert.get("subjectName", ""):
        report("FAIL", "Certificate", "default Claris test certificate; install a trusted one")
    elif re.search(r"mkcert|development", cert.get("issuerName", ""), re.I):
        report("REVIEW", "Certificate", f"development CA ({cert.get('issuerName')}): trusted only on machines "
               "that installed it; fine for a local test server, not for one others connect to")
    elif cert:
        report("PASS", "Certificate", f"issued by {cert.get('issuerName')}")

    sec = api.get("/server/config/security") or {}
    if "requireSecureDB" in sec:
        report("PASS" if sec["requireSecureDB"] else "FAIL", "Secure files",
               "only password-protected files can be hosted" if sec["requireSecureDB"] else
               "files with Guest [Full Access], blank or stored full-access passwords can be hosted")

    ra = api.get("/server/restrictaccess") or {}
    if "restrictIPEnabled" in ra:
        ips = [x for x in re.split(r"[,\s]+", ra.get("restrictIPList", "")) if x]
        report("PASS" if ra["restrictIPEnabled"] else "FAIL", "Admin access",
               f"Admin Console restricted to {len(ips)} address(es)" if ra["restrictIPEnabled"] else
               "Admin Console reachable from any address")

    vis = api.get("/fmclients/databasevisibility") or {}
    if "databaseVisibility" in vis:
        report("PASS" if vis["databaseVisibility"] else "FAIL", "Filter files",
               "Filter databases in client applications is on" if vis["databaseVisibility"] else
               "hosted file list shown to anyone who connects")

    bnu = api.get("/server/config/blocknewusers") or {}
    if bnu.get("blockNewUsers"):
        report("INFO", "Block users", "Block New Users is ON: new connections are refused")

    on, unread = [], []
    for path, name in (("/fmdapi/config", "Data API"), ("/fmodata/config", "OData"),
                       ("/xdbc/config", "ODBC/JDBC"), ("/webdirect/config", "WebDirect"),
                       ("/xml/config", "XML"), ("/php/config", "PHP")):
        cfg = api.get(path)
        if cfg is None:
            unread.append(name)   # not read is not the same as off
        elif cfg.get("enabled"):
            on.append(name)
    report("REVIEW" if on else "PASS", "Services",
           f"enabled: {', '.join(on)}; turn off any not in use" if on else "no web or SQL services enabled")
    if unread:
        report("REVIEW", "Services", f"couldn't read {', '.join(unread)}: check them in the Admin Console")
    if "PHP" in on:
        report("REVIEW", "PHP", "PHP publishing is ON: find the engine's version with php -v on the server, "
               "patch it or remove it, and turn it off if unused")
    elif "PHP" not in unread:
        report("INFO", "PHP", "PHP publishing is off. That doesn't show whether a PHP engine is on the machine: "
               "run php -v on the server")

    dbs = (api.get("/databases") or {}).get("databases", [])
    for d in dbs:
        name = d.get("filename", "?")
        risky = [RISKY_EXTPRIV[p] for p in d.get("enabledExtPrivileges", []) if p in RISKY_EXTPRIV]
        if risky:
            report("REVIEW", "File access", f"{name}: {', '.join(risky)} access enabled in at least one "
                   "privilege set; confirm each is needed")
        if d.get("isEncrypted") is False:
            report("REVIEW", "Encryption", f"{name}: not encrypted at rest")
    if not dbs:
        report("INFO", "Files", "no hosted files reported")
    else:
        # Every file the server has now, open or closed (since 1.5.0). fms-sweep's Sweep reads it to tell a warning
        # about a file that's no longer on the server from one that still needs doing
        report("INFO", "Hosted files", " · ".join(sorted(
            d.get("filename", "?") + (" (closed)" if str(d.get("status", "")).upper() == "CLOSED" else "") for d in dbs)))
    # The Secure database folder (Claris, "Lock Down Your FileMaker Server", 4.2): files placed there always get
    # RequireSecureDB and DenyGuestAndAutoLogin, whatever the server-wide settings say, and must be encrypted at rest.
    folders = api.get("/server/currentfoldersettings") or {}
    secure = str(folders.get("secureDatabaseFolder") or "")
    if dbs and secure:
        inside = [d.get("filename", "?") for d in dbs if str(d.get("folder") or "").startswith(secure)]
        outside = [d for d in dbs if not str(d.get("folder") or "").startswith(secure)]
        if not outside:
            report("PASS", "Secure folder", f"all {len(dbs)} files are in the Secure folder: Guest and auto-login "
                   "are refused for them whatever the server settings say")
        else:
            ready = [d.get("filename", "?") for d in outside if d.get("isEncrypted")]
            report("REVIEW", "Secure folder",
                   f"{len(inside)} of {len(dbs)} files in the Secure folder. Files there always refuse Guest and "
                   "auto-login and must be encrypted at rest. Unless DenyGuestAndAutoLogin is on, move the exposed "
                   "files there" + (f"; already encrypted, so ready to move: {', '.join(ready[:10])}" if ready else
                                    "; none outside it is encrypted yet"))

    for c in (api.get("/clients") or {}).get("clients", []):
        for g in c.get("guestFiles", []):
            acct = (g.get("accountName") or "").lower()
            if is_easy(acct):
                report("FAIL" if "guest" in acct else "REVIEW", "Connected now",
                       f"{c.get('ipaddress')} has {g.get('filename')} open as '{g.get('accountName')}'")

    roles = api.get("/server/adminrole")
    if isinstance(roles, list) or isinstance(roles, dict):
        n = len(roles if isinstance(roles, list) else roles.get("adminRoles", roles.get("roles", [])))
        report("PASS" if n else "REVIEW", "Admin roles",
               f"{n} administrator role(s) defined" if n else
               "no administrator roles: everyone shares the one Admin Console account")

    sch = (api.get("/schedules") or {}).get("schedules", [])
    enabled = [s.get("name") for s in sch if s.get("enabled")]
    if enabled:
        report("INFO", "Schedules", f"{len(enabled)} enabled: {', '.join(map(str, enabled[:10]))}; "
               "confirm each is expected")
    plugins = [p.get("pluginName") or p.get("filename") for p in
               (api.get("/plugins") or {}).get("plugins", []) if p.get("enabled")]
    if plugins:
        shell = [str(p) for p in plugins if OS_PLUGINS.search(str(p))]
        report("REVIEW" if shell else "INFO", "Plug-ins", f"enabled: {', '.join(map(str, plugins))}"
               + (f". {', '.join(shell)} can run operating-system commands: keep it only if a server-side script "
                  "needs it, and protect the files with fmplugin" if shell else ""))
    # Each of the three script engines has its own plug-in switch (Admin Console > Connectors > Plug-ins). Off is the
    # kill switch when nothing server-side needs plug-ins; "allow install" lets a script put a plug-in on the server.
    engines = (("/plugins/DbsPluginConfig", "usePlugins", "allowInstallPlugin", "Script Engine (schedules, PSoS, OData)"),
               ("/plugins/WpePluginConfig", "iwpEnablePlugins", "iwpAllowInstallPlugins", "Web Publishing (WebDirect)"),
               ("/plugins/DAPIPluginConfig", "DAPIEnablePlugins", "DAPIAllowInstallPlugins", "Data API"))
    on_engines, installable = [], []
    for path, use, install, name in engines:
        cfg = (api.get(path) or {}).get("config")
        if not isinstance(cfg, dict):
            continue
        if cfg.get(use):
            on_engines.append(name)
        if cfg.get(install):
            installable.append(name)
    if on_engines:
        report("REVIEW", "Plug-ins", f"plug-ins on for: {', '.join(on_engines)}. Turn off each engine nothing "
               "server-side needs (a restart is needed for Web Publishing and the Data API)")
    if installable:
        report("REVIEW", "Plug-ins", f"scripts may install plug-ins on the server for: {', '.join(installable)}; "
               "turn that off unless a deployment needs it")

    # Session timeouts: with fmreauthenticate10 in each privilege set, they disconnect idle users
    progo = api.get("/fmclients/sessiontimeout/progo") or {}
    if "enableProGoTimeout" in progo:
        report("PASS" if progo.get("enableProGoTimeout") else "REVIEW", "Idle users",
               f"FileMaker Pro and Go sessions time out after {progo.get('sessionTimeout')} minutes idle"
               if progo.get("enableProGoTimeout") else
               "FileMaker Pro and Go sessions never time out: turn on the idle timeout, with fmreauthenticate10 "
               "in each privilege set")

    # Copies off the server's network and a standby (both FileMaker Server 26.0.1 and later)
    drives = (api.get("/remotebackup/drives") or {}).get("drives")
    if isinstance(drives, list):
        ok = [d.get("name", "?") for d in drives if str(d.get("status", "")).upper() == "CONNECTED"]
        report("PASS" if ok else "REVIEW", "Remote backup",
               f"Remote Backup drive connected: {', '.join(ok)}" if ok else
               "no Remote Backup drive connected: it keeps a copy off the server's network every 20 minutes "
               "(set up in Claris Customer Console). Without it, make sure another copy is off this network")
    role = (api.get("/standby/serverrole") or {}).get("serverRole")
    if role:
        report("INFO", "Standby", f"this server's role: {role}. A standby protects against hardware or site loss, "
               "not a compromise: data and settings are replicated to it too")

    # Perform Script on Server: Claris says set script sessions to 0 unless the solution uses it
    general = api.get("/server/config/general") or {}
    psos = find_value(general, r"psos|scriptsession")
    if psos is not None:
        report("PASS" if str(psos) == "0" else "REVIEW", "Server scripts",
               "Perform Script on Server is off (0 script sessions)" if str(psos) == "0" else
               f"Perform Script on Server allows {psos} script sessions: set it to 0 unless the solution uses it")


def main():
    if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    host = sys.argv[1].replace("https://", "").strip("/")
    api = Api(host, "--insecure" in sys.argv)
    if "--token-stdin" in sys.argv:
        # A program that has already signed in, such as the fms-security runner, passes its Admin API token on
        # stdin, never as an argument. It signs out itself, so this run doesn't.
        api.token = sys.stdin.readline().strip()
        if not api.token:
            sys.exit("--token-stdin needs the token on stdin")
        print(f"##### FMS admin review: {host}\n")
        review(api)
        return
    if not sys.stdin.isatty():
        sys.exit("Run this in your own terminal: it asks for the Admin Console password and must not "
                 "be given one by another program.")
    user = input("Admin Console account: ")
    pw = getpass.getpass("Password (not shown): ")
    basic = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    del pw
    try:
        api.token = api.call("POST", "/user/auth", auth=basic)["token"]
    except ssl.SSLCertVerificationError:
        sys.exit("The certificate isn't trusted. That is itself a finding (see the certificate check); "
                 "re-run with --insecure to continue.")
    except (RuntimeError, OSError, KeyError) as e:
        sys.exit(f"Sign-in failed: {e}")

    try:
        print(f"##### FMS admin review: {host}\n")
        review(api)
    finally:
        try:
            api.call("DELETE", f"/user/auth/{api.token}")
        except (RuntimeError, OSError):
            print("  (sign-out failed; the token expires on its own after 15 minutes idle)")

    fails = sum(1 for r in results if r[0] == "FAIL")
    reviews = sum(1 for r in results if r[0] == "REVIEW")
    print(f"\n{fails} FAIL, {reviews} REVIEW. Not covered by the Admin API: Deny Guest and auto-login "
          "(fmsadmin get serverprefs DenyGuestAndAutoLogin), firewall rules, and accounts inside each file.")


if __name__ == "__main__":
    main()
