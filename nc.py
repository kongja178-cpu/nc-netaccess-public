"""nc.py - connect to a network device by name; credentials come from a KeePassXC vault, never printed.

  python nc.py --list
  python nc.py "fortigate dc1" "get system status"
  python nc.py "core switch site1" "show ip int brief"
  python nc.py --setup                      # one-time per machine: store vault master password
  python nc.py "<name>" "<cfg cmd>" --allow-write   # ONLY after explicit user approval
  python nc.py --allow-write "<name>" "interface GE2/0/1;;shutdown"
      # several lines (newline or ";;" separated) with --allow-write are sent as one config set: config mode is
      # entered and left automatically (do not add system-view / configure terminal / end yourself); never saved

Needs: python 3, netmiko, keepassxc-cli (KeePassXC). Optional: keyring (stores master pw in Windows Credential Manager).
Master password lookup order: env NC_VAULT_PW -> keyring -> interactive prompt.
Vault: vault\\devices.kdbx. Keyring name: netaccess-kdbx.
"""
import argparse
import datetime
import getpass
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
INVENTORY = HERE / "devices.yaml"
VAULT = Path(os.environ.get("NC_VAULT", HERE / "vault" / "devices.kdbx"))
KEYFILE = os.environ.get("NC_KEYFILE")  # path to key file kept OUTSIDE the workspace (optional)
KEYRING_SVC = "netaccess-kdbx"  # OS credential store entry name


def kpcli():
    """keepassxc-cli path: env NC_KPCLI -> default Windows install locations -> PATH."""
    import shutil
    found = shutil.which("keepassxc-cli")
    # a relative hit means the current folder; a file planted there would receive the master password
    if found and not Path(found).is_absolute():
        found = None
    for c in (os.environ.get("NC_KPCLI"),
              r"C:\Program Files\KeePassXC\keepassxc-cli.exe",
              os.path.expandvars(r"%LOCALAPPDATA%\Programs\KeePassXC\keepassxc-cli.exe"),
              found):
        if c and Path(c).is_file():
            return c
    sys.exit("keepassxc-cli not found - install KeePassXC (https://keepassxc.org) or set NC_KPCLI to its path")


# shorthand -> words found in inventory text (every resulting token must match)
SYNONYMS = {
    "forti": "fortigate",
    "fortigate": "forti",
    "sw": "switch",
    "rtr": "router",
    "core": "swc",
    "dist": "swd",
    "distribution": "swd",
}

READ_PREFIXES = ("show ", "get ", "display ", "ping ", "traceroute ", "execute ping ", "execute traceroute ")
# "diagnose" can also kill processes or restart daemons, so only these exact forms are read-only
DIAGNOSE_READ = {"diagnose sys session stat", "diagnose sys ha status", "diagnose sys top-summary",
                 "diagnose ip arp list", "diagnose netlink interface list", "diagnose debug crashlog read"}
WRITE_WORDS = re.compile(r"\b(configure|conf|config|set|unset|delete|erase|write|copy|reload|reboot|shutdown|"
                         r"format|factory|upgrade|clear|debug\s+enable|add|remove|edit|append|restore)\b", re.I)
# everything after one of these words is masked; masking too much is preferred over leaking
SECRET_LINE = re.compile(r"(?im)^(.*?(?<![a-z])(?:password|passwd|passphrase|pwd|psksecret|psk|secret|community|key|"
                         r"enc|cipher|auth (?:md5|sha\d*)|version (?:1|2c))(?![a-z]))[^\r\n]+")
PEM_BLOCK = re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|\Z)", re.S)


def load_inventory():
    if not INVENTORY.is_file():
        sys.exit(f"{INVENTORY} missing - copy devices.example.yaml to devices.yaml")
    text = INVENTORY.read_text(encoding="utf-8")
    try:
        import yaml
        return yaml.safe_load(text)["devices"]
    except ImportError:
        devs, cur = [], None
        for line in text.splitlines():
            m = re.match(r'^\s*(- )?(\w+): "?(.*?)"?\s*$', line)
            if not m:
                continue
            if m.group(1):
                cur = {}
                devs.append(cur)
            cur[m.group(2)] = m.group(3)
        return devs


def haystack(d):
    return " ".join(str(d.get(k, "")) for k in ("alias", "host", "platform", "jenis", "site", "note", "aka")).lower()


def resolve(query, devs):
    toks = []
    for t in re.split(r"[\s,]+", query.lower()):
        toks.append(SYNONYMS.get(t, t))
    toks = " ".join(toks).split()
    scored = []
    for d in devs:
        h = haystack(d)
        hits = sum(1 for t in toks if t in h)
        if hits == len(toks):
            scored.append((hits + (2 if query.lower() == d["alias"] else 0), d))
    scored.sort(key=lambda x: -x[0])
    return [d for _, d in scored]


def master_password():
    pw = os.environ.get("NC_VAULT_PW")
    if pw:
        return pw
    import threading
    box = {}

    def lookup():
        try:
            import keyring
            box["pw"] = keyring.get_password(KEYRING_SVC, "master")
        except Exception as e:  # ImportError or backend failure
            box["err"] = type(e).__name__

    t = threading.Thread(target=lookup, daemon=True)
    t.start()
    t.join(10)
    if t.is_alive():
        sys.exit("[nc] OS credential store did not answer in 10s")
    if box.get("pw"):
        return box["pw"]
    print(f"[nc] no master password in credential store '{KEYRING_SVC}' ({box.get('err', 'not set - run --setup')})",
          file=sys.stderr, flush=True)
    if sys.stdin.isatty() and not os.environ.get("NC_NO_PROMPT"):
        return getpass.getpass("Vault master password: ")
    sys.exit(f"No vault master password available. Run in your own terminal: python {HERE / 'nc.py'} --setup")


def _err_text(r):
    """KeePassXC's own error text (failure output holds no secrets)."""
    lines = [l.strip() for l in ((r.stderr or "") + "\n" + (r.stdout or "")).splitlines() if l.strip()]
    return " | ".join(lines)[:300] or f"exit code {r.returncode}, no output"


def vault_get(title, attr, pw, required=True):
    if not VAULT.is_file():
        sys.exit(f"vault not found: {VAULT} - create it in KeePassXC first")
    cmd = [kpcli(), "show", "-s", "-a", attr]  # no -q: it also hides error messages
    if KEYFILE:
        cmd += ["-k", KEYFILE]
    cmd += [str(VAULT), title]
    try:
        r = subprocess.run(cmd, input=pw + "\n", capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        sys.exit("keepassxc-cli timed out (20s) - vault locked, wrong password or key file needed")
    if r.returncode != 0 and "Could not find entry" in (r.stderr or "") and "/" not in title:
        # entry may sit inside a group: find it by title (titles are not secret)
        s = [kpcli(), "search"] + (["-k", KEYFILE] if KEYFILE else []) + [str(VAULT), title]
        try:
            f = subprocess.run(s, input=pw + "\n", capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            sys.exit("keepassxc-cli search timed out (20s)")
        paths = [p.strip() for p in f.stdout.splitlines() if p.strip().split("/")[-1] == title]
        if len(paths) == 1:
            return vault_get(paths[0], attr, pw, required)
        if paths:
            sys.exit(f"vault has several entries titled '{title}': {paths}")
    if r.returncode != 0:
        if required:
            sys.exit(f"vault lookup failed for entry '{title}' (attr {attr}): {_err_text(r)}")
        return None
    return r.stdout.rstrip("\r\n") or None


# RouterOS "<menu path> print [detail|terse|count-only|where ...]". No [ ] (subcommands) and no file= (writes a file).
ROS_PRINT = re.compile(r"^(/[a-z0-9-]+(?:[ /][a-z0-9-]+)*) print(?: detail| terse| count-only| without-paging)*"
                       r"(?: where [^\[\]{}]+)?$")
# menus whose print output can show passwords or keys
ROS_SECRET_MENU = re.compile(r"secret|radius|community|identity|-client|ssh-keys|certificate|wireless")


def is_read_only(cmd, platform=""):
    c = cmd.strip().lower()
    # check the raw command: it is what gets sent. CR and other control characters act as Enter/Ctrl keys,
    # ">" redirects output to a file or a remote server.
    if not c or not cmd.isprintable() or re.search(r"[;&|`<>]|\$\(", cmd):
        return False
    if c in DIAGNOSE_READ:
        return True
    if platform == "mikrotik_routeros" and "file=" not in c:
        m = ROS_PRINT.match(c)
        if m and not WRITE_WORDS.search(m.group(1)) and not ROS_SECRET_MENU.search(m.group(1)):
            return True
    if not c.startswith(READ_PREFIXES):
        return False
    if c.startswith(("show ", "get ", "display ")):
        return True  # pure viewers; arguments like "show config" are still read-only
    return not WRITE_WORDS.search(c)


def scrub(text, secrets):
    for s in filter(None, secrets):
        text = text.replace(s, "********")
    text = PEM_BLOCK.sub("********", text)
    return SECRET_LINE.sub(r"\1 ********", text)


AUDIT_DIR = Path(os.environ.get("NC_AUDIT_DIR", HERE / "audit"))
AUDIT_CO = os.environ.get("NC_AUDIT_CO", "companyXX")


def audit(verdict, d=None, cmd="", mode="read", secrets=(), **extra):
    """Append one JSON line per run to audit/nc-audit-YYYY-MM.jsonl. Logs who/what/when/verdict,
    never command output and never credentials (cmd is scrubbed). A write failure is loud, not fatal."""
    try:
        AUDIT_DIR.mkdir(exist_ok=True)
        now = datetime.datetime.now().astimezone()
        rec = {"ts": now.isoformat(timespec="seconds"), "co": AUDIT_CO, "os_user": getpass.getuser(),
               "pc": os.environ.get("COMPUTERNAME", ""), "via": os.environ.get("NC_VIA") or ("claude" if os.environ.get("CLAUDECODE") else "manual"),
               "alias": d["alias"] if d else None, "host": d["host"] if d else None,
               "mode": mode, "verdict": verdict, "cmd": scrub(cmd or "", secrets)[:500]}
        rec.update(extra)
        with open(AUDIT_DIR / f"nc-audit-{now:%Y-%m}.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception as e:
        print(f"[nc] AUDIT WRITE FAILED: {type(e).__name__}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name", nargs="?")
    ap.add_argument("command", nargs="?")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--setup", action="store_true")
    ap.add_argument("--allow-write", action="store_true", help="permit non-read-only commands (needs user approval)")
    a = ap.parse_args()

    if a.setup:
        import keyring
        keyring.set_password(KEYRING_SVC, "master", getpass.getpass("Vault master password: "))
        print(f"stored in OS credential store as '{KEYRING_SVC}' for this machine")
        return
    devs = load_inventory()
    if a.list:
        for d in devs:
            print(f"{d['alias']:45} {d['host']:15} {d.get('platform',''):18} {d.get('site','')}")
        return
    if not a.name or not a.command:
        ap.error("usage: nc.py <name> <command>")
    mode = "write" if a.allow_write else "read"

    matches = resolve(a.name, devs)
    if not matches:
        audit("nomatch", cmd=a.command, mode=mode, query=a.name)
        sys.exit(f"no device matches '{a.name}' (try --list)")
    if len(matches) > 1:
        print(f"'{a.name}' is ambiguous ({len(matches)} matches), be more specific:")
        for d in matches[:10]:
            print(f"  {d['alias']}  {d['host']}  {d.get('site','')}")
        audit("ambiguous", cmd=a.command, mode=mode, query=a.name, n=len(matches))
        sys.exit(2)
    d = matches[0]

    if not a.allow_write and not is_read_only(a.command, d["platform"]):
        audit("refused", d, a.command, mode)
        sys.exit("refused: not a read-only command. Changes need the user's explicit go-ahead (--allow-write).")

    print(f"[nc] matched {d['alias']} {d['host']}:{d.get('port', 22)}", file=sys.stderr, flush=True)
    pw = master_password()
    print("[nc] master password ok, reading vault", file=sys.stderr, flush=True)
    user = vault_get(d["vault_ref"], "UserName", pw)
    pwd = vault_get(d["vault_ref"], "Password", pw)
    enable = vault_get(d["vault_ref"], "Notes", pw, required=False)  # enable password lives in Notes

    print("[nc] credentials read, connecting", file=sys.stderr, flush=True)
    t0 = time.time()
    from netmiko import ConnectHandler
    try:
        conn = ConnectHandler(device_type=d["platform"], host=d["host"], port=int(d.get("port", 22)),
                              username=user, password=pwd, secret=enable or pwd, timeout=20,
                              conn_timeout=15, auth_timeout=20, banner_timeout=20,
                              ssh_strict=True, system_host_keys=True)  # reject unknown or changed host keys
    except Exception as e:  # netmiko timeout/auth errors; never echo credentials
        audit("connect_failed", d, a.command, mode, [user, pwd, enable], err=type(e).__name__)
        sys.exit(f"[nc] connect failed: {scrub(f'{type(e).__name__}: {e}', [user, pwd, enable])[:300]}")
    try:
        if d["platform"].startswith("cisco") and enable is not None:
            conn.enable()
        lines = [l.strip() for l in a.command.replace(";;", "\n").splitlines() if l.strip()]
        if a.allow_write and len(lines) > 1:
            # config set: netmiko enters config mode (Huawei system-view, Cisco configure terminal), sends the lines
            # in order in ONE session, and leaves config mode again. Nothing is saved.
            out = conn.send_config_set(lines, read_timeout=90)
        else:
            out = conn.send_command(a.command, read_timeout=60)
    except Exception as e:
        audit("command_failed", d, a.command, mode, [user, pwd, enable], err=type(e).__name__,
              secs=round(time.time() - t0, 1))
        raise
    finally:
        conn.disconnect()
    audit("ok", d, a.command, mode, [user, pwd, enable], out_lines=out.count("\n") + 1,
          secs=round(time.time() - t0, 1))
    print(f"# {d['alias']} ({d['host']}) > {a.command}")
    print(scrub(out, [user, pwd, enable]))


if __name__ == "__main__":
    main()
