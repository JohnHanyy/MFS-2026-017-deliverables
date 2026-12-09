#!/usr/bin/env python3
"""
meridian_guard.py - configuration audit and log correlation for the Meridian network.

A defensive, read-only tool. It never connects to a device and never decodes or
cracks a password: it only reads text files that the network already produces.

  audit   compare device configurations with an approved baseline and check
          each one against a hardening policy
  detect  correlate syslog, AAA accounting and NetFlow and raise alerts
  demo    run both on the incident evidence folder

Examples
  python meridian_guard.py demo   "..\\..\\Forensic Evidence"
  python meridian_guard.py audit  --baseline <folder> --current <folder or files>
  python meridian_guard.py detect --syslog f.log --aaa f.log --netflow f.csv --configs <folder>

Standard library only (Python 3.8+).
"""
import argparse
import csv
import datetime as dt
import glob
import ipaddress
import os
import re
import sys

# --------------------------------------------------------------------------
# Site profile: the only part that is specific to this network.
# --------------------------------------------------------------------------
SITE = {
    "mgmt_net": "10.10.10.0/24",          # policy: administration only from here
    "mgmt_station": "10.10.10.50",        # NT-OPS01: syslog, TFTP, AAA
    "external_nets": ["198.51.100.0/24"],  # outside the organisation
    "backup_window": ("18:00:00", "18:05:00"),
    "backup_account": "backupops",
    "backup_max_seconds": 120,
    "devices": {                          # every address a device answers on
        "NT-PE01": ["1.1.1.1", "10.10.10.1", "10.20.20.1", "10.20.40.1", "10.0.12.1", "10.0.13.1"],
        "NT-CORE01": ["2.2.2.2", "10.30.30.1", "10.0.12.2", "10.0.23.1"],
        "NT-PE02": ["3.3.3.3", "198.51.100.1", "10.0.13.2", "10.0.23.2"],
        "NT-ACC01": ["10.10.10.11"],
        "NT-ACC02": ["10.30.30.11"],
    },
}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
MGMT = ipaddress.ip_network(SITE["mgmt_net"])
EXTERNAL = [ipaddress.ip_network(n) for n in SITE["external_nets"]]
ADDR2DEV = {a: d for d, addrs in SITE["devices"].items() for a in addrs}


def in_mgmt(ip):
    try:
        return ipaddress.ip_address(ip) in MGMT
    except ValueError:
        return False


def is_external(ip):
    try:
        return any(ipaddress.ip_address(ip) in n for n in EXTERNAL)
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Configuration parsing
# --------------------------------------------------------------------------
class Config:
    def __init__(self, path):
        self.path = path
        raw = open(path, encoding="utf-8", errors="replace").read().splitlines()
        self.lines = [l.rstrip() for l in raw if l.strip() and l.strip() != "!"]
        m = [l.split()[1] for l in self.lines if l.startswith("hostname ")]
        self.host = m[0] if m else os.path.basename(path)
        self.is_router = any(l.startswith("router ") or l.startswith("ip cef") for l in self.lines)
        self.blocks = {}                      # "interface X" / "line vty 0 4" -> [sub lines]
        cur = None
        for l in self.lines:
            if l.startswith(" ") and cur:
                self.blocks[cur].append(l.strip())
            else:
                cur = l if re.match(r"(interface|line|router) ", l) else None
                if cur:
                    self.blocks.setdefault(cur, [])

    def users(self):
        out = {}
        for l in self.lines:
            m = re.match(r"username (\S+)(?: privilege (\d+))? (password|secret) (\d+) (\S+)", l)
            if m:
                out[m.group(1)] = {"priv": int(m.group(2) or 1), "kind": m.group(3), "type": m.group(4),
                                   "cred": m.group(5)}
        return out

    def acl_entries(self, name):
        ent = [l for l in self.lines if re.match(r"access-list %s (permit|deny) " % re.escape(name), l)]
        blk = self.blocks.get("ip access-list standard " + name) or []
        return ent + blk

    def flat(self):
        """Lines with their parent, so 'access-class 20 in' under two parents stays distinct."""
        out, parent = [], ""
        for l in self.lines:
            if l.startswith(" "):
                out.append(parent + " /" + l)
            else:
                parent = l if re.match(r"(interface|line|router|ip access-list) ", l) else ""
                out.append(l)
        return out


def load_configs(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += sorted(glob.glob(os.path.join(p, "*.txt")) + glob.glob(os.path.join(p, "*.cfg")))
        else:
            files.append(p)
    return [Config(f) for f in files]


def mask(line):
    """Never print a credential: keep the type, hide the value."""
    return re.sub(r"((?:password|secret) \d+ )\S+", r"\1<hidden>", line)


# --------------------------------------------------------------------------
# audit: policy checks on one configuration
# --------------------------------------------------------------------------
def acl_allows_outside_mgmt(entries):
    bad = []
    for e in entries:
        e = e.strip()
        m = re.search(r"permit (?:host )?(\d+\.\d+\.\d+\.\d+)(?: (\d+\.\d+\.\d+\.\d+))?", e)
        if "permit any" in e:
            bad.append(e)
        elif m:
            try:
                wild = m.group(2) or "0.0.0.0"
                mask_ = ".".join(str(255 - int(o)) for o in wild.split("."))
                net = ipaddress.ip_network("%s/%s" % (m.group(1), mask_), strict=False)
                if not net.subnet_of(MGMT):
                    bad.append(e)
            except ValueError:
                bad.append(e)
    return bad


def policy_checks(c):
    f = []
    add = lambda sev, rule, msg: f.append((sev, rule, c.host, msg))
    vty = {k: v for k, v in c.blocks.items() if k.startswith("line vty")}
    for name, sub in vty.items():
        ac = [s for s in sub if s.startswith("access-class ")]
        if not ac:
            add("HIGH", "P01", "%s has no access-class: remote login is open to any source address" % name)
        for s in ac:
            bad = acl_allows_outside_mgmt(c.acl_entries(s.split()[1]))
            for b in bad:
                add("CRITICAL", "P02", "%s uses ACL %s which permits a source outside %s: '%s'"
                    % (name, s.split()[1], SITE["mgmt_net"], b))
        tin = [s for s in sub if s.startswith("transport input")]
        if not tin or any(w in tin[0] for w in ("telnet", "all")):
            add("MEDIUM", "P03", "%s does not restrict remote access to SSH" % name)
    for u, d in c.users().items():
        if d["kind"] == "password" and d["type"] == "7":
            add("HIGH", "P04", "account '%s' uses a type 7 password (reversible encoding, not a hash)" % u)
        if d["kind"] == "password" and d["type"] == "0":
            add("CRITICAL", "P04", "account '%s' has a clear-text password" % u)
    if not any(re.match(r"logging (host )?\d+\.\d+\.\d+\.\d+", l) for l in c.lines):
        add("HIGH", "P05", "no syslog server configured: this device sends no log messages")
    for k in c.blocks:
        if k.startswith("interface Tunnel"):
            add("HIGH", "P06", "%s is configured (tunnels need an approved change)" % k)
    for l in c.lines:
        if l.startswith("monitor session"):
            add("HIGH", "P07", "port mirroring is active: '%s'" % l)
    con = c.blocks.get("line con 0", [])
    if "exec-timeout 0 0" in con:
        add("LOW", "P08", "console session never times out (exec-timeout 0 0)")
    if c.is_router and not any(l.startswith("login block-for") for l in c.lines):
        add("MEDIUM", "P09", "no login block-for: password guessing is not slowed down")
    if c.is_router:
        ospf_nets = [l.strip() for k, v in c.blocks.items() if k.startswith("router ospf") for l in v]
        passive = [l.split()[-1] for l in ospf_nets if l.startswith("passive-interface")]
        for k, sub in c.blocks.items():
            ipl = [s for s in sub if s.startswith("ip address ")]
            if not k.startswith("interface ") or not ipl:
                continue
            ip = ipl[0].split()[2]
            if is_external(ip):
                ifname = k.split()[1]
                if not any(s.startswith("ip access-group ") and s.endswith(" in") for s in sub):
                    add("HIGH", "P10", "%s faces an external network (%s) with no inbound filter" % (ifname, ip))
                covered = any(l.startswith("network ") and ipaddress.ip_address(ip) in ipaddress.ip_network(
                    "%s/%s" % (l.split()[1], ".".join(str(255 - int(o)) for o in l.split()[2].split("."))),
                    strict=False) for l in ospf_nets)
                if covered and ifname not in passive:
                    add("MEDIUM", "P11", "OSPF is active on external interface %s (not passive)" % ifname)
    return f


def cross_device_checks(configs):
    f, creds, enables = [], {}, {}
    for c in configs:
        for u, d in c.users().items():
            creds.setdefault((u, d["cred"]), set()).add(c.host)
        for l in c.lines:
            if l.startswith("enable secret") or l.startswith("enable password"):
                enables.setdefault(l.split()[-1], set()).add(c.host)
    for (u, _), hosts in creds.items():
        if len(hosts) > 1:
            f.append(("HIGH", "P12", ", ".join(sorted(hosts)),
                      "account '%s' has the same stored credential on %d devices (one leak opens all)" % (u, len(hosts))))
    for _, hosts in enables.items():
        if len(hosts) > 1:
            f.append(("MEDIUM", "P13", ", ".join(sorted(hosts)),
                      "the same enable secret is stored on %d devices" % len(hosts)))
    return f


DRIFT_RULES = [
    (r"^\+username \S+ privilege 15", "CRITICAL", "new privilege-15 account"),
    (r"^\+username ", "HIGH", "new local account"),
    (r"^-username ", "MEDIUM", "local account removed"),
    (r"^\+access-list .* permit|^\+ip access-list .* /\s*permit", "HIGH", "access list now permits an extra source"),
    (r"^[+-]line vty.*/ access-class", "HIGH", "remote-access filter changed"),
    (r"^\+interface Tunnel\S*$", "CRITICAL", "new tunnel interface"),
    (r"^\+ip route ", "HIGH", "new static route"),
    (r"^\+monitor session", "CRITICAL", "new port-mirroring session"),
    (r"^-logging (host )?\d", "CRITICAL", "syslog server removed"),
    (r"^[+-]enable ", "MEDIUM", "enable credential changed"),
]


def drift(base, cur):
    b, c = base.flat(), cur.flat()
    added = [l for l in c if l not in b]
    removed = [l for l in b if l not in c]
    out = []
    for sign, lines in (("+", added), ("-", removed)):
        for l in lines:
            tagged = sign + l.replace(" / ", " / ", 1)
            sev, why = "INFO", "line %s" % ("added" if sign == "+" else "removed")
            for rx, s, w in DRIFT_RULES:
                if re.search(rx, tagged):
                    sev, why = s, w
                    break
            out.append((sev, "DRIFT", cur.host, "%s: %s" % (why, mask(tagged))))
    return out


def pick_baseline(configs):
    """Oldest file per hostname is the baseline; newest is 'current'."""
    by = {}
    for c in sorted(configs, key=lambda x: os.path.basename(x.path)):
        by.setdefault(c.host, []).append(c)
    return by


def run_audit(baseline_paths, current_paths, out, do_policy=True, do_drift=True, title="CONFIGURATION AUDIT"):
    """Policy checks run on the newest file per device; drift compares it with the oldest baseline file."""
    base = pick_baseline(load_configs(baseline_paths)) if baseline_paths else {}
    latest = {h: v[-1] for h, v in pick_baseline(load_configs(current_paths)).items()}
    skipped = sorted(h for h in latest if h not in SITE["devices"])
    latest = {h: c for h, c in latest.items() if h in SITE["devices"]}
    if skipped:
        out("(not in the managed inventory, skipped: %s)" % ", ".join(skipped))
    findings = []
    for host, c in latest.items():
        if do_policy:
            findings += policy_checks(c)
        if do_drift and host in base and os.path.abspath(base[host][0].path) != os.path.abspath(c.path):
            findings += drift(base[host][0], c)
    if do_policy:
        findings += cross_device_checks(list(latest.values()))
    findings = sorted(set(findings), key=lambda x: (SEV_ORDER[x[0]], x[2], x[1]))
    out("%s  (%d device(s): %s)" % (title, len(latest), ", ".join(
        "%s=%s" % (h, os.path.basename(c.path)) for h, c in sorted(latest.items()))))
    out("-" * 100)
    shown = [x for x in findings if x[0] != "INFO"]
    if not shown:
        out("PASS: no policy violations and no unapproved drift.")
    for sev, rule, host, msg in shown:
        out("%-8s %-5s %-22s %s" % (sev, rule, host, msg))
    counts = {s: sum(1 for x in findings if x[0] == s) for s in SEV_ORDER}
    out("-" * 100)
    out("Totals: " + ", ".join("%s %d" % (s, counts[s]) for s in SEV_ORDER if s != "INFO"))
    return shown


# --------------------------------------------------------------------------
# detect: log correlation
# --------------------------------------------------------------------------
def parse_syslog(path):
    ev = []
    for n, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
        m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S* (\S+) (.*)", line.strip())
        if m:
            e = {"t": dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"), "src": m.group(2),
                 "dev": ADDR2DEV.get(m.group(2), m.group(2)), "msg": m.group(3), "line": n}
            u = re.search(r"\[user: ([^\]]+)\]", e["msg"])
            s = re.search(r"\[Source: ([^\]]+)\]", e["msg"])
            e["user"], e["from"] = (u.group(1) if u else None), (s.group(1) if s else None)
            ev.append(e)
    return ev


def parse_aaa(path):
    sess = {}
    for n, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
        p = line.rstrip("\n").split("\t")
        if len(p) < 7:
            continue
        t = dt.datetime.strptime(p[0], "%a %b %d %H:%M:%S %Y")
        kv = dict(x.split("=", 1) for x in p[6:] if "=" in x)
        s = sess.setdefault(kv.get("task_id"), {"id": kv.get("task_id"), "nas": p[1], "dev": ADDR2DEV.get(p[1], p[1]),
                                                "user": p[2], "rem": p[4], "cmds": [], "line": n})
        if p[5] == "start":
            s["start"] = t
        elif p[5] == "stop":
            s["stop"] = t
        else:
            s["cmds"].append((t, kv.get("cmd", "").replace(" <cr>", "")))
    return [s for s in sess.values() if "start" in s]


def parse_netflow(path):
    P = lambda x: dt.datetime.strptime(x, "%Y-%m-%d %H:%M:%S")
    rows = []
    for n, r in enumerate(csv.DictReader(open(path, newline="")), 2):
        r["ts"], r["te"], r["line"] = P(r["ts"]), P(r["te"]), n
        r["ipkt"], r["ibyt"] = int(r["ipkt"]), int(r["ibyt"])
        rows.append(r)
    return rows


def run_detect(syslog_p, aaa_p, netflow_p, config_paths, out):
    sl, aaa, nf = parse_syslog(syslog_p), parse_aaa(aaa_p), parse_netflow(netflow_p)
    known = {}                                    # device -> accounts in its approved baseline
    for host, cfgs in pick_baseline(load_configs(config_paths)).items():
        known[host] = set(cfgs[0].users())
    alerts = []
    A = lambda t, sev, rule, dev, msg, ref: alerts.append((t, sev, rule, dev, msg, ref))
    hms = lambda t: t.strftime("%H:%M:%S")
    w0 = dt.datetime.strptime(SITE["backup_window"][0], "%H:%M:%S").time()
    w1 = dt.datetime.strptime(SITE["backup_window"][1], "%H:%M:%S").time()

    # D01/D02/D03: failed logins, guessing, success after failures
    fails = [e for e in sl if "LOGIN_FAILED" in e["msg"]]
    for e in fails:
        if not in_mgmt(e["from"] or ""):
            A(e["t"], "HIGH", "D01", e["dev"], "failed login as '%s' from %s, outside the management network"
              % (e["user"], e["from"]), "syslog:%d" % e["line"])
        if e["dev"] in known and e["user"] not in known[e["dev"]]:
            A(e["t"], "HIGH", "D03", e["dev"], "failed login for '%s', an account that does not exist on this device "
              "(credential tried across devices), source %s" % (e["user"], e["from"]), "syslog:%d" % e["line"])
    for e in sl:
        if "LOGIN_SUCCESS" in e["msg"]:
            prev = [x for x in fails if x["dev"] == e["dev"] and x["user"] == e["user"]
                    and 0 < (e["t"] - x["t"]).total_seconds() <= 600]
            ext = [x for x in prev if not in_mgmt(x["from"] or "")]
            if len(prev) >= 3 or ext:
                A(e["t"], "CRITICAL", "D02", e["dev"], "login as '%s' succeeded after %d failure(s) in 10 min (%s)"
                  % (e["user"], len(prev), ", ".join(sorted({x["from"] for x in prev}))), "syslog:%d" % e["line"])
            if e["dev"] in known and e["user"] not in known[e["dev"]]:
                A(e["t"], "CRITICAL", "D04", e["dev"], "login by '%s', an account that is not in the approved baseline"
                  % e["user"], "syslog:%d" % e["line"])

    # D05: remote-admin traffic to a network device from outside the management network
    for r in nf:
        if r["pr"] == "TCP" and r["dp"] in ("22", "23") and r["da"] in ADDR2DEV and not in_mgmt(r["sa"]):
            A(r["ts"], "CRITICAL" if r["ipkt"] > 20 else "HIGH", "D05", ADDR2DEV[r["da"]],
              "SSH/Telnet flow from %s (not the management network): %d packets, %d bytes, until %s"
              % (r["sa"], r["ipkt"], r["ibyt"], hms(r["te"])), "netflow:%d" % r["line"])

    # D06/D07/D08: AAA sessions that do not look like the operations server
    for s in aaa:
        if s["rem"] != SITE["mgmt_station"]:
            A(s["start"], "HIGH", "D06", s["dev"], "session %s by '%s' has source %s instead of the operations server"
              % (s["id"], s["user"], s["rem"]), "aaa:%d" % s["line"])
        flow = [r for r in nf if r["pr"] == "TCP" and r["dp"] == "22" and ADDR2DEV.get(r["da"]) == s["dev"]
                and abs((r["ts"] - s["start"]).total_seconds()) <= 10]
        if not flow:
            A(s["start"], "HIGH", "D07", s["dev"], "session %s by '%s' has no matching SSH flow in NetFlow "
              "(login did not cross a monitored path)" % (s["id"], s["user"]), "aaa:%d" % s["line"])
        if s["user"] == SITE["backup_account"]:
            dur = (s.get("stop", s["start"]) - s["start"]).total_seconds()
            if not (w0 <= s["start"].time() <= w1) or dur > SITE["backup_max_seconds"]:
                A(s["start"], "HIGH", "D08", s["dev"], "backup account used outside its job profile: started %s, "
                  "lasted %d s (normal: %s, under %d s)" % (hms(s["start"]), dur, SITE["backup_window"][0],
                                                          SITE["backup_max_seconds"]), "aaa:%d" % s["line"])

    # D09: configuration change with no accounted configuration command
    for e in sl:
        if "CONFIG_I" in e["msg"]:
            covering = [s for s in aaa if s["dev"] == e["dev"] and s["start"] <= e["t"] <= s.get("stop", e["t"]) + dt.timedelta(seconds=30)]
            accounted = any("configure" in c for s in covering for _, c in s["cmds"])
            if not accounted:
                who = ", ".join("%s(%s)" % (s["user"], s["id"]) for s in covering) or "no session open"
                A(e["t"], "CRITICAL" if not covering else "HIGH", "D09", e["dev"],
                  "configuration changed but no configuration command was accounted [%s]: %s"
                  % (who, e["msg"].split(": ", 1)[-1]), "syslog:%d" % e["line"])
        if "Interface Tunnel" in e["msg"] and "changed state to up" in e["msg"]:
            A(e["t"], "HIGH", "D10", e["dev"], "tunnel interface came up: " + e["msg"].split(": ", 1)[-1],
              "syslog:%d" % e["line"])

    # D11/D12: tunnelling and file transfer seen in NetFlow
    for r in nf:
        if r["pr"] == "GRE":
            A(r["ts"], "HIGH", "D11", ADDR2DEV.get(r["sa"], r["sa"]), "GRE tunnel traffic %s -> %s: %d packets, %d bytes, until %s"
              % (r["sa"], r["da"], r["ipkt"], r["ibyt"], hms(r["te"])), "netflow:%d" % r["line"])
        if r["pr"] == "UDP" and r["dp"] == "69":
            if r["da"] != SITE["mgmt_station"]:
                A(r["ts"], "CRITICAL", "D12", ADDR2DEV.get(r["sa"], r["sa"]), "TFTP to %s, which is not the backup server: "
                  "%d packets, %d bytes" % (r["da"], r["ipkt"], r["ibyt"]), "netflow:%d" % r["line"])
            elif not (w0 <= r["ts"].time() <= w1):
                A(r["ts"], "MEDIUM", "D12", ADDR2DEV.get(r["sa"], r["sa"]), "TFTP to the backup server outside the backup "
                  "window: %d packets, %d bytes" % (r["ipkt"], r["ibyt"]), "netflow:%d" % r["line"])

    # D13: a device that people still log in to but that no longer sends syslog
    for dev in SITE["devices"]:
        mine = [e for e in sl if e["dev"] == dev]
        if not mine:
            continue
        last = max(e["t"] for e in mine)
        later = [s for s in aaa if s["dev"] == dev and s["start"] > last]
        if later:
            A(last, "CRITICAL", "D13", dev, "last syslog message at %s, yet %d later login session(s) produced no log "
              "(first at %s): logging has stopped on this device"
              % (last.strftime("%d %b %H:%M:%S"), len(later), min(s["start"] for s in later).strftime("%d %b %H:%M")),
              "syslog+aaa")

    alerts.sort(key=lambda a: (a[0], SEV_ORDER[a[1]]))
    out("LOG CORRELATION  (%d syslog lines, %d AAA sessions, %d flows)" % (len(sl), len(aaa), len(nf)))
    out("-" * 100)
    for t, sev, rule, dev, msg, ref in alerts:
        out("%s  %-8s %-4s %-10s %s  [%s]" % (t.strftime("%d %b %H:%M:%S"), sev, rule, dev, msg, ref))
    out("-" * 100)
    counts = {s: sum(1 for a in alerts if a[1] == s) for s in SEV_ORDER}
    out("Totals: " + ", ".join("%s %d" % (s, counts[s]) for s in SEV_ORDER if counts[s]))
    cfg_changes = [e["t"] for e in sl if "CONFIG_I" in e["msg"]]
    crit = [a for a in alerts if a[1] in ("CRITICAL", "HIGH")]
    if crit and cfg_changes:
        first = crit[0][0]
        nxt = [t for t in cfg_changes if t > first]
        if nxt:
            out("First alert at %s; first configuration change after it at %s: %d min %d s of warning."
                % (hms(first), hms(nxt[0]), *divmod(int((nxt[0] - first).total_seconds()), 60)))
    return alerts


# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit")
    a.add_argument("--baseline", nargs="*", default=[])
    a.add_argument("--current", nargs="+", required=True)
    d = sub.add_parser("detect")
    d.add_argument("--syslog", required=True)
    d.add_argument("--aaa", required=True)
    d.add_argument("--netflow", required=True)
    d.add_argument("--configs", nargs="*", default=[])
    m = sub.add_parser("demo")
    m.add_argument("evidence_dir")
    for p in (a, d, m):
        p.add_argument("--out", help="also write the report to this text file")
    args = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    buf = []

    def out(s=""):
        print(s)
        buf.append(s)

    worst = 4
    if args.cmd == "audit":
        f = run_audit(args.baseline, args.current, out)
        worst = min([SEV_ORDER[x[0]] for x in f] + [4])
    elif args.cmd == "detect":
        al = run_detect(args.syslog, args.aaa, args.netflow, args.configs, out)
        worst = min([SEV_ORDER[x[1]] for x in al] + [4])
    else:
        ev = args.evidence_dir
        cb = os.path.join(ev, "Config_Backups")
        out("MERIDIAN GUARD - demo on the incident evidence\n")
        first = [c[0].path for c in pick_baseline(load_configs([cb])).values()]
        f = run_audit([], first, out, do_drift=False,
                      title="1. HARDENING POLICY on the 22 Oct baseline, before the intrusion")
        out("")
        f += run_audit([cb], [cb], out, do_policy=False,
                       title="2. DRIFT between the baseline and the newest backup")
        out("")
        out("3. LOG CORRELATION on syslog, AAA accounting and NetFlow")
        al = run_detect(os.path.join(ev, "syslog_ops01_20261023.log"), os.path.join(ev, "aaa_tacacs_acct_20261023.log"),
                        os.path.join(ev, "netflow_core_20261023.csv"), [cb], out)
        worst = min([SEV_ORDER[x[0]] for x in f] + [SEV_ORDER[x[1]] for x in al] + [4])
    if args.out:
        open(args.out, "w", encoding="utf-8", newline="\n").write("\n".join(buf) + "\n")
    sys.exit(2 if worst <= 1 else 0)          # non-zero exit lets a scheduler or CI job raise the alarm


if __name__ == "__main__":
    main()
