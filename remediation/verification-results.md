# MFS-2026-017 remediation: verification results (run 9 Dec 2026)

| Check | What was run | Result seen | Pass/Fail |
| --- | --- | --- | --- |
| A1 | EXT-TEST01: `ssh -l netadmin 1.1.1.1` | % Connection timed out; remote host not responding | Pass |
| A2 | EXT-TEST01: `ssh -l svc-maint 1.1.1.1` | % Connection timed out; remote host not responding | Pass |
| A3 | EXT-TEST01: `ping 10.10.10.50` | 4x Destination host unreachable (from 198.51.100.1), 100% loss | Pass |
| A4 | NT-PE02: `show access-lists EDGE-IN` | `deny tcp any any eq 22 (24 match(es))`; also 4 matches on `deny ip any 10.10.10.0` | Pass |
| A5 | CUST-A01: `ssh -l netadmin 10.20.20.1` | % Connection refused by remote host | Pass |
| A6 | NT-PE01: `show running-config \| include username`, `show access-lists` | Only backupops and netadmin; list 10 = `permit host 10.10.10.50` only (plus IOS built-in `sl_def_acl`, 0 matches) | Pass |
| A7 | NT-PE01: `show ip interface brief` | No Tunnel17 | Pass |
| A8 | NT-CORE01: `show ip interface brief` | No Tunnel17 | Pass |
| A9 | NT-ACC02: `show monitor` | No SPAN configuration is present in the system | Pass |
| A10 | NT-PE01: `dir flash:` | Only IOS image, sigdef-category.xml, sigdef-default.xml; no cfg_2026-10-23.bak | Pass |
| A11 | NT-PE01: `copy running-config tftp:` to 198.51.100.66 | %Error opening tftp://198.51.100.66/NT-PE01-confg (Timed out) | Pass |
| B1 | NT-OPS01: `ssh -l netadmin 1.1.1.1` | Banner, `NT-PE01#` | Pass |
| B2 | NT-OPS01: `ssh -l coreadmin 2.2.2.2` | Banner, `NT-CORE01#` | Pass |
| B3 | NT-OPS01: `ssh -l pe2admin 3.3.3.3` | Banner, `NT-PE02#` | Pass |
| B4 | NT-OPS01: `ssh -l backupops 10.10.10.11` / `10.30.30.11` | `NT-ACC01#` / `NT-ACC02#` | Pass |
| B5 | NT-PE01, NT-CORE01, NT-PE02: `show ip ospf neighbor` | Two neighbours each, all FULL | Pass |
| B6 | HQ-FIN01 browser: `http://10.30.30.60` | "Meridian Financial Services - Internal Payments Application" page | Pass |
| B7 | HQ-HR01: `ping 10.30.30.53` | 3/4 replies (first lost to ARP), TTL 126 | Pass |
| B8 | CUST-A01: `ping 10.30.30.50` | 3/4 replies (first lost to ARP), TTL 126 | Pass |
| B9 | NT-PE01 `conf t` / `end`, then NT-OPS01 Services > SYSLOG | New line from 10.10.10.1 at 21:31:24: %SYS-5-CONFIG_I | Pass |
| B10 | NT-PE01: `copy running-config tftp:` to 10.10.10.50 | [OK - 2224 bytes] | Pass |
| B11 | NT-PE01: `show login` | Watching for login attacks: >3 failures in 300 s blocks logins for 300 s | Pass |
| C | `meridian_guard.py audit --current ..\remediation\after-remediation-configs` | PASS: no policy violations and no unapproved drift (0 critical, 0 high) | Pass |
