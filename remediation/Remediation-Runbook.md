# Remediation runbook: MFS-2026-017

Cleanup and hardening for the Packet Tracer network, with the checks that prove it worked.
Everything here is done in Packet Tracer on a **copy** of the incident file. About 20 minutes.

## 0. Before you start

1. Copy `Forensic Evidence\Meridian_Incident.pkt` to `Deliverables\Meridian_Remediated.pkt`. Never edit the original: it is evidence.
2. Open the copy in Packet Tracer 9.0.1.
3. For each device below: click the device, open the **CLI** tab, press Enter, and paste the block.
   The CLI tab is the console line, so the blocks cannot lock you out half way.
4. The passwords in the blocks are **lab values** so the team and the marker can log in. They are different
   on every device and for every account on purpose. Change them if you prefer, but keep them unique per
   device, at least 12 characters, and never use `?` (the CLI treats it as a help key).

| Device | enable | admin account | backupops |
| --- | --- | --- | --- |
| NT-PE01 | `Vault-Pe01-Enable-7419` | netadmin / `Orbit-Pe01-Admin-2856` | `Cedar-Pe01-Backup-6037` |
| NT-CORE01 | `Vault-Core01-Enable-5182` | coreadmin / `Orbit-Core01-Admin-9471` | `Cedar-Core01-Backup-3305` |
| NT-PE02 | `Vault-Pe02-Enable-8826` | pe2admin / `Orbit-Pe02-Admin-1794` | (no backupops account) |
| NT-ACC01 | `Vault-Acc01-Enable-4063` | (none) | `Cedar-Acc01-Backup-7718` |
| NT-ACC02 | `Vault-Acc02-Enable-2590` | (none) | `Cedar-Acc02-Backup-8142` |

The current enable password is needed once per device to enter privileged mode. Use the one supplied with
the lab. If the device is already at the `#` prompt in the CLI tab, skip `enable`.

---

## 1. NT-PE01 (compromised: clean up, then harden)

```
enable
configure terminal
! ---- cleanup: remove everything the intruder added ----
no username svc-maint
line vty 0 4
 no access-class 20 in
 exit
no access-list 20
no ip route 10.30.30.200 255.255.255.255 172.31.17.2
no interface Tunnel17
! ---- hardening ----
security passwords min-length 12
enable secret Vault-Pe01-Enable-7419
no username backupops
username backupops privilege 15 secret Cedar-Pe01-Backup-6037
username netadmin privilege 15 secret Orbit-Pe01-Admin-2856
access-list 10 permit host 10.10.10.50
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
 exec-timeout 5 0
 exit
line con 0
 login local
 exec-timeout 5 0
 exit
login block-for 300 attempts 3 within 300
login on-failure log
login on-success log
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 2
logging 10.10.10.50
logging trap debugging
banner motd #Authorized access only. All activity is logged.#
end
write memory
```

Then remove the intruder's staged copy of the configuration from flash. Type this line by itself and press
Enter at each of the two confirmation prompts:

```
delete flash:cfg_2026-10-23.bak
```

| Line | Why |
| --- | --- |
| `no username svc-maint` | Backdoor account created at 01:18:49 |
| `no access-class 20 in`, `no access-list 20` | The intruder's filter that let 198.51.100.66 in |
| `no ip route 10.30.30.200 ...`, `no interface Tunnel17` | Covert GRE path to the data-center core |
| `access-list 10 permit host 10.10.10.50` + `access-class 10 in` | The fix for the root cause: only the operations server may open SSH. One host, not the whole subnet, because NT-PE01 and NT-ACC01 own addresses in 10.10.10.0/24 themselves |
| new `enable secret`, `netadmin`, `backupops` | All three were in the stolen configuration. `backupops` moves from a reversible type 7 password to a hashed secret, unique to this device |
| `login block-for 300 attempts 3 within 300` | Login lockout. If someone gets the password wrong 3 times within 5 minutes, the router refuses every login for the next 5 minutes. On 23 October the three wrong guesses took 2 min 46 s (01:12:44 to 01:15:30), so this locks the attacker out before the successful login at 01:17:06. A 2-minute window (`within 120`) would have missed them. |
| `logging 10.10.10.50` | Restores the syslog feed removed at 02:13:20 |
| `exec-timeout 5 0`, `login local` on the console | No more never-expiring, password-free console |

If `no interface Tunnel17` is refused, use: `interface Tunnel17`, `shutdown`, `no ip address`, `no tunnel destination`, `exit`.

## 2. NT-CORE01 (compromised: clean up, then harden)

```
enable
configure terminal
! ---- cleanup ----
no interface Tunnel17
! ---- hardening ----
security passwords min-length 12
enable secret Vault-Core01-Enable-5182
no username backupops
username backupops privilege 15 secret Cedar-Core01-Backup-3305
username coreadmin privilege 15 secret Orbit-Core01-Admin-9471
no access-list 10
access-list 10 permit host 10.10.10.50
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
 exec-timeout 5 0
 exit
line con 0
 login local
 exec-timeout 5 0
 exit
login block-for 300 attempts 3 within 300
ip ssh time-out 60
ip ssh authentication-retries 2
logging 10.10.10.50
banner motd #Authorized access only. All activity is logged.#
end
write memory
```

## 3. NT-PE02 (not compromised: harden the edge)

This router faces the outside network and forwarded the attack because nothing filtered it.

```
enable
configure terminal
security passwords min-length 12
enable secret Vault-Pe02-Enable-8826
username pe2admin privilege 15 secret Orbit-Pe02-Admin-1794
no access-list 10
access-list 10 permit host 10.10.10.50
! ---- inbound from outside: protect management, routing and infrastructure ----
ip access-list extended EDGE-IN
 deny tcp any any eq 22
 deny tcp any any eq 23
 deny udp any any eq 69
 deny gre any any
 deny ospf any any
 deny ip any 10.10.10.0 0.0.0.255
 deny ip any 10.0.0.0 0.0.255.255
 deny ip any host 1.1.1.1
 deny ip any host 2.2.2.2
 deny ip any host 3.3.3.3
 permit ip any any
 exit
! ---- outbound to outside: nothing from the infrastructure, no TFTP ----
ip access-list extended EDGE-OUT
 deny udp any any eq 69
 deny ip 10.10.10.0 0.0.0.255 any
 deny ip 10.0.0.0 0.0.255.255 any
 deny ip host 1.1.1.1 any
 deny ip host 2.2.2.2 any
 permit ip any any
 exit
interface GigabitEthernet0/0
 ip access-group EDGE-IN in
 ip access-group EDGE-OUT out
 exit
router ospf 1
 passive-interface GigabitEthernet0/0
 exit
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
 exec-timeout 5 0
 exit
line con 0
 login local
 exec-timeout 5 0
 exit
login block-for 300 attempts 3 within 300
ip ssh time-out 60
ip ssh authentication-retries 2
logging 10.10.10.50
banner motd #Authorized access only. All activity is logged.#
end
write memory
```

| Line | Why |
| --- | --- |
| `EDGE-IN` | An outside host can no longer open SSH, Telnet, TFTP, GRE or OSPF towards the network, or reach the management subnet, the router links or the loopbacks at all |
| `EDGE-OUT` | Configuration files cannot leave by TFTP, and infrastructure addresses cannot talk to the outside. This is the path the stolen configuration took at 02:04:30 |
| `passive-interface GigabitEthernet0/0` | OSPF was listening on the outside segment, where a stranger could have injected routes |

## 4. NT-ACC02 (compromised: remove the mirror, then harden)

```
enable
configure terminal
! ---- cleanup ----
no monitor session 1
interface FastEthernet0/3
 description QUARANTINED-MFS-2026-017
 shutdown
 exit
! ---- hardening ----
enable secret Vault-Acc02-Enable-2590
no username backupops
username backupops privilege 15 secret Cedar-Acc02-Backup-8142
access-list 10 permit host 10.10.10.50
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
 exec-timeout 5 0
 exit
line vty 5 15
 access-class 10 in
 login local
 transport input ssh
 exec-timeout 5 0
 exit
line con 0
 login local
 exec-timeout 5 0
 exit
service timestamps log datetime msec
logging 10.10.10.50
interface range FastEthernet0/5 - 24
 shutdown
 exit
interface GigabitEthernet0/2
 shutdown
 exit
banner motd #Authorized access only. All activity is logged.#
end
write memory
```

Fa0/3 is the port that received the mirrored traffic (device SNIFF2). It stays shut until someone can show
who owns that device. Ports Fa0/5 to Fa0/24 and Gi0/2 have nothing connected.

## 5. NT-ACC01 (no evidence of compromise: harden)

```
enable
configure terminal
enable secret Vault-Acc01-Enable-4063
no username backupops
username backupops privilege 15 secret Cedar-Acc01-Backup-7718
access-list 10 permit host 10.10.10.50
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
 exec-timeout 5 0
 exit
line vty 5 15
 access-class 10 in
 login local
 transport input ssh
 exec-timeout 5 0
 exit
line con 0
 login local
 exec-timeout 5 0
 exit
service timestamps log datetime msec
logging 10.10.10.50
interface FastEthernet0/4
 shutdown
 exit
interface range FastEthernet0/7 - 24
 shutdown
 exit
interface GigabitEthernet0/2
 shutdown
 exit
banner motd #Authorized access only. All activity is logged.#
end
write memory
```

Fa0/4 was enabled on 23 Oct at 12:04 and has nothing connected now. SNIFF1 on Fa0/3 is left running because
no mirror session exists on this switch; decide as a team whether to quarantine it like SNIFF2.

## 6. Save

**File > Save** in Packet Tracer, so `Meridian_Remediated.pkt` holds the result.

---

## 7. Verification

Run every check and write the result in the last column. Take a screenshot of each for the presentation.
Wait about a minute after the last change so OSPF has settled. Checks marked "must fail" prove a weakness
is closed; checks marked "must work" prove a legitimate service still runs.

### A. The attack no longer works

| # | Where | Do this | Expected | Result |
| --- | --- | --- | --- | --- |
| A1 | EXT-TEST01 > Desktop > Command Prompt | `ssh -l netadmin 1.1.1.1` | Must fail: connection times out | |
| A2 | EXT-TEST01 > Command Prompt | `ssh -l svc-maint 1.1.1.1` | Must fail: connection times out | |
| A3 | EXT-TEST01 > Command Prompt | `ping 10.10.10.50` | Must fail: destination unreachable or timeout | |
| A4 | NT-PE02 CLI | `show access-lists EDGE-IN` | Match counters on the `deny tcp any any eq 22` line after A1 | |
| A5 | CUST-A01 > Command Prompt | `ssh -l netadmin 10.20.20.1` | Must fail: connection refused (not the operations server) | |
| A6 | NT-PE01 CLI | `show running-config \| include username` then `show access-lists` | Only `backupops` and `netadmin`; only list 10 with the single host entry | |
| A7 | NT-PE01 CLI | `show ip interface brief` | No Tunnel17 | |
| A8 | NT-CORE01 CLI | `show ip interface brief` | No Tunnel17 | |
| A9 | NT-ACC02 CLI | `show monitor` | No session configured | |
| A10 | NT-PE01 CLI | `dir flash:` | No `cfg_2026-10-23.bak` | |
| A11 | NT-PE01 CLI | `copy running-config tftp:` to host `198.51.100.66` | Must fail: timed out | |

### B. Legitimate services still work

| # | Where | Do this | Expected | Result |
| --- | --- | --- | --- | --- |
| B1 | NT-OPS01 > Desktop > Command Prompt | `ssh -l netadmin 1.1.1.1` with the new password | Must work: `NT-PE01#` prompt | |
| B2 | NT-OPS01 > Command Prompt | `ssh -l coreadmin 2.2.2.2` | Must work | |
| B3 | NT-OPS01 > Command Prompt | `ssh -l pe2admin 3.3.3.3` | Must work | |
| B4 | NT-OPS01 > Command Prompt | `ssh -l backupops 10.10.10.11` and `ssh -l backupops 10.30.30.11` | Must work | |
| B5 | NT-PE01, NT-CORE01, NT-PE02 CLI | `show ip ospf neighbor` | Two neighbours each, state FULL | |
| B6 | HQ-FIN01 > Desktop > Web Browser | `http://10.30.30.60` | Must work: Meridian Payments page | |
| B7 | HQ-HR01 > Command Prompt | `ping 10.30.30.53` | Must work | |
| B8 | CUST-A01 > Command Prompt | `ping 10.30.30.50` | Must work | |
| B9 | NT-PE01 CLI | `configure terminal`, `end`, then NT-OPS01 > Services > SYSLOG | Must work: a new line from 10.10.10.1 | |
| B10 | NT-PE01 CLI | `copy running-config tftp:` to host `10.10.10.50` | Must work: backup to the operations server | |
| B11 | NT-PE01 CLI | `show login` | Block-for policy shown as enabled | |

If B1 to B4 fail with "connection refused", check `access-list 10` and the `access-class 10 in` line on that device.
If a device asks for a login on the console after remediation, that is expected: use the account from the table in section 0.

### C. Independent check with the audit tool

1. In Packet Tracer, for each of the five NT- devices: **Config** tab > **Settings** > Running Config **Export...**
   and save into `Deliverables\remediation\after-remediation-configs\` (keep the suggested file names).
2. Run:

```
cd Deliverables\security-improvement
python meridian_guard.py audit --current ..\remediation\after-remediation-configs --out audit-after-remediation.txt
```

Expected: `PASS: no policy violations and no unapproved drift.` Before remediation the same command reported
7 critical and 21 high findings (`audit-before-remediation.txt`). The exported files become the new approved
baseline for future drift checks.

---

## 8. Not done in the lab, recommended for the real network

- Central AAA authentication (TACACS+) with a personal account for every administrator, multi-factor login on the jump host, and command accounting, so shared accounts such as `backupops` disappear.
- A read-only, low-privilege role for the backup job instead of privilege 15.
- Backups over SCP instead of TFTP, and syslog to a second collector the routers cannot switch off.
- A default-deny inbound policy at the Internet edge once the required services are listed.
- OSPF authentication, NTP for trustworthy timestamps, port security or 802.1X on access ports.
- Forensic review of NT-OPS01 and identification of SNIFF1 and SNIFF2 before they are reconnected.
- Configuration-change alerting (see `security-improvement\meridian_guard.py`).
