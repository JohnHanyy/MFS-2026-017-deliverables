# Speaker notes: MFS-2026-017

23 slides. The same notes are in the PowerPoint file, in the notes pane under each slide.

## 1. The NT-PE01 intrusion

Opening, about 30 seconds. Say: On 24 October the operations team noticed that the backup of router NT-PE01 no longer matched the approved configuration. We were asked one question: was this an undocumented change by an administrator, or an intrusion?

We will tell it as a story: nine steps the attacker took, in order, each with the log lines that prove it. Then the impact, the threat analysis, and how we fixed the network in Packet Tracer. The four words in the top right of every slide show which part of the talk we are in.

## 2. Change or intrusion?

Set the scene. On the morning of 24 October the operations team opened an incident: the configuration of NT-PE01, the router at the edge of headquarters, was different from the approved backup. Our job was to decide whether an administrator made a change without writing it down, or whether someone broke in.

We were given five pieces of evidence, and these file names will appear on every step slide. Syslog is the diary each device writes about itself. AAA accounting is the visitor book: who opened a session, from which address, for how long. NetFlow is like a phone bill: it shows who talked to whom and how much, but not what was said.

The backups let us compare a router before and after. The Packet Tracer file is the network today. Tell the audience the answer now: it was an intrusion. Every claim that follows carries a label. Confirmed means the evidence shows it directly. Probable means it is the best explanation. Inconclusive means the evidence cannot decide.

On the step slides the log lines are shortened to fit: the date and the message prefix are removed, nothing else. All times are 23 October 2026, UTC+3.

## 3. Three failed logins from outside

The story starts at 01:12 at night. Someone outside the company, at address 198.51.100.66, tries to log in to NT-PE01 as netadmin, which is the real administrator account. SSH is the normal encrypted way to log in to a router, on port 22. Read the first evidence line: login failed, user netadmin, source 198.51.100.66, port 22.

The same message appears three times, at 01:12:44, 01:13:58 and 01:15:30. The second source is NetFlow. Row 49 shows a TCP connection from the same address to 1.1.1.1, which is NT-PE01, port 22, starting three seconds earlier: six packets, 360 bytes. That is a short connection, exactly what a failed login looks like.

The last field, 3.3.3.3, is the router that saw the traffic: NT-PE02, the router facing the outside. So the attempts came in from outside, through NT-PE02. Point to make: the gaps are 74 and 92 seconds. That is a person typing, not a program trying thousands of passwords.

This was possible because NT-PE01 accepted logins from any address, and nothing blocked repeated failures.

## 4. The fourth attempt succeeds

Three independent sources line up on this slide. Syslog, line 16: login success, user netadmin, at 01:17:06. AAA accounting, line 14: a session for netadmin starts at the same second. It gets the number 7019, and line 16 shows it ends at 01:29:40 after 754 seconds.

NetFlow, row 53: an SSH connection from 198.51.100.66 to NT-PE01 starts at 01:17:02, four seconds before the login, and ends at 01:29:44, four seconds after the session closes. 243 packets and 28,640 bytes: this is a long working session, not a failed attempt. One detail needs explaining.

Syslog and AAA both show the source as 0.0.0.0, not the attacker’s address. Syslog shows 0.0.0.0 on every successful login in this file, even routine ones, so that is just how this device logs. In AAA it is different: every normal session shows the operations server, 10.10.10.50, and only the three intrusion sessions show 0.0.0.0.

So we do not learn the attacker’s address from the login message. We learn it from NetFlow, because the times match to the second. Netadmin has privilege level 15, the highest. From this moment the attacker can do anything on this router. We do not know how the password was known.

Three wrong guesses means it was weak, or the attacker already knew something.

## 5. A backdoor on NT-PE01

The attacker’s first move after logging in is to make sure they can come back. At 01:18:49, less than two minutes after logging in, syslog line 17 says the configuration of NT-PE01 was changed. At 01:19:34, line 18, a brand-new user called svc-maint logs in. At 01:20:58, line 19, a second change. The log tells us when, but not what.

To see what changed, we compare two backups of the same router: the approved one from 22 October at 23:30, and one taken on 23 October at 01:21:00. Three lines exist only in the second file. Line 19: a new user svc-maint with privilege 15, full rights. The name is chosen to look like a harmless service account.

We show the stored password as hidden on purpose. We never needed it. Line 83: access list 20 permits one specific outside host, 198.51.100.66. That is the same address that was guessing passwords five minutes earlier. Line 93: access-class 20 in applies that list to the remote login lines.

In plain words: the attacker wrote their own address onto the guest list. One limit: the log says configured from console, and AAA recorded no commands, so we cannot say which of the two sessions typed which line. What changed, and when, is confirmed.

## 6. The configuration is copied

Next the attacker collects information. A router’s configuration is a map of the network plus a list of every account and its stored password. NetFlow row 54: at 01:21:00, two seconds after the last change, NT-PE01, shown as 10.10.10.1, sends 10 packets and 1,876 bytes to 10.10.10.50, the operations server, on UDP port 69.

Port 69 is TFTP, a very simple file transfer with no login and no encryption. Routers use it for backups. The bottom line on the slide shows why this is suspicious. The real backup job runs every day at 18:00, under the account backupops, from the operations server, and takes 45 seconds.

This copy happened at 01:21 at night, in the middle of the intrusion. And the files are still there. In the Packet Tracer file, the operations server holds a file called pe01_running_20261023.txt, and the router’s own flash memory holds cfg_2026-10-23.bak. Both are the same 1,874 characters, and both already contain the svc-maint account.

This matters for the next step, because that configuration contains the backup account backupops, and its password is stored in an old format, type 7, that only scrambles it. Whoever holds this file effectively holds that password. We did not decode it. We only note that the format does not protect it.

## 7. Into the data center

Now the attacker moves sideways, from the edge of headquarters to the heart of the data center. NT-CORE01 is the data center core router. In the logs it appears as 10.0.12.2. Syslog line 20: at 01:31:07, login success for backupops. That is the shared backup account from the previous slide, ten minutes after the configuration was copied.

It exists on four devices with the same stored password. AAA lines 17 to 19 give the session number 7021: it starts at 01:31:07, runs show running-config at 01:37:34, which displays the full configuration of the core router, and stops at 01:44:02 after 775 seconds. The command itself is not the odd part.

The real backup runs exactly the same command every day: AAA lines 1, 2 and 4 show it logging in to NT-PE01 at 18:00:00 from the operations server, running show running-config 22 seconds later, and leaving after 45 seconds, and NetFlow row 6 shows the configuration file being sent to the backup server.

What is odd is everything around the command. This session is at 01:31, not 18:00. It comes from an unrecorded address. It waits six and a half minutes before the command. It lasts 775 seconds, seventeen times longer. And no file is sent to the backup server: the attacker read the configuration on screen.

For an attacker that output is a map of the device: every address and route, every account, and where the logs are sent. The amber label is about the route. NT-CORE01 only accepts remote logins from the management network, 10.10.10.0/24. The attacker’s own address is not in it.

And NetFlow shows no SSH connection to NT-CORE01 at all between the evening backup and 08:15 the next morning, although every routine login does leave one. So the login is confirmed, but the route is not. The attacker came through something inside the management network, or from NT-PE01 itself. The next slide gives a hint.

## 8. A door that held: NT-PE02

This slide makes two points. The first: while still logged in to the core router, the attacker tries the same backup account on NT-PE02, the router facing the outside. In the logs NT-PE02 is 10.0.13.2. Three failures, at 01:35:48, 01:35:59 and 01:36:10. They fail for a simple reason: NT-PE02 has no account called backupops.

It only has its own administrator. We compared the approved backup of NT-PE02 with its configuration in the Packet Tracer file, and they are identical. So NT-PE02 was targeted but not compromised. The lesson for later: an account that does not exist cannot be reused. The second point is a clue. The source in the log line is 10.10.10.50.

That is the operations server, the machine that stores our logs and backups. It is not the attacker’s outside address. This suggests the attacker was working through the operations server, which would also explain how they reached the core router on the previous slide.

But NetFlow shows no connection for these attempts, so we cannot prove it. We label the origin Inconclusive, and we recommend a forensic examination of that server. Notice the rhythm too: eleven seconds apart this time, much faster than the first guesses. The attacker already had the password and was simply trying it.

## 9. A hidden tunnel

Now the attacker has both ends: the headquarters edge router and the data center core. They connect the two with a private pipe. A GRE tunnel wraps traffic inside other traffic, so on the outside it just looks like two routers talking to each other.

Syslog lines 24 and 25: at 01:42:14, interface Tunnel17 comes up on NT-PE01, and in the same second on NT-CORE01. Line 26, three seconds later: configuration changed on NT-CORE01, during the backupops session from step 5. A tunnel needs both ends, and here both ends appear together.

NetFlow rows 59 and 60: GRE traffic in both directions between 10.0.12.1 and 10.0.12.2, the link between the two routers, from 01:42:08 to 01:53:41. Row 62 adds 14 more packets at 01:55. In total 247 packets and 18,726 bytes. The third source is the Packet Tracer file.

The running configuration of NT-PE01 still has interface Tunnel17, and a static route: traffic for 10.30.30.200 goes into the tunnel. 10.30.30.0 is the data center subnet, where the payments server lives. Both lines are new.

They are not in the approved backup from 22 October at 23:30, and they are not in the copy the attacker took at 01:21 either. So they were added after 01:21. The log cannot give the exact minute: the best fit is the tunnel coming up at 01:42, or one of the two later changes on NT-PE01 at 01:55:12 and 02:13:20.

How to read the route line, if someone asks. Ip route means a static route, a manual instruction that overrides what the router works out by itself. 10.30.30.200 is the destination. The mask 255.255.255.255 means exactly one address, not a whole network. 172.31.17.2 is where to send it, and that is NT-CORE01’s end of Tunnel17.

Before the incident NT-PE01 had no manual routes at all. It learned every route automatically through OSPF, and it already had a normal path to that address. The new line wins because a router always prefers the most specific match, and one address is more specific than a whole subnet.

So one host’s traffic was redirected into the tunnel and nothing else about the network changed, which is why nobody noticed. The amber label: NetFlow can count the packets, but it cannot look inside a tunnel. 18,726 bytes is small, a few pages of text, not a database. But we cannot say what it was, so we do not guess.

What we can say: the packets average about 74 bytes and are almost equal in both directions, which fits pings or a short interactive session, in other words the tunnel being tested. Nothing was moved through it in bulk during the period NetFlow covers, but it was left in place, ready to use.

## 10. The file leaves the network

This is the moment information leaves the company. NetFlow row 63: at 02:04:30, address 10.0.13.1, which is NT-PE01’s interface towards the outside router, sends UDP port 69 traffic to 198.51.100.66. Port 69 is TFTP again, the same simple file transfer as in step 4, but this time the destination is the attacker.

The last field, 3.3.3.3, tells us NT-PE02 saw it leave. Nothing at the edge stopped a router from sending files to the outside. The second piece of evidence is what makes this certain. In the Packet Tracer file, the outside host EXT-TEST01, which is 198.51.100.66, holds a file named exfil_test.bin.

We compared it with the copy made at 01:21: it is identical, the same 1,874 characters, including the svc-maint account. So the configuration of NT-PE01 is outside the network. That is confirmed. Be precise about one thing, because someone may ask. The flow is only 3 packets and 220 bytes, and the file is 1,874 characters.

So this one record is too small to be the whole file. Either the record is incomplete, or part of the file left another way, for example inside the SSH session. That is why we say the file is outside, Confirmed, and that this flow carried it, Probable.

For the company, every account and stored password in that file must be treated as known to the attacker.

## 11. Logging switched off

The last step is covering tracks. Syslog line 28: at 02:13:20 the configuration of NT-PE01 changes one more time. After that line, the file contains not a single message from NT-PE01, although it runs until the morning of 24 October and the other devices keep reporting. Two things show the router was not simply quiet.

First, the configuration. In the approved backup, line 81 reads logging 10.10.10.50. That is the instruction to send log messages to the operations server. In the router as it stands in the Packet Tracer file, that line is missing.

Second, AAA accounting, which is recorded separately, shows four later logins on NT-PE01: at 10:42, 11:40 and 18:00 on 23 October, and 07:22 on 24 October. Normally every login also produces a syslog message. None of these four did. So the router was in use, but silent.

One more change happened at 01:55:12, line 27, together with a few more tunnel packets. And at 01:55 and at 02:13 no accounting session is open on NT-PE01 at all. The svc-maint session ended at 01:52. So someone was changing the router without any session being recorded. We flag that as an open question later.

This is where the attacker’s story ends: 61 minutes from the first failed login to silence. Nobody noticed for another 30 hours. The administrator who logged in at 07:22 the next morning ran show logging, and the incident was opened at 08:12.

## 12. A mirror nobody can explain

One finding does not fit neatly into the nine steps, and we show it separately because the evidence for it is weaker. NT-ACC02 is the access switch in the data center. Comparing its backup from 22 October with the one from 23 October, both taken at 23:30, two new lines appear.

Monitor session is Cisco’s name for port mirroring, also called SPAN: the switch sends a copy of all traffic from one port to another port. Here the source is port Fa0/1, where the customer host CUST-B01 is connected, and the destination is port Fa0/3, where a device called SNIFF2 is connected.

So everything that customer sends and receives is being copied to a capture device. This is exactly what an attacker would do to listen in. The difference from the other slides is the evidence. The switch sends no accounting records, and its only syslog messages are keepalives.

So no evidence tells us who configured the mirror, or at what time between the two backups. It could be the attacker, using the same shared backupops account that exists on this switch. It could also be a network engineer running a diagnostic and forgetting to remove it.

We treat it as hostile for the response, we removed it in the remediation, but in the report the change is Confirmed, the compromise is only Probable, and the actor is Inconclusive.

## 13. Incident timeline

Walk the timeline from left to right. 01:12 to 01:15: three failed logins as netadmin from the outside host, each a bit more than a minute apart. That pace looks like a person typing. 01:17:06: the fourth attempt succeeds. 01:18:49 and 01:20:58: two configuration changes on NT-PE01.

The backup taken right after shows what they were: a new account called svc-maint with full rights, and an access rule that lets the attacker’s address in. 01:21:00: the configuration is copied to the operations server outside the normal backup time. 01:31:07: a login on the data center router NT-CORE01 with the shared backup account.

01:35: three failed tries on NT-PE02, where that account does not exist. 01:42:14: a tunnel called Tunnel17 comes up between the two routers. A tunnel is a private pipe inside the network that hides traffic from normal monitoring. 02:04:30: a small file transfer from NT-PE01 to the outside host. 02:13:20: the last log message.

After that the router stays silent. The bottom strip shows what happened later, up to the incident ticket.

## 14. Annotated attack path

This is the same story on the network map. Red arrows are confirmed attacker traffic. Grey numbers mark events that happened, but where we cannot prove who or where they came from. Step 1: the outside host reaches NT-PE01 through the WAN edge router NT-PE02, because nothing filtered traffic from outside.

Step 2: on NT-PE01 the attacker creates the backdoor account and the access rule. Step 3: login on NT-CORE01 in the data center with the shared account backupops. We know the login happened. We do not know which path it took, because NT-CORE01 only accepts logins from the management network, and no traffic record shows the connection.

Step 4: the same account is tried on NT-PE02 and fails. Step 5: the purple line is the hidden tunnel between headquarters and the data center. Step 6: the configuration file leaves the network. Step 7: logging from NT-PE01 stops.

Step 8: on switch NT-ACC02, a mirror session copies the traffic of customer host CUST-B01 to a capture device called SNIFF2. The change is confirmed. Who made it is not, so the switch is drawn with a dashed red border: compromise Probable.

## 15. What is confirmed, what is not

We split impact into two boxes on purpose. Left is what we can prove. The attacker had full administrator rights on two routers. Three devices run changes nobody approved. A copy of the NT-PE01 configuration is on the outside host, in a file called exfil_test.bin, identical to the copy made at 01:21.

That file contains the addressing plan, all local accounts and their stored passwords, so every one of those credentials has to be replaced. And NT-PE01 has not sent a log message since 02:13:20. Right is what we cannot prove either way. NetFlow tells us 18,726 bytes went through the tunnel, but not what they were.

The tunnel’s route points at the data center subnet where the payment server lives, which is why this matters. We do not know whether the capture device stored customer traffic. For a financial company the careful position is: act as if these happened until forensics on the hosts shows otherwise.

Business impact: loss of control of core network devices, exposed credentials, possible exposure of customer traffic, and about 31 hours without detection.

## 16. What the attacker touched

The handout asks us to classify every relevant device as reachable, authenticated, compromised or unaffected. Reachable means the attacker could get to it. Authenticated means the attacker logged in. Compromised means the attacker changed it or took data from it. Two routers are fully compromised and confirmed: NT-PE01 and NT-CORE01.

Switch NT-ACC02 has an unauthorized change, the traffic mirror, but no log shows who made it. So we call its compromise Probable, not Confirmed: the timing and the target point to the attacker, but a capture set up by staff and never recorded would leave the same trace.

NT-PE02 was attacked and held: three failed logins, and its configuration is identical to the baseline. NT-OPS01, the log and backup server, is the uncomfortable one. It received a file, and it is the most likely stepping stone into the data center, but we cannot prove it was controlled.

The payment server DC-APP01, the DNS server and the headquarters PCs show no sign of contact. We say unaffected as far as the evidence shows, not safe.

## 17. Five of six categories confirmed

STRIDE is a checklist of six kinds of threat. Five are confirmed here, and the sixth, denial of service, was possible but not observed. Spoofing is pretending to be someone else: the attacker used the real administrator’s name, then a shared backup account. Tampering is changing things: six configuration changes across three devices.

Repudiation means being able to deny it: shared accounts, a blank source address in the accounting log, no recorded commands and logging switched off mean no log can tie a change to a person. Information disclosure: the router configuration left the network and one customer’s traffic is being copied.

Denial of service: we did not observe an outage, so we do not claim one, but the attacker had the rights to cause one, and the company lost its view of NT-PE01. Elevation of privilege: the attacker created a second account with the highest privilege level, 15, and moved from the edge to the data center core.

## 18. We cannot name the attacker

Attribution means saying who did it. We are careful here. On the left: what the attacker did matches, point by point, what Cisco Talos and a joint advisory led by CISA describe for a group they call Salt Typhoon, which targets routers at telecom providers.

Those reports list the same moves: logging in with valid credentials, creating local accounts, changing access lists to add their own address, building GRE tunnels, mirroring traffic with SPAN, copying configurations over TFTP and disabling logging. On the right: why we do not name that group.

The source address belongs to a block reserved for documentation, so it tells us nothing about a country or owner. The techniques are published, so anyone can repeat them. The real group works at large scale and cleans up.

Here one address worked for an hour and left files behind, one of them named exfil_test.bin, on a host named EXT-TEST01. That could even be a test, but there is no authorization record, so we treat it as hostile. And only three wrong guesses were needed, so an insider or someone who already knew the password fits just as well.

Our conclusion: a skilled person typing by hand is probable. Which person or group is inconclusive.

## 19. What we cannot prove

The Golden Rule asks us to state uncertainties, why they exist, and how they affect the conclusion. Question one is the most important. NT-CORE01 only accepts remote logins from the management network. The attacker was outside. So the login at 01:31 came through something inside that network.

The likely candidate is the operations server NT-OPS01, because the failed logins on NT-PE02 a few minutes later carry its address. But no traffic record shows that connection, so we call the route inconclusive. If it was NT-OPS01, then the server that stores our logs and backups was under the attacker’s control.

Question two: the mirror on NT-ACC02 exists, but the switch reports nothing about who configured it. It might even be a forgotten diagnostic. Question three: NetFlow counts packets in the tunnel but cannot see inside. Question four: the log says the changes were typed at the console, which normally means a cable in the room.

The first session clearly came over the network, so this may be a logging quirk, or it may point to physical access. Question five: two changes happened when no session was recorded at all. What we do not say: we do not say data was stolen, we do not say NT-OPS01 was compromised, and we do not name an actor.

## 20. Each weakness and its fix

Now we walk the story a second time, but as defenders. For every step, the middle column says why it worked, and the right column says what we changed. Every weakness in the middle column was already in the approved configuration on the day before the attack. The attacker exploited no software flaw.

Each step used access that the configuration already allowed. Steps 1 and 2: NT-PE01 accepted logins from any address, and the edge router filtered nothing. Now all five network devices accept remote logins only from the operations server, only over SSH, and after three wrong passwords logins are blocked for five minutes.

The edge router filters traffic in both directions. Step 3: we removed the svc-maint account and access list 20. Steps 4 and 8: the edge filter now blocks TFTP and tunnel traffic towards the outside.

Steps 5 and 6: every account and every enable password has a new value, different on each device, stored as a hash and no longer in the reversible type 7 format. Because the stolen file contained the old ones, replacing all of them is not optional. Step 7: Tunnel17 is removed on both routers, with the route that pointed into it.

Step 9: the log server line is back. Loose end: the mirror is removed, the capture device’s port is shut and labelled as quarantined, and unused switch ports are shut. Things Packet Tracer cannot show, like alerts and one account per person, are recommendations in the report. All commands are in the remediation runbook.

We worked on a copy so the original stays as evidence.

## 21. Attack fails, services work

Fill in the three amber results after running the checks in Packet Tracer. The handout asks for two proofs: the vulnerabilities are addressed, and legitimate services still work. Group A repeats the attack and expects it to fail. From the outside host EXT-TEST01, SSH to NT-PE01 now times out for both netadmin and svc-maint.

The edge filter counts the blocked attempt. The backdoor account, the tunnel and the mirror are gone. A TFTP copy from NT-PE01 to the outside address fails. Group B proves we did not break the network. From the operations server NT-OPS01, SSH works to all five devices with the new passwords.

The three routers still see each other in OSPF, the routing protocol. The finance PC opens the Meridian Payments page on 10.30.30.60. A backup to the operations server works, and a configuration change on NT-PE01 produces a new syslog line again. Group C is independent: we export the running configurations and run our audit tool.

Before remediation it reports 7 critical and 21 high findings. After remediation it should report none. A good live demo is A1 followed by B1: the same command fails from outside and works from the operations server.

## 22. Meridian Guard

The handout asks each team to propose and demonstrate one improvement inspired by the incident. Ours is a small tool called Meridian Guard. The idea comes straight from the investigation: we found the attack by comparing configurations with the baseline and by reading three logs side by side.

Nobody was doing that, so the tool does it automatically. It has three parts. The policy audit checks each configuration against hardening rules, for example remote lines without a filter or type 7 passwords. Run on the baseline from the day before the attack, it already reports 18 findings. The weaknesses were visible in advance.

The drift audit compares the newest backup with the baseline and flags security-relevant differences. It reports the backdoor account, the new access rule and the traffic mirror. The log correlation applies 13 detection rules to syslog, AAA and NetFlow together.

On the incident data it raises 31 alerts, and none on the normal daily activity in the same files. The first alert fires at 01:12:41, at the first failed login from outside. The first change happened at 01:18:49. That is six minutes in which someone could have blocked the address. The tool is defensive and read-only.

It compares stored password strings only to see whether the same one is reused, and prints them as hidden. For the demo, run the command on the slide and show the alert list.

## 23. What we would change first

Close with three lessons, in order of value. First, identity. Shared local accounts made this attack easy and made it impossible to say who did what. In a real network we would use a central login server, TACACS+, with one account per administrator, a second factor, and a record of every command. Second, visibility.

The evidence to catch this existed in real time. Nobody was reading the three logs together, and nobody compared the configuration with the baseline. A second log collector would also stop a device from silencing itself. Third, default deny.

The edge router should only pass what is needed, and management access should only work from the management station. Packet Tracer cannot show TACACS+ or a second collector, so those stay as recommendations in the report. Be ready for these questions: How sure are you it was an outsider?

Confirmed for the first login, because three sources agree. Was data stolen? The router configuration, yes. Customer or payment data, no evidence, and we say so. Who did it? We do not know, and we explain why the address cannot tell us.
