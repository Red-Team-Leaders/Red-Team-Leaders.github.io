---
title: GT13 and the AI Loop: A Model Found the Bug, an Agent Harness Used the Server
seo_title: GT13: AI-Assisted Intrusion Campaign
slug: gt13-ai-assisted-intrusion-campaign
date: 2026-12-16
category: AI offensive security
excerpt: GreyNoise tracked an operator through 22 organisations and 24 Check Point management servers, and assessed it was running an agentic harness. The relay it pivoted through was a Rejetto HFS box vulnerable to CVE-2026-61500, a session forgery bug an AI model found. The forensic tells are not what you would expect.
seo_description: GreyNoise tracked GT13 across 22 organisations running an agentic harness. The AI-found CVE-2026-61500 pivot, and the forensic tells that give it away.
dek: Horizon3 announced on December 4 that a Mythos-assisted discovery became the first AI-found vulnerability in CISA's KEV catalog. The same bug, **CVE-2026-61500**, was the entry point to the relay server in a campaign GreyNoise suspects was itself AI-driven. The loop closed in about eight weeks, and the evidence of automation is mostly evidence of automation failing.
keywords: GT13, GreyNoise, AI-assisted attack, agentic offensive security, CVE-2026-61500, Rejetto HFS, session forgery, Math.random PRNG, Check Point Security Management Server, CVE-2026-16232
takeaways:
  - GreyNoise tracked GT13 across 22 organisations in 17 countries and 24 Check Point Security Management Servers between October 17 and November 2, 2026, and believes access persists.
  - The relay server was a Rejetto HFS instance compromised through CVE-2026-61500, a session forgery flaw Horizon3 found working with Anthropic's Mythos and which CISA added to KEV on November 30.
  - The root cause of that flaw is a predictable session identifier. Per GreyNoise's reporting, the sid came from JavaScript Math.random, and recovering the V8 generator state yielded the cookie signing key and an admin cookie carrying allow_session_ip_change:true.
  - GreyNoise's AI assessment is explicitly a suspicion drawn from behaviour, not from model artifacts. Two outlets headlined it more confidently than GreyNoise worded it.
  - The clearest sign of automation was a failure: a certificate task pushed to all 24 servers at once, failing on every one, with the error logs leaking victim IP addresses and an implant path back to the operator.
courses:
  - 6e309116-b030-46da-ae86-e10ae886f49d
  - 4cc576dd-934b-4289-a100-8a233fe07ef2
  - 15dd049e-1ee6-4c77-a6cf-80568ea5d298
sources:
  - GreyNoise, Check Point Security Management Servers intrusion campaign | https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign
  - BleepingComputer, Hackers compromise Check Point servers in 22 organizations | https://www.bleepingcomputer.com/news/security/hackers-compromise-check-point-servers-in-22-organizations
  - CSO Online, Check Point security management servers hit in global cyberattack campaign | https://www.csoonline.com/article/4253068/check-point-security-management-servers-hit-in-global-cyberattack-campaign.html
  - SecurityWeek, Check Point security management servers hacked in AI-assisted campaign | https://www.securityweek.com/check-point-security-management-servers-hacked-in-ai-assisted-campaign
  - Horizon3, Mythos discovery becomes first publicly known Project Glasswing vulnerability added to CISA's KEV catalog | https://horizon3.ai/news/press-release/horizon3s-mythos-discovery-becomes-first-publicly-known-project-glasswing-vulnerability-added-to-cisas-kev-catalog/
  - CISA Known Exploited Vulnerabilities catalog | https://www.cisa.gov/known-exploited-vulnerabilities-catalog
faq:
  - Was the GT13 campaign actually AI-driven? || GreyNoise assesses that GT13 operated an AI-powered offensive capability based on observed automation, custom tooling and timeline behaviour, and states explicitly that AI use in the campaign remains unconfirmed. No model, prompt or model artifact was recovered. Treat the AI framing as a behavioural assessment at low to moderate confidence, not an established fact.
  - What is CVE-2026-61500? || CVE-2026-61500 is a vulnerability in Rejetto HTTP File Server that allows an unauthenticated attacker to forge an administrator session cookie and reach code execution. It was fixed in HFS 3.2.1 in July 2026, Horizon3 published technical details in late September, and CISA added it to the Known Exploited Vulnerabilities catalog on November 30, 2026.
  - How did the attacker get into the Check Point servers? || GreyNoise could not determine when or how the Check Point management servers were first breached. Check Point states the attackers used CVE-2026-16232, a SmartConsole authentication bypass disclosed in July 2026, adapting a publicly available Metasploit module. GreyNoise observed that CVE only in post-compromise activity, so initial access is not established.
  - What should defenders do first? || Patch CVE-2026-16232 on Check Point management servers, restrict management interface access to named administrative sources, then hunt for the published artifacts: unexpected entries in /root/.ssh/authorized_keys, an /etc/ld.so.preload entry referencing /usr/lib/.libproc.so, Chisel tunnels, and certificates minted from the Internal CA.
---

On December 4, Horizon3 announced that a vulnerability it had found working with Anthropic's Mythos model was the first publicly known Project Glasswing discovery to reach CISA's Known Exploited Vulnerabilities catalog. The bug is CVE-2026-61500, a session forgery flaw in Rejetto HTTP File Server, patched in HFS 3.2.1 in July and added to KEV on November 30.

Ten days earlier, GreyNoise published a campaign writeup that mentions the same CVE for a different reason. An operator it tracks as GT13 used a Rejetto HFS server, unpatched for CVE-2026-61500, as the relay from which it worked through 24 Check Point Security Management Servers at 22 organisations across 17 countries. GreyNoise assesses that GT13 was itself running an agentic offensive harness.

So: a model found a bug, the bug got exploited, and the compromised host became infrastructure for an operation GreyNoise believes was driven by another model. Roughly eight weeks from disclosure to the loop closing.

That is the headline, and it is worth about two paragraphs. The useful part is the forensic detail, because GT13 is the first well-documented campaign where the automation left tells, and the tells are not the ones the marketing predicted.

## The relay: forging an admin cookie from Math.random

Start with the technically interesting half, because it is the part with a real code path.

Per CSO Online's reading of GreyNoise's report, the HFS compromise worked as follows. Each POST to the HFS `loginSrp1` endpoint returned a signed session cookie whose `sid` value was generated by JavaScript's `Math.random()`. The operator collected session identifiers, reconstructed the generator state, recovered the cookie signing key, and forged an administrator cookie containing `allow_session_ip_change:true`.

That single paragraph carries a complete vulnerability class, and it is one that recurs in every language runtime, so it is worth unpacking properly.

`Math.random()` in V8 is not a cryptographic generator and has never claimed to be. It is xorshift128+, a 128-bit state advanced by shifts and XORs, with output derived from that state by a fixed transformation. V8 also generates doubles in batches and serves them from a cache in reverse order, which changes the ordering of observed outputs relative to state advancement. Operationally what matters is this: a modest number of observed outputs is enough to solve for the state, and holding the state gives you every value the generator will produce next and every value it already produced. Public solvers for this have existed for years.

An unauthenticated endpoint that hands out a fresh `sid` on request is therefore not leaking a token. It is an oracle for generator output, and every login attempt is a free sample.

The chain from there has two steps worth naming separately, because teams conflate them.

**Step one is identifier prediction.** Recover the state, predict the next `sid`. On its own this does not grant access, because the cookie is signed and the attacker does not hold the signing key.

**Step two is signing key recovery.** Per the reporting, the key was recoverable from the same generator state, which implies the signing key was itself derived from `Math.random()` output at process start rather than from a cryptographic source. Once an attacker holds a key that was generated by a predictable generator, the signature is no longer a security boundary. It is a checksum.

This is structurally the same failure as a leaked ASP.NET `machineKey`, covered in [the machineKey analysis](/blog/aspnet-machinekey-viewstate-rce/): a signature is the entire trust boundary, and the attacker who obtains the key needs no second bug. The difference is that `machineKey` disclosure requires a leak. Here the key was never secret. It was computable.

The `allow_session_ip_change:true` flag in the forged cookie is the operational detail. HFS binds sessions to a source address unless that flag is set, so the attacker set it. Any application-layer control that is expressed as a field inside a token the attacker can mint is not a control.

**A clear caveat on sourcing.** The `loginSrp1` endpoint name, the `Math.random()` mechanism, the V8 state reconstruction and the `allow_session_ip_change` string all come from CSO Online's reading of GreyNoise's writeup. BleepingComputer and SecurityWeek cover the campaign without reproducing this mechanism. We were unable to retrieve GreyNoise's post directly. Treat the mechanism as single-source and verify against GreyNoise before you put it in a report.

## The campaign, by the numbers

| | Detail |
|---|---|
| Actor | GT13 (GreyNoise Threat 13), unattributed |
| Victims | 22 organisations, 24 Check Point Security Management Servers |
| Geography | 17 countries, including the US, UK, Ireland, France, Netherlands, Germany, Poland, India, Vietnam, South Korea, Hong Kong, Australia |
| Sectors | Financial services, energy, government, transportation, mining, engineering, manufacturing |
| HFS relay compromised | October 2, 2026 |
| Check Point activity window | October 17 to November 2, 2026 |
| Visibility lost | November 2, 2026 |
| Observed volume | 1,400+ network sessions, 800+ command-line artifacts, 1,200+ files moved or created |
| Targeting | No clear focus by region or sector |

GreyNoise believes the campaign is ongoing, on the basis that access persisted when visibility ended.

Initial access is not established. GreyNoise could not determine when or how the servers were first breached, and observed CVE-2026-16232, a SmartConsole authentication bypass Check Point disclosed as an exploited zero-day in July 2026, only in post-compromise stages. Check Point's statement says the attackers used CVE-2026-16232 via an adaptation of the public Metasploit module. Both can be true, but a vendor attributing an incident to an already-patched flaw is a different kind of claim than a telemetry provider observing one.

## The attack chain on the relay

Dated, from the reporting:

- **October 2.** Scanning and exploitation of the HFS instance via CVE-2026-61500. The server was unpatched, five months after 3.2.1 shipped.
- **October 5.** Middleware hooks installed in HFS. An SSH public key appended to `/root/.ssh/authorized_keys`.
- **October 8.** A check-in through an HFS command hook: `uname -a; df -h / | tail -1; whoami`. Three commands, one line, no error handling. This is a harness confirming its foothold, not a human orienting.
- **October 19.** An attempt to pull malware using HFS `server_code`. The download failed.
- **October 20.** Direct SSH to the relay, succeeding where the HFS channel had not.
- **October 20 to 26.** Bulk operations against the Check Point estate over a Chisel tunnel, with more than 100 management tasks launched.
- **October 26.** A certificate-management task pushed to all 24 Check Point servers. It failed on every device.
- **November 2.** Visibility ends.

Tooling on the relay: an unauthenticated HTTP upload server, Nmap, and a Chisel reverse proxy with the client on a victim asset. Across the campaign: Impacket, Paramiko, and at least 30 Python scripts, named examples including `exploit.py` for CVE-2026-16232, `spray_portal.py`, `comb.py`, `ssh_comb.py` and `ssh_spray.py`, the spray and comb scripts pre-populated with victim-themed credentials.

## What the operator took

This is the part that should set your response priority, and it maps directly onto the argument in [the FortiManager analysis](/blog/fortimanager-cve-2026-147577/): the management plane is the objective, not the route to it.

GT13 copied the firewall database and the Internal Certificate Authority, and minted a new certificate named `pivot.p12`. It stole credentials and configuration data through the first compromised server. It issued commands to unload security policies, which disables the firewall. The reporting does not establish that policy rules were modified, only that unloading was attempted, and it does not establish that the ICA itself was modified rather than copied.

A certificate minted from a stolen internal CA is the persistence mechanism that matters here. It survives every credential rotation you perform, because it is not a stolen credential. It is a valid one the attacker issued themselves. SecurityWeek adds that each compromised device held an SSH private key matching a public key planted on the hop server, the same idea in a different trust system.

Then expansion: `curl`, `telnet`, Nmap scans, a domain controller probe, and exploitation attempts against internal Microsoft Netlogon, Citrix NetScaler, Ivanti Connect Secure, Microsoft Exchange and VMware vCenter. A management server trusted to reach every management interface in the estate is the ideal place from which to run that list.

## What was actually AI about it

Here is where practitioners should be careful, because the headlines and the primary assessment do not match.

GreyNoise's wording, as quoted by BleepingComputer, is that it assesses GT13 operated an AI-powered offensive tool based on behaviour, observed automation and custom tooling, and that AI use in this campaign remains unconfirmed. SecurityWeek quotes it suspecting that "some of the foibles in the timeline reflect agentic offensive operations", complemented by hands-on-keyboard work.

No model is named. No prompt, no model output, no harness artifact was recovered. The evidence is entirely behavioural. Two of the three outlets put more confidence in their headline than GreyNoise put in its text, and that gap is how an assessment becomes a fact in a quarterly threat briefing.

The behavioural evidence worth taking seriously is the inverse of what is usually claimed. The strongest indication of automation in this campaign is the October 26 bulk operation: a certificate-management task fired at all 24 servers simultaneously, failing on every single one, and the returned error logs leaked victim IP addresses back into the operator's own collection along with a reference to `/etc/ld.so.preload` pointing at `/usr/lib/.libproc.so`, which CSO characterises as a likely implant. Activity then paused until November 2.

Read that as an operator and the signature is obvious. A human running a sensitive task against 24 production security appliances tests it on one, reads the error, and adjusts. An orchestration loop fans it out, collects 24 failures, and burns the operator's own targeting data into logs it then exfiltrates. Then it stops, because something upstream of the loop had to look at the result.

That is the practical takeaway about agentic attackers in late 2026. They are fast, broad and parallel, and they do not do the small careful thing a competent operator does before touching production. Their mistakes are therefore loud, simultaneous and identical across every host, which is a detection opportunity rather than a reason for alarm. The `/etc/ld.so.preload` detail is single-source to CSO: worth hunting, worth attributing carefully.

## Detection content

**Predictable session tokens, generically.** This is the durable lesson, and it applies to software you wrote as well as software you bought.

```
Alert where: a request presents a valid-looking session identifier
             AND that identifier has no matching entry in the server-side session store
             AND the response is 200 rather than a redirect to login
```

A forged token that passes signature validation but was never issued is invisible to authentication logs and obvious to a session-store join. If your application signs session state rather than storing it, you have no way to run this query, which is itself the finding.

Also alert on any session whose source address changes mid-session, and specifically on any token carrying a flag that disables that binding.

**Code review signal.** Grep your own codebase, today:

```
Math.random()          in any path touching session, token, nonce, key, salt, reset, csrf
random.random()        same, Python
rand() / mt_rand()     same, PHP
new Random()           same, .NET and Java
```

Any hit in a security-relevant path is a finding regardless of whether an exploit exists yet. The correct sources are `crypto.randomBytes`, `secrets`, `random_bytes`, `RandomNumberGenerator` and their equivalents.

**Host artifacts on Linux relays and appliances.**

```
/root/.ssh/authorized_keys          unexpected key entries, check mtime
/etc/ld.so.preload                  any entry at all on an appliance
/usr/lib/.libproc.so                dot-prefixed library in a system path
/root/exfil/                        staging directory
pivot.p12                           certificate minted from a stolen CA
chisel                              reverse proxy client or server binary
```

An `/etc/ld.so.preload` file on a hardened appliance is close to a zero-false-positive indicator. Dynamic linker hijacking via preload is T1574.006 and it is cheap to check on every Linux host you own.

**Management plane hunting.** Administrative logins from unfamiliar addresses or at unusual hours; policy unload or install events outside a change window; configuration and access-control rule changes with no corresponding ticket; new certificates issued by an internal CA; command history on the management appliance itself.

**MITRE ATT&CK**, mapped from the described behaviour rather than cited by GreyNoise:

| Technique | ID |
|---|---|
| Exploit Public-Facing Application | T1190 |
| Forge Web Credentials: Web Cookies | T1606.001 |
| Account Manipulation: SSH Authorized Keys | T1098.004 |
| Protocol Tunneling | T1572 |
| Proxy | T1090 |
| Network Service Discovery | T1046 |
| Brute Force: Password Spraying | T1110.003 |
| Remote Services: SSH | T1021.004 |
| Exploitation of Remote Services | T1210 |
| Hijack Execution Flow: Dynamic Linker Hijacking | T1574.006 |
| Steal or Forge Authentication Certificates | T1649 |
| Impair Defenses: Disable or Modify System Firewall | T1562.004 |
| Ingress Tool Transfer | T1105 |

## Response checklist

1. **Patch CVE-2026-16232** on Check Point Security Management Servers and apply Check Point's hardening guidance. Check Point's position is that fixes have been available since July.
2. **Patch Rejetto HFS to 3.2.1 or later.** If you are running HFS on a corporate network at all, ask why. The relay in this campaign was five months behind on a KEV-listed bug.
3. **Restrict management interface access** to named administrative sources, on every management appliance in the estate. This is the control that converts a management-plane bug into a non-event.
4. **Hunt the host artifacts above**, back to at least the start of October. The campaign window is October 2 to November 2, and access was assessed to persist.
5. **Rotate credentials and revoke SSH keys** across every device the management server touched, not only the server itself.
6. **Re-issue device certificates from the internal CA.** This is the step people forget, and in this campaign it is the one that matters most. The operator minted `pivot.p12`. Rotating passwords does not revoke a certificate the attacker issued, and the only remedy is to replace the CA trust the devices rely on.
7. **Audit every managed device independently of the management server**, by pulling its running configuration directly. A management plane that has been compromised is not a trustworthy source of truth about what it manages.

## The part that should change your planning

The AI framing in this story is weaker than the headlines suggest, and the speed is stronger.

CVE-2026-61500 was fixed in July, documented publicly in late September, exploited in October and KEV-listed in November. In parallel, [NemesIIS](/blog/nemesiis-cve-2026-142748/) was found through a model-assisted review of IIS and reached mass exploitation inside 24 hours of its patch. Horizon3 puts its Mythos-assisted HFS discovery at roughly 72 hours and about 5,000 dollars in tokens against an estimated two to three months of traditional research, with human researchers retaining prioritisation, validation and exploit development.

Take that last figure as a company estimate rather than a measurement. If the cost of finding a reachable pre-authentication bug in widely deployed software is now three days and four figures, the supply of KEV-eligible vulnerabilities goes up, and it goes up first in the long tail nobody was auditing. Rejetto HFS is a one-developer file server, exactly the kind of thing that was safe through obscurity and is now in scope for a research budget of a few thousand dollars.

The defensive implication is not a new tool. It is that asset inventory and exposure reduction are the controls with the highest return, because what changed is not how attacks work. It is how many bugs there are going to be.
