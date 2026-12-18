---
title: The machineKey Problem: Why a Leaked ASP.NET Key Is Remote Code Execution
seo_title: ASP.NET machineKey Leak to ViewState RCE
slug: aspnet-machinekey-viewstate-rce
date: 2026-12-11
category: Attack technique
excerpt: ViewState is a serialized object graph that the server deserializes on every postback. The only thing stopping an attacker from choosing that object is a signature. Here is why machineKey disclosure is an RCE class of its own, and what to do about it.
seo_description: A leaked ASP.NET machineKey turns ViewState into remote code execution. Why it happens, how to detect forged ViewState, and how to rotate the key.
dek: Every ASP.NET Web Forms request carries a serialized object that the server will deserialize and trust. The signature is the entire security boundary. Leak the key and the boundary is gone, which is why **machineKey disclosure** keeps turning information leaks into full compromise.
keywords: machineKey, ViewState deserialization, ASP.NET RCE, validationKey, decryptionKey, ysoserial.net, CVE-2020-0688, ASP.NET security
takeaways:
  - ViewState is a serialized .NET object graph sent to the client and deserialized by the server on every postback.
  - A signature computed with the validationKey is what stops tampering. Disclosure of that key converts any ASP.NET Web Forms endpoint into deserialization RCE.
  - The tooling to build the payloads is public and mature, so key disclosure is weaponized within minutes of being found.
  - Keys leak through configuration disclosure, source backups, repositories, shared farm configuration, hardcoded vendor defaults, and now memory disclosure bugs such as iis2bleed.
  - Patching the bug that leaked the key does not invalidate the key. Rotation is a separate, mandatory step that most incident response plans forget.
courses:
  - 2d5857fb-fc51-4795-91a4-d66e3c44880b
  - bb112222-ef25-4aa3-9f92-226505b4258d
  - 324b5642-2e16-42c0-a333-007f619a9842
sources:
  - Microsoft documentation, machineKey element | https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)
  - Microsoft Security Update Guide, CVE-2020-0688 | https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-0688
  - iis2bleed.com | https://iis2bleed.com/
faq:
  - What is an ASP.NET machineKey? || The machineKey is a configuration element holding the validationKey and decryptionKey used to sign and encrypt ViewState, forms authentication tickets and other ASP.NET state. It can be set explicitly in web.config or generated automatically per application.
  - Why does a leaked machineKey lead to remote code execution? || ViewState is a serialized .NET object graph that the server deserializes on every postback. The validationKey signature is what prevents tampering. With the key, an attacker signs a malicious object graph that the framework deserializes before application code runs, producing code execution as the application pool identity.
  - How do I rotate a machineKey? || Generate new validationKey and decryptionKey values, deploy them consistently across every server in the farm, and recycle the application pools. All existing ViewState and authentication cookies become invalid, so users have to sign in again.
  - Does ViewState encryption prevent this attack? || Encryption raises the bar but does not remove it, because the decryptionKey typically leaks from the same place as the validationKey. Defense in depth means short key lifetimes, per-application keys, and ViewStateUserKey where applicable.
---

There is a category of vulnerability that security teams consistently underrate, because the CVE describing it says "information disclosure" and the CVSS vector shows no integrity impact. The leaked data is a cryptographic key, and the key is the only thing standing between an attacker and arbitrary deserialization.

In ASP.NET that key is the `machineKey`, and understanding why its disclosure is equivalent to remote code execution changes how you triage an entire class of bugs.

## What ViewState actually is

ASP.NET Web Forms needs to preserve control state across stateless HTTP requests. Its answer is ViewState: the server serializes the page's object graph, base64 encodes it, and places it in a hidden field named `__VIEWSTATE`. The browser posts it back, and the server deserializes it to rebuild the page.

Read that again with an attacker's eyes. The client holds a serialized .NET object graph, and the server will deserialize it on the next request.

.NET deserialization of attacker-controlled types is a well-understood path to code execution. Certain type graphs execute code as a side effect of being reconstructed, and public tooling has automated the construction of those graphs for years. It is a solved problem on the offensive side.

The only control preventing it is a Message Authentication Code appended to the ViewState and computed with the `validationKey`. The server verifies the MAC before deserializing. Tamper with the payload without the key and validation fails.

So the security of ASP.NET Web Forms deserialization reduces to one proposition: the attacker does not know the `validationKey`.

## What happens when they do

With the key, the attacker generates a serialized payload that executes a command, signs it correctly, and submits it as `__VIEWSTATE`. The server validates the signature, concludes the data is authentic, and deserializes it.

Three properties make this devastating:

**It runs before application code.** Deserialization happens during page initialization. Authentication checks, authorization attributes and input validation in the application never execute. A login page is as exploitable as an admin panel.

**It leaves little behind.** The request looks like a legitimate postback. Status code 200, normal content type, no obviously malicious path. Detection has to come from process lineage, not from request inspection.

**It executes as the application pool identity.** That account has access to the application's configuration, its database connection strings and its file system. From there, local privilege escalation tooling for app pool identities is mature and widely used.

The canonical historical example is CVE-2020-0688 in Microsoft Exchange Server, where every installation shipped with the same static `validationKey`. One authenticated request to the Exchange Control Panel produced SYSTEM-level code execution, and the flaw was exploited widely for years after the patch because the underlying key never changed on unpatched systems.

## How keys leak

The attack is only as common as the disclosure paths, and there are more of them than most teams track.

**Configuration disclosure.** Any bug that returns `web.config` returns the key. Path traversal, backup files left in the webroot (`web.config.bak`, `web.config.old`), misconfigured request filtering, archive files containing a deployment.

**Memory disclosure.** This is the newest and least expected route. [iis2bleed](/blog/iis2bleed-cve-2026-145705/), CVE-2026-145705, is an out-of-bounds read in the Windows HTTP kernel driver that returns memory adjacent to a cached file. On IIS, that adjacent memory can be `web.config`. Microsoft scored it 7.5 with no integrity impact. The researchers chained it to code execution in 39 requests.

**Source control.** Keys committed to repositories, including private ones that later become public, and including the full history after someone "removed" the key in a later commit.

**Shared farm configuration.** Web farms need a consistent `machineKey` across nodes so that ViewState and authentication cookies work behind a load balancer. That requirement means one key protects many servers, and compromise of the least important node compromises all of them.

**Vendor defaults.** Products that ship a fixed key in their default configuration, which turns one leaked key into a vulnerability in every deployment of that product.

**Post-exploitation harvesting.** During the [NemesIIS](/blog/nemesiis-cve-2026-142748/) exploitation wave in December 2026, operators specifically searched compromised hosts for `machineKey` values, using `reg query` against ASP.NET key paths, `appcmd list config`, `aspnet_regiis -pd` and plain `findstr`. A separate campaign loaded a small .NET DLL in memory on RD gateways for the sole purpose of extracting machine keys.

That last pattern is the one to internalize. Attackers now treat the `machineKey` as a persistence mechanism. It survives your patching, it survives your reboot, and it keeps working until somebody rotates it.

## Why "information disclosure" is the wrong triage label

Consider how these two advisories get handled in a typical vulnerability management process:

| | Advisory A | Advisory B |
|---|---|---|
| Title | Remote code execution | Information disclosure |
| CVSS | 9.8 | 7.5 |
| Integrity impact | High | None |
| Typical SLA | 72 hours | 30 days |
| Actual outcome | Code execution | Code execution |

Advisory B is iis2bleed. The CVSS vector is a correct description of the primitive and a misleading description of the risk, because the score cannot encode what the leaked bytes happen to be.

The fix for this is not to argue with CVSS. It is to add a triage question to your process: **does this disclose cryptographic material?** If yes, the vulnerability inherits the severity of whatever that material protects, and it carries a mandatory rotation step that a pure RCE does not.

## Defending

**Rotate after any suspected exposure.** This is the step that gets skipped. Patching closes the leak. It does not revoke the key. If a host was exposed to a configuration or memory disclosure bug before patching, rotate.

Rotation means generating fresh `validationKey` and `decryptionKey` values, deploying them consistently to every node in the farm, and recycling application pools. All existing ViewState and authentication cookies become invalid, so plan for users to sign in again. That minor disruption is the entire cost of invalidating an attacker's persistence.

**Prefer auto-generated keys where you can.** An application using auto-generated per-application keys does not have the key sitting in `web.config` waiting to be disclosed. This is not always possible, since web farms and some products require explicit keys, but where it is possible it removes the most common disclosure path outright. It is also why iis2bleed does not reach applications relying on auto-generated keys.

**Scope keys to applications.** One key per application, not one key for the estate. This limits blast radius to a single application rather than every site on the farm.

**Keep ViewState encryption on and add ViewStateUserKey.** Encryption does not solve the problem, because the `decryptionKey` usually leaks alongside the `validationKey`. `ViewStateUserKey`, where the application supports it, ties ViewState to a user session and raises the cost of a generic replay.

**Treat `web.config` as a secret.** Deny `.config` and backup extensions at the request filtering layer, keep configuration out of the webroot where the architecture allows, and move high-value secrets into a secret manager rather than the file.

**Detect the aftermath.** Since the malicious request looks legitimate, build detection on what happens next. An IIS worker spawning a child process is the signal:

```
w3wp.exe -> cmd.exe
w3wp.exe -> powershell.exe
w3wp.exe -> any process not part of normal compilation

Normal and expected:
w3wp.exe -> csc.exe / vbc.exe   (ASP.NET dynamic compilation)
```

The compiler children are legitimate, which is exactly why attackers have used them for cover. Alert on the rest, and on compiler invocations that correlate with unusual request paths.

Also monitor for key discovery activity on your IIS hosts, because it indicates a compromise already in progress:

```
reg query ... \ASP.NET\AutoGenKeys
appcmd list config
aspnet_regiis -pd
findstr machineKey | validationKey | decryptionKey
```

Any of these running under `w3wp.exe` is an incident.

## The short version

ViewState hands a serialized object graph to the client and trusts a signature to get it back unmodified. The `machineKey` is that trust. Treat it as the credential it is: scope it narrowly, keep it out of files that can be disclosed, rotate it on any suspicion of exposure, and raise the triage severity of every bug that can read it.

The December 2026 IIS vulnerabilities made this concrete at scale. Thousands of servers were compromised, and on a meaningful share of them the attackers' first priority was not a webshell. It was the key.
