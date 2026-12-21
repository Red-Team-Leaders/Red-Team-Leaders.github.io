---
title: "BYOVD EDR Killers: Decoding the IOCTL, and the Four Events That Catch It"
seo_title: "BYOVD EDR Killers: IOCTL and Detection"
slug: byovd-edr-killer-ioctl-detection
date: 2026-12-21
category: Attack technique
excerpt: Every EDR killer does the same four things in the same order, and three of them are logged by default. The interesting part is the IOCTL, because decoding one tells you exactly what the driver was asked to do. Here is the anatomy, the driver list with CVEs, why the Microsoft blocklist keeps missing, and the detection that survives a renamed file.
seo_description: How BYOVD EDR killers work at the IOCTL level, why the vulnerable driver blocklist misses, and the four Windows events that catch the driver load.
dek: A signed driver, a service entry, a `DeviceIoControl` call and a kernel `ZwTerminateProcess`. The signature is not the file name, which changes, and not the hash, which changes. It is the shape of a kernel service appearing on a workstation that has never needed one.
keywords: BYOVD, bring your own vulnerable driver, EDR killer, IOCTL decode, DeviceIoControl, vulnerable driver blocklist, HVCI, Sysmon event 6, event 7045, kernel callbacks, EDRSandblast, LOLDrivers
takeaways:
  - The chain is always the same four steps: write the driver somewhere the account can reach, register it as a kernel service, load it, then send an IOCTL that asks the driver to do something privileged on the attacker's behalf. Steps two and three are logged by default on every Windows host.
  - Decoding the IOCTL tells you the intent. In the DeadLock case Talos documented, 0x800024b4 decodes to device type 0x8000, FILE_ANY_ACCESS, METHOD_BUFFERED, function code 0x92D, and the Baidu driver interprets 0x92D as terminate process, calling ZwTerminateProcess with a PID the user-mode loader supplied. The driver performs no caller permission check, which is the whole vulnerability.
  - Do not build detections on file names. A signed driver's hash can be changed without breaking its signature, and operators rename drivers freely, so match on hash first and signer second. The behavioural anchor that survives both is a kernel-mode service appearing on a host that has no reason to install one.
  - The Microsoft vulnerable driver blocklist is on by default since the Windows 11 2022 update but is updated quarterly, does not unload a driver that is already running until reboot, and is a subset of the full list. Around one in five LOLDrivers samples still loaded with HVCI enabled as of November 2026.
  - EDRSandblast restores the kernel callbacks it removed when it finishes, so an agent health check run afterwards reports healthy. Detections that depend on noticing a dead agent miss the entire class of tooling that blinds rather than kills.
courses:
  - ee129af3-691b-4149-bcb1-a4b889d63054
  - ba24b200-1dec-4005-a851-a1dda1703344
  - 3e9e0212-81dc-49ed-9233-ec9ca894fc6a
sources:
  - Cisco Talos, New BYOVD loader behind DeadLock ransomware attack | https://blog.talosintelligence.com/byovd-loader-deadlock-ransomware/
  - SentinelOne, Bring your own vulnerable driver, what detection teams should actually hunt | https://www.sentinelone.com/blog/bring-your-own-vulnerable-driver-what-detection-teams-should-actually-hunt/
  - Prophet Security, BYOVD detection, how to hunt vulnerable drivers used to disable EDR | https://www.prophetsecurity.ai/blog/byovd-detection
  - Vectra AI, A valid Microsoft signature does not mean a driver is safe | https://www.vectra.ai/blog/a-valid-microsoft-signature-does-not-mean-a-driver-is-safe
  - ThreatHive, Detecting BYOVD attacks that kill EDR agents and disable kernel callbacks | https://threathive.ai/blog/detecting-byovd-attacks-kill-edr-agents-disable-kernel-callbacks/
  - Microsoft, Recommended driver block rules | https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules
  - LOLDrivers project | https://www.loldrivers.io/
faq:
  - Which Windows event shows a vulnerable driver being loaded? || Four events cover it, and you want all four because each has a gap. System log event 7045 records a new service installation and includes the service type, so a kernel mode driver service is visible there. Sysmon event 6 records the driver load itself with ImageLoaded, Hashes, Signed, Signature and SignatureStatus, which is the richest single source. Security log event 4697 records service installation but requires the Audit Security System Extension subcategory to be enabled, which it is not by default. CodeIntegrity operational log events 3077 and 3076 record blocks and audit-mode blocks from the driver blocklist. The gap worth knowing: a tool that writes the service registry key directly rather than calling the service control manager may not generate 7045 at all, which is why Sysmon 6 and registry monitoring matter.
  - Does enabling HVCI and the vulnerable driver blocklist stop BYOVD? || It raises the cost substantially and does not close the class. The blocklist is on by default from the Windows 11 2022 update onward and is enforced when memory integrity, Smart App Control or S mode is active, with Windows Server 2016 excepted. Three limits matter in practice. It updates quarterly, so there is a window between a driver becoming known-abusable and the list catching up, and research has observed tooling adopting fresh proofs of concept within days. It does not block a driver that is already loaded until the machine reboots. And the version shipped in Windows is a subset of the full recommended block rules, which have to be deployed separately through App Control for Business. Around one in five samples in the LOLDrivers corpus still loaded with HVCI enabled as of November 2026.
  - Why do attackers use a signed driver instead of writing their own? || Because Windows requires kernel-mode drivers to be signed, and getting a malicious driver signed is expensive, traceable and revocable, as the POORTRY case showed when Microsoft revoked the WHQL signatures involved under advisory ADV220005. A driver that is already signed, already trusted and already contains an exploitable primitive solves the signing problem for free. The attacker is not exploiting Windows, they are exploiting a vendor's decision to ship a kernel driver that accepts a terminate-process request from any caller without checking who the caller is.
  - What is the difference between killing an EDR agent and blinding it? || Killing terminates the agent process, usually through a driver primitive that calls ZwTerminateProcess from kernel mode so that the agent's own self-protection cannot refuse. Blinding leaves the process running and removes the kernel notification callbacks the agent registered, so the agent sees no process creations, no thread creations and no image loads. EDRSandblast is the reference implementation of the second approach and it restores the callbacks when it exits, which means a health check afterwards reports a healthy agent that saw nothing. Detection built on noticing a stopped service catches the first and misses the second entirely.
---

Every bring-your-own-vulnerable-driver attack does the same four things in the same order. Write a signed driver to disk. Register it as a kernel service. Load it. Send it an IOCTL that asks it to do something privileged. The variation across campaigns is which driver and which IOCTL, not the shape.

Three of those four steps generate Windows events by default. That is the useful fact underneath an attack class that has a reputation for being undetectable, and it is why detection teams who write rules for the driver load rather than for the dead agent catch this reliably.

What follows is the anatomy at the level of the IOCTL, because decoding one of those 32-bit values tells you precisely what the driver was asked for, and that is the difference between an alert that says "a driver was loaded" and an alert that says "a driver was asked to terminate a process".

## The DeadLock chain, step by step

Cisco Talos documented a clean example in a DeadLock ransomware intrusion, and it is worth using as the reference because every element is named.

The loader was called `EDRGay.exe`. The driver it carried was `BdApiUtil.sys`, a legitimate Baidu Antivirus driver, dropped under the name `DriverGay.sys`. The vulnerability in that driver is CVE-2024-51324, classed as improper privilege management. Both files went into the victim's `Videos` folder, which is a user-writable path and not a location any legitimate driver install would ever use.

The loader opens the driver's device with `CreateFile` against `\\.\BdApiUtil`, then calls `DeviceIoControl` with control code `0x800024b4` and a target process ID.

That control code is the interesting part. Windows IOCTL values are not arbitrary, they are packed fields, and `CTL_CODE` builds them as follows:

```c
#define CTL_CODE(DeviceType, Function, Method, Access) ( \
    ((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method) )
```

Unpacking `0x800024b4` with that layout:

| Field | Bits | Value | Meaning |
|---|---|---|---|
| Device type | 31 to 16 | `0x8000` | Vendor-defined range, above `FILE_DEVICE_*` |
| Access | 15 to 14 | `0x0` | `FILE_ANY_ACCESS` |
| Function | 13 to 2 | `0x92D` | Vendor-defined function code |
| Method | 1 to 0 | `0x0` | `METHOD_BUFFERED` |

The Baidu driver decodes function `0x92D` as a terminate-process command and calls `ZwTerminateProcess` on the PID the user-mode caller supplied. It does not check whether that caller had any right to kill that process. A protected antivirus process that would refuse an `OpenProcess` from user mode has no defence against a kernel-mode termination performed on behalf of an unprivileged request.

Two details in that table are load-bearing for detection work. `FILE_ANY_ACCESS` means the driver does not require the caller to have opened the device with write access, which lowers the bar for reaching it. `METHOD_BUFFERED` means the input is copied into a system buffer, so the PID arrives as a simple value in a well-defined place, which is why these primitives are trivially reusable by any loader once the control code is known.

The rest of the DeadLock intrusion is ordinary and still worth recording, because it is the context in which the driver load appears. Initial access was valid accounts, with network presence five days before encryption. RDP was enabled by writing `fDenyTSConnections` to 0 under `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, and TCP 3389 was opened with a `netsh advfirewall` rule. AnyDesk was installed with `--silent --update-disabled` about a day before encryption. Defender was tampered with through `SystemSettingsAdminFlows.exe`, setting `SpynetReporting` to 0 and `SubmitSamplesConsent` to 0. Only then did the loader run.

```mermaid
flowchart TD
  A[Valid account, RDP enabled, AnyDesk installed] --> B[Driver written to user-writable path]
  B --> C[Kernel service registered]
  C --> D[Driver loaded]
  D --> E[CreateFile on device object]
  E --> F[DeviceIoControl with terminate IOCTL]
  F --> G[Kernel ZwTerminateProcess on EDR PID]
  G --> H[Shadow copies deleted, encryption]
```

## The driver inventory, with CVEs

The same handful of primitives keeps resurfacing under new file names. Published research names these:

| Driver | Vendor | CVE | Notes |
|---|---|---|---|
| `BdApiUtil.sys` | Baidu | CVE-2024-51324 | Terminate-process IOCTL, used by DeadLock as `DriverGay.sys` |
| `RTCore64.sys` | MSI Afterburner | CVE-2019-16098 | Arbitrary read and write, used by BlackByte from 2022 |
| `gdrv.sys` | GIGABYTE | CVE-2018-19320 | Long-lived primitive, still in circulation |
| `DBUtil_2_3.sys` | Dell | CVE-2021-21551 | Also reported as `dbutildrv2.sys`; the filename varies by campaign |
| `Gamedriverx64.sys` | Tower of Fantasy | CVE-2025-61155 | Used in a December 2025 DragonForce campaign |
| `wsftprm.sys` | Topaz Antifraud | CVE-2023-52271 | Same campaign |
| `K7RKScan.sys` | K7 Security | CVE-2025-1055 | Same campaign |
| `HWAuidoOs2Ec.sys` | Huawei audio | None at time of use | Operators named the tool "Havoc Process Terminator" |
| `mhyprot2.sys` | miHoYo | None published | Anti-cheat driver, process termination |
| `ene.sys` | ENE Technology | None published | Memory access primitive |

Two observations from that list. The Huawei entry had no CVE when it was used, which means a blocklist keyed on known-vulnerable drivers had nothing to key on. And the Dell driver appears under two different file names in two different research writeups, which is the clearest possible argument against file-name detection.

The purpose-built end of the market is worth naming too. POORTRY was a signed kernel driver with a process-kill IOCTL whose WHQL signatures Microsoft revoked under advisory ADV220005, paired with the STONESTOP loader. EDRKillShifter is RansomHub's tooling. Qilin has used `rwdrv.sys` alongside `hlpdrv.sys`, which Akira has also been observed with. GentleKiller, per ESET, cycles at least eight drivers, two of them rootkits.

## Killing versus blinding

The DeadLock example kills. The more careful end of the tooling does not.

EDR agents register kernel notification callbacks to see what happens on the host: `PsSetCreateProcessNotifyRoutine` for process creation, `PsSetCreateThreadNotifyRoutine` for threads, `PsSetLoadImageNotifyRoutine` for image loads, and `ObRegisterCallbacks` for handle operations against processes and threads. Those registrations live in kernel structures, including the `PspCreateProcessNotifyRoutine` array, and a driver with an arbitrary kernel write primitive can walk to them and null the entries.

An agent whose callbacks have been removed is still running. Its service is up, its process is alive, it answers a health check. It simply receives no events. Tooling in this category also disables the ETW Threat Intelligence provider, which removes a second telemetry source that EDRs rely on for in-memory activity.

The detail that defeats most detection logic: EDRSandblast restores the callbacks it removed when it finishes. An operator blinds the agent, does the work, unblinds it and leaves. A health check run after the fact reports healthy, the agent's own telemetry has a hole in it that the agent cannot see, and nothing in the agent console looks wrong.

This is why "alert when the EDR service stops" is a necessary rule and nowhere near a sufficient one. It catches the loud half of the class.

## Detection that survives a rename

The driver file name changes. The hash changes, because a signed driver's hash can be altered without invalidating its signature. What does not change is that a kernel-mode service got registered on a host that had no reason to register one.

**System log event 7045** is the primary anchor. It records a new service installation and carries the service type, so a kernel mode driver service stands out from an ordinary user-mode service. On a workstation fleet this event is rare and its legitimate sources are a short list: the OS installer, your management agent, the EDR itself, and hardware driver installs. Everything else is worth a look. Some research calls this the single detection window because it fires before the kill sequence, and that timing is the reason it is worth alerting on rather than merely logging.

The gap: a tool that writes the service registry key directly rather than going through the service control manager may not generate 7045. Which is why you also want the next two.

**Sysmon event 6**, driver load, is the richest source. It carries `ImageLoaded`, `Hashes`, `Signed`, `Signature` and `SignatureStatus`. Any `SignatureStatus` other than `Valid` warrants investigation on its own. Two configuration notes that catch people out: event 6 only includes the hash types listed in the `HashAlgorithms` setting of your Sysmon config, so SHA256 has to be explicitly included or your LOLDrivers join will not work, and driver loads are one of the few Sysmon events worth collecting without exclusion filters because the baseline volume is genuinely low.

**Sysmon event 13** catches the registry write that 7045 can miss. The value to watch is `ImagePath` under `HKLM\SYSTEM\CurrentControlSet\Services\<name>\`, where a kernel service points at its `.sys` file.

```yaml
title: BYOVD kernel driver installation via service registry
status: experimental
logsource:
  product: windows
  category: registry_set
detection:
  selection:
    TargetObject|contains: '\CurrentControlSet\Services\'
    TargetObject|endswith: '\ImagePath'
    Details|endswith: '.sys'
  filter_legit:
    Image|endswith:
      - '\drvinst.exe'
      - '\services.exe'
      - '\msiexec.exe'
  filter_path:
    Image|contains: '\Program Files\'
  condition: selection and not 1 of filter_*
level: high
```

**Security log event 4697** is the Security-channel equivalent of 7045 and needs the Audit Security System Extension subcategory enabled, which is off by default. If you turn it on, report on driver service types `0x1`, `0x2` and `0x8`. Do not filter on start type: EDRSandblast installs its driver with Automatic start, which is type 2, so a rule that only looks at boot and system start types will miss it. Pair 4697 with event 4624 to pull the logon ID and get an account on the activity.

**Security event 4703** adds a different angle: a process enabling `SeLoadDriverPrivilege` outside of an installer context is a narrow and informative signal.

**CodeIntegrity operational log** rounds it out. Event 3077 is a block, 3076 is an audit-mode block, and 3099 confirms the blocklist policy is applied on the host, which is a compliance check rather than an attack signal. Running the full block rules in audit mode and reviewing 3076 is the right way to discover which legitimate drivers in your estate the full list would break, before it breaks them.

For Defender for Endpoint estates, the equivalent telemetry lives in `DeviceEvents` with `ActionType` of `DriverLoad`, plus `AsrVulnerableSignedDriverBlocked` and `AsrVulnerableSignedDriverAudited` from the ASR rule, and `TamperingAttempt`. Note that `DeviceEvents` requires Plan 2 and that SHA256 is usually not populated there, so the LOLDrivers join has to run on SHA1.

```
// Kernel driver service installed from a user-writable path
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ServiceInstalled"
| where FileName endswith ".sys"
| where InitiatingProcessFileName !in~ ("services.exe","svchost.exe","drvinst.exe","setuphost.exe")
| where FolderPath has_any (@"\users\", @"\appdata\", @"\temp\", @"\programdata\")
| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountName
```

The correlation that produces the highest-confidence alert in the whole class joins a driver service installation to a tampering event on the same host inside a short window:

```
// Driver service install followed by a tampering attempt within 10 minutes
let drivers = DeviceEvents
    | where ActionType == "ServiceInstalled" and FileName endswith ".sys"
    | project DeviceId, DriverTime = Timestamp, FileName, FolderPath;
let tamper = DeviceEvents
    | where ActionType == "TamperingAttempt"
    | project DeviceId, TamperTime = Timestamp, AdditionalFields;
drivers
| join kind=inner tamper on DeviceId
| where TamperTime between (DriverTime .. (DriverTime + 10m))
| project DeviceId, DriverTime, FileName, FolderPath, TamperTime, AdditionalFields
```

For command-line visibility, the `sc.exe` invocation that registers a kernel service is distinctive:

```
# Splunk style
index=endpoint process_name=sc.exe
| search process="*type*" AND process="*kernel*"
| stats count by dest, user, parent_process, process
```

YARA has a place for the known drivers, keyed on the device name string rather than the file name:

```
rule BYOVD_RTCore64_Device
{
    strings:
        $dev = "\\Device\\RTCore64" ascii wide
        $pdb = "RTCore64.pdb" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}
```

MITRE ATT&CK mapping for the chain: T1068 for exploitation for privilege escalation, T1543.003 for the Windows service creation, T1562.001 for impairing defences, and T1211 for exploitation for defence evasion, which is the mapping Talos used for the driver abuse itself.

## Why the blocklist keeps missing

The Microsoft vulnerable driver blocklist is real protection and it is not a boundary. Four limits, each of which has been observed being exercised:

It is updated quarterly and ships with monthly Windows updates. Research has observed tooling adopting newly published proofs of concept within days, which means there is a structural window between a driver becoming abusable and the list naming it. The Huawei audio driver in the DragonForce campaign had no CVE at the time of use, so there was no window to close.

It does not unload a driver that is already running. A driver the policy would block keeps running until the machine reboots, which makes "deploy the blocklist" and "reboot the fleet" the same task rather than two tasks.

The version in Windows is a subset. The full recommended block rules have to be deployed separately through App Control for Business, in audit mode first, and reviewed via CodeIntegrity 3076 before enforcement.

And the measured gap is not small. Around one in five samples in the LOLDrivers corpus still loaded with HVCI enabled as of November 2026.

Enable it anyway, with memory integrity on where hardware allows, deploy the full rules through App Control after an audit pass, and treat the whole thing as attrition rather than as a wall.

## The checklist, in order

1. **Enable and verify the vulnerable driver blocklist**, confirming via CodeIntegrity event 3099 that the policy is actually applied rather than merely configured.
2. **Enable memory integrity (HVCI)** where hardware supports it, and record where it does not, because that list is your residual exposure.
3. **Deploy the full recommended block rules through App Control for Business in audit mode**, review 3076 for a fortnight, then enforce.
4. **Reboot after deploying.** This is the step that gets skipped, and without it an already-loaded driver is untouched.
5. **Collect Sysmon event 6 with SHA256 in `HashAlgorithms`**, and do not filter driver loads aggressively.
6. **Alert on 7045 for kernel mode service types** with an allowlist of your legitimate installers, not a blocklist of known-bad names.
7. **Monitor `ImagePath` writes under the Services key** via Sysmon 13, to cover the case where the service control manager is bypassed.
8. **Enable Audit Security System Extension** for 4697, and do not filter on start type.
9. **Join driver loads to LOLDrivers on hash, then on signer.** File name last, if at all.
10. **Alert on EDR service stop and on agent telemetry going quiet without the service stopping.** The second rule is the one that catches blinding, and almost nobody has it.
11. **Restrict who can load drivers.** `SeLoadDriverPrivilege` on a workstation belongs to administrators and installers, and the audit trail for it should be short enough to read.

The underlying asymmetry has not changed in a decade. A signed driver is an executable the kernel trusts because a vendor's certificate said so, and no certificate authority verifies that a driver validates its callers. Until a kernel driver is required to prove that it checks who is talking to it, the blocklist is a catalogue of mistakes already made, and the detection that matters is the one that notices a kernel service arriving on a machine that never needed one.

For the adjacent technique where an operator gets protection rather than removing it, see [Protected Process Light is a registry value](/blog/ppl-abuse-edr-tampering-service-registry/). For the kernel bug classes that make these primitives possible in the first place, the [thirteen Linux kernel CVEs writeup](/blog/linux-kernel-cves-2026-joas-antonio-dos-santos/) covers the same reasoning on the other operating system.
