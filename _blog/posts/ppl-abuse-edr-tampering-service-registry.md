---
title: Protected Process Light Is a Registry Value: How Operators Get PPL and Kill Your EDR
seo_title: PPL Abuse and EDR Tampering on Windows
slug: ppl-abuse-edr-tampering-service-registry
date: 2026-12-16
category: Attack technique
excerpt: Your EDR agent runs as an anti-malware PPL so that SYSTEM cannot kill it. Unit 42 showed two ways an administrator can obtain the same protection level using nothing but service configuration and an older Microsoft-signed binary. Here is the mechanism, the detection surface, and why Microsoft says it is not a vulnerability.
seo_description: Operators get anti-malware PPL from service configuration and a signed binary, then stop your EDR. The mechanism, the detection surface, and the fix.
dek: Protected Process Light is the control that stops a SYSTEM-level attacker from terminating or injecting into your endpoint agent. The Service Control Manager grants it on the basis of a registry value called **LaunchProtected**, and an attacker who can write that value gets to choose who is protected.
keywords: Protected Process Light, PPL bypass, EDR tampering, LaunchProtected, BYOVSDLL, PPLhost, svchost PPL, LSASS dump, Credential Guard, defense evasion
takeaways:
  - PPL protection for a Windows service is granted by the Service Control Manager on the basis of the LaunchProtected registry value under the service key. Writing that value is an administrative operation, not an exploit.
  - Unit 42's BYOVSDLL technique downgrades a service DLL to an older vulnerable build, supplies the matching signed catalog so it still validates, and reuses a public use-after-free to run shellcode inside the resulting PPL svchost.
  - The second technique replaces svchost.exe itself with an older Microsoft-signed copy that predates the mitigation blocking custom ServiceMain routines in protected services.
  - From a PPL context an operator can dump LSASS and terminate anti-malware processes that a plain SYSTEM token cannot touch. Microsoft's position is that this requires admin rights and therefore does not cross a servicing boundary, so there is no patch coming.
  - The durable detections are registry writes to LaunchProtected, ServiceDll and ImagePath, svchost.exe executing from outside System32, and handle requests to protected processes. Credential Guard removes the LSASS prize.
courses:
  - ee129af3-691b-4149-bcb1-a4b889d63054
  - 3488bfd3-025e-48c5-b776-3061f77a5f05
  - ba24b200-1dec-4005-a851-a1dda1703344
sources:
  - Unit 42, Pushing the boundaries of PPL, EDR tampering via PPLhost | https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/
  - Microsoft Learn, Credential Guard overview | https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/
  - Microsoft Learn, protecting anti-malware services | https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-
  - SCRT, Ghost in the PPL | https://blog.scrt.ch/2021/04/16/ghost-in-the-ppl-part-1-bypassing-protected-process-light/
faq:
  - What is Protected Process Light? || Protected Process Light is a Windows mechanism that restricts which handle rights other processes may obtain against a protected process, even when the requester holds SYSTEM privileges. It exists in tiers tied to code signing categories, and anti-malware vendors run their agents in the anti-malware tier so that an attacker with administrative rights cannot terminate or inject into them.
  - How does a service become PPL? || The Service Control Manager reads the LaunchProtected value under the service's registry key. When that value is set to 2, the service is launched as a Protected Process Light at the anti-malware level. The binary still has to satisfy the corresponding signature requirement, which is what the published techniques work around.
  - Is PPL abuse a Microsoft vulnerability? || Microsoft's position, as reported by Unit 42, is that the techniques require local administrator rights and therefore do not cross a security servicing boundary. There is no CVE for the techniques themselves and no patch is expected. The practical consequence is that this is a detection and hardening problem rather than a patching one.
  - What actually stops this? || Credential Guard removes the main prize by moving NTLM hashes and Kerberos tickets out of LSASS memory into an isolated trust level. Beyond that, the controls are detection on service registry modification and on svchost.exe running from unexpected paths, application control rules that block older Microsoft-signed binaries, and tamper protection on the agent itself.
---

An operator who reaches SYSTEM on a Windows host finds two things in the way. LSASS, which will not give up credentials, and the EDR agent, which will not die. Both refusals come from the same mechanism: Protected Process Light.

On December 1, Unit 42 published two techniques for obtaining anti-malware PPL on a host where the attacker already holds local administrator rights. Neither is a memory corruption bug in the kernel. Both are configuration work, plus one public use-after-free from 2024, plus the observation that Microsoft has signed a very large number of binaries over the years and never un-signed most of them.

Microsoft's response, per Unit 42, is that the techniques require administrative privilege and therefore do not cross a security servicing boundary. That is a coherent position and it is also the end of the conversation about patching. If you rely on PPL to keep your endpoint agent alive against a local administrator, that reliance is now a detection problem.

## What PPL actually enforces

PPL is frequently described as "the process cannot be killed". That is the symptom, not the mechanism.

Windows attaches a protection level to a process, consisting of a type (protected, or protected light) and a signer category. The signer categories, as Unit 42 presents them, run Windows TCB, Windows, Anti-Malware, CodeGen and Authenticode. When any process requests a handle to another, the kernel compares the protection of the requester against the protection of the target and strips rights that the comparison does not permit. A process holding no protection asking for `PROCESS_TERMINATE` or `PROCESS_VM_WRITE` against an anti-malware PPL gets the handle request reduced or refused, and a SYSTEM token does not change that outcome. The check happens below the access token.

This is why EDR vendors run their agents in the anti-malware tier. It is the only thing between the agent and `TerminateProcess`, and it is why "tamper protection" in a product datasheet usually means "we are a PPL".

The enrolment path for a third-party agent normally runs through an ELAM driver and an anti-malware certificate, which is a deliberately high bar. The techniques below sidestep that bar entirely by using Microsoft's own binaries, which already clear it.

## The pivot: LaunchProtected

The Service Control Manager decides whether to launch a service as protected by reading a registry value under the service key:

```
HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>
    LaunchProtected    REG_DWORD    2
```

A value of 2 requests the PPL anti-malware level. Unit 42 notes they used the SCM path rather than creating a protected process directly through the Win32 API because going through SCM gives normal service initialisation for free.

Writing under `HKLM\SYSTEM\CurrentControlSet\Services` requires administrative rights. That is the entire gate. From an operator's perspective, PPL is therefore not a signature problem or a kernel problem. It is a question of finding a binary Microsoft already signed at the right level that will execute attacker-chosen code once SCM launches it protected.

`svchost.exe` is that binary. It is signed by Microsoft, it can be launched as PPL, and its entire purpose is to load a DLL named in the registry and call into it.

## Technique one: bring your own vulnerable service DLL

Unit 42 calls this BYOVSDLL, and it is the familiar bring-your-own-vulnerable-driver idea moved up a layer, from kernel drivers into user-mode service DLLs.

The shape of it:

1. Pick a service hosted by `svchost.exe`. Unit 42 used Telephony, backed by `tapisrv.dll`.
2. Replace the current `tapisrv.dll` with an older build that contains a known memory safety bug. In this case the target was the use-after-free behind CVE-2024-26230, for which a public exploit exists (Wa1nut4's), which Unit 42 modified to execute shellcode rather than load a DLL, because a PPL process will not load an unsigned DLL.
3. Solve the signature problem. The older DLL had no embedded signature, so Unit 42 installed the signed catalog file from the older Windows installation. Catalog signing is how Windows validates the large set of system files that carry no embedded signature, and a catalog from an older but still validly signed Windows build satisfies the check for the file it covers.
4. Adjust the service configuration:

```
ServiceDll           -> the downgraded DLL
LaunchProtected      -> 2
ObjectName           -> LocalSystem   (from NetworkService)
RequiredPrivileges   -> SeDebugPrivilege added
```

5. Restart the service. SCM launches `svchost.exe` as an anti-malware PPL, the protected process loads the vulnerable DLL, and the exploit runs shellcode inside that protected context.

The `RequiredPrivileges` edit is the detail that betrays intent. `SeDebugPrivilege` is not something the Telephony service needs. It is what the attacker needs once inside, in order to open handles to other processes. A service configuration that grants itself debug privilege is, on its own, worth an alert.

The `ObjectName` change from `NetworkService` to `LocalSystem` is the same category of tell.

## Technique two: an older svchost

`svchost.exe` carries a mitigation that blocks a protected service from registering a custom `ServiceMain` routine, precisely to prevent the shortcut where an attacker simply points a protected service at an arbitrary exported function.

Unit 42's second technique is to bring an older `svchost.exe`, one with a valid embedded Microsoft signature that predates the mitigation, point the service at it via `ImagePath`, and register a custom `ServiceMain`. The function they chose as the target is `WerUIReportSilentProcessExit` in `werui.dll`, which produces a full memory dump of a process.

Consider what that composition produces. A Microsoft-signed host binary, launched as an anti-malware PPL by SCM, calling a Microsoft-signed function whose documented job is to dump a process's memory. Nothing unsigned ever executes. There is no shellcode, no injected module, no exploit, no crash. Unit 42 describes it as the more covert of the two, and that is an understatement: this is a memory dump performed entirely by signed Microsoft code operating at a protection level that permits it to read anything.

The service values involved: `ImagePath`, `LaunchProtected`, `ObjectName`, `Start`, `Type`, `ServiceDll`, `ServiceMain`.

We are deliberately not laying out the full sequence, parameter values or the dump target plumbing. The mechanism is the useful part for defenders; the assembly instructions are not, and Unit 42 published its own tooling under its own judgement rather than ours.

## What it buys the operator

Two things, both of which the host's own protection model was supposed to prevent.

**LSASS.** A PPL context can open LSASS with the rights needed to read its memory, which is the credential material a SYSTEM token is specifically denied. Unit 42 demonstrates the dump.

**Killing the agent.** A process at the anti-malware tier can terminate other processes at that tier. Unit 42 demonstrates terminating Windows Defender. In a real engagement the target is whichever agent is generating the telemetry, and the result is not a detection gap in one sensor. It is the end of the recorded history of the intrusion from that point forward.

This is the post-exploitation step that follows whatever got the operator to SYSTEM in the first place. In the IIS mass exploitation we covered in [the NemesIIS analysis](/blog/nemesiis-cve-2026-142748/), operators used GodPotato to climb from the application pool identity to SYSTEM. SYSTEM is where this technique starts, not where it ends, and the gap between the two is the part most threat models skip.

Unit 42 reports no in-the-wild use of these specific techniques and names no actor. The surrounding tool ecosystem is mature though: PPLFault, PPLmedic, EDR-Redir and EDRChoker all live in this space, and Mimikatz has had a PPL story for years.

## MITRE ATT&CK

Unit 42 cites no technique IDs. The mapping below is ours.

| Technique | ID |
|---|---|
| Impair Defenses: Disable or Modify Tools | T1562.001 |
| Modify Registry | T1112 |
| Create or Modify System Process: Windows Service | T1543.003 |
| Hijack Execution Flow: Services Registry Permissions Weakness | T1574.011 |
| Hijack Execution Flow: Services File Permissions Weakness | T1574.010 |
| OS Credential Dumping: LSASS Memory | T1003.001 |
| Abuse Elevation Control Mechanism | T1548 |
| Subvert Trust Controls: Code Signing Policy Modification | T1553.006 |
| Indicator Removal | T1070 |

## Detection

Unit 42 gives three behavioural signals: modification of `ServiceDll` and other critical service settings, `svchost.exe` starting from a suspicious path, and handle creation against sensitive processes. Those are the right three. Here is what they look like in telemetry you already collect.

**Registry writes to service protection and binary values.** This is the highest-value rule in the set, because it covers both techniques and every future variant that goes through SCM. Sysmon event ID 13 (registry value set):

```
title: Service launch protection or host binary modified
logsource:
    product: windows
    category: registry_set
detection:
    service_key:
        TargetObject|startswith: 'HKLM\System\CurrentControlSet\Services\'
    sensitive_value:
        TargetObject|endswith:
            - '\LaunchProtected'
            - '\ServiceDll'
            - '\ImagePath'
            - '\ServiceMain'
            - '\RequiredPrivileges'
            - '\ObjectName'
    filter_known:
        Image|startswith:
            - 'C:\Windows\System32\services.exe'
            - 'C:\Windows\System32\msiexec.exe'
    condition: service_key and sensitive_value and not filter_known
level: high
```

Tune the filter against your own software deployment tooling rather than ours. A write to `LaunchProtected` on a service that is not your endpoint agent should produce close to zero legitimate events in a month. If it produces more, that number is itself worth knowing.

In KQL against Defender-style tables:

```
DeviceRegistryEvents
| where RegistryKey startswith @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\"
| where RegistryValueName in~ ("LaunchProtected","ServiceDll","ImagePath","ServiceMain","RequiredPrivileges")
| where InitiatingProcessFileName !in~ ("services.exe","msiexec.exe","trustedinstaller.exe")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData,
          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

Native equivalents, if you do not run Sysmon: Security event 4657 for registry value modification, which requires a SACL on the Services key and is worth configuring; Security event 4697 and System event 7045 for service installation; System event 7040 for start type change.

**svchost.exe from the wrong place.** Sysmon event ID 1, or process creation telemetry generally:

```
Image|endswith: '\svchost.exe'
AND NOT Image: 'C:\Windows\System32\svchost.exe'
AND NOT Image: 'C:\Windows\SysWOW64\svchost.exe'
```

Also worth flagging: `svchost.exe` whose parent is not `services.exe`, and `svchost.exe` running with a command line lacking the usual `-k <group>` pattern.

**Binary version regression.** The more precise version of the above, and the one that catches technique two even when the file sits in the right directory. Compare the file version of `svchost.exe` and of service DLLs against the build version of the operating system. A validly Microsoft-signed `svchost.exe` whose version predates the host's own build is not a normal state for a patched machine. The same check applied to `tapisrv.dll` and friends catches technique one. Most organisations have the data for this in their software inventory and never run the query.

**Handle requests against protected processes.** Sysmon event ID 10 (process access), filtered to targets that are your anti-malware agent and `lsass.exe`, looking at `GrantedAccess` masks that include read or terminate rights. The signal to hunt is a *successful* open against a PPL target from a process that is not itself expected to hold that right, because that success implies the requester is protected.

**Service state churn.** A service being stopped, reconfigured and started within a short window, where the reconfiguration touched any of the values above. Correlate event 7040 and 7045 against 7036 state changes on a per-service basis with a window of a few minutes.

**Agent health as a detection source.** If your EDR stops reporting, that is an alert, not a maintenance ticket. Build the heartbeat check and route it somewhere the endpoint cannot influence. Termination of a protected agent by a protected attacker produces a very quiet signal locally and a very loud one at the console, provided someone is watching for absence.

## Hardening, in order

1. **Deploy Credential Guard.** It does not stop any of this, and it removes the primary objective. With Credential Guard, NTLM hashes and Kerberos ticket-granting tickets live in LSAISO at virtual trust level 1, outside the LSASS address space the dump reaches. An attacker who achieves PPL on a Credential Guard host has spent a lot of effort to dump a process that no longer holds the secrets.
2. **Block the older binaries with application control.** WDAC or AppLocker file rules that constrain `svchost.exe` to the expected version range are the direct counter to technique two. This is the control that most closely matches the actual attack, and it is the one almost nobody has configured, because signed-by-Microsoft is usually treated as sufficient. Version matters as much as signer here.
3. **Audit the services hive.** Enumerate every service with `LaunchProtected` set and confirm each one is expected. Do the same for services whose `ServiceDll` or `ImagePath` points outside `System32`, and for services with `SeDebugPrivilege` in `RequiredPrivileges`. Run this as a scheduled inventory query, not a one-off.
4. **Watch for protection being removed, not only added.** The inverse attack is simpler than everything above: clear `LaunchProtected` on the endpoint agent's own service and restart it, and the agent comes back unprotected and killable. This is the step people forget. Every detection in this article is written around an attacker granting themselves PPL, and the cheaper move is taking it away from you. Alert on deletion and on a value change to 0 with the same severity as a change to 2.
5. **Accept the boundary.** Local administrator is, by Microsoft's stated model, sufficient to reach PPL. Design accordingly: treat administrative access to an endpoint as equivalent to full compromise of that endpoint including its agent, and put your real integrity controls somewhere the endpoint cannot reach. That means off-host log retention, and it means not treating "the agent reported nothing" as evidence of anything.

Point 5 is the uncomfortable one, and it generalises past Windows. The pattern repeats in every management plane: in [the FortiManager authentication bypass](/blog/fortimanager-cve-2026-147577/), the appliance that manages the firewalls is also the appliance whose logs describe what happened to them. A control that can be edited by the thing it is supposed to constrain is a control on paper.
