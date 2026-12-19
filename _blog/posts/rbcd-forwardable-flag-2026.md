---
title: "RBCD in 2026: The Forwardable Flag Decides Everything"
seo_title: "RBCD Attack and the Forwardable Flag"
slug: rbcd-forwardable-flag-2026
date: 2026-12-19
category: Attack technique
excerpt: Most resource-based constrained delegation writeups were published before March 2021, and they tell you the attack ignores the sensitive-account flag. That stopped being true when Microsoft merged the RBCD code path into the classic constrained delegation checks. Here is what the KDC compares now, what still works, and why the minimum permission you need is narrower than GenericWrite.
seo_description: What the KDC checks on an S4U2proxy request, why Protected Users now stops RBCD, the minimum write right, and the 4769 field that detects it.
dek: One security descriptor on one computer object converts a write permission into code execution as any user you name. The attribute is **msDS-AllowedToActOnBehalfOfOtherIdentity**, the check is an NT access check, and the thing that decides whether the chain completes is a single ticket flag.
keywords: resource-based constrained delegation, RBCD attack, msDS-AllowedToActOnBehalfOfOtherIdentity, S4U2self, S4U2proxy, forwardable flag, WriteAccountRestrictions, MachineAccountQuota, Protected Users, NonForwardableDelegation
takeaways:
  - RBCD works because the KDC leaves the S4U2self ticket forwardable for a principal that has neither TrustedToAuthForDelegation set nor msDS-AllowedToDelegateTo populated. A freshly created machine account has neither, which is why the attack never needed the protocol transition bit.
  - Since the March 2021 enforcement of CVE-2020-16996, the forwardable check applies to the RBCD path too. Protected Users membership and the sensitive-account flag now stop the chain. Any writeup claiming otherwise describes pre-2021 behaviour and a lot of them still do.
  - The minimum right needed is WriteProperty on the Account Restrictions property set, GUID 4c164200-20c0-11d0-a768-00aa006e0529, which is far more commonly delegated than GenericWrite and is exactly what the "can join this computer to the domain" checkbox hands out.
  - ms-DS-MachineAccountQuota still defaults to 10 as of December 2026, including in Windows Server 2025 and in newly created domains. Microsoft's own What's New page does not touch it.
  - Microsoft's own documentation for event 4769 says a populated Transited Services field means constrained delegation was used. That one field is the most durable detection in the chain, and it beats pinning a literal Ticket Options value.
courses:
  - bb112222-ef25-4aa3-9f92-226505b4258d
  - 998adff7-947b-479f-a375-40d9e86ff66e
  - ff2bcfa3-a09f-4383-8b5b-336fe95d79d8
sources:
  - MS-SFU 3.2.5.2.3, Using ServicesAllowedToReceiveForwardedTicketsFrom | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/dd1b47f9-580c-4c4e-8f34-4485b9728331
  - MS-SFU 3.2.5.1.2, KDC Replies with Service Ticket | https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/ad98268b-f75b-42c3-b09b-959282770642
  - Microsoft, Kerberos constrained delegation overview | https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview
  - Microsoft KB4577252, Kerberos security feature bypass (CVE-2020-16996) | https://support.microsoft.com/en-us/help/4577252
  - Microsoft, AD schema, ms-DS-Allowed-To-Act-On-Behalf-Of-Other-Identity | https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity
  - Microsoft, AD schema, User-Account-Restrictions property set | https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-account-restrictions
  - Microsoft, event 4769 | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769
  - Microsoft, Protected Users security group | https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group
  - harmj0y, Another word on delegation | https://specterops.io/blog/2018/10/25/another-word-on-delegation/
  - Dirk-jan Mollema, Abusing forgotten permissions on pre-created computer objects | https://dirkjanm.io/abusing-forgotten-permissions-on-precreated-computer-objects-in-active-directory/
  - Synacktiv, Exploring cross-domain and cross-forest RBCD | https://synacktiv.com/en/publications/exploring-cross-domain-cross-forest-rbcd
  - Sprocket Security, Abusing constrained delegation without protocol transition against SPN-less accounts | https://www.sprocketsecurity.com/blog/abusing-constrained-delegation-without-protocol-transition-against-spn-less-accounts
  - swolfsec, Detecting resource-based constrained delegation abuse | https://swolfsec.github.io/2023-11-29-Detecting-Resource-Based-Constrained-Delegation/
faq:
  - Does RBCD still bypass "Account is sensitive and cannot be delegated"? || No, and this is the single most common stale claim in RBCD content. Since the March 2021 enforcement phase of the CVE-2020-16996 fix, the RBCD code path is merged with the classic constrained delegation logic, which means the forwardable check in MS-SFU 3.2.5.2.3 applies. The S4U2self ticket for a sensitive account is still issued but with forwardable cleared, and S4U2proxy then rejects it. Writeups from 2019 and 2020 describing a bypass are describing behaviour that is no longer the default.
  - What is the minimum permission needed on the target computer object? || WriteProperty on the Account Restrictions property set, Rights-GUID 4c164200-20c0-11d0-a768-00aa006e0529, which contains msDS-AllowedToActOnBehalfOfOtherIdentity among its Windows Server 2012 members. GenericAll, GenericWrite, WriteDacl, WriteOwner and object ownership all work too, but the property set is the narrow one, and it is granted by the "can join this computer to the domain" option on pre-created computer objects.
  - Did Windows Server 2025 change the MachineAccountQuota default? || No. It is still 10. Microsoft's What's New in Windows Server 2025 page documents a long list of Active Directory hardening changes and MachineAccountQuota is not among them. It did add randomly generated default computer account passwords and blocked setting a computer account password to the account name, neither of which affects tooling that supplies an explicit password.
  - Why do I still need an account the KDC can encrypt a ticket to? || Because S4U2self produces a service ticket to the requesting service, encrypted to that service's long-term key. A machine account or a user with an SPN has one. An SPN-less user does not, which is why the published variant uses User-to-User, where the KDC encrypts with a TGT session key instead. The Impacket route sets the account's NT hash to the TGT session key so the long-term key and the session key coincide, which destroys the account for normal use and, per the most recent research, depends on RC4 still being permitted in the domain.
---

If you learned RBCD from a 2019 writeup, one of the things you learned is wrong, and it is the part that matters most to whoever is defending the domain.

Those writeups say the attack ignores "Account is sensitive and cannot be delegated." That was true when they were written. It stopped being true on 9 March 2021, when the enforcement phase of the CVE-2020-16996 fix merged the resource-based constrained delegation logic into the classic constrained delegation checks. The attack still works. It no longer works against a protected account, and the difference turns on one bit in one ticket. What follows walks the chain as the KDC evaluates it today, starting from the protocol rather than from the tool invocation.

## Two directions of control

Classic Kerberos constrained delegation is configured on the front-end service, in `msDS-AllowedToDelegateTo`, which MS-SFU calls `ServicesAllowedToSendForwardedTicketsTo`: a list of SPNs the service may forward to, and configuring it needs domain admin rights.

Resource-based constrained delegation inverts the direction. The configuration lives on the **resource**, in `msDS-AllowedToActOnBehalfOfOtherIdentity`, and names which services may forward tickets to it. Microsoft's framing is that this "shifts the decision of whether a server should trust the source of a delegated identity from the delegating-from domain administrator to the resource owner."

That sentence is the vulnerability, stated by the vendor as a feature. The resource owner decides. If you can write to a computer object, you own that decision for that computer.

The attribute itself is worth looking at closely:

| Property | Value |
|---|---|
| LDAP display name | `msDS-AllowedToActOnBehalfOfOtherIdentity` |
| Attribute OID | `1.2.840.113556.1.4.2182` |
| System-Id-Guid | `3f78c3e5-f79a-46bd-a0b8-9d18116ddc79` |
| Syntax | `String(NT-Sec-Desc)` |
| In Global Catalog | False |

Two things follow. The syntax is a security descriptor, not a list, so the KDC performs a real NT access check against a DACL rather than a string comparison. And the attribute is not replicated to the Global Catalog, so a forest-wide hunt over port 3268 finds nothing. Microsoft's supported management surface never names it either: you get `Set-ADComputer -PrincipalsAllowedToDelegateToAccount`, and the GUI tools cannot manage it at all.

## What the KDC compares

MS-SFU 3.2.5.2.3 is the algorithm, and it is short enough to quote the operative clause:

> If the delegation policy was not satisfied via *ServicesAllowedToSendForwardedTicketsTo*, this is the KDC for Service 2, and the Service 2 account's *ServicesAllowedToReceiveForwardedTicketsFrom* is nonempty and **cname** in the encrypted part of both TGTs match, the **KDC** creates a **Token/Authorization Context** for Service 1 from the PAC data in Service 1's **TGT**. Then the **KDC** performs an access check using the *ServicesAllowedToReceiveForwardedTicketsFrom* parameter.

Classic KCD is tried first. RBCD is the fallback branch. A DACL miss returns `KRB-ERR-BADOPTION` with `STATUS_NOT_FOUND`.

The next clause is the one everything hinges on:

> If the service ticket in the **additional-tickets** field is not set to forwardable, then the **KDC** MUST return KRB-ERR-BADOPTION with STATUS_ACCOUNT_RESTRICTION.

So the chain needs a forwardable evidence ticket. Where does one come from, for an account that has no delegation configured at all?

From S4U2self, and from a clause that reads like an oversight until you trace it. MS-SFU 3.2.5.1.2 says the KDC MUST NOT set the forwardable flag when `TrustedToAuthenticationForDelegation` is **FALSE and** `ServicesAllowedToSendForwardedTicketsTo` is nonempty. Both conditions. A machine account created five minutes ago has the `TA` bit clear and an empty `msDS-AllowedToDelegateTo`, so the second condition is unmet, the clause does not fire, and the KDC leaves the ticket forwardable.

Microsoft states the policy intent without ambiguity:

> As a result, resource-based constrained delegation can't use the Trusted-to-Authenticate-for-Delegation bit that previously controlled protocol transition. The KDC always allows protocol transition when performing resource-based constrained delegation as though the bit were set.

That is why RBCD never needed `TRUSTED_TO_AUTH_FOR_DELEGATION` (`0x01000000`), and why it has always been the cheaper of the two delegation attacks. The compensating control Microsoft shipped is a pair of well-known SIDs: an S4U2self ticket derived this way carries `SERVICE_ASSERTED_IDENTITY` (`S-1-18-2`) in `ExtraSids` instead of `AUTHENTICATION_AUTHORITY_ASSERTED_IDENTITY` (`S-1-18-1`). A resource that cares about the difference between "this user authenticated" and "a service asserted this user" has exactly one way to tell, and almost nothing checks it.

```mermaid
sequenceDiagram
  participant O as Operator
  participant DC as KDC
  participant T as Target host
  O->>DC: AS-REQ as FAKE01$
  DC-->>O: TGT
  O->>DC: S4U2self, PA-FOR-USER = Administrator
  DC-->>O: ST to FAKE01$, forwardable
  Note over DC: TA clear + AllowedToDelegateTo empty
  O->>DC: S4U2proxy, PA-PAC-OPTIONS bit 3
  DC->>DC: Access check on target DACL
  DC->>DC: Check additional-ticket forwardable
  DC-->>O: ST for cifs/target as Administrator
  O->>T: Pass the ticket
```

Note the PA-PAC-OPTIONS detail. The client has to opt in to the RBCD branch by setting bit 3 of that structure in the S4U2proxy request. harmj0y records that Rubeus needed a code change for exactly this, contributed by Elad Shamir.

## The chain, as the tools implement it

Four steps. The operator starts with write access to a computer object and ends holding a ticket as whoever they named.

**Get a principal the KDC can encrypt to.** A machine account is the usual choice, because the quota allows it.

```bash
impacket-addcomputer -computer-name 'FAKE01$' -computer-pass 'Str0ngPass!' \
  -dc-ip 10.0.0.10 'corp.local/lowpriv:Password1'
```

From Windows, Powermad does the same through a direct LDAP add:

```powershell
New-MachineAccount -MachineAccount FAKE01 `
  -Password $(ConvertTo-SecureString 'Str0ngPass!' -AsPlainText -Force)
```

**Write the attribute.**

```bash
impacket-rbcd -delegate-from 'FAKE01$' -delegate-to 'TARGET$' \
  -action write -dc-ip 10.0.0.10 'corp.local/lowpriv:Password1'
```

The Metasploit port, `auxiliary/admin/ldap/rbcd`, documents the semantics more explicitly: READ prints the ACL contents, WRITE adds an ACE to the descriptor DACL, REMOVE strips matching ACEs, and FLUSH deletes the security descriptor entirely. On a target that legitimately uses RBCD, FLUSH is destructive and REMOVE is the correct cleanup, which is the kind of distinction that separates an engagement from an outage. Working from a relayed authentication instead of credentials, `ntlmrelayx.py --delegate-access` performs the same write.

**Run the two S4U exchanges.**

```bash
impacket-getST -spn 'cifs/target.corp.local' -impersonate Administrator \
  -dc-ip 10.0.0.10 'corp.local/FAKE01$:Str0ngPass!'
```

Rubeus does it in one command with `/user`, `/rc4`, `/impersonateuser` and `/msdsspn`.

**Use the ticket.** The `sname` is not integrity protected in the KRB-CRED file, so `-altservice` (Impacket) or `/altservice` (Rubeus) rewrites the service class on a ticket you already hold. One `cifs` ticket becomes `host`, `ldap` and `http` tickets for the same machine. In practice that is full host takeover, and it is why "they only got a file share ticket" is not a containment statement.

```mermaid
flowchart LR
  A[Write on computer object] --> B[ST as Administrator]
  B --> C[cifs: file system]
  B --> D[host: remote exec]
  B --> E[http: WinRM]
  B --> F[ldap: DCSync if DC]
  D --> G[SYSTEM on host]
  G --> H[LSASS, cached creds]
  H --> I[Next host]
```

The `ldap` row is the one to check first during triage. If the target computer object was a domain controller, the same ticket reaches the directory replication interface, and the incident stops being about one host.

## What actually blocks it

This is where the 2021 change lands.

**"Account is sensitive and cannot be delegated"** is the `ND` bit, `ADS_UF_NOT_DELEGATED`, `0x00100000`. MS-SFU says the KDC SHOULD NOT set forwardable in the S4U2self ticket when `DelegationNotAllowed` is set on the principal. The ticket is still issued. NetSPI's analysis of the Bronze Bit work makes the point precisely: a service can still obtain an S4U2self ticket for a protected user, it just cannot use it. The failure is at S4U2proxy, with `STATUS_ACCOUNT_RESTRICTION`.

S4U2self itself is never blocked, so an operator can still pull a ticket for a protected account and read its PAC for group memberships. Recon survives even when impersonation does not.

**Protected Users** gives you the same block plus more. Microsoft's documentation says members cannot use NTLM, cannot use DES or RC4 in preauthentication, cannot "delegate with unconstrained or constrained delegation," and have their TGT lifetime forced to 240 minutes with no renewal. BloodHound's own `AllowedToAct` documentation confirms the practical effect: users in Protected Users cannot be impersonated.

**What does not block it:** authentication policies and authentication policy silos. This gets asserted a lot, and Microsoft's page on the feature never mentions S4U, S4U2self or S4U2proxy. Its only delegation statement concerns Protected Users membership. Silos restrict where an identity may authenticate. Because they are almost always deployed alongside putting Tier 0 accounts into Protected Users, the protection people credit to silos is in practice the Protected Users protection.

The enforcement control itself, for anyone auditing a domain:

```
HKLM\System\CurrentControlSet\Services\Kdc
    NonForwardableDelegation    REG_DWORD
        0 = enforcement mode (protected)
        1 = enforcement disabled
```

Read the semantics carefully, because they invert the usual convention and the KB's own table makes it easy to get backwards. The update does not create the value. Absent the value, enforcement applies. MS-SFU puts it beyond argument: domain controllers "will be in **Enforcement** mode unless the enforcement mode registry key is set to (1) disabled." A domain where someone set it to 1 during the 2021 rollout and never went back is a domain where the sensitive flag still does nothing.

## Where the write primitive comes from

GenericAll, GenericWrite, WriteDacl and WriteOwner all work, and harmj0y's original point stands: domain admin rights are not required. But the minimum is narrower, and it is the one that does not show up in a typical permissions review. `msDS-AllowedToActOnBehalfOfOtherIdentity` is a member of the **User-Account-Restrictions** property set, Rights-GUID `4c164200-20c0-11d0-a768-00aa006e0529`, displayed in the GUI as "Account Restrictions." WriteProperty on that property set is sufficient, and it is a right organisations delegate casually.

Dirk-jan Mollema traced the consequence years ago and it has not improved. Setting "The following user or group can join this computer to the domain" on a pre-created computer object grants write access to several properties including that property set. Set it to Authenticated Users and every account in the domain can configure RBCD on that machine. BloodHound models this as the `WriteAccountRestrictions` edge, and Garrett Foster's 2025 writeup confirms the property set is what makes the edge traversable.

The creator path is the other quiet one. NetSPI documents that whoever creates a machine account under the quota can write `msDS-AllowedToActOnBehalfOfOtherIdentity` on it, and notably cannot write `msDS-AllowedToDelegateTo`. Classic KCD is out of reach for a creator. RBCD is not. Shelltrail's 2025 research extends this to delegated domain-join accounts, which become the **owner** of objects they create and can therefore grant themselves whatever they need.

And the quota itself: `ms-DS-MachineAccountQuota` still defaults to 10. We checked this specifically because the claim that Windows Server 2025 changed it circulates. Microsoft's What's New page for Server 2025 lists LDAP sealing by default, confidential attribute encryption, randomised default machine account passwords, RC4 TGT removal, PKINIT crypto agility, dMSA and functional level 10. MachineAccountQuota is absent from a page that documents nearly everything else. Administrators and anyone with delegated create permissions are not subject to it at all.

When the quota is 0, the published routes are an existing computer account whose password you can set (`addcomputer.py -no-add`), a user with an SPN, or an SPN-less user via User-to-User. Hunter Wade's October 2026 work at Sprocket is the current reference for that last one, and the prerequisites he states are the useful part: RC4 must still be permitted in the domain, and the technique destroys the account it uses. Given that updates from April 2026 move KDCs toward assuming AES only, the SPN-less variant is on a clock.

## Detection

Three events, in increasing order of usefulness.

**4741, computer account created.** Requires Audit Computer Account Management, fires only on domain controllers, and covers the account creation step and nothing else: its attribute list carries `AllowedToDelegateTo` and has no field for `msDS-AllowedToActOnBehalfOfOtherIdentity`. RBCD is invisible to 4741.

**5136, directory object modified.** This is the RBCD write event, with a caveat that disqualifies it in most environments out of the box. Microsoft: "To generate this event, the modified object must have an appropriate entry in SACL: the 'Write' action auditing for specific attributes." No SACL, no event. Expect two per change, `Value Deleted` (`%%14675`) then `Value Added` (`%%14674`).

```
# KQL
event.code: "5136" and winlog.event_data.AttributeLDAPDisplayName: "msDS-AllowedToActOnBehalfOfOtherIdentity"

# Splunk
index=win EventCode=5136 LDAPDisplayName=msDS-AllowedToActOnBehalfOfOtherIdentity
```

Forestall publishes two Sigma rules on this event, both mapped to T1098: one at high severity for any write to the attribute, and one at critical that adds an `ObjectDN` condition matching `,OU=Domain Controllers,` or a DN starting `CN=krbtgt,`. RBCD on krbtgt is a persistence backdoor, not an escalation, and the split is the right priority model.

**4769, service ticket requested.** The best signal, and it comes from Microsoft's own field documentation:

> **Transited Services** [Type = UnicodeString]: this field contains list of SPNs which were requested if constrained Kerberos delegation was used.

A populated `Transited Services` means delegation happened. swolfsec observed it as "very often a blank value or rather '-'" in normal traffic, which makes presence the detection rather than any particular value.

```
# Splunk, S4U2Proxy
index=win EventCode=4769 NOT TransitedServices="-"
```

His published rules pin `TicketOptions=0x40820010` alongside this. Do not copy that part: one literal flag combination is brittle. His KQL also writes `TransmittedServices` where the Splunk writes `TransitedServices`, which looks like a typo, so check the field name against your own ECS mapping.

One genuinely useful knob: bad-options failures, which is what a **failed** RBCD attempt looks like, are only logged when `KdcExtraLogLevel` has the `0x10` flag set. Without it you see the successes and none of the probing.

For hunting existing configuration, remember the Global Catalog gap:

```powershell
Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' `
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity -Server dc01.corp.local
```

Run it per domain, against a domain controller, not against a GC port. Then run the creator query. A machine account with `ms-DS-CreatorSID` populated was created by a non-administrator, which is the account the quota was counting:

```powershell
Get-ADComputer -Filter 'ms-DS-CreatorSID -like "*"' -Properties ms-DS-CreatorSID
```

## The cross-forest footnote

Synacktiv published the most recent protocol-level work in March 2026, and two details from it appear nowhere else. Step four of a cross-domain chain needs the `branch-aware` flag in PA-PAC-OPTIONS, which neither Rubeus nor Impacket sets, and the step six ticket is always RC4 encrypted. Their cross-forest attempts failed at S4U2proxy with `KDC_ERR_POLICY`, and after ruling out SID filtering and TGT delegation on the trust they concluded, citing Microsoft's own constrained delegation paper, that cross-forest RBCD works only when the impersonated user is in the same forest as the delegating principal.

Combine that with the RC4 deprecation schedule and the trajectory is clear: the protocol-level edges of this attack are closing, and the core of it, a write permission on a computer object, is not closing at all.

## Mitigation and response, in order

1. **Check `NonForwardableDelegation` on every domain controller.** If the value exists and is 1 somewhere, the sensitive-account flag is doing nothing on that DC. This is step one because every control below it depends on enforcement being on, and it is the step nobody does.
2. Audit who holds GenericAll, GenericWrite, WriteDacl, WriteOwner and **WriteAccountRestrictions** on computer objects. The property set is the one your last review missed.
3. Inspect pre-created computer objects for a "can join this computer to the domain" principal set to Everyone or Authenticated Users, and strip the Write Account Restrictions and Special ACEs where it is.
4. Enumerate existing `msDS-AllowedToActOnBehalfOfOtherIdentity` values per domain. Few environments configure RBCD deliberately, so the baseline should be close to empty and anything on a domain controller or krbtgt is an incident.
5. Put Tier 0 accounts in Protected Users **and** set the sensitive flag. Microsoft's own troubleshooting guidance notes a Protected Users member may show no sensitive flag in the admin tools, so check both when you investigate a delegation failure.
6. Set `ms-DS-MachineAccountQuota` to 0 and delegate computer creation explicitly. This raises the cost rather than removing the attack, since an existing machine account or an SPN-bearing user substitutes.
7. Enable write auditing in the SACL for the attribute, and set `KdcExtraLogLevel` to `0x10`, or your 5136 and failed-4769 detections are rules against events that never arrive.

After the operator holds a ticket on the target, the path usually continues through LSASS, which is where [Protected Process Light and EDR tampering](/blog/ppl-abuse-edr-tampering-service-registry/) come in. And for the other route to the same outcome through the certificate authority, [ESC1 and strong certificate binding](/blog/adcs-esc1-strong-certificate-binding/) follows the same arc as this one: an old attack, a Microsoft hardening rollout that genuinely changed it, and a body of public writeups that never got updated.

## MITRE ATT&CK

ATT&CK's own mapping for RBCD abuse is T1098, via the G1059 NIMBUS MANTICORE procedure example, which states the group "has also abused Resource-Based Constrained Delegation (RBCD) assignments to impersonate high-privileged users." The rest of the chain below is our mapping.

| Technique | ID |
|---|---|
| Account Manipulation | T1098 |
| Steal or Forge Kerberos Tickets | T1558 |
| Use Alternate Authentication Material: Pass the Ticket | T1550.003 |
| Create Account: Domain Account | T1136.002 |

Sources:
- [MS-SFU 3.2.5.2.3, the RBCD access check](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/dd1b47f9-580c-4c4e-8f34-4485b9728331)
- [MS-SFU 3.2.5.1.2, S4U2self and the forwardable flag](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/ad98268b-f75b-42c3-b09b-959282770642)
- [Microsoft KB4577252, CVE-2020-16996 and NonForwardableDelegation](https://support.microsoft.com/en-us/help/4577252)
- [Microsoft, User-Account-Restrictions property set](https://learn.microsoft.com/en-us/windows/win32/adschema/r-user-account-restrictions)
- [Microsoft, event 4769 and Transited Services](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769)
- [Dirk-jan Mollema on pre-created computer object permissions](https://dirkjanm.io/abusing-forgotten-permissions-on-precreated-computer-objects-in-active-directory/)
- [Synacktiv on cross-domain and cross-forest RBCD](https://synacktiv.com/en/publications/exploring-cross-domain-cross-forest-rbcd)
- [Sprocket Security on SPN-less accounts](https://www.sprocketsecurity.com/blog/abusing-constrained-delegation-without-protocol-transition-against-spn-less-accounts)
- [swolfsec on detecting RBCD abuse](https://swolfsec.github.io/2023-11-29-Detecting-Resource-Based-Constrained-Delegation/)
