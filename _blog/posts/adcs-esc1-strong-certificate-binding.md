---
title: "ADCS ESC1 in 2026: What Strong Certificate Binding Actually Checks"
seo_title: ADCS ESC1 and Strong Certificate Binding
slug: adcs-esc1-strong-certificate-binding
date: 2026-12-18
category: Attack technique
excerpt: One flag on one certificate template lets any enrolled user name themselves Domain Admin in a certificate request. Microsoft spent three years rolling out a SID extension to stop exactly that, and the 2021-era Certipy command does now fail. The attack did not die, and the difference is worth understanding precisely.
seo_description: ESC1 requires four template conditions. How the attack works, what the KDC compares under StrongCertificateBindingEnforcement, and how to audit for it.
dek: ESC1 is still the most common finding in any Active Directory Certificate Services review, and the enforcement change of February 2025 changed how it is executed rather than whether it works. This is the mechanism: the four template conditions, the PKINIT exchange, and **what the KDC compares against what** when strong mapping is on.
keywords: ADCS ESC1, Active Directory Certificate Services attack, CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, StrongCertificateBindingEnforcement, szOID_NTDS_CA_SECURITY_EXT, UnPAC the hash, Certipy, certificate template privilege escalation
takeaways:
  - ESC1 needs four conditions together: enrollee-supplied subject, an authentication EKU, no manager approval or enrollment agent countersignature, and enrollment rights granted to a broad principal. Remove any one and the path closes.
  - The privilege escalation happens at issuance, not at authentication. The CA validates that you may enrol, then copies the identity you supplied into the certificate without checking whether you are entitled to that identity.
  - KB5014754 added the szOID_NTDS_CA_SECURITY_EXT extension (1.3.6.1.4.1.311.25.2) carrying a SID, and StrongCertificateBindingEnforcement on the KDC decides whether its absence is tolerated. Mode 2 became the default in February 2025, which is why pre-2025 ESC1 commands now fail with an object SID mismatch.
  - Certipy's current ESC1 flow requires the operator to pass the victim's SID explicitly with -sid, which is the practical signal that the extension is not, by itself, an authorisation control on a template that lets the enrollee supply the subject.
  - The template-level CT_FLAG_NO_SECURITY_EXTENSION flag (0x80000 in msPKI-Enrollment-Flag) strips the extension from every certificate a template issues, which reopens weak mapping. Audit for it alongside the ESC1 conditions, because enforcement mode and template flags have to be fixed together.
courses:
  - 0137c6b2-3054-425e-895e-b3ccd77a943e
  - bb112222-ef25-4aa3-9f92-226505b4258d
  - 9816d008-dd73-4949-a9f6-98aed057a2f3
sources:
  - Certipy wiki, privilege escalation | https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation
  - Guerrilla, ADCS-002 ESC1 enrollee supplies subject alternative name | https://guerrilla.army/docs/checks/adcs-002
  - The Hacker Recipes, certificate templates and certificate mapping | https://www.thehacker.recipes/ad/movement/adcs/certificate-templates
  - Sudo-AD, AD CS and certificate mapping updated February 11 2025 | https://sudo-ad.fr/en/2025/06/18/ad-cs-and-certificate-mapping-updated-february-11-2025/
  - turingpoint, AD CS escalation ESC9 to ESC16 | https://turingpoint.de/en/blog/ad-cs-escalation-esc9-to-esc16/
faq:
  - Does strong certificate binding fix ESC1? || Not on its own. Strong binding stops the variants that rely on the SID extension being absent, which is why the templates carrying CT_FLAG_NO_SECURITY_EXTENSION matter so much. On a template that lets the enrollee supply the subject, the current tooling asks the operator for the victim's SID and proceeds, so treat enforcement mode as a control that closes adjacent paths rather than as a fix for the misconfiguration itself. The template is the fix.
  - Why does my old ESC1 command fail now? || Because domain controllers moved to strong mapping by default in February 2025. A certificate presenting a victim's UPN in the subject alternative name, with a SID extension that does not correspond to it, is refused at PKINIT. Certipy v5 addresses this by taking the target SID as an argument, so the command changed rather than the attack path.
  - Which EKUs make a template dangerous? || Client Authentication (1.3.6.1.5.5.7.3.2), Smart Card Logon (1.3.6.1.4.1.311.20.2.2), PKINIT Client Authentication (1.3.6.1.5.2.3.4), the Any Purpose OID (2.5.29.37.0), and a template with no EKU defined at all, which is treated as Any Purpose. Any one of these plus an enrollee-supplied subject is sufficient.
  - What does the attacker get at the end? || A Kerberos ticket-granting ticket for whichever account they named, and then that account's NTLM hash recovered from the PAC through UnPAC-the-hash. The hash is the durable part: it survives the certificate being revoked and keeps working until the password changes, which for a service or machine account can be a very long time.
---

Every Active Directory Certificate Services review turns up ESC1. It has been five years since SpecterOps named it, the detection is a single LDAP query, and it is still there, because certificate templates get cloned for a project in 2016 and inherited by three domain migrations.

What changed is the execution. Run a 2021-era ESC1 command against a current domain and the certificate issues fine, then PKINIT refuses it. Plenty of people read that as the attack being patched. It is not, and the gap between those two readings is worth closing properly, because it determines whether you treat your enforcement mode or your templates as the fix.

## The four conditions

ESC1 is a conjunction. All four have to hold on the same template.

**One: the enrollee supplies the subject.** `msPKI-Certificate-Name-Flag` has `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (`0x00000001`) set. In the Certificate Templates console this is the "Supply in the request" radio button on the Subject Name tab. The flag means the certificate signing request carries the Subject and subject alternative name values, and the CA uses them as given rather than building them from the requester's AD object.

**Two: the certificate can authenticate.** `pKIExtendedKeyUsage` contains at least one of:

| EKU | OID |
|---|---|
| Client Authentication | `1.3.6.1.5.5.7.3.2` |
| Smart Card Logon | `1.3.6.1.4.1.311.20.2.2` |
| PKINIT Client Authentication | `1.3.6.1.5.2.3.4` |
| Any Purpose | `2.5.29.37.0` |

A template with no EKU defined at all is equivalent to Any Purpose, which is the case people miss when they audit by checking for specific OIDs rather than for their absence.

**Three: nothing stands between request and issuance.** `msPKI-RA-Signature` equals `0`, so no enrollment agent countersignature is required, and `msPKI-Enrollment-Flag` does not have `CT_FLAG_PEND_ALL_REQUESTS` (`0x00000002`) set, so no CA manager approves it. Either control, present, turns the attack into a request that sits in a queue waiting for a human to notice.

**Four: someone unprivileged can enrol.** The template's DACL grants `Enroll` (`0e10c968-78fb-11d2-90d4-00c04f79dc55`) or `AutoEnroll` (`a05b8cc2-17bc-4802-a710-e7c15ab866a2`) to a broad principal. `Domain Users`, `Authenticated Users` and `Domain Computers` are the usual ones, and `Domain Computers` is the one people forget, because it turns any machine account, including one an unprivileged user created themselves, into a valid enrollee.

## Why the CA says yes

The mechanism is worth stating plainly, because it explains why this is not a bug in any product.

The CA performs two checks that look related and are not. It checks whether the requester is permitted to enrol against the template, by evaluating the DACL against the requester's token. Then it builds the certificate. On a template where the enrollee supplies the subject, the identity in the certificate comes from the request, and the CA does not compare that identity to the requester's own.

So the authorisation decision is "may this principal obtain a certificate from this template", and the identity decision is "whatever the request said". Those are different questions, and ESC1 is the observation that the CA only answers the first one.

This is the same structural failure as a signing key that is not checked, which we went through in [the machineKey analysis](/blog/aspnet-machinekey-viewstate-rce/): a system validates that the message is well-formed and never validates that the sender was entitled to its contents.

## The chain

Starting privilege: any domain account that falls inside the template's enrollment rights. That is usually any user.

1. **Find it.** `certipy find -vulnerable` or an LDAP query against the template container under `CN=Certificate Templates,CN=Public Key Services,CN=Services` in the configuration naming context.
2. **Request a certificate naming someone else.** The subject alternative name carries the victim's UPN, or `dNSHostName` for a machine account.

```
certipy req -u 'attacker@corp.local' -p 'Passw0rd!' \
  -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
  -ca 'CORP-CA' -template 'VulnTemplate' \
  -upn 'administrator@corp.local' \
  -sid 'S-1-5-21-...-500'
```

3. **Authenticate with it.** PKINIT is the Kerberos extension that accepts a certificate in place of a password in the pre-authentication data of an AS-REQ. The KDC validates the certificate chain, maps it to an account, and returns a TGT.

```
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

4. **Take the hash.** When a client authenticates through PKINIT, the KDC returns the account's NTLM hash inside the PAC so that the client can later perform NTLM authentication without a password. Extracting it from the ticket is UnPAC-the-hash, and Certipy does it in the same command, printing the NT hash after it saves the ccache.

That fourth step is the one that matters operationally. The certificate is a credential with an expiry date that revocation can address. The NTLM hash is a credential that lasts until the password changes, which for a Domain Admin account with a long rotation interval, or a machine account someone disabled rotation on, is effectively forever. Revoking the certificate does not touch it.

```mermaid
flowchart LR
  A[Low priv user] --> B[CSR with victim UPN]
  B --> C{DACL: may enrol?}
  C -->|yes| D[CA issues cert]
  D --> E[PKINIT AS-REQ]
  E --> F{KDC maps cert}
  F --> G[TGT as victim]
  G --> H[PAC holds NT hash]
  H --> I[Durable credential]
```

## What KB5014754 added

The May 2022 update introduced a certificate extension carrying a SID, in response to CVE-2022-26923, CVE-2022-26931 and CVE-2022-34691. The extension is `szOID_NTDS_CA_SECURITY_EXT`, OID `1.3.6.1.4.1.311.25.2`, and the idea is that a SID is not something an attacker can rename their way into, while a UPN and a `dNSHostName` are.

Whether the KDC insists on it is controlled by a registry value:

```
HKLM\SYSTEM\CurrentControlSet\Services\Kdc
    StrongCertificateBindingEnforcement    REG_DWORD
```

The three modes, per The Hacker Recipes and Sudo-AD:

- **0, disabled.** Pre-patch behaviour. The extension is not checked for implicit mapping and all explicit mappings are allowed. Non-operational since 11 April 2023; setting `0` now behaves as `1`.
- **1, compatibility.** If the extension is present, it is used. If it is absent, authentication proceeds on the subject alternative name as before. Any explicit mapping, weak or strong, is accepted.
- **2, full enforcement.** For implicit mapping the extension must be present and must contain the account's SID. For explicit mapping only strong types are accepted. Everything else is refused.

Mode 2 became the default in February 2025. Note the asymmetry in mode 1 that makes it worse than it sounds: a certificate with no extension is handled exactly as mode 0 would handle it, so a single template configured to omit the extension removes compatibility mode's protection for every account it can issue for.

Sudo-AD records System log events 39, 40 and 41, added by the same update, with 39 (or 41 on Server 2008 R2) logged when authentication is refused. Those are your enforcement telemetry, and they are the events to read before you flip a domain to mode 2, because they tell you which certificates would break.

## What the KDC compares, and what it does not

Here is the precise question, because it is the one that decides whether ESC1 survives enforcement.

Under mode 2 with implicit mapping, the KDC requires the extension and, per Sudo-AD, compares the SID it carries against the UPN or `dNSHostName` in the subject alternative name, refusing authentication when they disagree.

Read that carefully. The comparison is between two fields of the same certificate. It is a consistency check on the certificate's contents, not a check that the principal who requested the certificate was entitled to the identity inside it.

```mermaid
flowchart TD
  A[Certificate] --> B[SAN: UPN]
  A --> C[SID extension]
  B --> D{KDC: do these agree?}
  C --> D
  D -->|yes| E[Map and issue TGT]
  D -->|no| F[Refuse, event 39]
  G[Who requested it?] -.not compared.-> D
```

So the question collapses to whether the CA will write an enrollee-supplied SID into that extension on a template where the enrollee supplies the subject, or whether it always substitutes the authenticated requester's own SID.

The sources we consulted for this piece do not state that directly, and we are not going to assert it from inference. What they do show is the operational answer. Certipy's current ESC1 flow takes `-sid` as an argument and expects the operator to pass the **target's** SID, not their own, and the documented failure mode for omitting it is an object SID mismatch error with a note that Kerberos may be enforcing strong certificate mapping. A tool does not add a required argument for a value the server overwrites.

Set against that, the ESC1 check published by Guerrilla states flatly that PKINIT on a domain controller will accept the forged SAN as the requester's identity, without qualifying it by enforcement mode. That page does not say which mode it assumes, and the two accounts cannot both be complete.

The honest position for a practitioner is this. Do not treat `StrongCertificateBindingEnforcement = 2` as remediation for an ESC1 template, and do not treat a stale failing command as evidence the template is safe. Settle it in your own lab, which takes an afternoon:

Build a template meeting all four conditions, confirm the DCs report mode 2, request a certificate for a test account with the target SID supplied, and dump the issued certificate's extensions to see what the CA actually wrote:

```
certutil -dump -v target.cer | findstr /C:"1.3.6.1.4.1.311.25.2"
```

If the extension holds the SID you asked for, enforcement did not help you. If it holds the requester's SID, enforcement closed that path in your configuration and the PKINIT step will fail. Either way you now know, for your CA version and policy module, rather than for someone's blog.

## The adjacent flags that reopen it

Two configuration items strip the extension entirely, and auditing for ESC1 without auditing for these is auditing for half the problem.

**`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000` in `msPKI-Enrollment-Flag`, per turingpoint, single-source for the hex value). Set on a template, the CA omits the SID from every certificate that template issues. That is ESC9: an attacker with enrollment rights on such a template who can also write to a victim's `userPrincipalName` sets the UPN to a privileged account's, enrols, and authenticates, which works as long as the DCs are not in mode 2. The flag exists to support compatibility mode, which means it was added for a reason and someone in your estate used it.

**`DisableExtensionList`** in the CA's policy module. With `1.3.6.1.4.1.311.25.2` in that list, no certificate leaves the CA with the extension at all, from any template. That is ESC16, and it is the CA-wide version of the same problem.

## Auditing for it

The template conditions are the detection. Everything else is secondary.

Run `certipy find -vulnerable -u user@domain -p pass` or, if you prefer not to run tooling against production, query the template objects directly and filter on the four attributes above. PSPKIAudit and Locksmith cover the same ground from the defensive side and will also surface which templates carry `CT_FLAG_NO_SECURITY_EXTENSION`, which templates are still on schema version 1, and which `msDS-OIDToGroupLink` relationships exist.

For runtime detection, enable certificate request auditing on the CA, which is off by default:

```
certutil -setreg CA\AuditFilter 127
net stop certsvc && net start certsvc
```

That produces Security log entries on the CA for requests received and certificates issued, carrying the requester and the template. The signal to hunt is a certificate issued from a subject-supplied template where the subject alternative name in the issued certificate does not correspond to the requesting account. That correlation is the single highest-value ADCS detection there is, and it catches every ESC variant that goes through issuance rather than through key theft. The two Windows event IDs for request received and certificate issued are standard CA auditing events rather than something the research above documents, so confirm the numbers against your own CA before you build the rule on them.

On the KDC side, audit Kerberos authentication and look for TGT requests that carry certificate information for accounts that do not normally use smart card or certificate logon. A Domain Admin authenticating by certificate for the first time in the account's history is a finding on its own, independent of how the certificate was obtained.

## Remediation, in order

1. **Fix the templates.** Remove `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` wherever the template has an authentication EKU. If the subject genuinely has to come from the request, require manager approval or an enrollment agent signature instead. This is the fix; everything below is defence in depth.
2. **Cut the enrollment DACLs back.** `Domain Users`, `Authenticated Users` and `Domain Computers` should not hold Enroll on anything that can authenticate. Scope enrollment to the groups that need it.
3. **Enumerate and remove `CT_FLAG_NO_SECURITY_EXTENSION`**, and check the policy module's `DisableExtensionList`. Enforcement mode and these flags are one control, not two.
4. **Confirm the DCs are in mode 2**, and read events 39, 40 and 41 first so you know what will break. Certificates issued before May 2022 have no extension and will stop working.
5. **Rotate what the attacker would have taken.** If you find a vulnerable template that has been in place for years, revoking certificates is insufficient, because UnPAC-the-hash means the NTLM hashes of every account someone could have impersonated are the real exposure. That includes `krbtgt` if the path reached a Domain Admin, and the honest conclusion is often a `krbtgt` double rotation.
6. **Treat the CA as a tier zero asset.** It issues identity. A CA administered from a workstation, or whose private key sits on a general-purpose server, is a domain compromise with extra steps, and post-exploitation on that host ends where [the PPL and EDR tampering techniques](/blog/ppl-abuse-edr-tampering-service-registry/) begin.

## MITRE ATT&CK

| Technique | ID |
|---|---|
| Steal or Forge Authentication Certificates | T1649 |
| Valid Accounts: Domain Accounts | T1078.002 |
| Use Alternate Authentication Material: Pass the Hash | T1550.002 |
| Exploitation for Privilege Escalation | T1068 |
| Account Discovery: Domain Account | T1087.002 |
| Permission Groups Discovery: Domain Groups | T1069.002 |

## The reason it persists

ESC1 is not hard to find and not hard to fix. It persists because certificate templates are owned by nobody. The PKI team manages the CA, the server team requests templates for products, the identity team owns group membership, and the template object sits in the configuration partition where no quarterly review looks. A template cloned in 2016 for a VPN rollout, with "Supply in the request" selected because the documentation for some appliance said to, outlives every person involved in that decision.

The enforcement work Microsoft did between 2022 and 2025 was real and it closed several paths. What it did not do, and could not do, is decide on your behalf which principals are entitled to which identities. That is a configuration question, it lives in four attributes on an object you can query in a second, and nobody is going to query it unless you do.
