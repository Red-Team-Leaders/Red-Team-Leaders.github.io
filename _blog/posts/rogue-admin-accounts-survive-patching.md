---
title: "Patched and Still Owned: Why Attacker-Created Administrator Accounts Survive the Upgrade"
seo_title: Rogue Admin Accounts After Patching
slug: rogue-admin-accounts-survive-patching
date: 2026-12-25
category: Detection engineering
excerpt: Three separate advisories this month ended with the same sentence buried in the remediation notes: upgrading does not remove the accounts the attacker created. FortiWeb, Quantum CatDV and every platform whose persistence lives in a database row share one property that patch management does not model. Here is why the upgrade cannot touch the account, where each product class actually stores it, and the baseline and diff workflow that finds it.
seo_description: Upgrading an appliance replaces code, not configuration. Why attacker-created admin accounts survive, where they live, and how to find them.
dek: A firmware image replaces the code partition. The configuration partition is restored on top of it, because that is the entire point of a configuration partition. Every rogue account story this year is a restatement of that one architectural fact.
keywords: rogue administrator account, appliance compromise assessment, configuration persistence, T1136, CVE-2026-156441, CVE-2026-142383, patch does not remove account, config drift detection, KEV forensic triage
takeaways:
  - An appliance upgrade swaps the firmware image and then restores configuration on top of it. Accounts, API keys, trusted hosts, scheduled jobs and TLS material live in configuration. The upgrade is architecturally incapable of removing any of them, and no vendor dashboard models this distinction.
  - The pattern repeats because the primitive is the same. CVE-2026-156441 let an unauthenticated attacker create a CatDV administrator, and the vendor fix at 10.8.1 does not delete it. CVE-2026-142383 let an attacker add a FortiWeb administrator, and a firmware upgrade leaves it logging in. Different vendors, different code paths, one remediation gap.
  - Patch compliance and compromise assessment are separate jobs with separate evidence. A patched device with a rogue administrator reports green on every metric you currently collect, which means your reporting is measuring the thing that is easy to measure rather than the thing that matters.
  - The only detection that reliably works is a diff against a known-good baseline, and the baseline has to exist before the incident. Capture configuration exports from every appliance now, on a schedule, into version control. That single control converts an unanswerable question into a one-line answer.
  - The account is not the whole payload. An attacker with administrative access to an appliance downloads the configuration backup, which carries password hashes, directory and RADIUS secrets, and private keys. Deleting the account closes one door and leaves every credential in that file valid.
courses:
  - a6ea30bb-d69b-4013-a06c-678bd246399c
  - d443da69-2ed6-4075-aaf8-264cf534deda
  - 682e56bf-1ddb-4004-8d59-58096a0dfff2
sources:
  - Mallory, Quantum CatDV Server missing authentication CVE-2026-156441 | https://mallory.ai/vulnerabilities/CVE-2026-156441
  - Mallory, Quantum CatDV Server SQL injection CVE-2026-156442 | https://mallory.ai/vulnerabilities/CVE-2026-156442
  - Quantum, December 2026 zero-day CatDV security bulletin | https://www.quantum.com/en/service-support/security-bulletins/december-2026-zero-day-catdv-vulnerability
  - Security Affairs, CISA adds Quantum CatDV Server and Six Apart Movable Type flaws to its KEV catalog | https://securityaffairs.com/206312/security/u-s-cisa-adds-quantum-catdv-server-and-six-apart-movable-type-flaws-to-its-known-exploited-vulnerabilities-catalog.html
  - Field Effect, Exploited FortiWeb vulnerability enables persistent administrator access | https://fieldeffect.com/blog/fortinet-vulnerability-enables-admin-access
  - watchTowr, Fortinet FortiWeb CVE-2026-142383 FAQ | https://watchtowr.com/intelligence/fortinet-fortiweb-cve-2026-142383-faq/
  - CISA, Known Exploited Vulnerabilities Catalog | https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - MITRE ATT&CK, T1136 Create Account | https://attack.mitre.org/techniques/T1136/
  - MITRE ATT&CK, T1098 Account Manipulation | https://attack.mitre.org/techniques/T1098/
faq:
  - Does upgrading firmware remove an attacker-created administrator account? || No, and the reason is structural rather than a vendor oversight. An appliance upgrade writes a new firmware image to the code partition and then restores the existing configuration on top of it, which is what makes an upgrade survivable in the first place: you do not want to re-enter every interface address and policy after every patch. Administrator accounts are configuration. So are API tokens, SSH keys, trusted host entries and scheduled jobs. The upgrade replaces the vulnerable code path that allowed the account to be created and leaves the account itself untouched and fully functional. This is documented explicitly for FortiWeb CVE-2026-142383 and stated in the remediation guidance for Quantum CatDV CVE-2026-156441, and it is true by default for any product that separates code from configuration.
  - How do I tell an attacker-created administrator from a legitimate one? || Comparison, not inspection. An account created through an exploit looks exactly like an account created by an administrator, because it was created through the same code that creates legitimate accounts. There is no flag, no suspicious field and usually no creation timestamp you can trust. What distinguishes it is that nothing in your organisation accounts for it: no change ticket references it, no joiner process created it, no human recognises the name, and it does not appear in a configuration export taken before the exposure window. That is why the baseline matters more than any detection rule. If you have no pre-incident export, fall back to correlating each account against your change management records and your directory, and treat anything unexplained as hostile until someone owns it in writing.
  - What should I capture before I start cleaning up a compromised appliance? || Export the full configuration, pull the local log store, and record the current account list, API tokens, administrative session history and any scheduled or automation jobs, before you delete anything or reboot. Appliance log retention is small and a reboot or upgrade frequently clears it, so the evidence that answers "when was this account created and from where" has a short life. Capture it to a system that is not the appliance. Then work out which credentials the attacker could have read, because the configuration backup is the high-value artefact: it typically contains administrator password hashes, directory and RADIUS or TACACS secrets, backup account credentials and the TLS private keys for whatever the device fronts. Rotation of that material is part of the response and it is the part that gets deferred.
  - Is this covered by normal vulnerability management? || Not by the parts of it most organisations have automated. Vulnerability management answers "is the installed version affected", and after an upgrade the honest answer is no, so the device leaves the report. Nothing in that workflow asks whether the device was exploited before the upgrade or whether anything was left behind. Those are compromise assessment questions and they need different inputs: configuration exports, administrative session history, account diffs and credential rotation records. CISA's recent KEV entries for actively exploited appliance flaws have begun explicitly calling for forensic triage rather than patching alone, which is a recognition of exactly this gap. Treat patch state and compromise state as two columns in your asset inventory, not one.
---

Read the remediation sections of this month's appliance advisories next to each other and the same sentence keeps appearing in different words.

Quantum's CatDV guidance, as relayed through the CVE trackers: patching does not remove accounts previously created by attackers, and those accounts must be audited and removed manually. Field Effect on FortiWeb CVE-2026-142383: upgrading leaves the accounts in place and the attacker keeps authenticating normally afterwards. The ServiceNow compromise assessment guidance circulating for CVE-2026-138442 says the fix does not remove accounts, scripts or credentials an attacker created.

Three vendors, three unrelated code paths, one remediation gap. It is not a coincidence and it is not a series of oversights. It is a direct consequence of how these products are built, and once you see the mechanism you can predict which advisories will carry this problem before the vendor says so.

## Why the upgrade cannot touch the account

Take a network appliance. The device holds a firmware image containing the operating system, the management web server, the CGI binaries and the policy engine. It also holds a configuration store: interface addresses, routing, policies, certificates, administrator accounts, API tokens, trusted host restrictions, scheduled jobs.

Those are deliberately separate, and the separation is the feature. An upgrade writes a new image to the code partition, boots it, and imports the existing configuration into the new version, migrating the schema where the format changed. That is why you can patch a firewall at two in the morning without re-entering four hundred policy rules.

Now consider an authentication bypass that lets an unauthenticated attacker reach an administrative API and create an account. The account is written into the configuration store, through the same code that writes legitimate accounts, producing a record indistinguishable from a legitimate one. The upgrade replaces the code that let the request through. Then it restores the configuration, including the account, onto the patched image.

```mermaid
flowchart TB
  A[Exploit reaches admin API] --> B[Account written to config store]
  B --> C[Vendor patch released]
  C --> D[Upgrade replaces code partition]
  D --> E[Config restored onto new image]
  E --> F[Account still present and working]
  F --> G[Patch dashboard reports remediated]
```

The same reasoning applies to software platforms, with the storage layer swapped. For a Perl or PHP application the accounts are rows in a database table and the upgrade replaces files on disk. For ServiceNow the accounts and role grants are records in platform tables and the upgrade changes the build. For Keycloak the users and clients are rows in the realm database. In every case the remediation replaces the executable surface and leaves the state.

So the predictive rule is simple. **If the exploit's effect is a write to persistent state rather than execution in memory, the patch will not undo it.** Memory corruption that yields a shell is cleared by a reboot. An authentication bypass that yields an account is not cleared by anything short of deleting the account.

## Where the account actually lives, by product class

Knowing the storage location is what turns this from an abstract warning into a command you can run during triage.

**Network and security appliances with a CLI.** Accounts are in the device configuration, enumerable from the CLI and present in the configuration export. On FortiOS-family devices that is `show system admin`, and the configuration export is the authoritative copy. The thing to check alongside the account list is trusted host configuration, because an attacker who sets a trusted host on their own account has restricted your ability to see it from your management range while keeping their own access.

**Appliances managed only through a web GUI.** Accounts are in a local user database inside the configuration, and the only reliable enumeration is a configuration export parsed offline. Clicking through the users page is not enumeration; it shows you what the GUI chooses to display, which on several product lines excludes service and API accounts.

**Web applications over SQL.** Accounts are rows. Movable Type keeps authors in its author table, CatDV keeps users in its application database, and the enumeration is a SQL query rather than anything the application offers. This matters because an attacker who reached the database directly, which is what CVE-2026-156442 provided on CatDV through SQL injection in the reporting feature, may have written the row without going through the application at all. The application's own user management view and the table contents are not guaranteed to agree.

**Platforms with a customisation model.** The account is a record and so is the persistence. On ServiceNow a role grant lives in `sys_user_has_role` and the more durable foothold is a business rule or a scripted REST resource. On Keycloak an added identity provider or client with a service account outlives any session. Enumerating accounts alone is insufficient on these platforms; the executable records are the real target.

Across all four classes there is a second category that gets forgotten entirely: non-interactive credentials. API tokens, service accounts, SSH authorised keys, OAuth clients, application passwords and integration credentials are all authentication material, none of them appear in a user list, and all of them survive the upgrade exactly as accounts do. A rogue API token is strictly better than a rogue administrator account from the attacker's point of view, because nobody has ever audited one.

## The detection, which is a diff

No signature finds this. The account was created by legitimate code and looks legitimate. What finds it is comparison against a state you recorded earlier, and everything useful in this section depends on whether you did.

### Build the baseline now

This is the control. Everything else is a workaround for not having it.

Export the configuration from every appliance and every platform on a schedule, strip the volatile fields, and commit the result to version control. Daily is fine. The output you want is a diff per device per day, and what you are looking for is any change to the authentication-relevant sections that does not correspond to a change ticket.

```bash
#!/usr/bin/env bash
# Nightly configuration snapshot, one directory per device, committed to git.
# Volatile lines are stripped so the diff shows real changes rather than timestamps.
set -euo pipefail
SNAP_DIR=/opt/configsnap
cd "$SNAP_DIR"

while read -r host; do
  ssh -o BatchMode=yes "backup@${host}" 'show full-configuration' 2>/dev/null \
    | grep -vE '^(#conf_file_ver|#buildno|#global_vdom|set (last-login|password-expire))' \
    > "devices/${host}.conf" || { echo "FAILED ${host}" >&2; continue; }
done < devices.txt

git add -A
git commit -m "snapshot $(date -u +%FT%TZ)" --quiet || echo "no change"
# Alert on any change inside account or key material sections
git diff HEAD~1 --unified=0 -- devices/ \
  | grep -E '^[+-].*(config system admin|set accprofile|set trusthost|api-user|ssh-public-key)' \
  && echo "ACCOUNT OR KEY MATERIAL CHANGED" >&2
```

The grep patterns are FortiOS-shaped; the structure is what transfers. For each product family, identify the configuration stanzas that carry authentication material and alert on changes to those specifically rather than on any diff at all, because a device whose whole configuration diffs every night trains you to ignore the alert.

For platforms with an API rather than a CLI, the same job is a scheduled export of the user list, the role assignments and the API token list into the same repository. A JSON file in git is a perfectly good baseline.

### Correlate creation against change records

The second detection does not need a prior baseline, only your change management system.

```
// KQL, appliance and platform admin events forwarded to a SIEM
// Administrative account or credential creation with no matching change record
let window = 7d;
AdminAuditEvents
| where TimeGenerated > ago(window)
| where Action in~ ("create_user","create_admin","add_role","create_api_token","add_ssh_key")
| project TimeGenerated, Device, Actor, TargetAccount, SourceIp, Action
| join kind=leftanti (
    ChangeRequests
    | where ClosedTime > ago(window)
    | mv-expand AffectedAsset = AffectedAssets
    | project Device = tostring(AffectedAsset), ChangeWindowStart, ChangeWindowEnd
  ) on Device
| order by TimeGenerated desc
```

```
# Splunk-shaped: admin account created from a source address with no prior admin session
index=appliance sourcetype=appliance:audit action IN (create_user, create_admin, add_api_token)
| eval create_time=_time
| join type=left src_ip [
    search index=appliance sourcetype=appliance:auth action=login_success role=admin earliest=-90d
    | stats min(_time) as first_admin_login by src_ip
  ]
| where isnull(first_admin_login) OR first_admin_login > create_time
| table create_time device src_ip user action
```

The second query encodes the actual anomaly worth alerting on, and it is worth saying why. An administrator who creates an account has logged in as an administrator first. An exploit that creates an account has not. So an account-creation event from a source address with no preceding successful administrative login, on that device, is the exploit signature regardless of which CVE produced it. That rule is product-agnostic, survives the next advisory, and is the single most valuable thing in this article.

### The enumeration, when you have nothing

If there is no baseline and no usable audit trail, you are left with enumeration and attribution, which is slower and less conclusive. Export the account list, the API token list and the authorised key material from every device, put it in a spreadsheet, and require a named human to claim each row. Anything unclaimed after a week is deleted. This is unglamorous and it works, and the main thing to get right is that the export comes from the configuration rather than from the GUI.

ATT&CK coverage for this class: T1136 for account creation, with T1136.001 for local accounts on an appliance and T1136.003 for cloud and platform accounts; T1098 and T1098.001 for account manipulation and additional credentials, which covers the API token case; T1078 and T1078.001 for valid and default accounts, which is what the attacker does next; T1556 for modifying the authentication process, which is what a changed ACL or authentication flow amounts to; T1505.003 for the application-layer foothold where the persistence is a script record rather than an account; and T1562.001 for impairing defences if trusted hosts or logging settings were altered.

## Response order

1. **Capture evidence before you change anything.** Full configuration export, local log store, administrative session history, account and token lists, off the device. Appliance log retention is short and a reboot often clears it.
2. **Enumerate accounts from the configuration export**, not from the management interface, and include API tokens, service accounts and authorised keys.
3. **Diff against a baseline** if you have one. If you do not, correlate every account against change records and require named ownership.
4. **Check for the configuration backup download.** This is the highest-value question in the whole process and it is not about accounts at all. An attacker who pulled the backup holds administrator password hashes, directory and RADIUS or TACACS secrets, backup credentials and the TLS private keys for every site the device fronts. If the logs cannot tell you whether the backup was taken, assume it was.
5. **Delete the rogue accounts and revoke the tokens**, then verify by re-exporting the configuration rather than by trusting the confirmation dialog.
6. **Rotate everything in that backup file.** Administrator passwords, directory bind credentials, shared secrets, API keys and certificates. This is the step that gets deferred to a project and never happens.
7. **Re-check trusted host and access restrictions**, which an attacker may have widened, and which also provide your best interim control on an unpatched device because they apply even to an account someone else created.
8. **Record the device's compromise state separately from its patch state** in the asset inventory, so that next quarter's report cannot show it as clean on the strength of a version number.

The step people forget is four, and it is the one that decides the size of the incident. Deleting the account restores control of the device. It does nothing about the fact that every secret the device held has been readable by someone else since the exploit, and those secrets authenticate to systems that were never vulnerable to anything.

## The pattern underneath

This is a measurement failure before it is a security failure.

Patch management produces a clean, cheap, automatable metric: installed version compared against fixed version. Compromise assessment produces an expensive, manual, inconclusive answer that depends on evidence most organisations did not collect. When one of those is easy to report and the other is not, reporting converges on the easy one, and the gap between them becomes the place attackers live.

The products did not create that gap. The separation of code from configuration is correct engineering and nobody should want it changed. What is missing is the recognition, in process rather than in product, that a remediation which replaces code has a defined and knowable blind spot, and that the blind spot is exactly where an authentication bypass writes its output.

We have now written up three instances of this in a month. [The FortiWeb CVE-2026-142383 analysis](/blog/fortiweb-cve-2026-142383-rogue-admin-hunting/) is the clearest case, where the account in the device configuration kept logging in to a fully patched appliance. [The ServiceNow CVE-2026-138442 compromise assessment](/blog/servicenow-cve-2026-138442-compromise-assessment/) is the platform version, where the persistence is a script record rather than an account and the audit tables are the only evidence. [The SonicWall SMA 1000 CVE-2026-152654 write-up](/blog/sonicwall-sma1000-cve-2026-152654/) covers the same question on a remote access appliance, where the credential material in the configuration is the real payload.

The next one is already in someone's advisory queue. The useful thing to do between now and then is not to read it faster. It is to have a configuration export from last Tuesday.
