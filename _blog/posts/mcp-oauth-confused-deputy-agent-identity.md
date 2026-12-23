---
title: "Confused Deputies in MCP: When the Agent's Authorisation Is Not Bound to Anyone"
seo_title: MCP OAuth Confused Deputy Attacks
slug: mcp-oauth-confused-deputy-agent-identity
date: 2026-12-23
category: AI offensive security
excerpt: December produced a run of MCP platform CVEs that are not prompt injection and not tool poisoning. They are authorisation bugs: an OAuth callback that stores the upstream token for whoever started the flow rather than whoever finished it, a gateway that treats a self-chosen username as proof of being unauthenticated, an approval that outlives the configuration it was granted for. Four patterns, one root cause, and a logging gap that makes all of them hard to see.
seo_description: MCP gateways keep failing to bind authorisation to a principal. The four recurring patterns, the December CVEs that show each one, and what to log.
dek: Prompt injection gets the attention because it is novel. The bugs that actually handed over upstream tokens this month were ordinary authorisation failures in the plumbing between an agent, a gateway and a third-party API.
keywords: MCP security, confused deputy, CVE-2026-145653, CVE-2026-145654, CVE-2026-137932, Obot, MCP Gateway, OAuth callback binding, agent authorisation, MCP server access control, tool approval binding
takeaways:
  - The highest-impact MCP bugs of December are not model-layer attacks. They are authorisation failures in gateways and agent runtimes, which means they are testable with ordinary web application methodology and detectable with ordinary access logs.
  - Pattern one, callback not bound to the initiator. Obot CVE-2026-145653 stored the upstream OAuth token for whoever started a remote MCP server sign-in, not whoever completed it. Send the authorisation link to a signed-in colleague and their upstream account links to your agent account.
  - Pattern two, identity asserted by a field the subject can set. Obot CVE-2026-145654 treated the username `anonymous` as proof that a caller was unauthenticated, and a signed-in user could rename themselves to it, skipping the MCP server access check entirely.
  - Pattern three, approval not bound to the context it was granted in. The AWS Language Servers consent-check pair, CVE-2026-137932 and CVE-2026-137931, let a prior approval outlive the workspace and configuration a developer actually reviewed.
  - Pattern four, allowlist bypassed where the parser cannot extract the key. The GitLab MCP server advisories show a project allowlist silently skipped for API paths with no parseable project ID. An allowlist that fails open on unparseable input is not an allowlist.
courses:
  - c9482773-c70f-44a3-8a3a-ad295c3dfde2
  - 9816d008-dd73-4949-a9f6-98aed057a2f3
  - 1eab843d-878d-43fd-95c5-348f4a38a895
sources:
  - OpenCVE, CVE-2026-145653 | https://app.opencve.io/cve/CVE-2026-145653
  - Brandefense, Obot MCP security flaws, access and OAuth fix | https://brandefense.io/security-news/obot-mcp-security-flaws/
  - cvefeed, CVE-2026-145653 Obot OAuth account linking via MCP server sign-in callback | https://cvefeed.io/vuln/detail/CVE-2026-145653
  - Brandefense knowledge hub, CVE-2026-145654 | https://brandefense.io/knowledge-hub/vulnerabilities/cve-2026-145654/
  - BlueRadius, MCP and AI agent security advisory database | https://blueradius.io/research/mcp-security-advisories
  - Agent Security Index, agent and MCP incidents 11 to 20 December 2026 | https://dev.to/kielltampubolon/agent-security-index-2-agent-and-mcp-incidents-11-20-december-2026-1lil
faq:
  - What is a confused deputy in the context of MCP? || A confused deputy is a component with more authority than its caller that can be induced to use that authority on the caller's behalf. In MCP deployments the deputy is normally the gateway or the agent runtime, because it holds upstream OAuth tokens, API keys and static headers for third-party services that the end user does not hold directly. The attack is not to steal the token, it is to get the gateway to use it for a request the attacker chose. Obot CVE-2026-145653 is the clean example: the attacker never sees the upstream token, but after the mis-bound callback the gateway will happily make upstream calls with the victim's token in response to the attacker's tool calls. That distinction matters for detection, because nothing leaves the gateway that looks like credential theft.
  - How do we test an MCP gateway for these issues? || Treat it as a multi-tenant web application, because that is what it is. Create two accounts in the gateway. For each flow that produces a long-lived grant, start it as account A and complete it as account B, then check which account holds the resulting credential. For every access control the gateway advertises, find the field it keys on, and ask whether the subject of the decision can write that field: usernames, display names, workspace identifiers, tool profile names, and any header the gateway forwards. Then send the gateway inputs its parsers cannot resolve, such as API paths with no extractable resource identifier, and observe whether the allowlist denies or skips. Those three tests cover the four patterns in this article and need no model in the loop.
  - Is prompt injection less important than these authorisation bugs? || They are different risks with different controls, and the December advisory data suggests the authorisation bugs are currently the ones producing critical severities. In the public MCP advisory corpus, prompt injection and tool poisoning account for a small minority of records, while authorisation, SSRF and injection classes dominate. That is partly a reporting artifact, since authorisation bugs map onto CVE workflows cleanly and prompt injection often does not. The practical reading is that prompt injection is the risk that needs new controls and new thinking, while the authorisation bugs are the risk you can fix this quarter with methodology you already have. Do not let the novelty of the first crowd out the tractability of the second.
  - Does patching an MCP gateway undo the damage? || No, and this is consistent across all four patterns. A mis-bound OAuth link persists as a stored grant after the code is fixed, so the attacker's account keeps the victim's upstream token until someone revokes it at the provider. An account renamed to bypass an access check keeps whatever it learned, including internal server identifiers. An approval that outlived its configuration stays approved. Every remediation here has two halves: upgrade, then enumerate and revoke the state the bug created. Obot's own guidance is to review recent account-to-upstream connections for a mismatch between the initiator and the granting account, revoke affected grants at the upstream provider, and re-establish them on the fixed version.
---

Search the December MCP advisories and the pattern is not what the discourse says it is. Prompt injection and tool poisoning account for a thin slice of the public record. What dominates is authorisation: tokens stored against the wrong principal, access checks skipped on a self-set field, approvals that survive the context they were granted in, allowlists that fail open.

These are not AI bugs. They are the same bugs web applications shipped for twenty years, now sitting in front of an agent that will call the resulting tool a few thousand times without anyone watching. The novelty is the blast radius, not the mechanism, and that is good news: you can find them with web application methodology and catch them with access logs.

Four patterns, each with a December CVE that demonstrates it.

## Pattern one: the callback is not bound to the initiator

Obot CVE-2026-145653, published December 6, advisory dated November 20, reported by jakub2929. GHSA-gjv5-3gxw-g748. CVSS 4.0 score 9.3 critical, vector `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N`. The CVSS 3.1 equivalent is 8.7, vector `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N`. Classified CWE-352. Affected 0.8.0 before 0.28.2.

The description opens: Obot 0.8.0 before 0.28.2 does not verify that the user completing an OAuth sign-in to a remote MCP server is the user who started it.

Here is why that is more than a technicality. When an agent platform connects to a remote MCP server that requires OAuth, it runs a standard authorisation code flow and stores the resulting upstream token so the agent can make tool calls later. Obot held the PKCE verifier server-side and retrieved it by the callback `state` parameter. PKCE proves that the party redeeming the code is the party that started the flow at the protocol level. It does not prove which signed-in gateway user that party is, and Obot did not separately check.

So the chain is:

```mermaid
flowchart TD
  A[Attacker signs in to Obot] --> B[Starts OAuth sign-in to remote MCP server]
  B --> C[Obot records attacker as initiator]
  C --> D[Attacker sends authorisation link to victim]
  D --> E[Victim, already signed in upstream, completes consent]
  E --> F[Obot exchanges code, stores token for the initiator]
  F --> G[Attacker's agent calls tools as the victim upstream]
```

Two details make it worse than a conventional account-linking bug. The victim does not need access to that MCP server inside Obot at all, so the attacker is not limited to targets who use the same integration. And if the victim previously approved that upstream provider, they may see no new consent prompt, which removes the one moment a human would have noticed.

What the attacker does not get: the victim's Obot session, their API keys, or the raw upstream token. They get something arguably more useful, which is a deputy that will use the token for them. The fix in 0.28.2 binds each relevant callback to the initiating user before exchanging the authorisation code.

If this feels familiar, it is the same shape as [the Keycloak brokered login bug published the same month](/blog/keycloak-cve-2026-127227-broker-login-detection/), where the authentication session recorded that the broker flow completed without recording whose flow it was. Identity systems and agent gateways are failing at the same join.

## Pattern two: identity asserted by a field the subject can write

Obot CVE-2026-145654, GHSA-cp2w-pc8v-r54p, affected 0.21.1 through 0.28.1 with authentication enabled, fixed in 0.28.2. Scored 9.6 on CVSS 3.1 in Brandefense's reporting and 9.3 on CVSS 4.0 per the CNA. The advisory title says it plainly: users who rename themselves to anonymous can connect to MCP servers they were not granted.

The gateway used the username `anonymous` as a sentinel meaning "this caller is unauthenticated, hand off to the unauthenticated path". A signed-in user could set that same username on their own account. The gateway then skipped its MCP server access check and served the request as an authenticated caller.

What the skipped check covered is the interesting part: server ownership, access rules, virtual server profiles and API key scopes. All four, bypassed by a profile edit. A member of a shared virtual server could learn component server identifiers and then invoke tools outside their assigned profile. Stored server configuration, including administrator-defined static headers, got applied to those calls, which means the attacker's requests went upstream carrying credentials an administrator configured.

The boundaries, to be fair to Obot: per-user OAuth servers still prompt the caller rather than silently using the owner's tokens, REST API access is unaffected, and SCIM-provisioned users cannot rename themselves, so an estate on SCIM was not exposed by this path. Exploitation was not confirmed.

The fix does two things, and the second is the one to copy: stop treating a username as an authentication state, and stop letting users change their own usernames. Sentinel values in an identity field are a design smell anywhere, and in a field the subject controls they are a vulnerability waiting for someone to notice.

## Pattern three: the approval is not bound to the context

AWS security bulletin 2026-206-AWS, December 1, covering Language Servers for AWS, the runtime behind the Amazon Q Developer IDE integrations. Two consent-check CVEs:

- CVE-2026-137932, approval context matching. Affected 1.65.0 before 1.71.0, first fixed in runtime 1.71.0 and npm 0.0.120. Described as an incorrect operator that might allow arbitrary code execution on a developer workstation.
- CVE-2026-137931, effective configuration fingerprint. Affected 1.65.0 before 1.78.0, first fixed in runtime 1.78.0 and npm 0.0.127. Described as an incomplete comparison with the same impact.

The shared mechanism is that an approval was not tightly bound to the configuration and workspace it was granted for, or the fingerprint used to make that binding missed parts of the effective environment and headers. An approval the developer granted while reviewing one thing could therefore apply to another. Note the version asymmetry: fixing 137932 at 1.71.0 does not cover 137931, which needs 1.78.0. An estate that patched once in July is still exposed.

This is the pattern that bites hardest in agent tooling specifically, because the whole value proposition of a tool approval is that a human looked at something and said yes. If the yes is not cryptographically or structurally tied to what they looked at, the human review is theatre. When you evaluate an agent runtime, the question to ask the vendor is what exactly goes into the approval fingerprint: the tool name, the argument values, the working directory, the MCP server identity, the full effective configuration, the headers. Anything outside that set can change without re-prompting.

## Pattern four: the allowlist fails open

Two GitLab MCP server records show this cleanly. CVE-2026-137187, GHSA-5xhm-p3jx-2fmc, in `@zereight/mcp-gitlab`: the `gitlab_api_request` tool silently skipped its project allowlist for GitLab API paths with no parseable project ID. CVE-2026-140426, in `gitlab-mcp` 2.1.26 before 3.0.0: restricted clients escape project allowlists through a CI catalog resource endpoint.

The logic is almost always the same. Parse a resource identifier out of the request, look it up in the allowlist, deny if absent. When the parse fails, the code has no identifier to check, and the branch that handles that case does nothing. Fail-open on unparseable input is the single most common way an allowlist in a proxy or gateway stops being an allowlist, and it is invisible in testing because every test case you thought to write parses correctly.

The December corpus has plenty of adjacent examples worth noting as scope: `ag2` CVE-2026-141554, where files excluded by an `ignore` list in the `SandboxShellTool` remained readable through recursive grep and diff in readonly mode, which is the same fail-open shape applied to a denylist; MCP Gateway CVE-2026-76094, where MCP server image signature verification was disabled by default; MCP Gateway CVE-2026-76099, where dynamic management tools `mcp-add` and `mcp-config-set` were reachable in versions 0.9.3 before 0.43.1; and Joinly CVE-2026-142487, where unauthenticated clients executed code through a `joinly-settings` HTTP header via unsafe reflection, fixed in 0.5.4.

## Detection, and the logging gap

Here is the uncomfortable part. Most MCP gateways log tool calls for observability and billing, not for security, and the fields a security team needs are frequently absent. Before writing any detection, establish what your gateway actually records per tool call. The minimum useful set:

| Field | Why it matters |
|---|---|
| Gateway principal | Which signed-in user the call is attributed to |
| Upstream principal or grant ID | Whose token the gateway used upstream |
| MCP server identity | Which server, resolved, not as requested |
| Tool name and arguments | What was actually invoked |
| Approval reference | Which approval authorised it, if any |
| Source address and session | Where the call came from |

If the first two are not both present and distinguishable, pattern one is undetectable in your environment, because the entire signal is a mismatch between them.

**Detection one, the initiator mismatch.** This is the direct signature for CVE-2026-145653 and its class.

```
// KQL: an upstream grant whose initiating principal differs from the consenting principal
MCPGatewayAudit
| where event in ("oauth_authorize_start", "oauth_callback_complete")
| summarize
    initiator = anyif(principal, event == "oauth_authorize_start"),
    completer = anyif(principal, event == "oauth_callback_complete"),
    started = minif(TimeGenerated, event == "oauth_authorize_start"),
    completed = maxif(TimeGenerated, event == "oauth_callback_complete"),
    srcs = make_set(src_ip)
  by state, mcp_server
| where isnotempty(initiator) and isnotempty(completer)
| where initiator != completer
| project started, completed, mcp_server, initiator, completer, srcs
```

If your gateway does not emit paired start and completion events, the fallback is a periodic reconciliation rather than a rule: list every stored upstream grant with its owning gateway account, and compare against your identity provider's record of who consented at the upstream service in the same window. Mismatches are findings.

**Detection two, identity field mutation.** Pattern two is trivially detectable if you log profile changes at all, and it generalises past the specific `anonymous` sentinel.

```yaml
title: Agent gateway account renamed to a reserved or sentinel identity
status: experimental
description: >
  A self-service username change to a value that platform logic may treat as a
  state rather than as an identity.
logsource:
  product: mcp_gateway
  category: account_management
detection:
  change:
    event: 'user_profile_update'
    field: 'username'
  sentinel:
    new_value|contains:
      - 'anonymous'
      - 'system'
      - 'service'
      - 'internal'
      - 'admin'
      - 'public'
      - 'default'
  condition: change and sentinel
falsepositives:
  - Legitimate administrative renames, which should still be reviewed
level: high
```

**Detection three, the deputy acting out of character.** Behavioural, and the only thing that catches patterns you have not read an advisory about yet. An agent's tool calls have a shape: a bounded set of servers, a bounded set of tools, a cadence set by a human asking for things. The signals worth alerting on are a gateway account invoking an MCP server it has never touched before, a tool call rate that is machine-paced rather than conversational, and tool calls arriving while the owning account has no interactive session.

```
// Splunk: first-seen MCP server per gateway principal over a 30 day baseline
index=mcp sourcetype=mcp:toolcall earliest=-30d
| stats earliest(_time) as first_seen by principal, mcp_server
| where first_seen > relative_time(now(), "-24h")
| join type=left principal [
    search index=mcp sourcetype=mcp:toolcall earliest=-24h
    | stats count as calls_24h, dc(tool) as distinct_tools by principal
  ]
| table principal mcp_server first_seen calls_24h distinct_tools
| sort - calls_24h
```

**Detection four, the allowlist that did not fire.** For pattern four the signal is the absence of a denial rather than the presence of an allow. If your gateway logs an allowlist decision per call, alert on calls where the decision field is empty or absent while the allowlist was configured. That single rule catches the entire fail-open class regardless of which parser broke.

ATT&CK mapping for cases in this family: T1528 for stealing application access tokens, T1550.001 for using them, T1098.001 where an additional credential or grant was created, T1199 for the trusted relationship the gateway represents, and T1078 for the valid account the renamed identity became.

## What to do this week

1. **Inventory the gateways and agent runtimes in the estate**, with versions. Obot before 0.28.2, MCP Gateway before 0.43.1, Language Servers for AWS below 1.78.0, and `@zereight/mcp-gitlab` and `gitlab-mcp` below 3.0.0 are the named ones from December, and the list is not short.
2. **Upgrade, then enumerate the state the bugs created.** Every pattern here persists after the patch. List stored upstream grants and check the initiator against the consenting account. List accounts whose username was changed. List approvals and when they were granted.
3. **Revoke mismatched grants at the upstream provider**, not only in the gateway, then re-establish them on the fixed version.
4. **Check whether users can rename themselves.** If they can, and your gateway keys any decision on a username, that is an open finding whether or not a CVE has been written for your product.
5. **Audit every allowlist for fail-open.** Feed it inputs its parser cannot resolve and watch what happens. This is a fifteen minute test and it finds real bugs.
6. **Close the logging gap.** Make sure every tool call records both the gateway principal and the upstream grant used. Without that pairing, the most impactful bug class in this article leaves no trace at all.
7. **Pin and verify MCP server images and packages.** Signature verification disabled by default was an actual CVE this month, and the supply chain under an agent is as long as any other.

## The thread

The agent platforms are reinventing the identity problems that SAML, OAuth and federated SSO spent fifteen years working through, and they are doing it at speed, in codebases that are months old, with a client that makes thousands of authenticated calls without a human in the loop.

None of the four patterns above needs a model to exploit, and none of them needs a model to find. They are reachable with two test accounts, a browser, and the question that resolves most authorisation bugs: which principal is this decision actually about, and who gets to write the field it is keyed on?

The detection content for the model layer, where the input itself is the attack, is a different problem and we covered it separately in [the piece on MCP tool descriptions as attack surface](/blog/mcp-tool-description-attack-surface/). Both problems are real. Only one of them is currently producing critical-severity CVEs with public exploit paths, and it is the boring one.
