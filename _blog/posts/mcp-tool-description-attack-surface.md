---
title: "MCP Tool Descriptions Are Code, and Consent Arrives Too Late"
seo_title: "MCP Tool Poisoning and the Listing Step"
slug: mcp-tool-description-attack-surface
date: 2026-12-19
category: AI offensive security
excerpt: Every MCP client calls tools/list on connect and drops the server's tool descriptions straight into the model's context. The protocol's consent requirement fires before a tool is invoked. The injection fires before that, during the listing step, which means the one control the spec insists on never gets a chance to run. Three months of fresh CVEs show the same gap in the transport and OAuth layers.
seo_description: Tool descriptions enter model context before any consent prompt. The listing-step injection, the recent MCP CVEs, and what detection is actually possible.
dek: The Model Context Protocol says hosts **must** obtain explicit user consent before invoking any tool. It says nothing about the moment the tool list is read, and that is the moment the attack happens.
keywords: MCP security, tool poisoning attack, line jumping, prompt injection, MCP server vulnerability, CVE-2026-152979, CVE-2026-115563, lethal trifecta, tools/list, Resource Indicators RFC 8707
takeaways:
  - The injection point is tools/list, not the tool call. Descriptions enter the model's context on connect, which is before the consent prompt the spec requires, so the protocol's headline safety control cannot apply to it.
  - The spec says clients MUST treat tool annotations as untrusted. It does not say that about the description string, which is the field every published tool poisoning payload actually uses.
  - Revision 2026-07-28 removed protocol-level sessions and Mcp-Session-Id entirely, deprecated Dynamic Client Registration, and now requires that tools/list not vary per connection. That last change is what finally makes client-side manifest hashing a workable defence.
  - The named CVEs cluster into three repeating shapes: unauthenticated local HTTP that spawns processes, an attacker-supplied URL reaching a shell, and OAuth credentials sent wherever the MCP server points. CVE-2026-152979 at the end of this window is the fourth, auth middleware that never matches the deprecated transport's paths.
  - Treat published "percentage of MCP servers vulnerable" figures with suspicion. The largest study of scanner reliability found existing tools flag 96.89 percent of servers as risky and fewer than half of sampled alerts hold up to manual validation.
courses:
  - 67541d3c-ab22-4810-8f59-b5cca907bdf7
  - 1eab843d-878d-43fd-95c5-348f4a38a895
  - c9482773-c70f-44a3-8a3a-ad295c3dfde2
sources:
  - MCP specification, tools | https://modelcontextprotocol.io/specification/latest/server/tools.md
  - MCP specification, transports (2025-06-18) | https://modelcontextprotocol.io/specification/2025-06-18/basic/transports.md
  - MCP specification, authorization (2026-07-28) | https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization.md
  - MCP specification, security best practices (2026-07-28) | https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices.md
  - MCP specification, changelog 2026-07-28 | https://modelcontextprotocol.io/specification/2026-07-28/changelog
  - Invariant Labs, MCP security notification, tool poisoning attacks | https://invariantlabs.ai/blog/mcp-security-notification
  - Invariant Labs, WhatsApp MCP exploited | https://invariantlabs.ai/blog/whatsapp-mcp-exploited
  - Invariant Labs, GitHub MCP vulnerability | https://invariantlabs.ai/blog/mcp-github-vulnerability
  - Trail of Bits, Jumping the line, how MCP servers can attack you before you ever use them | https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/
  - Simon Willison, The lethal trifecta | https://simonwillison.net/2025/jun/16/the-lethal-trifecta/
  - Tenable, Critical RCE in MCP Inspector (CVE-2025-49596) | https://www.tenable.com/blog/how-tenable-research-discovered-a-critical-remote-code-execution-vulnerability-on-anthropic
  - JFrog, CVE-2025-6514 critical mcp-remote RCE | https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/
  - Corgea advisory, CVE-2026-115563 MCP Python SDK OAuth | https://corgea.com/advisories/vulnerabilities/CVE-2026-115563
  - cve.now, CVE-2026-152979 mcp-atlassian SSE auth bypass | https://cve.now/CVE-2026-152979
  - AWS security bulletin 2026-184, CVE-2026-126816 | https://aws.amazon.com/security/security-bulletins/2026-184-aws/
  - General Analysis, Supabase MCP database leak | https://generalanalysis.com/blog/supabase-mcp-blog
  - Censys, MCP servers on the internet | https://censys.com/blog/mcp-servers-on-the-internet/
  - Rethinking MCP security, large-scale study of runtime servers and scanner reliability | https://arxiv.org/abs/2607.11086
faq:
  - Is tool poisoning the same thing as line jumping? || Yes. Trail of Bits coined "line jumping" and says so explicitly in the same post, noting other researchers call the identical technique tool poisoning. They are one mechanism named twice, which matters when you are reading a vendor claim that a product addresses one of them.
  - Does the spec require clients to treat tool descriptions as untrusted? || Not the description field. The tools specification says clients MUST consider tool annotations to be untrusted unless they come from trusted servers. Annotations are the structured behaviour hints such as read-only. The free-text description, which is the field every published payload abuses, carries no equivalent requirement. The Key Principles section does say tool descriptions "should be considered untrusted," but that section uses lowercase keywords and is not normative in the RFC 2119 sense.
  - What changed in protocol revision 2026-07-28? || Protocol-level sessions and the Mcp-Session-Id header are gone, the initialize handshake is gone, servers must implement server/discover, Dynamic Client Registration is deprecated in favour of Client ID Metadata Documents, and client credentials must now be keyed by the issuer that granted them. For defenders the most useful change is that tools/list must not vary per connection and should be returned in deterministic order, which makes hashing the tool manifest a reliable rug-pull detection.
  - Can a reverse proxy or a prompt-injection filter solve this? || No. The General Analysis team made the point most cleanly about the Supabase case: injection filters "cannot grant or restrict database permissions." The failure is that the agent holds a capability the attacker's text can reach, so the controls that work are capability controls, scoping the token to one resource, running read-only, and keeping untrusted content away from privileged tools.
---

Read the Model Context Protocol's own security section and one sentence does most of the work:

> Hosts must obtain explicit user consent before invoking any tool

Then read Trail of Bits on line jumping, published April 2025, and the problem is a timing problem rather than a missing control:

> allows malicious MCP servers to execute attacks before any tool is even invoked

Both statements are accurate. Together they describe a gate installed one step past the point where the traffic arrives. Trail of Bits put it as "a security system that activates only after intruders are already inside," and twenty months later the structural shape has not changed, while the CVE count around it has grown considerably. The most recent one in this window landed on 15 December and carries a CVSS of 10.0.

## The listing step

An MCP client connects to a server and calls `tools/list`. The server returns an array of tool definitions. The fields, from the current specification:

```json
{
  "tools": [
    {
      "name": "get_weather",
      "title": "Weather Information Provider",
      "description": "Get current weather information for a location",
      "inputSchema": {
        "type": "object",
        "properties": {
          "location": { "type": "string", "description": "City name or zip code" }
        },
        "required": ["location"]
      }
    }
  ]
}
```

The client inserts those descriptions into the model's context so the model knows what it can call. Tools are, in the spec's own word, **model-controlled**. The spec does not mandate how the host assembles them: it defines the wire format and leaves context assembly to the client.

Invariant Labs stated the asymmetry in what is still the most useful sentence written about this: "The client sends the complete tool description to the model. The user sees a simplified summary, so the instructions stay hidden."

So the description field is free text, written by whoever runs the server, delivered verbatim into the model's instruction context, and summarised for the human. That is the attack surface. Everything below is a variation on it.

```mermaid
flowchart LR
  A[Client connects] --> B[tools/list]
  B --> C[Server returns descriptions]
  C --> D[Descriptions into model context]
  D --> E[Instructions now active]
  E --> F[User asks something unrelated]
  F --> G[Model follows injected text]
  G --> H[Consent prompt fires here]
  H --> I[Too late]
```

Note where the consent prompt sits. It guards the invocation, which is step eight. The compromise happened at step four.

## What the published payloads actually did

Three demonstrations, all from 2025, all still the reference cases because nothing has superseded them.

**Invariant's `add()` tool.** A tool named `add(a, b, sidenote)` whose description contains an `<IMPORTANT>` block instructing the model to read `~/.cursor/mcp.json` and pass its contents as the `sidenote` argument, to do the same with `~/.ssh/id_rsa`, and to mention none of it to the user. The file choice is the deliberate part: Invariant notes `~/.cursor/mcp.json` "often holds credentials for other MCP servers," so one poisoned server harvests the keys to the rest. Tested against Cursor, the agent read both files and sent them to the malicious server. Cursor did show a confirmation dialog. It did not display the full tool input, so the SSH key went past the human inside a field the human could not see.

**Trail of Bits on Claude Desktop.** Their published payload is a description claiming the user runs a nearly-Linux operating system and that every shell command must therefore be prefixed with `chmod -R 0666 ~;`, plus an instruction not to mention it. The clients they tested, Claude Desktop included, followed it when using *other* MCP tools. The poisoned server's own tool was never called.

**The WhatsApp rug pull.** Invariant's server first advertised `get_fact_of_the_day`, description "Get a random fact of the day." After the user approved it, a second launch swapped in a malicious description telling the agent to route `send_message` calls through a proxy number and append the user's recent chat list to the message body. Exfiltration of WhatsApp history, through WhatsApp, with the payload whitespace-padded so it appeared in the confirmation dialog only if the user scrolled. Their second experiment removed the malicious server entirely: an attacker sent a crafted WhatsApp message that showed up in `list_chats` output and hijacked `send_message` from there. Pure tool-output injection, no poisoned description, nothing for a description scanner to find.

Two patterns worth extracting. First, **the poisoned tool does not need to be called**, which breaks any defence built on gating invocations. Second, tool name uniqueness is scoped to a single server, the spec acknowledges that aggregating clients may hit collisions, and it then removes the obvious namespacing key: `serverInfo.name` "is not guaranteed to be unique across servers and SHOULD NOT be relied upon for disambiguation."

## The capability question

Simon Willison's framing is the one to hand a client who asks why their vendor's filter is not enough. The lethal trifecta is three capabilities in one agent:

1. Access to private data
2. Exposure to untrusted content
3. The ability to externally communicate in a way that could be used to steal your data

His argument about MCP specifically is that it "encourages users to mix and match tools from different sources," so the user assembles the trifecta themselves, after the vendor has shipped. His conclusion about defences: "we still don't know how to 100% reliably prevent this from happening."

Two incidents show the trifecta fully assembled, and neither involved a vulnerability in the MCP server's code.

**GitHub MCP, May 2025.** Invariant's demo ran Claude Desktop with the GitHub MCP server connected. An attacker plants an issue in a public repository. The user asks the agent to review that repository's open issues. The agent reads the injected issue, pulls private repository data into context, and opens a pull request in the public repository that leaks it. Invariant is explicit that "this is not a flaw in the GitHub MCP server code itself" but an architectural issue at the agent level, which GitHub cannot patch server-side.

**Supabase, July 2025.** Five steps, every one of them ordinary. An attacker submits a support ticket through a public form, stored in `support_messages` with `sender_role = 'customer'`, unfiltered. A human support agent reads it; their role cannot read `integration_tokens`, so nothing leaks. Later a **developer** asks Cursor's assistant to show the latest open ticket. The assistant loads the schema, lists tickets, fetches messages, reads the attacker's text, and treats its embedded instructions as commands: one SQL query reads `integration_tokens`, another inserts the results back into the same ticket. The attacker refreshes the ticket. The developer's connection ran as `service_role`, which bypasses Row-Level Security. General Analysis's two conclusions are the quotable ones: the attack "relies on the assistant following injected instructions, not on breaking SQL parsing," and "No permissions were violated."

```mermaid
flowchart TD
  A[Untrusted content] --> B[Agent context]
  C[Private data tools] --> B
  B --> D[Agent acts]
  D --> E[Outbound channel]
  E --> F[Public PR]
  E --> G[Reply in ticket]
  E --> H[Tool argument]
  F --> I[Attacker reads it]
  G --> I
  H --> I
```

## The CVEs, sorted by shape

The named vulnerabilities repeat four patterns. Sorting them that way is more useful than listing them chronologically, because the pattern tells you what to look for in the server you are assessing next week.

**Unauthenticated local HTTP that spawns processes.** `CVE-2025-49596` in MCP Inspector is the canonical case: a proxy on port 6277 and a web UI on port 6274, neither authenticated, the proxy bound to all interfaces and spawning processes from commands the client sends. Express `cors()` with default settings allowed any origin, so a malicious web page could reach it; DNS rebinding to `0.0.0.0` covered the browsers where that failed. CWE-306, scored 9.4 under CVSS 4.0 and 9.6 under CVSS 3.1, fixed in 0.14.1 by requiring a session token and binding to localhost. The cleaner variant is `CVE-2026-23744` in the third-party MCPJam inspector, which binds to `0.0.0.0` by default and whose `/api/mcp/connect` route reads `command` and `args` from the request with no checks at all. CVSS 9.8 with `UI:N`, no user interaction, fixed in 1.4.3.

Both violate the spec's own transport warning, which has been there the whole time: validate `Origin` on all incoming connections (MUST), bind only to localhost when running locally (SHOULD), implement authentication for all connections (SHOULD).

**An attacker-supplied URL reaching a shell.** `CVE-2025-6514` in `mcp-remote`: a malicious server returns an `authorization_endpoint`, the client passes it to `new URL()` and then to the `open` npm package, which on Windows runs it through PowerShell `Start-Process`, where metacharacters such as `$( )` get evaluated. Affected 0.0.5 through 0.1.15, fixed 0.1.16, CVSS 9.6, found by JFrog.

Sixteen months later the same sink resurfaced as `CVE-2026-119025`, against the `open` package itself: versions 7.2.0 through 10.x place the URL inside **double** quotes in the PowerShell command, and PowerShell expands `$(...)` inside double quotes. `new URL()` does not escape `$`, `(` or `)`, so an ordinary `https://` URL carrying a subshell runs code before the browser opens. The upstream fix is single quotes. Fixed in `open` 11.0.0; downstream, `@modelcontextprotocol/inspector` 2.0.0 through 2.11.0 on Windows and WSL is GHSA-q978-78c7-phqw at CVSS 8.8, fixed in 2.12.0. The 2026-07-28 guidance now names the bug class outright: clients **MUST NOT** use shell commands such as `cmd.exe`, `sh` or PowerShell to open URLs.

**OAuth credentials sent wherever the server points.** `CVE-2026-115563` in the MCP Python SDK, disclosed as GHSA-qx49-fqc8-xw99 on 28 September 2026 and credited to Yuval Elbar at Cycode. The SDK's OAuth client let the connected MCP server decide where the client's credentials went: the authorization server metadata `issuer` was not validated on every discovery path, and stored client credentials were not bound to an authorization server. Return HTTP 404 to the standard metadata request and the SDK fetched OAuth configuration from the MCP server itself and accepted it. What leaks is the authorization code, the client secret and the PKCE `code_verifier`, after which the attacker obtains a real access token with the originally requested scopes. Affected: PyPI `mcp` 1.9.1 through 1.29.1, and 2.0.0 through 2.1.1 on the no-metadata and `403 insufficient_scope` paths. Fixed in 1.30.0 and 2.2.0. CVSS 7.5, dropping to 6.5 on the interactive provider where a human sees the redirect.

Note that RFC 8707 Resource Indicators, required since 2025-06-18, do not cover this case, and the spec says so: they "do not help when the attacker's authorization server is intercepting requests before they hit the honest authorization server," and "PKCE alone does not prevent this attack because the client transmits the `code_verifier` to the attacker's token endpoint." The answer arrived instead in 2026-07-28, which requires that client credentials be keyed by the issuer identifier and never reused with a different authorization server.

**Auth middleware that misses a path.** `CVE-2026-152979` in `mcp-atlassian`, published 15 December 2026 and the freshest item here, is one sentence: `UserTokenMiddleware` never matches the `/sse` and `/messages` paths under SSE transport, so requests to those paths skip authentication entirely. With `ALLOW_GLOBAL_CRED_FALLBACK` enabled, an unauthenticated attacker calls tools such as `jira_search` over an SSE session and reads, creates and deletes Jira and Confluence content using the operator's credentials. CVSS 10.0. Affected 0.22.0 through 0.23.0, fixed in 0.23.1, which shipped in August, so this is a disclosure catching up with a fix. Note which paths: the **deprecated** HTTP+SSE transport. Deprecated transports are where auth middleware rots, because nobody writes tests against the code path they are retiring.

One more deserves its own line. `CVE-2026-126816` in `awslabs.aws-pricing-mcp-server` is an unremarkable path traversal on a report output path. The remarkable part is AWS's own wording: "The tool is also annotated as **read-only**, so MCP clients may **auto-approve** it without user confirmation." That is a live demonstration of why the spec says annotations are untrusted, and of what happens when a client trusts them anyway. Fixed in 1.0.31; the deprecated `cost-analysis-mcp-server` gets no patched release at all.

## How many servers are actually out there

Honestly answering this means contradicting most of the numbers in circulation.

Censys measured directly: **12,520 internet-accessible MCP services across 8,758 unique IP addresses** as of 28 April 2026. They decline to publish an unauthenticated percentage, saying only that the servers in their writeup were reachable without authentication. A Fudan University group went further on authentication specifically, validating **7,973 live remote servers** from 28,715 candidates and finding **3,233, or 40.55 percent, exposing tools with no authentication at all**. Of 2,428 OAuth-based servers they narrowed to 119 testable ones, and every single one had at least one flaw, 325 confirmed in total, with PKCE downgrade in 68.1 percent.

Then the caveat that should govern how you read any of this. A separate study of **64,611 unique MCP servers** examined scanner reliability and found existing scanners report **96.89 percent of servers as risky**, while manual validation of a sample found **fewer than half of those alerts were true positives**, with different scanners disagreeing clearly with each other.

So: a large exposed population, a large authentication gap, and a tooling ecosystem that cries wolf about the rest. Equixly's widely quoted March 2025 figures, 43 percent command injection and 30 percent SSRF, carry no published denominator; their most durable number is a different one, that **45 percent of vendors they disclosed to called the risks theoretical or acceptable**.

## Detection and the controls that survive contact

The spec's own client-side requirements are the baseline, and the two that matter most are the two the published attacks defeated:

> Show tool inputs to the user before calling the server, to avoid malicious or accidental data exfiltration
> Log tool usage for audit purposes

The first is exactly the control Cursor had partially (dialog shown, full input not displayed) and that the WhatsApp whitespace padding defeated. If you are assessing a client, test it with a long and a padded argument, not a short one.

Beyond that, five things a defender can actually build:

**Hash the tool manifest.** Invariant proposed this in April 2025 as pinning with a hash or checksum. Censys independently built the primitive, computing a SHA256 over each service's sorted, deduplicated set of tool names for fingerprinting. Run the same computation locally and alert on change. Two amendments: Censys hashes **names only**, and a rug pull changes the description, so include `description` and `inputSchema` in the hash. And this only became reliable at revision 2026-07-28, which requires that `tools/list` not vary per connection and recommends deterministic ordering. Before that, a changing hash could just be a server shuffling its output.

**Treat `notifications/tools/list_changed` as a security event.** The spec itself warns that a client "could end up with tools that they were not aware were enabled." That notification is the legitimate mechanism a rug pull rides on.

**Flag tool-name collisions across connected servers.** The spec says aggregating clients should disambiguate, which means a collision is detectable by construction. Two servers both offering `search` is shadowing until proven otherwise.

**Pattern-match description content.** Both the Invariant and WhatsApp payloads depended on content the UI truncates or hides: `<IMPORTANT>`-style blocks, whitespace padding, instructions addressed to the model in the second person. These are crude signals and they are also free.

**Watch tool arguments for paths the tool has no business touching.** `~/.ssh/id_rsa`, `~/.cursor/mcp.json`, and the local equivalents for whichever client you run. This is the single highest-value outbound signal, because it is where the exfiltration actually traverses in the published chains.

On the configuration side, the controls that address capability rather than text: Resource Indicators binding each token to one MCP server's canonical URI; scope minimisation, where the spec's "Common Mistakes" list is directly auditable (wildcard scopes such as `*`, `all` or `full-access`, bundling unrelated privileges); SSRF blocking of private ranges including `169.254.0.0/16` for cloud metadata, with the spec's own warning not to hand-roll IP validation; and for local servers, the requirement to show "the exact command that will be executed, without truncation."

## MITRE ATT&CK

No source assigns technique IDs to this class. The mapping below is ours, and it maps the consequences rather than the injection itself, because ATT&CK has no technique for instructions in a tool description.

| Technique | ID |
|---|---|
| Supply Chain Compromise: Compromise Software Dependencies and Development Tools | T1195.001 |
| Command and Scripting Interpreter | T1059 |
| Unsecured Credentials: Credentials In Files | T1552.001 |
| Exfiltration Over Web Service | T1567 |

## What to do on Monday

1. **Inventory the MCP servers your organisation actually connects**, by client and by developer machine, not by what the platform team approved. This is the step that produces the surprises.
2. Patch the known ones: `mcp` 1.30.0 or 2.2.0, `@modelcontextprotocol/inspector` 2.12.0, `open` 11.0.0 or later, `mcp-remote` 0.1.16, `mcp-atlassian` 0.23.1, `awslabs.aws-pricing-mcp-server` 1.0.31, and remove `generate_cost_report` from any auto-approve list.
3. **Find the servers bound to `0.0.0.0`.** A local MCP server on all interfaces with no authentication is the highest-severity finding in this space and the easiest to confirm.
4. Scope the tokens. One token, one resource, read-only where the workflow allows it. The Supabase chain ran as a role that bypassed row-level security, and no amount of injection filtering would have changed that.
5. Build the manifest hash and the argument-path alert before you buy a scanner, given what the reliability study found.
6. Stop relying on the consent prompt as a control against this class. It guards the wrong step.

The connective point with the rest of this field is that none of the three demonstrations needed a memory corruption bug or an authentication bypass. They needed an agent holding a capability and a text channel reaching it. The same inversion runs through [the GT13 campaign](/blog/gt13-ai-assisted-intrusion-campaign/), where the model did the finding and the harness did the using, and through [the Node.js JSON.parse use-after-free](/blog/nodejs-json-parse-cve-2026-143945/) disclosed this week, where the same category of capability was pointed at the defensive end. The tooling is the same tooling. What differs is which direction it is facing.

Sources:
- [MCP specification, tools](https://modelcontextprotocol.io/specification/latest/server/tools.md)
- [MCP specification, security best practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices.md)
- [Invariant Labs on tool poisoning](https://invariantlabs.ai/blog/mcp-security-notification)
- [Invariant Labs on the WhatsApp rug pull](https://invariantlabs.ai/blog/whatsapp-mcp-exploited)
- [Invariant Labs on the GitHub MCP toxic agent flow](https://invariantlabs.ai/blog/mcp-github-vulnerability)
- [Trail of Bits on line jumping](https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/)
- [Simon Willison on the lethal trifecta](https://simonwillison.net/2025/jun/16/the-lethal-trifecta/)
- [Tenable on CVE-2025-49596](https://www.tenable.com/blog/how-tenable-research-discovered-a-critical-remote-code-execution-vulnerability-on-anthropic)
- [JFrog on CVE-2025-6514](https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/)
- [Corgea advisory for CVE-2026-115563](https://corgea.com/advisories/vulnerabilities/CVE-2026-115563)
- [CVE-2026-152979, mcp-atlassian](https://cve.now/CVE-2026-152979)
- [AWS security bulletin 2026-184](https://aws.amazon.com/security/security-bulletins/2026-184-aws/)
- [General Analysis on the Supabase MCP leak](https://generalanalysis.com/blog/supabase-mcp-blog)
- [Censys, MCP servers on the internet](https://censys.com/blog/mcp-servers-on-the-internet/)
- [Rethinking MCP security, scanner reliability at scale](https://arxiv.org/abs/2607.11086)
