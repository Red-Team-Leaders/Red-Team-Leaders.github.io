---
title: "The Internal-Only Guard the Client Controls: REDIRECT_STATUS, CGI Variable Collisions and Path Confusion"
seo_title: REDIRECT_STATUS Header Trust Bypass
slug: internal-only-guards-request-controlled-env
date: 2026-12-23
category: Attack technique
excerpt: A web server config says an endpoint is reachable only through an internal redirect. The test is an environment variable. The client can set the environment variable by sending a header with the right name. This is not a new bug, it is a bug class with a twenty-five year tail, and it produced a CVSS 9.8 unauthenticated administrator on FortiWeb three weeks ago. Here is where the trust boundary actually sits and how to audit for it.
seo_description: Why REDIRECT_STATUS and HTTP_ environment variables are client-controlled, how SetEnvIf guards fall over, and how to audit your own CGI configs.
dek: CGI exports every request header into the environment as `HTTP_<NAME>`. Any guard that tests an environment variable without proving the server set it is testing attacker input. The fix is never a better regex, it is a variable only the server can write.
keywords: REDIRECT_STATUS, HTTP_REDIRECT_STATUS, mod_setenvif, SetEnvIf bypass, CGI environment variable collision, path confusion, CVE-2024-8927, cgi.force_redirect, Require env, reqenv, internal only endpoint bypass
takeaways:
  - CGI turns request headers into environment variables by uppercasing the name, replacing dashes with underscores and prefixing `HTTP_`. Any code that reads an environment variable whose name a header can produce is reading request data, whatever the variable looks like it means.
  - Apache's `SetEnvIf` takes an HTTP request header field as its attribute, and the documentation says environment variables are considered only when nothing matched among request characteristics. So `SetEnvIf REDIRECT_STATUS 200 is_internal` matches a client-sent header before it ever looks at the server-set variable.
  - PHP shipped this exact mistake as CVE-2024-8927, where `cgi.force_redirect` accepted `REDIRECT_STATUS`, `HTTP_REDIRECT_STATUS` or a configurable name, and a client-sent `Redirect-Status` header satisfied the check. Fortinet shipped it again in FortiWeb 7.6.5 through 7.6.9 as the guard on `fwbcgi`, which became CVE-2026-142383.
  - Path confusion is the other half of the chain. When the proxy normalises `../` before routing and the backend reads the raw URI, the two components disagree about which handler should run, and the authentication check lives in the handler that did not.
  - The correct fix shape is a variable the request cannot forge: `Require expr reqenv('SOMETHING_INTERNAL') == '1'` where the value is set by server-side logic, or better, an authorisation decision in the application rather than in the web server configuration.
courses:
  - 9372210c-d41a-4893-b87c-ddf7076750e1
  - 4451276a-7955-495f-b6c5-cbf091810e06
  - 57769428-efac-4b1d-b34f-99e4195fe1da
sources:
  - Apache HTTP Server 2.4, mod_setenvif | https://httpd.apache.org/docs/current/mod/mod_setenvif.html
  - PHP, cgi.force_redirect configuration is bypassable due to the environment variable collision, CVE-2024-8927 | https://github.com/php/php-src/security/advisories/GHSA-94p6-54jq-9mwp
  - Ostorlab, FortiWeb auth bypass exploited to plant admin accounts, CVE-2026-142383 | https://blog.ostorlab.co/fortiweb-auth-bypass-admin-backdoor-cve-2026-142383.html
  - Cloud Security Alliance Labs, FortiWeb CVE-2026-142383 persistent backdoor research note | https://labs.cloudsecurityalliance.org/research/csa-research-note-fortiweb-cve-2026-142383-persistent-backdo/
  - watchTowr, Fortinet FortiWeb CVE-2026-142383 FAQ | https://watchtowr.com/intelligence/fortinet-fortiweb-cve-2026-142383-faq/
  - AskApache, Securing php.ini and php.cgi with .htaccess, REDIRECT_STATUS | https://www.askapache.com/htaccess/php-cgi-redirect_status/
faq:
  - Why can a client set REDIRECT_STATUS? || Strictly, the client cannot set `REDIRECT_STATUS` itself. It sets `HTTP_REDIRECT_STATUS`, by sending a `Redirect-Status` request header, because CGI exports every request header into the environment with the name uppercased, dashes turned into underscores and an `HTTP_` prefix. The bypass works when the consuming code accepts either name, as PHP's `cgi.force_redirect` check did, or when the guard is written with a matcher that looks at request headers before environment variables, as Apache's `SetEnvIf` does. Both situations collapse the distinction between a variable the server set to describe an internal redirect and a value the request supplied. The useful mental model is that the environment is a namespace the request partly owns, and only the parts the server writes after the request is parsed are trustworthy.
  - How do I audit my own Apache configuration for this? || Grep every configuration file and every .htaccess for `SetEnvIf`, `SetEnvIfNoCase` and `Require env`, and for each hit ask one question: could a request header produce the attribute being tested? If the attribute is a name like `REDIRECT_STATUS`, `REDIRECT_URL`, `SCRIPT_URI` or anything else that reads like a server-populated variable, treat the guard as bypassable and rewrite it. Replace `Require env NAME` with `Require expr reqenv('NAME') == '<value>'` only when the value is set by server-side logic that runs after request parsing, such as a rewrite rule or an internal redirect flag the application controls. If the guard exists to keep a CGI from being called directly, the durable answer is to move that CGI outside the document root and reach it only through an alias the application constructs.
  - Is this the same thing as HTTP request smuggling? || No, although they share a root. Smuggling exploits two components disagreeing about where a request ends, usually through Content-Length and Transfer-Encoding. Path confusion exploits two components disagreeing about what a request path means, usually through parent-directory segments, encoded separators and query-string boundaries. Both are parser differential bugs and both have the same consequence class, which is that a security decision made by one component gets applied to a different request than the one the other component processes. If you already hunt for smuggling, the hunting instinct transfers directly: look for any place where one parser normalises and another does not, and ask which of them holds the authentication check.
  - What does a representative malicious request look like? || Structurally, two parts. The path carries a prefix the backend requires, then an encoded query separator such as `%3f`, then enough parent-directory segments to climb back out, then the real target such as a CGI under `/cgi-bin/`. The headers carry whatever the internal-only guard tests, named so that CGI will export it into the environment under the name the guard reads. The proxy resolves the traversal and routes to the CGI; the backend decodes the raw URI, truncates at the question mark, and sees the prefix it wanted. We are deliberately not publishing an assembled request with working header values for an actively exploited appliance flaw, because the structure is what defenders need and the finished artifact is what unskilled attackers need.
---

On December 9 Fortinet published FG-IR-26-280 for CVE-2026-142383, a CVSS 9.8 unauthenticated administrator bypass in the FortiWeb management GUI. By December 15 it was being exploited. The root cause, per third-party firmware analysis, is partly a path confusion bug and partly something duller and more instructive: the guard that was supposed to make the internal CGI internal-only was an Apache `SetEnvIf` rule testing a variable the client can produce by sending a header.

That is not a Fortinet bug. It is a bug class, and PHP shipped the same one in 2024. If you run anything with a CGI, a reverse proxy in front of an application, or a web server configuration that distinguishes internal from external requests, this is worth forty minutes with grep.

## Where the environment comes from

CGI, as specified, passes request metadata to the executed program through environment variables. Server-populated variables get meaningful names: `REQUEST_METHOD`, `SCRIPT_FILENAME`, `REMOTE_ADDR`, `QUERY_STRING`. Request headers get mechanically transformed names: uppercase the field name, replace each dash with an underscore, prefix `HTTP_`. `User-Agent` becomes `HTTP_USER_AGENT`. `X-Forwarded-For` becomes `HTTP_X_FORWARDED_FOR`. `Redirect-Status` becomes `HTTP_REDIRECT_STATUS`.

Apache additionally sets `REDIRECT_` prefixed variables when it performs an internal redirect, carrying the state of the original request. `REDIRECT_STATUS` is set when a request has been internally redirected, and the classic use is for a PHP CGI binary to confirm it was invoked by the web server rather than called directly over the network.

So there are now two names in the same namespace. One, `REDIRECT_STATUS`, the server sets to mean "this came through an internal redirect". The other, `HTTP_REDIRECT_STATUS`, the client sets by sending a header. They differ by five characters, and a great deal of security-relevant code has treated them as interchangeable.

## PHP, CVE-2024-8927

The PHP advisory is the cleanest statement of the class, and it is worth reading even if you do not run php-cgi.

The title is literally "cgi.force_redirect configuration is bypassable due to the environment variable collision". CVSS 5.3, vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`. Affected: before 8.1.30, 8.2.24 and 8.3.12. Fixed in those versions. Published September 27, 2024, reported by Ry0taK.

`cgi.force_redirect` defaults to `1` and exists to stop direct network calls to the `php-cgi` binary. The check lives in `sapi/cgi/cgi_main.c`, and it treats the request as legitimate if any of three variables is set: `REDIRECT_STATUS`, `HTTP_REDIRECT_STATUS`, or whatever name `redirect_status_env` has been configured with.

The second name is the bug. A client sends a `Redirect-Status` header, CGI exports it as `HTTP_REDIRECT_STATUS`, PHP sees the variable set, and the protection does not apply. PHP's own assessment is that this does not pose significant risk in most common configurations, with the caveat that configurations which change `SCRIPT_FILENAME` may allow arbitrary file inclusion. That caveat is doing a lot of work, and the low CVSS reflects the common case rather than the dangerous one.

## Apache, mod_setenvif, and why the regex never helps

The Apache side is documented behaviour rather than a vulnerability, which is exactly what makes it easy to misuse.

```
SetEnvIf attribute regex [!]env-variable[=value] ...
SetEnvIfNoCase attribute regex [!]env-variable[=value] ...
```

The documentation names four kinds of thing the `attribute` can be. The first is the one that matters here, quoted verbatim: "An HTTP request header field (see RFC 2616 for more information about these); for example: `Host`, `User-Agent`, `Referer`, and `Accept-Language`. A regular expression may be used to specify a set of request headers."

The second kind is a fixed set of special keywords: `Remote_Host`, `Remote_Addr`, `Server_Addr`, `Request_Method`, `Request_Protocol`, `Request_URI`. Note that `Request_URI` is generally the path without the query string, which is a detail that matters when you are reasoning about what a rule can and cannot see.

The third kind is an environment variable name, and here the documentation is explicit about two limits. "Only those environment variables defined by earlier `SetEnvIf[NoCase]` directives are available for testing in this manner." And: "Environment variables will be considered only if there was no match among request characteristics and a regular expression was not used for the *attribute*."

Read those two sentences together against a rule like `SetEnvIf REDIRECT_STATUS 200 is_internal`. The author's intent is to test the environment variable Apache set during an internal redirect. What the directive actually does is look first at request characteristics, find a request header named `Redirect-Status` if one was sent, match against that, and set `is_internal`. The environment-variable interpretation is the fallback, not the primary reading, and the server-set `REDIRECT_STATUS` was not defined by an earlier `SetEnvIf` anyway.

A tighter regex does not fix this. `SetEnvIf REDIRECT_STATUS ^200$ is_internal` is just as bypassable, because the problem is not what the rule matches, it is what it matches against.

The documentation also notes two ordering behaviours worth knowing. Directives are considered in the order they appear in the configuration files, and per-request environment variables are not inherited in subrequests, with `SetEnvIf` not separately evaluated in subrequests because of the API phase `mod_setenvif` runs in. DirectoryIndex and mod_autoindex generate subrequests, so a guard that works on the direct request may silently not apply on the path you did not test.

## FortiWeb, CVE-2026-142383

The FortiWeb management plane is Apache (`httpsd`) in front of a CGI (`fwbcgi`). After CVE-2025-64446 in November 2025, which was the unguarded version of the same path, Fortinet added a guard to the CGI in 7.6.5: `SetEnvIf REDIRECT_STATUS 200 is_internal` with `Require env is_internal`.

CVE-2026-142383 is that guard being satisfied by a client-sent header, combined with a path confusion bug that gets the request routed to the CGI in the first place, combined with the CGI trusting a base64-encoded identity header with no password check. Three layers, each of which would be survivable alone.

```mermaid
flowchart TD
  A[Request with traversal + encoded query separator] --> B{Apache normalises path}
  B --> C[Routed directly to /cgi-bin/fwbcgi]
  C --> D{SetEnvIf REDIRECT_STATUS 200}
  D -->|matches client header| E[Require env is_internal satisfied]
  E --> F{fwbcgi reads raw URI, truncates at ?}
  F --> G[Prefix check passes]
  G --> H[Identity header trusted, no password check]
  H --> I[Administrator-level API access]
```

Fortinet's fix in 7.6.10 is the right shape, and it is the shape to copy: `Require expr` evaluating `reqenv('REDIRECT_FWBCGI_INTERNAL_ALLOW') == '1'`, where that variable is set by the genuine API handler. The guard now tests something the request cannot forge, because the name does not correspond to any header that CGI would export under it and the value is written by code that runs after authentication. Fortinet also removed a redirect handler that accepted a client-supplied URI, which is the same trust problem wearing a different hat.

The operational consequences of that specific bug, including the administrator accounts that survive the firmware upgrade, are in [the FortiWeb hunting writeup](/blog/fortiweb-cve-2026-142383-rogue-admin-hunting/).

## Auditing your own estate

This is a configuration review, not a scan, and it is mostly grep.

```bash
# Every env-based access decision in the Apache tree
grep -rnE 'SetEnvIf(NoCase)?|Require[[:space:]]+env|Require[[:space:]]+expr' \
  /etc/apache2 /etc/httpd 2>/dev/null

# .htaccess files anywhere under the document roots
find /var/www /srv/www -name '.htaccess' -print0 2>/dev/null | xargs -0 -r \
  grep -nE 'SetEnvIf|Require env|force_redirect|REDIRECT_'

# nginx equivalents: internal locations and header-derived variables used in access decisions
grep -rnE 'internal;|\$http_[a-z_]+' /etc/nginx 2>/dev/null

# PHP CGI configuration, including the configurable variable name
grep -rnE 'cgi\.force_redirect|cgi\.redirect_status_env|doc_root' /etc/php* 2>/dev/null
```

For each hit, one question: can a request header produce the thing being tested? Three failure patterns, in descending order of how often they appear:

**Server-looking variable names.** `REDIRECT_STATUS`, `REDIRECT_URL`, `REDIRECT_QUERY_STRING`, `SCRIPT_URI`, `SCRIPT_URL`. All of these read like the server wrote them. In an `SetEnvIf` attribute position, all of them can be matched against a correspondingly named header instead.

**Header-derived identity.** `$http_x_forwarded_for` used in an nginx `if` to decide access, `SetEnvIf X-Internal-Request 1 trusted`, `Require expr req('X-Admin') == 'true'`. The documentation's own `SetEnvIfExpr` example uses `req('X-Sendfile')`, which is fine for a feature flag and catastrophic for an access decision. A header is trustworthy only if every path to the backend passes through something that strips and re-adds it, and you can usually name at least one path that does not.

**Internal-only locations reachable by traversal.** nginx `internal;` is enforced properly for subrequests, but the equivalent intent expressed as a path prefix match is not, and any backend that re-parses the URI differently from the proxy reopens it. If you have a reverse proxy in front of an application and the proxy makes routing decisions by path prefix, test what happens to a request carrying encoded separators and parent-directory segments.

```bash
# Behavioural check against your own stack, from an external vantage point.
# You are comparing status codes, not looking for a shell.
for p in \
  '/internal/health' \
  '/api/v1/public%3f/../../internal/health' \
  '/api/v1/public%2f..%2f..%2finternal/health' \
  '/api/v1/public/..;/internal/health'
do
  printf '%-56s ' "$p"
  curl -s -o /dev/null -w '%{http_code}\n' --path-as-is "https://target.example.com$p"
done
```

Two things make this check useful. `--path-as-is` stops curl from normalising the path for you, which otherwise defeats the entire test. And comparing against the direct request to `/internal/health` tells you whether a 200 means the guard failed or the endpoint simply exists for everyone.

## Detection

Guards of this kind fail silently, so the detection is for the request shape rather than for an error.

```yaml
title: Request header named after a server-populated CGI variable
status: experimental
description: >
  Flags requests carrying headers whose CGI-exported name collides with a
  variable that server configuration may treat as proof of an internal redirect.
logsource:
  category: webserver
detection:
  collide:
    cs-header-names|contains:
      - 'Redirect-Status'
      - 'Redirect-Url'
      - 'Script-Uri'
      - 'Script-Url'
      - 'Proxy'
  condition: collide
falsepositives:
  - Authorised configuration review and web application scanners
level: medium
```

The `Proxy` entry is there on purpose: the same namespace collision produced httpoxy in 2016, where a `Proxy` header became `HTTP_PROXY` and libraries reading that variable sent outbound requests through an attacker's host. Same mechanism, different consequence, ten years apart.

For the path confusion half, hunt for the disagreement rather than for a signature:

```
// KQL: encoded query separators or traversal in paths that reached a CGI or internal prefix
WebServerLogs
| where TimeGenerated > ago(30d)
| where cs_uri_stem has_any ("/cgi-bin/", "/internal/", "/admin/", ".cgi")
| where cs_uri_stem matches regex @"(?i)(%3f|%2f\.\.|\.\./|\.\.;|%252f)"
   or cs_uri_query matches regex @"(?i)(%3f|%2f\.\.|\.\./)"
| summarize hits = count(), codes = make_set(sc_status), sample = any(cs_uri_stem)
          by c_ip, bin(TimeGenerated, 1h)
| order by hits desc
```

The field that makes or breaks this hunt is whether your logging records the raw request line or the normalised path. Most reverse proxies log what they routed, which is precisely the information that hides the bug. If you can log the unnormalised request URI at the outermost edge, do it, and if you cannot, accept that your web logs will show a request to the CGI with no trace of how it got there.

ATT&CK: T1190 for exploitation of a public-facing application, T1556 for modifying the authentication process, and T1078 for the valid accounts the bypass usually produces.

## The design rule

Every one of these bugs reduces to a single sentence. A security decision was made by testing data that the subject of the decision could write.

The fixes that hold have a common shape. The tested value is set by code that runs after the request has been parsed and authenticated. Its name does not correspond to any header that the transport layer would export under that name. And, ideally, the decision does not live in web server configuration at all, because configuration has no concept of who is asking, only of what arrived.

Where you cannot move the decision into the application, the practical hardening order is: unset the colliding headers at the outermost proxy before anything else sees them, move internal-only executables outside the document root, make the guard test a variable your own rewrite logic writes, and then test the result from outside with path normalisation turned off.

It took PHP until 2024 to fix a check that shipped with the CGI SAPI, and Fortinet two attempts across thirteen months on the same CGI. The class has a long tail because the broken configuration looks correct, and because the variable name is a sentence in English that describes exactly what the author wanted to be true. Reading `REDIRECT_STATUS` as "this was an internal redirect" is the most natural reading available. It is just not the one the request parser agreed to.
