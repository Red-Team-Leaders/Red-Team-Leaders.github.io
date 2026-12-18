---
title: 13 Linux Kernel CVEs in Four Months: Root Causes, Code and How Each Bug Was Found
slug: linux-kernel-cves-2026-joas-antonio-dos-santos
date: 2026-12-18
category: Vulnerability analysis
excerpt: A technical walkthrough of the 13 Linux kernel CVEs assigned to fixes written by Joas Antonio dos Santos, Founder of Red Team Leaders, between August and December 2026. Netfilter parsers, IPv6, Bluetooth, USB, 802.15.4, GTP, MCTP, mlx5 and hugetlbfs, with the vulnerable code, the fix and the research behind each one.
seo_description: 13 Linux kernel CVEs by Joas Antonio dos Santos: SIP, IPVS, USB, Bluetooth and 802.15.4 bugs. Root cause, vulnerable code, fix, detection and response.
dek: Out-of-bounds reads in packet parsers, an integer wrap that turns into a 4 GiB memcpy, a remote BUG() over 802.15.4 radio, use-after-frees in RCU paths. Research and patches by **Joas Antonio dos Santos, Founder of Red Team Leaders**. Every fix below is merged in mainline and has a CVE assigned by the Linux kernel CNA.
keywords: Linux kernel CVE, CVE-2026-90141, CVE-2026-98077, CVE-2026-99191, CVE-2026-139134, CVE-2026-139141, CVE-2026-143123, CVE-2026-143141, CVE-2026-143265, CVE-2026-143349, CVE-2026-143519, CVE-2026-143582, CVE-2026-143620, CVE-2026-145977, netfilter, nf_conntrack_sip, ipvs, kernel vulnerability research, Joas Antonio dos Santos, Red Team Leaders
takeaways:
  - Thirteen Linux kernel CVEs were assigned between August and December 2026 to fixes authored by Joas Antonio dos Santos, Founder of Red Team Leaders. All of them are merged in mainline and backported to the stable trees.
  - Most of the bugs sit in code that parses data an attacker controls, such as SIP and FTP payloads, IPv6 extension headers, USB descriptors and 802.15.4 frames.
  - The most serious is CVE-2026-143519 in the smsc75xx USB Ethernet driver, where a 32-bit wrap turns a short frame length into a memcpy of almost 4 GiB into a small heap buffer.
  - CVE-2026-143582 lets a station in radio range crash an 802.15.4 node with llsec enabled using one unauthenticated frame, with no key material.
  - The research combined targeted source review with userspace harnesses, QEMU and KASAN. Each finding was checked against existing fixes before it was reported.
courses:
  - c33e6981-29ca-4671-a714-6a0162dfbd7f
  - 999de2ee-21a6-429b-9740-2c4f42a15953
  - 3564d662-742b-4d90-ade9-c78f3b8d9b2a
sources:
  - CVE-2026-90141 (ipvs FTP helper) | https://www.cve.org/CVERecord?id=CVE-2026-90141
  - CVE-2026-98077 (nf_conntrack_sip, sip_skip_whitespace) | https://www.cve.org/CVERecord?id=CVE-2026-98077
  - CVE-2026-99191 (CALIPSO and BIG TCP) | https://www.cve.org/CVERecord?id=CVE-2026-99191
  - CVE-2026-139134 (MCTP reassembly) | https://www.cve.org/CVERecord?id=CVE-2026-139134
  - CVE-2026-139141 (DCB netlink) | https://www.cve.org/CVERecord?id=CVE-2026-139141
  - CVE-2026-143123 (Open vSwitch IPv6 extension headers) | https://www.cve.org/CVERecord?id=CVE-2026-143123
  - CVE-2026-143141 (GTP echo response) | https://www.cve.org/CVERecord?id=CVE-2026-143141
  - CVE-2026-143265 (nf_conntrack_sip, ct_sip_parse_transport) | https://www.cve.org/CVERecord?id=CVE-2026-143265
  - CVE-2026-143349 (mlx5 MACsec) | https://www.cve.org/CVERecord?id=CVE-2026-143349
  - CVE-2026-143519 (smsc75xx USB Ethernet) | https://www.cve.org/CVERecord?id=CVE-2026-143519
  - CVE-2026-143582 (mac802154 llsec) | https://www.cve.org/CVERecord?id=CVE-2026-143582
  - CVE-2026-143620 (Bluetooth hci_qca) | https://www.cve.org/CVERecord?id=CVE-2026-143620
  - CVE-2026-145977 (hugetlbfs tracepoint) | https://www.cve.org/CVERecord?id=CVE-2026-145977
  - Linux kernel CVE process | https://docs.kernel.org/process/cve.html
  - Linux kernel vulns.git, the CNA's published records | https://git.kernel.org/pub/scm/linux/security/vulns.git/
faq:
  - Who found these Linux kernel vulnerabilities? || The fixes behind all 13 CVEs were written by Joas Antonio dos Santos, Founder of Red Team Leaders. Nine of the bugs were found in his own research. Four were first reported or flagged by others, namely syzbot for hugetlbfs, Guikun Yang for MCTP and the Sashiko review bot for Open vSwitch and mlx5, and he analysed them and wrote the fixes. The article says which is which.
  - What CVSS score do these CVEs have? || None. The Linux kernel CNA does not assign CVSS scores, because the impact of a kernel bug depends on how each system is configured. Distributions and vendors score them for their own products. The article describes the attacker position and impact for each bug instead.
  - Which of these bugs is the most severe? || CVE-2026-143519 in the smsc75xx USB Ethernet driver. A malicious USB device can make the driver copy almost 4 GiB into a small heap buffer, which corrupts kernel memory. CVE-2026-143582 in mac802154 llsec is the most exposed, because a station in radio range can crash a node without any key material.
  - Am I affected? || If you run a kernel from before the fixes landed in your stable branch and use the affected subsystem, yes. The fixes are in mainline and have been backported to the supported stable trees. Update to the latest stable release of your branch, or check each CVE record for the exact fixed versions.
  - Is there exploit code? || No. This article explains the root cause and the fix for each bug. It does not include proof-of-concept or exploit code.
---

Between August and December 2026, the Linux kernel CNA assigned 13 CVEs to fixes written by **Joas Antonio dos Santos, Founder of Red Team Leaders**. They cover netfilter connection tracking, IPVS, IPv6 labelling, Open vSwitch, GTP, MCTP, DCB, the mlx5 driver, USB networking, IEEE 802.15.4 link-layer security, Bluetooth and hugetlbfs.

This post walks through every one of them: what the code did, why it was wrong, how it was fixed and how the bug was found. The code shown is the real upstream code and the real fix. There is no proof-of-concept or exploit code here.

> A note on credit. Nine of these bugs came out of Joas's own research. Four were first reported or flagged by someone else (syzbot, a researcher on the MCTP list and an automated review bot), and Joas did the analysis and wrote the fix that received the CVE. Each section says which case it is.

## How the Linux kernel assigns CVEs

Since 2024 the Linux kernel project is its own CVE Numbering Authority. It does not wait for researchers to request CVEs. Instead, the CNA team reviews every fix that is backported to the stable trees and assigns a CVE to any fix that resolves a vulnerability. Fixes for functional bugs that cannot be triggered by an attacker do not get one.

Two consequences matter for reading this list:

- A CVE is assigned to a **fix commit**, not to a person. The records list the commit, the affected versions and the fixed versions.
- The kernel CNA does **not** publish CVSS scores. Impact depends on configuration, so scoring is left to distributions. Below, each bug is described by attacker position and impact instead.

## The 13 CVEs at a glance

| CVE | Subsystem | Bug class | Who can trigger it |
|---|---|---|---|
| CVE-2026-90141 | IPVS FTP helper | Integer overflow | Remote FTP server behind an IPVS load balancer |
| CVE-2026-98077 | nf_conntrack_sip | Out-of-bounds read | Remote SIP peer |
| CVE-2026-99191 | CALIPSO (IPv6) | Wrong length with BIG TCP | Remote traffic forwarded to a CALIPSO-labelled network |
| CVE-2026-139134 | MCTP | Memory leak | MCTP peer |
| CVE-2026-139141 | DCB netlink | Uninitialised stack read | Unprivileged local user |
| CVE-2026-143123 | Open vSwitch | Flow key misclassification | Remote IPv6 sender |
| CVE-2026-143141 | GTP | Memory leak | Remote GTP peer |
| CVE-2026-143265 | nf_conntrack_sip | Out-of-bounds read | Remote SIP peer |
| CVE-2026-143349 | mlx5 MACsec | Use-after-free | Race between transmit and SA removal |
| CVE-2026-143519 | smsc75xx USB Ethernet | Heap overflow | Malicious USB device |
| CVE-2026-143582 | mac802154 llsec | Remote BUG() | Station in 802.15.4 radio range |
| CVE-2026-143620 | Bluetooth hci_qca | Use-after-free and double free | Bluetooth controller |
| CVE-2026-145977 | hugetlbfs | Use-after-free | Local user, with the tracepoint enabled |

## How the research was done

Most of the work followed one loop.

1. **Pick attack surface, not files.** The starting question was always "where does the kernel parse bytes that someone else chose?" That points at connection tracking helpers that read SIP and FTP text, IPv6 option and extension header walkers, USB and Bluetooth drivers that trust lengths reported by a device, and radio protocols that process frames before they are authenticated.
2. **Pattern-driven source review.** The parsers were read looking for a short list of patterns: lengths that are never checked, unsigned arithmetic that can wrap, frees that leave a pointer behind, RCU readers racing a plain `kfree()`. Most candidates turned out to be safe. Every one was checked against the source before going further.
3. **Variant analysis.** When a bug class was fixed in one place, the same pattern was searched for in sibling code. CVE-2026-90141 is a direct example: the conntrack FTP helper had been fixed for the same overflow years earlier, and the IPVS copy of the parser had not.
4. **Proof before report.** Findings were confirmed with userspace harnesses built from the verbatim kernel functions under AddressSanitizer, with QEMU guests running KASAN kernels, or, for hardware-only paths, with a careful argument in the commit message about what was and was not tested.
5. **Deduplication.** Before anything was sent, the bug was checked against mainline, the maintainer trees, the mailing list archives and existing CVEs, so that nobody's earlier fix was duplicated.
6. **Fix upstream.** Every bug was reported as a patch to the public mailing list of its subsystem, reviewed by the maintainers and merged.

The rest of this post goes CVE by CVE.

## CVE-2026-90141: integer overflow in the IPVS FTP helper

**Subsystem:** `net/netfilter/ipvs/ip_vs_ftp.c`. **Credit:** found and fixed by Joas Antonio dos Santos. **Affected since:** the start of git history (Linux 2.6.12).

IPVS is the in-kernel layer 4 load balancer. FTP is awkward for any NAT or load balancer, because the address and port of the data connection travel as ASCII text inside the payload of the control connection. In passive mode the server answers `PASV` with a line such as:

```
227 Entering Passive Mode (192,168,1,10,195,80)
```

The first four numbers are the IPv4 address and the last two encode the port (`195 * 256 + 80`). `ip_vs_ftp_get_addrport()` parses this text digit by digit so that IPVS can expect the data connection.

The accumulators had no upper bound. Address octets were collected into an `unsigned char` and the extended-mode port into a `__u16`:

```c
unsigned char p[6];
__u16 hport;
...
p[i] = p[i]*10 + c - '0';     /* "999" silently wraps modulo 256 */
...
hport = hport * 10 + *s - '0'; /* "65536" silently becomes 0 */
```

A server, or anything that can inject into the FTP control stream, can send a syntactically invalid value that wraps to a port or address of its choice. For example `70000` wraps to port 4464. IPVS then creates its expectation for a port that the text never actually named. That breaks the assumption every FTP-aware middlebox relies on, that the data connection it opens matches what the control channel said.

The netfilter conntrack FTP helper had exactly the same defect and was fixed years ago in commit `2b413fc689ba` ("netfilter: nf_conntrack_ftp: avoid u16 overflows"). The IPVS copy of the parser was never updated. The fix applies the same logic:

```diff
-	__u16 hport;
+	__u32 hport;
...
-				p[i] = p[i]*10 + c - '0';
+				unsigned int val = p[i] * 10 + c - '0';
+
+				if (val > 255)
+					return -1;
+				p[i] = val;
...
 		hport = hport * 10 + *s - '0';
+		if (hport > 65535)
+			return -1;
```

**How it was found:** variant analysis. Starting from the old conntrack FTP fix, the question was simply whether the same parsing logic existed anywhere else in the tree. It did.

## CVE-2026-98077: one-byte out-of-bounds read in the SIP helper

**Subsystem:** `net/netfilter/nf_conntrack_sip.c`. **Credit:** found and fixed by Joas Antonio dos Santos. **Affected since:** 2008 (commit `ea45f12a2766d`).

The SIP connection tracking helper parses SIP headers inside UDP and TCP payloads so that it can open the RTP media streams that SIP negotiates. SIP data in the skb is not NUL-terminated, so every helper function takes a `limit` pointer and has to signal "no more data" correctly.

Two sibling functions used two different conventions. `sip_follow_continuation()` returns `NULL` when it runs out of data. `sip_skip_whitespace()` returned `dptr` unchanged, which at that point is equal to `limit`. Its caller only checks for `NULL`:

```c
dptr = sip_skip_whitespace(dptr, limit);
if (dptr == NULL)
        break;
if (*dptr != ':' || ++dptr >= limit)   /* reads *limit */
        break;
```

A SIP message with a recognised header name followed only by spaces or tabs that run to the exact end of the payload, with no colon, makes the next statement read one byte past the end of the buffer.

The fix makes both "no more data" outcomes return `NULL`, the convention both callers already expect:

```diff
-	return dptr;
+	return dptr < limit ? dptr : NULL;
```

One byte sounds small, but this code runs on traffic from the network on any host that loads the SIP helper, which includes many NAT gateways and VoIP-aware firewalls, and the bug had been present for more than 16 years.

**How it was found:** a targeted audit of netfilter's text-protocol helpers, which started from an investigation of the H.323 helper. The mismatch between the two "end of data" conventions was the clue.

## CVE-2026-99191: CALIPSO breaks the length of BIG TCP packets

**Subsystem:** `net/ipv6/calipso.c`. **Credit:** found and fixed by Joas Antonio dos Santos, with fix suggestions from Eric Dumazet and Wang Zhan. **Affected since:** commit `81fbc812132c` (IPv6 BIG TCP).

CALIPSO is the IPv6 security labelling option used with SELinux and NetLabel. When a packet is labelled, `calipso_skbuff_setattr()` inserts or resizes a hop-by-hop option and adjusts the IPv6 payload length by the size difference:

```c
payload = ntohs(ip6_hdr->payload_len);
ip6_hdr->payload_len = htons(payload + len_delta);
```

That arithmetic predates BIG TCP. With BIG TCP, GRO can build IPv6 packets larger than 65535 bytes and marks them with `payload_len == 0`, which tells `ipv6_payload_len()` to use `skb->len` instead. CALIPSO then writes `0 + len_delta` into the field, so the packet suddenly claims to be a few bytes long. Netfilter, conntrack and `sch_cake` all rely on that length. The same arithmetic also wraps when a normal packet grows past 65535 bytes.

Testing on an arm64 QEMU kernel with a CALIPSO NetLabel mapping showed the problem clearly. A 70000 byte GSO packet came out with a payload length of 16 instead of the "use skb->len" marker. The fix stops doing arithmetic on the old value and recomputes it from the skb, the same way `ipv6_gro_complete()` does:

```diff
-		payload = ntohs(ip6_hdr->payload_len);
-		ip6_hdr->payload_len = htons(payload + len_delta);
+		/* 0 above IPV6_MAXPLEN (BIG TCP), the real length otherwise */
+		ipv6_set_payload_len(ip6_hdr, skb->len - sizeof(*ip6_hdr));
```

**How it was found:** reviewing code that computes packet lengths from header fields, and asking what happens to each of those fields after BIG TCP changed what a valid IPv6 header looks like.

## CVE-2026-139141: uninitialised stack byte in DCB netlink replies

**Subsystem:** `net/dcb/dcbnl.c`. **Credit:** found and fixed by Joas Antonio dos Santos. **Affected since:** the i40e and ice DCB netlink support.

Data Center Bridging netlink lets user space query priority flow control (PFC) settings. The core passes a stack `u8` to the driver's `getpfccfg()` operation and copies it into the reply:

```c
netdev->dcbnl_ops->getpfccfg(netdev, i - DCB_PFC_UP_ATTR_0, &value);
ret = nla_put_u8(skb, i, value);
```

The operation returns `void`, so the core cannot tell whether the driver wrote anything. The i40e and ice drivers only write the value when DCBX is host managed and in CEE mode. In their normal configuration, firmware managed DCBX, they return without touching it, and the reply contains whatever was on the stack. `dcb_doit()` only requires `CAP_NET_ADMIN` for set commands, so the get commands are open to unprivileged users.

The impact is a one-byte kernel stack information leak per reply. The fix initialises the value before every call:

```diff
+		value = 0;
 		netdev->dcbnl_ops->getpfccfg(netdev, i - DCB_PFC_UP_ATTR_0,
 		                             &value);
```

**How it was found:** code inspection of netlink handlers that fill replies through driver callbacks returning `void`, followed by checking each driver implementation for early returns.

## CVE-2026-139134: leaked skb in MCTP reassembly

**Subsystem:** `net/mctp/route.c`. **Credit:** reported by Guikun Yang; analysed and fixed by Joas Antonio dos Santos, acked by MCTP maintainer Jeremy Kerr. **Affected since:** commit `4a992bbd3650` (MCTP fragmentation and reassembly).

MCTP is the management protocol used between components inside a server, such as BMCs and NICs. When a start-of-message fragment arrives, `mctp_frag_queue()` stores the skb in `key->reasm_head` before the new key is published with `mctp_key_add()`.

If `mctp_key_add()` fails, for example because another start-of-message packet for the same tag won the race, the error path only dropped the key reference. The key destructor frees the key but not `reasm_head`, and since the key was never added to any list, neither the expiry worker nor socket teardown can find it. The fragment leaks. The fix frees it on that path:

```diff
 			rc = mctp_key_add(key, msk);
-			if (!rc)
+			if (!rc) {
 				trace_mctp_key_acquire(key);
+			} else {
+				kfree_skb(key->reasm_head);
+				key->reasm_head = NULL;
+			}
```

A peer that can keep triggering the race can make the receiver leak memory over time.

## CVE-2026-143123: Open vSwitch misreads IPv6 extension headers

**Subsystem:** `net/openvswitch/flow.c`. **Credit:** first flagged by the Sashiko automated review as a pre-existing issue; analysed, confirmed and fixed by Joas Antonio dos Santos, reviewed by Simon Horman, Aaron Conole and Eelco Chaudron. **Affected since:** commit `28a3f0601727`.

Open vSwitch can match flows on which IPv6 extension headers a packet carries. `get_ipv6_ext_hdrs()` walks the header chain to build that part of the flow key, but it advanced to the next header with `ipv6_optlen()` for every header type. That formula is only right for Hop-by-Hop, Destination Options and Routing headers:

- An Authentication Header is `(hdrlen + 2) << 2` bytes long, so the walk skipped the wrong amount and read the next "header" out of the ICV and payload.
- A Fragment header is always 8 bytes, but the byte read as its length is a reserved field that the sender controls. A non-zero value made the walk skip up to 2048 bytes and miss the real headers.
- In a non-first fragment, nothing after the Fragment header is a header at all, yet the walk kept parsing it.

The result is that the extension header bits in the flow key depended on bytes chosen by the sender. A remote host could make packets match, or miss, flows that filter on extension headers. All reads were bounded, so there is no memory corruption here; this is a classification bypass. The fix uses the correct length for each header type and stops at non-first fragments:

```diff
+		if (next_type == IPPROTO_FRAGMENT) {
+			...
+			if (fh->frag_off & htons(IP6_OFFSET))
+				break;
+			start += sizeof(_fh);
+			next_type = fh->nexthdr;
+			continue;
+		}
 ...
+		if (next_type == IPPROTO_AH)
+			start += ipv6_authlen(hp);
+		else
+			start += ipv6_optlen(hp);
```

**How it was found:** mining pre-existing issues that automated review had raised on unrelated patches and that nobody had fixed yet. The behaviour was confirmed with a userspace harness comparing the old and new walkers.

## CVE-2026-143141: remote memory leak in GTP echo handling

**Subsystem:** `drivers/net/gtp.c`. **Credit:** found and fixed by Joas Antonio dos Santos. **Affected since:** commit `d33bd757d362` (GTP echo support).

GTP is the tunnelling protocol of mobile core networks. When a GTP echo response arrives, the kernel sends a netlink notification and returns the result of `genlmsg_multicast_netns()` to `gtp_encap_recv()`. When the notification is delivered, that result is `0`, and the receive path treats `0` as "the skb has been consumed":

```c
switch (ret) {
case 1:  /* pass up */  break;
case 0:                 break;   /* assumed consumed */
case -1: kfree_skb(skb); ret = 0; break;
}
```

The echo handlers only read the skb and never free it. Every echo response reported to a listener therefore leaks one skb. Echo responses are accepted from any peer when the kernel created the UDP sockets, so a remote host can exhaust memory on a GTP endpoint while a monitoring daemon is subscribed to the multicast group. The error paths had a related bug: negative errno values went back to the UDP stack, which interprets them as a request to resubmit the packet to another protocol.

The fix returns `-1` when the notification cannot be built and consumes the skb once it has been handed to netlink:

```diff
-	return genlmsg_multicast_netns(&gtp_genl_family, dev_net(gtp->dev),
-				       msg, 0, GTP_GENL_MCGRP, GFP_ATOMIC);
+	genlmsg_multicast_netns(&gtp_genl_family, dev_net(gtp->dev),
+				msg, 0, GTP_GENL_MCGRP, GFP_ATOMIC);
+	consume_skb(skb);
+
+	return 0;
```

## CVE-2026-143265: out-of-bounds read in SIP transport parsing

**Subsystem:** `net/netfilter/nf_conntrack_sip.c`. **Credit:** found and fixed by Joas Antonio dos Santos, reviewed by Fernando Fernandez Mancera. **Affected since:** 2008.

The second SIP bug is in `ct_sip_parse_transport()`, which reads the `transport=` parameter of a header and compares it with `TCP` or `UDP`:

```c
if (!strncasecmp(dptr + matchoff, "TCP", strlen("TCP")))
```

The comparison always reads three bytes, but nothing checked that the parameter value was three bytes long. When the value runs to the end of the payload, as in a `REGISTER` whose `Contact` header ends in `;transport=T` with no trailing CRLF, `matchlen` is 1 or 2 and `strncasecmp()` reads one or two bytes past the end of the skb data.

A userspace harness built from the verbatim parser functions confirmed it under AddressSanitizer as a heap-buffer-overflow read of size 2. The fix checks the length first, as the SDP parser a few lines below already does:

```diff
-		if (!strncasecmp(dptr + matchoff, "TCP", strlen("TCP")))
+		if (matchlen >= 3 && !strncasecmp(dptr + matchoff, "TCP", 3))
 			*proto = IPPROTO_TCP;
-		else if (!strncasecmp(dptr + matchoff, "UDP", strlen("UDP")))
+		else if (matchlen >= 3 && !strncasecmp(dptr + matchoff, "UDP", 3))
```

**How it was found:** after CVE-2026-98077, every parser in the SIP helper was reviewed for the same class of bug, comparisons and reads that assume more bytes than the matched length guarantees.

## CVE-2026-143349: use-after-free in mlx5 MACsec

**Subsystem:** `drivers/net/ethernet/mellanox/mlx5/core/lib/macsec_fs.c`. **Credit:** first flagged by the Sashiko automated review as a pre-existing issue; analysed and fixed by Joas Antonio dos Santos, reviewed by Simon Horman. **Affected since:** commit `d4ece08f4b1d`.

The mlx5 driver keeps MACsec SCI entries in an rhashtable that the transmit path reads without locks, under `rcu_read_lock()`. Removing an entry did this:

```c
rhashtable_remove_fast(...);
...
kfree(fs_id_found);
```

A transmit that looked the entry up just before it was removed can still be reading it when `kfree()` runs, which is a classic RCU use-after-free. Before a refactoring in commit `d4ece08f4b1d`, the table held a different structure that was freed with `kfree_rcu()`. The refactoring introduced `struct mlx5_fs_id` and lost the grace period. The fix restores it:

```diff
 	struct rhash_head hash;
+	struct rcu_head rcu;
 };
 ...
-	kfree(fs_id_found);
+	kfree_rcu(fs_id_found, rcu);
```

## CVE-2026-143519: a 4 GiB memcpy from a malicious USB device

**Subsystem:** `drivers/net/usb/smsc75xx.c`. **Credit:** found and fixed by Joas Antonio dos Santos, reviewed by Andrew Lunn. **Affected since:** commit `1b3b2d9e772b`.

This is the most serious bug in the list. The smsc75xx driver supports common USB 2.0 Gigabit Ethernet adapters. In `smsc75xx_rx_fixup()`, the length of each received frame comes from a command word written by the device. For every frame that is not the last one in the URB, the driver strips the 4-byte FCS using `size - 4` for the allocation, `skb_put()` and `memcpy()`.

The length was only checked against an upper bound. A device can report a length that leaves `size` between 0 and 3, and `size` is a `u32`:

- `size - 4` wraps to a value between `0xfffffffc` and `0xffffffff`.
- `__netdev_alloc_skb()` adds `NET_SKB_PAD` to that unsigned length, which wraps back to a small number, so the allocation succeeds.
- `skb_put()` adds the length to the 32-bit `tail` and `len` fields, which also wrap, so the `skb_over_panic()` check does not fire.
- The following `memcpy()` then copies almost 4 GiB from the URB buffer into the small allocation.

A malicious or broken USB device, such as a BadUSB implant that claims to be one of these adapters, can corrupt kernel heap memory the moment it is plugged in and receives traffic. Frames between 4 and 17 bytes had a second problem: `eth_type_trans()` read an Ethernet header that was never copied.

One check covers both cases:

```diff
+			if (unlikely(size < ETH_HLEN + ETH_FCS_LEN)) {
+				netif_dbg(dev, rx_err, dev->net,
+					  "size err rx_cmd_a=0x%08x\n",
+					  rx_cmd_a);
+				dev->net->stats.rx_length_errors++;
+				return 0;
+			}
```

**How it was found:** auditing USB network drivers for lengths that come from the device and are used in unsigned arithmetic before any lower-bound check.

## CVE-2026-143582: remote BUG() in IEEE 802.15.4 link-layer security

**Subsystem:** `net/mac802154/llsec.c`. **Credit:** found and fixed by Joas Antonio dos Santos, reviewed by Miquel Raynal. **Affected since:** commit `4c14a2fb5d14`.

IEEE 802.15.4 is the low-power radio behind 6LoWPAN, Thread and Zigbee style networks. When llsec is enabled, `mac802154_llsec_decrypt()` handles every received frame that has the Security Enabled bit set, and takes the security level from the frame itself. Level 0 means "no security", and the only check that looked at it was narrow:

```c
if (!(seclevel.sec_levels & BIT(hdr.sec.level)) &&
    (hdr.sec.level == 0 && seclevel.device_override &&
     !dev->dev.seclevel_exempt)) {
```

In most configurations a level 0 frame passed and reached the authentication path. There, the authentication tag length for level 0 is 0, and the driver asked for a crypto transform with a 0-byte tag:

```c
req = aead_request_alloc(llsec_tfm_by_len(key, authlen), GFP_ATOMIC);
```

Keys only have transforms for tag sizes 4, 8 and 16, so `llsec_tfm_by_len()` hits its `BUG()` and the kernel crashes.

The frame is not authenticated at that point. A station in radio range only needs values that are sent in clear text and can be sniffed, namely a source address, key id mode and key id that match a configured entry, plus a frame counter that is not lower than the stored one. No key material is needed. One frame crashes the node. The fix rejects level 0 before any key or device state is touched:

```diff
+	if (hdr.sec.level == IEEE802154_SCF_SECLEVEL_NONE)
+		return -EINVAL;
```

**How it was found:** following every value that a received frame controls through the decrypt path, and checking which ones could reach a `BUG()`.

## CVE-2026-143620: use-after-free in the Qualcomm Bluetooth memdump path

**Subsystem:** `drivers/bluetooth/hci_qca.c`. **Credit:** found and fixed by Joas Antonio dos Santos. **Affected since:** commit `06d3fdfcdf5c`.

Qualcomm Bluetooth controllers can send a memory dump to the host when they crash. `qca_controller_memdump()` collects it. When a dump packet with a non-zero sequence number arrives while no collection is in progress, the code discards it:

```c
kfree(qca_memdump);
kfree_skb(skb);
mutex_unlock(&qca->hci_memdump_lock);
return;
```

It freed the structure but left `qca->qca_memdump` pointing at it. The next run of the work reads the stale pointer, skips the allocation and uses freed memory. Another such packet frees it a second time, and a packet with sequence number 0 writes three fields into it. The original code cleared the pointer, and the assignment was lost when the condition was rewritten. A controller, or anything that can speak HCI to the host over UART, can trigger a use-after-free or double free of a kmalloc object. The fix restores the assignment:

```diff
 			kfree(qca_memdump);
+			qca->qca_memdump = NULL;
 			kfree_skb(skb);
```

## CVE-2026-145977: hugetlbfs tracepoint reads a freed superblock

**Subsystem:** `fs/hugetlbfs/inode.c`. **Credit:** found by syzbot; analysed, reproduced and fixed by Joas Antonio dos Santos, reviewed by Muchun Song and David Hildenbrand. **Affected since:** commit `014ad7c42a69`.

`hugetlbfs_free_inode()` emitted a tracepoint that records `inode->i_sb->s_dev`. But `->free_inode()` runs from an RCU callback, and the VFS documentation is explicit that this callback is not ordered with superblock destruction: the superblock may already be gone. syzbot hit exactly that with the event enabled:

```
BUG: KASAN: slab-use-after-free in trace_event_raw_event_hugetlbfs__inode
Read of size 4 by task syz-executor952
 hugetlbfs_free_inode+0x15e/0x1f0 fs/hugetlbfs/inode.c:1182
 i_callback+0x46/0x80 fs/inode.c:317
```

The fix moves the tracepoint to `->destroy_inode()`, which runs synchronously while the superblock is still alive, and renames the event to match:

```diff
 static void hugetlbfs_free_inode(struct inode *inode)
 {
-	trace_hugetlbfs_free_inode(inode);
 	kmem_cache_free(hugetlbfs_inode_cachep, HUGETLBFS_I(inode));
 }

 static void hugetlbfs_destroy_inode(struct inode *inode)
 {
+	trace_hugetlbfs_destroy_inode(inode);
 	hugetlbfs_inc_free_inodes(HUGETLBFS_SB(inode->i_sb));
 }
```

It was confirmed with the syzbot reproducer on an arm64 KASAN kernel before and after the change.

## Patterns worth remembering

Looking at the 13 bugs together, a few patterns repeat, and they are useful for anyone auditing kernel code or any C code that parses untrusted input.

- **Two conventions for "end of data" is one too many.** Both SIP bugs come from helpers that disagree on how to say they ran out of bytes, or from comparisons that assume more bytes than the match guarantees.
- **Unsigned arithmetic on attacker lengths needs a lower bound.** The smsc75xx bug is a textbook `size - 4` wrap, and the IPVS bug is an accumulator with no ceiling.
- **Fixes do not propagate to copies.** The IPVS FTP parser kept a bug that had been fixed in its conntrack twin for years. Variant analysis after any fix is cheap and productive.
- **Old parsers hide old bugs.** The SIP bugs lived for more than 16 years. The same thing happens outside Linux: [iis2bleed](/blog/iis2bleed-cve-2026-145705/) came from a stale range count in the Windows HTTP kernel driver, and [NGINX2Shell](/blog/nginx2shell-cve-2026-123007/) from an 11-year-old HTTP/2 parsing bug.
- **New features change old assumptions.** CALIPSO's length arithmetic was correct until BIG TCP made `payload_len == 0` a valid value.
- **RCU readers need RCU frees.** Both use-after-frees in RCU paths, mlx5 and hugetlbfs, came from code that freed or dereferenced too early relative to a grace period.
- **"Unauthenticated" means before the crypto.** The 802.15.4 crash happens on a frame that has not been verified yet, using fields that are sent in clear text.

## Detection

The kernel CNA does not publish indicators, and most of these bugs leave little trace on a production kernel built without KASAN. What you can watch for:

- **Kernel oops and BUG messages.** Ship `dmesg` and the kernel journal to your SIEM and alert on `kernel BUG at net/mac802154/llsec.c`, `skb_over_panic`, `general protection fault` or `Oops` with a call trace in `smsc75xx_rx_fixup`, `qca_controller_memdump`, `ct_sip_*` or `ip_vs_ftp_*`. On test and fuzzing systems with KASAN, alert on any `BUG: KASAN` line.
- **Memory growth on GTP and MCTP endpoints.** CVE-2026-143141 and CVE-2026-139134 leak skbs. A steady climb in `skbuff_head_cache` and `kmalloc-*` in `/proc/slabinfo`, or in `Slab` and `SUnreclaim` in `/proc/meminfo`, on a host that receives GTP echo responses is the signal.
- **New USB network adapters.** CVE-2026-143519 needs a device that claims to be an SMSC LAN7500 family adapter. Log USB attach events with auditd or udev and alert on new `usb` devices binding to `smsc75xx` on servers and kiosks where none are expected:

```
# /etc/udev/rules.d/99-usbnet-log.rules
ACTION=="add", SUBSYSTEM=="net", DRIVERS=="smsc75xx", RUN+="/usr/bin/logger -t usbnet-alert 'smsc75xx adapter attached: %k'"
```

- **Malformed SIP and FTP on the wire.** On sensors in front of SIP-aware NAT and IPVS FTP services, flag SIP headers with only whitespace and no colon at the end of a datagram, `transport=` values shorter than three bytes, and `227`/`229` replies with octets above 255 or ports above 65535. None of these appear in legitimate traffic.
- **Exposure inventory.** Check which hosts can reach the vulnerable code at all:

```
lsmod | grep -E 'nf_conntrack_sip|ip_vs_ftp|mac802154|gtp|mctp|smsc75xx|hci_uart'
nft list ruleset | grep -i 'ct helper'
uname -r
```

## Response checklist

1. **Update the kernel.** Move to the latest stable release of your branch or your distribution's fixed package. Every fix in this post is in the supported stable trees.
2. **Reboot.** The step people forget. A new kernel package does nothing until the machine boots into it, and live patching services do not cover every one of these fixes. Confirm with `uname -r` afterwards.
3. **Unload what you do not use.** If nothing needs the SIP helper, the IPVS FTP helper, GTP, MCTP or 802.15.4, unload the modules and block them with `install <module> /bin/false` in `/etc/modprobe.d/`.
4. **Restrict USB on exposed hardware.** Use USBGuard or an equivalent allow list on servers, kiosks and appliances so an unknown network adapter cannot bind to a driver.
5. **Limit conntrack helpers to the traffic that needs them.** Attach the SIP helper with explicit `ct helper` rules for the VoIP addresses and ports you serve instead of globally.
6. **Restrict DCB queries if you run i40e or ice.** Until patched, unprivileged users can read one stack byte per DCB reply. Containers and multi-tenant hosts should not expose the host network namespace.

Relevant MITRE ATT&CK techniques: T1190 (Exploit Public-Facing Application) for the SIP and IPVS parser bugs, T1200 (Hardware Additions) for the malicious USB adapter, T1499.004 (Endpoint Denial of Service: Application or System Exploitation) for the 802.15.4 crash and the GTP and MCTP leaks, and T1068 (Exploitation for Privilege Escalation) as the class the local use-after-free bugs belong to.

## Patch status

All 13 fixes are merged in mainline and have been backported to the supported stable branches. If you run Linux on a NAT gateway, a VoIP firewall, an IPVS load balancer, an Open vSwitch host, a mobile core, or embedded devices with USB Ethernet, Qualcomm Bluetooth or 802.15.4 radios, update to the latest stable release of your branch. Each CVE record lists the exact fixed versions.
