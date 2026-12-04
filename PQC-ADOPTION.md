# Post-quantum key exchange adoption — 2026-12-03

**An estimated 66.7% of reachable endpoints in the top 1M offer a post-quantum key exchange group (95% CI 61.1–72.4).**

Site names are not shown, to protect the sites that were measured. Each site has a number in their place, such as `site-0001`, and the same number in the data published with this report. What a server offers can be seen by anyone who connects to it, and a list of names would still single sites out over something each of them can fix.

## The divide is over who decides the configuration

| Terminator is | Post-quantum | 95% CI | Endpoints |
|---|---|---|---|
| A CDN that sets the default | **93.5%** | 91.1–95.3 | 537 |
| A load balancer or proxy the operator configures | **33.3%** | 20.2–49.7 | 36 |
| A server the operator runs | **25.3%** | 19.4–32.2 | 174 |

A factor of 3.7 between the two ends. This is the result that matters, and it is not a statement about security maturity: almost nobody in either group made a decision about post-quantum cryptography. One group is covered because their CDN changed a default on their behalf; the other is exposed because nobody changed anything. Adoption so far has been delivered *to* operators rather than undertaken *by* them.

The middle row is the one worth dwelling on. A load balancer or WAF is managed infrastructure, so it is easy to assume it is somebody else's problem — but its TLS policy is the customer's to set, and these sit far closer to the self-hosted figure than to the CDN one. Being on managed infrastructure is not the same as being migrated by it.

The same reading explains why rank barely matters. Adoption runs 80% in the 1-1k band and 66% in the 100k-1M band — a spread of 13 points across three orders of magnitude of traffic. A small site on a CDN's free tier is about as protected as one of the largest sites on the internet, and a self-hosted server is exposed at either end.

## Why this matters

Confidentiality is retroactive. Traffic recorded today from an endpoint without a post-quantum group can be decrypted whenever a sufficient quantum computer arrives, and upgrading afterwards does not protect copies already taken. The 2 December 2026 NSA/CISA/ONCD advisory names this as its reason for urgency: *"Adversaries are already collecting encrypted information to decrypt once the capabilities become available."*

Authentication is different. A forged signature has to be used live, so weak certificate algorithms are urgent rather than retroactive — but they are also the slower half of the migration, needing reissued certificates and a trust anchor that is itself no longer vulnerable.

## Method

Supported groups are enumerated by sending one TLS 1.3 ClientHello per candidate group with an empty `key_share`, so a server that supports the group must answer with a HelloRetryRequest naming it. That probe carries no key share at all, so there is nothing it could decrypt. It does not use the local TLS library, which matters because ML-KEM needs OpenSSL 3.5+ or Go 1.24+ and a scanner limited to what its own stack supports would be useless for this job.

A few choices do most of the work in making the numbers trustworthy:

1. **Redirects are followed before measuring.** Measuring a bare apex understates readiness badly. In this run 52 sites answered nothing newer than TLS 1.2 at the apex while the host they redirect to negotiates TLS 1.3. An earlier version of this survey judged a government site by its redirector and reported it as unable to migrate, which was wrong. Nor is the target always `www`. Each hop is recorded by the scan, and left out of what is published because a hop is a name.

   A redirect that leaves the site is not followed. A browser would go on, but the destination may be another organisation's host, and for some sites it depends on the country the request comes from: following it would attribute one operator's cryptography to another and write where the survey was run from into its own data. The host that was asked for is measured instead. 85 of the 804 endpoints measured in the random sample answer that way, 30 of them without a hybrid group.
2. **A negative has to be earned.** "No hybrid group" says something about a server only if the probe works on that server and the server answered it. So each endpoint recorded without one is recorded on one of three grounds, and the ground is stored with the row as `pq_basis`. Of the 247 here:

   - **159 refused.** Every hybrid group was turned down with an answer of its own, and the identical probe for a classical group was accepted. That second probe is the control: it shows the method works on that server.
   - **83 negotiate nothing newer than TLS 1.2** in an ordinary handshake, made twice. They cannot carry a hybrid group at all.
   - **5 said nothing, and then chose.** They gave no answer whatever to a hello offering only a hybrid group, five times, while accepting the control both before and after. Some TLS stacks drop a hello whose only group they do not recognise instead of refusing it. Sent a browser's hello, which carries a classical key share next to the hybrid one, each of them answered and took the classical share.

   One further endpoint completes a TLS 1.3 handshake and still told the probe nothing that can be read: it would not answer even for the classical groups every server has, or answered neither the bare probe nor a browser's hello. Nothing was learned about its key exchange, so it is counted as not measured and is in no percentage here.

   An earlier version of this survey recorded a negative whenever no hybrid probe succeeded, and took one refusal as an answer for every group. Lost connections became findings: about a dozen endpoints that do offer a hybrid group, two national government sites among them, were published as not offering one.
3. **A positive has to hold for a browser.** The probe shows that a server will accept a hybrid group when nothing else is on offer. A browser offers a classical key share beside the hybrid one, and a server is free to take that instead. So every endpoint that accepted a hybrid group was also sent a browser's hello: X25519MLKEM768 and x25519 both offered, the hybrid first, with a key share for each. Neither share can be used. The ML-KEM half is a well-formed key that no private key stands behind, and the x25519 half is a real public value whose private half is discarded as it is made, so the handshake cannot be completed and nothing is decrypted. The x25519 value has to be a real one. An earlier run sent random bytes in its place, some TLS stacks check that the value is a point on the curve, and fifteen endpoints that do offer the hybrid group refused that hello with an alert. Of the 781 endpoints that accepted a hybrid group, 778 took the hybrid share, 0 took the classical one and 3 gave that hello no answer.
4. **A verdict is about an address, and a name can have several.** Each host is pinned to one address, and everything above is said about that one. A browser sent to the same name may be given another. So every other address in the resolver's answer, up to 7 of them, was sent one browser's hello. 596 names answered from more than one address, and at 2 of them the addresses disagree: some offer the hybrid group and some do not. Those are listed further down. The figures in this report count each name by the address that was measured.
5. **A target that fails is tried again**, with only a few others in flight. A survey run at speed from an ordinary connection drops some handshakes, and a dropped handshake is not an unreachable site. In this run 201 targets failed in the main pass and 4 of them answered on the second attempt.
6. **Terminators are attributed from ranked evidence**, not from one header. DNS delegation and load-balancer cookies cannot be stripped the way `Server` can; every attribution carries the evidence that produced it and a confidence level.
7. **Names are resolved by a public resolver, and each host is pinned to one address.** The resolver an access network hands out answers for some names itself. An earlier run of this survey asked it, was pointed at the provider's notice page in place of two sites, and reported one of them, a large exchange that offers a hybrid group, as unable to migrate at all. Addresses now come from `dns.google` over HTTPS, every connection made for a host goes to the address it was resolved to, and each row records whether the server presented a certificate covering its name.

Further checks address what a single pass cannot: whether the result depends on where the survey was run from, whether an endpoint behind a capable edge is actually using the capability, and whether a real browser sees what the probe saw. Each has its own section below.

## Population estimate

Drawn from tranco-94LZ2.csv with seed 20261203: 250 domains per rank band, sampled without replacement. Bands are weighted by their true size for the overall figure, so the long tail is not over-represented by the equal allocation that gives the small bands their precision.

Adoption is measured among **reachable** endpoints. Non-response is not random here — a parked domain deep in the tail differs systematically from a live one — so the reachable share is reported per band and the estimate claims only to describe reachable endpoints, not all registered domains.

### Reproducing this

The source list is permanently addressable, so the random draw can be repeated exactly:

```sh
curl -o tranco.csv https://tranco-list.eu/download/94LZ2/1000000
kemspotter --sample tranco.csv --regional --per-band 250 --seed 20261203 \
       --markdown report.md --json-out rows.json
```

The hand-picked list is a list of names and is not published, so that sample cannot be drawn again by anyone else. Every row behind every number here is in `survey.json` with its name hidden, including the per-region outcomes, so the analysis can be re-checked without rescanning anyone:

```sh
kemspotter --from-json survey.json --markdown report.md
```

| Rank band | Population | Post-quantum | 95% CI | Sampled | Reachable |
|---|---|---|---|---|---|
| 1-1k | 1000 | 79.7% | 73.1–84.9 | 250 | 177 (71%) |
| 1k-10k | 9000 | 74.0% | 67.5–79.6 | 250 | 200 (80%) |
| 10k-100k | 90000 | 69.6% | 63.0–75.5 | 250 | 204 (82%) |
| 100k-1M | 900000 | 66.4% | 59.9–72.2 | 250 | 223 (89%) |
| **weighted total** | 1000000 | **66.7%** | **61.1–72.4** | 1000 | 804 |

The 196 that were not measured: the name did not resolve (140), the connection timed out (38), the connection was refused (9), the connection was dropped (5), no TLS handshake completed (3), an ordinary handshake completed but the probe was not answered (1).

16 of the 804 reachable endpoints presented a certificate that does not cover their own name. Those are parked domains and default virtual hosts for the most part: something answers on port 443, but not a site a browser would load without a warning. They are counted above, because the question is what the server at that name negotiates. Leaving them out gives 67.7% (95% CI 62.1–73.3), so the estimate does not depend on the choice.

459 of the reachable endpoints answered from more than one address, and at 2 of those the addresses disagree. The estimate counts each name by the address measured. Counting such a name only when every address offers a hybrid group gives 66.7%, and counting it when any address does gives the same figure to one decimal place.

## By sector

From the curated sample: 245 endpoints chosen to make sector comparison possible. This is a purposive sample, deliberately weighted towards large and consequential organisations, so it supports comparison between sectors but not a claim about the web as a whole.

| Sector | Post-quantum | 95% CI | Endpoints |
|---|---|---|---|
| blockchain | 100% | 80–100 | 15 |
| news | 100% | 80–100 | 15 |
| ai | 100% | 76–100 | 12 |
| retail | 100% | 76–100 | 12 |
| telecom | 100% | 68–100 | 8 |
| big-tech | 93% | 77–98 | 28 |
| security | 93% | 69–99 | 14 |
| cloud | 90% | 60–98 | 10 |
| payments | 90% | 60–98 | 10 |
| banking | 88% | 73–95 | 33 |
| government | 86% | 67–95 | 22 |
| healthcare | 83% | 55–95 | 12 |
| privacy | 83% | 55–95 | 12 |
| education | 79% | 52–92 | 14 |
| dev-infra | 78% | 59–89 | 27 |

## What answered, and who has to act

From the random sample. Post-quantum readiness is overwhelmingly a property of whatever terminates TLS: an edge that enables a hybrid group covers every site behind it at once, while a self-hosted server has to be upgraded by hand. The table at the top compares those kinds. This report gives no rates by named provider or product.

**Who has to act.** Some tables below name the service or software that answered for an endpoint. The name shows where the setting lives. It is no verdict on that company or product. Where an endpoint lacks a hybrid group, the fix is in most cases the site operator's to make: a self-hosted server and a load balancer are configured by whoever runs them, and for endpoints behind a CDN the next section sorts the cases by who can fix them. The name itself is inferred from public signals and can be wrong for an endpoint.

Terminator identified at high confidence for 494 of 804 reachable endpoints; 57 (7%) could not be identified at all.

## A managed edge is a capability, not a guarantee

47 of the 732 endpoints behind a CDN or platform edge offer no post-quantum group (both samples, deduplicated). "Put it behind a CDN" is therefore not the whole instruction. The exceptions fall into groups that need different people to act:

| What is in the way | Endpoints | Who can fix it |
|---|---|---|
| TLS is capped below 1.3, on an edge that negotiates a hybrid group for nearly all of its other customers | 23 | The customer, with one setting |
| TLS 1.3 is on and the hybrid group is still absent, on such an edge | 4 | The customer or the provider: an opt-out, or a platform the default has not reached |
| Too few endpoints on that provider to tell | 20 | Unknown |

Hybrid key exchange is a TLS 1.3 feature, so an edge's default is judged on its TLS 1.3 endpoints alone. An edge counts as offering the hybrid group by default when the 95% lower bound on the rate among those endpoints clears 75%, and as leaving it off when the upper bound is under 50%: bounds rather than point estimates, so that three endpoints out of three do not count as proof. Nothing is said of an edge with fewer than 10 TLS 1.3 endpoints in the sample. These are readings of the sample, not of anyone's documentation, and this report does not list them by provider.

### 23 endpoints are one setting away

Each of these sits behind an edge that already negotiates a hybrid group for nearly every other customer, and negotiates no higher than TLS 1.2 itself. Nothing needs to be deployed, bought or upgraded: the capability is there and a protocol ceiling is switching it off. Of everything in this report, this is the cheapest list to clear.

| Endpoint | Measured host | Edge |
|---|---|---|
| site-0509 | another host of the site | AWS CloudFront |
| site-0017 | another host of the site | Akamai |
| site-0034 | another host of the site | Akamai |
| site-0128 | another host of the site | Akamai |
| site-0163 | another host of the site | Akamai |
| site-0349 | another host of the site | Akamai |
| site-0516 | another host of the site | Akamai |
| site-1051 | another host of the site | Akamai |
| site-0410 | — | Cloudflare |
| site-0543 | another host of the site | Cloudflare |
| site-0882 | another host of the site | Cloudflare |
| site-0883 | — | Cloudflare |
| site-0884 | another host of the site | Cloudflare |
| site-1143 | — | Cloudflare |
| site-1145 | — | Cloudflare |
| site-0113 | another host of the site | Fastly |
| site-0115 | — | Fastly |
| site-0135 | another host of the site | Fastly |
| site-0206 | another host of the site | Fastly |
| site-0424 | another host of the site | Fastly |
| site-0915 | another host of the site | Fastly |
| site-1159 | another host of the site | Fastly |
| site-1163 | — | Fastly |

Where the provider's documentation was read, the setting is:

- **Akamai.** Akamai enables post-quantum key exchange between clients and the edge by default; the "PQC client to edge" behavior switches it off per property. It needs TLS 1.3 to be enabled in the certificate's deployment settings. Enable TLS 1.3 in the deployment settings of the certificate this hostname uses. ([documentation](https://techdocs.akamai.com/property-mgr/docs/pqc-client-to-edge))
- **Cloudflare.** Cloudflare negotiates hybrid post-quantum key agreement with visitors on every zone, on every plan, with no setting to turn on. It is a TLS 1.3 feature. Turn TLS 1.3 on for the zone (SSL/TLS, Edge Certificates, TLS 1.3). Nothing else needs deploying. ([documentation](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/))

For the other providers the default is inferred from the sample alone, and the setting is whatever caps the endpoint's TLS version.

### 4 endpoints have TLS 1.3 and still no hybrid group

Same kind of edge, and here the protocol is not the obstacle. The likely explanations are an explicit opt-out, a legacy platform or certificate type the default has not reached, or a second device in front of the one identified. These are worth a support ticket rather than a guess.

| Endpoint | Measured host | Edge |
|---|---|---|
| site-0226 | another host of the site | AWS CloudFront |
| site-0152 | another host of the site | Akamai |
| site-0371 | another host of the site | Akamai |
| site-0907 | another host of the site | Cloudflare |

## 83 endpoints cannot migrate at all

Both samples combined, deduplicated. Hybrid key exchange is a TLS 1.3 feature. These endpoints negotiate no higher than TLS 1.2 on the canonical host a browser reaches, so post-quantum cryptography is not a configuration change away — it needs a protocol upgrade first. US federal systems face a key-establishment deadline of 31 December 2030.

These are measured after redirect resolution, so a legacy apex in front of a modern site does not appear here. The Terminator column shows where the setting lives, and the protocol version is the operator's to raise (see *Who has to act* above).

| Endpoint | Measured host | Sector | Terminator | Confidence |
|---|---|---|---|---|
| site-0206 | another host of the site | privacy | Fastly | high |
| site-0163 | another host of the site | healthcare | Akamai | high |
| site-0162 | another host of the site | government | unidentified | none |
| site-0128 | another host of the site | education | Akamai | high |
| site-0135 | another host of the site | education | Fastly | medium |
| site-0113 | another host of the site | dev-infra | Fastly | high |
| site-0115 | — | dev-infra | Fastly | medium |
| site-0017 | another host of the site | banking | Akamai | high |
| site-0034 | another host of the site | banking | Akamai | high |
| site-0045 | another host of the site | banking | unidentified | none |
| site-0349 | another host of the site | rank 1-1k | Akamai | high |
| site-0378 | another host of the site | rank 1-1k | Apache (self-hosted) | low |
| site-0410 | — | rank 1-1k | Cloudflare | high |
| site-0424 | another host of the site | rank 1-1k | Fastly | high |
| site-0441 | — | rank 1-1k | other (fewer than 10 in the survey) | low |
| site-0455 | — | rank 1-1k | nginx (self-hosted) | low |
| site-0456 | — | rank 1-1k | nginx (self-hosted) | low |
| site-0457 | — | rank 1-1k | nginx (self-hosted) | low |
| site-0470 | — | rank 1-1k | unidentified | none |
| site-0471 | — | rank 1-1k | unidentified | none |
| site-0474 | another host of the site | rank 1-1k | unidentified | none |
| site-0476 | another host of the site | rank 1-1k | unidentified | none |
| site-0509 | another host of the site | rank 100k-1M | AWS CloudFront | high |
| site-0513 | another host of the site | rank 100k-1M | AWS ELB | high |
| site-0515 | — | rank 100k-1M | AWS ELB | medium |
| site-0516 | another host of the site | rank 100k-1M | Akamai | high |
| site-0531 | another host of the site | rank 100k-1M | Apache (self-hosted) | low |
| site-0532 | — | rank 100k-1M | Apache (self-hosted) | low |
| site-0533 | — | rank 100k-1M | Apache (self-hosted) | low |
| site-0534 | — | rank 100k-1M | Apache (self-hosted) | low |
| site-0543 | another host of the site | rank 100k-1M | Cloudflare | high |
| site-0639 | — | rank 100k-1M | Envoy | medium |
| site-0659 | another host of the site | rank 100k-1M | other (fewer than 10 in the survey) | low |
| site-0660 | — | rank 100k-1M | other (fewer than 10 in the survey) | low |
| site-0661 | — | rank 100k-1M | other (fewer than 10 in the survey) | low |
| site-0701 | — | rank 100k-1M | nginx (self-hosted) | low |
| site-0702 | another host of the site | rank 100k-1M | nginx (self-hosted) | low |
| site-0703 | another host of the site | rank 100k-1M | nginx (self-hosted) | low |
| site-0704 | another host of the site | rank 100k-1M | nginx (self-hosted) | low |
| site-0705 | — | rank 100k-1M | nginx (self-hosted) | low |
| site-0706 | — | rank 100k-1M | nginx (self-hosted) | low |
| site-0707 | — | rank 100k-1M | nginx (self-hosted) | low |
| site-0708 | — | rank 100k-1M | nginx (self-hosted) | low |
| site-0709 | — | rank 100k-1M | nginx (self-hosted) | low |
| site-0724 | — | rank 100k-1M | unidentified | none |
| site-0725 | — | rank 100k-1M | unidentified | none |
| site-0726 | — | rank 100k-1M | unidentified | none |
| site-0814 | another host of the site | rank 10k-100k | Apache (self-hosted) | low |
| site-0815 | — | rank 10k-100k | Apache (self-hosted) | low |
| site-0820 | — | rank 10k-100k | other (fewer than 10 in the survey) | medium |
| site-0882 | another host of the site | rank 10k-100k | Cloudflare | high |
| site-0883 | — | rank 10k-100k | Cloudflare | high |
| site-0884 | another host of the site | rank 10k-100k | Cloudflare | high |
| site-0915 | another host of the site | rank 10k-100k | Fastly | high |
| site-0926 | another host of the site | rank 10k-100k | other (fewer than 10 in the survey) | medium |
| site-0934 | — | rank 10k-100k | other (fewer than 10 in the survey) | low |
| site-0937 | — | rank 10k-100k | other (fewer than 10 in the survey) | low |
| site-0938 | — | rank 10k-100k | other (fewer than 10 in the survey) | medium |
| site-0957 | another host of the site | rank 10k-100k | nginx (self-hosted) | low |
| site-0958 | — | rank 10k-100k | nginx (self-hosted) | low |
| site-0959 | another host of the site | rank 10k-100k | nginx (self-hosted) | low |
| site-0962 | — | rank 10k-100k | nginx (self-hosted) | low |
| site-0970 | another host of the site | rank 10k-100k | unidentified | none |
| site-0971 | — | rank 10k-100k | unidentified | none |
| site-0972 | — | rank 10k-100k | unidentified | none |
| site-0973 | — | rank 10k-100k | unidentified | none |
| site-0974 | — | rank 10k-100k | unidentified | none |
| site-0975 | — | rank 10k-100k | unidentified | none |
| site-1047 | — | rank 1k-10k | AWS ELB | low |
| site-1051 | another host of the site | rank 1k-10k | Akamai | high |
| site-1073 | — | rank 1k-10k | Apache (self-hosted) | low |
| site-1074 | — | rank 1k-10k | Apache (self-hosted) | low |
| site-1143 | — | rank 1k-10k | Cloudflare | high |
| site-1145 | — | rank 1k-10k | Cloudflare | high |
| site-1159 | another host of the site | rank 1k-10k | Fastly | high |
| site-1163 | — | rank 1k-10k | Fastly | medium |
| site-1188 | — | rank 1k-10k | other (fewer than 10 in the survey) | low |
| site-1205 | — | rank 1k-10k | nginx (self-hosted) | low |
| site-1206 | — | rank 1k-10k | nginx (self-hosted) | low |
| site-1207 | another host of the site | rank 1k-10k | nginx (self-hosted) | low |
| site-1223 | another host of the site | rank 1k-10k | unidentified | none |
| site-1224 | — | rank 1k-10k | unidentified | none |
| site-1225 | — | rank 1k-10k | unidentified | none |

## 52 apex redirectors are weaker than the site they point to

Both samples combined, deduplicated. These domains serve a modern canonical host but keep the apex on a legacy redirector that cannot do TLS 1.3. Every session still begins with a request to that redirector, so the first hop — including the full URL a user typed or followed — is protected by weaker cryptography than everything after it. It is also the cheapest thing on this page to fix.

| Apex (no TLS 1.3) | Redirects to | Also downgrades to http |
|---|---|---|
| site-0016 | another host of the site | **yes** |
| site-0023 | another host of the site | no |
| site-0039 | another host of the site | no |
| site-0042 | another host of the site | no |
| site-0058 | another host of the site | no |
| site-0094 | another host of the site | no |
| site-0105 | another host of the site | no |
| site-0137 | another host of the site | no |
| site-0141 | another host of the site | no |
| site-0144 | another host of the site | no |
| site-0146 | another host of the site | no |
| site-0147 | another host of the site | no |
| site-0152 | another host of the site | no |
| site-0154 | another host of the site | no |
| site-0166 | another host of the site | no |
| site-0167 | another host of the site | no |
| site-0176 | another host of the site | no |
| site-0178 | another host of the site | no |
| site-0180 | another host of the site | no |
| site-0191 | another host of the site | no |
| site-0223 | another host of the site | no |
| site-0238 | another host of the site | no |
| site-0241 | another host of the site | no |
| site-0242 | another host of the site | no |
| site-0320 | another host of the site | no |
| site-0350 | another host of the site | no |
| site-0352 | another host of the site | no |
| site-0353 | another host of the site | no |
| site-0354 | another host of the site | no |
| site-0355 | another host of the site | no |
| site-0362 | another host of the site | no |
| site-0363 | another host of the site | no |
| site-0383 | another host of the site | no |
| site-0384 | another host of the site | no |
| site-0785 | another host of the site | no |
| site-0795 | another host of the site | no |
| site-0798 | another host of the site | no |
| site-0799 | another host of the site | no |
| site-0821 | another host of the site | no |
| site-0827 | another host of the site | no |
| site-0939 | another host of the site | **yes** |
| site-1032 | another host of the site | no |
| site-1033 | another host of the site | no |
| site-1035 | another host of the site | **yes** |
| site-1052 | another host of the site | no |
| site-1081 | another host of the site | no |
| site-1083 | another host of the site | no |
| site-1086 | another host of the site | no |
| site-1128 | another host of the site | no |
| site-1181 | another host of the site | no |
| site-1185 | another host of the site | no |
| site-1215 | another host of the site | no |

## 2 names are served from addresses that disagree

Both samples combined, deduplicated. Each of these names resolves to several addresses, and some of them offer a hybrid group while others do not. Whether a visitor's traffic is protected then depends on which address the visitor is given, and every other figure in this report describes only the address this survey was given. The usual causes are two providers behind one name, or a rollout that has reached part of a fleet.

| Endpoint | Addresses that answered | Offering a hybrid group | The address measured |
|---|---|---|---|
| site-0475 | 5 | 1 | hybrid group |
| site-1222 | 6 | 2 | hybrid group |

## Does a browser see what the probe sees?

The probe is this project's own code, so its verdicts were compared with a complete TLS implementation that had no part in producing them. On 2026-12-03, headless Chrome 158.0.8127.37 was pointed at every host measured here, with scripts disabled and HTTP/3 off, resolving names through `dns.google` as the survey does. What it negotiated with each host was set against the row: a hybrid group where the row says one is offered and chosen, a classical group where it says not, TLS 1.2 where it says nothing newer was found.

| Sample | Hosts | Answered the browser | Agreed with the probe | Differed |
|---|---|---|---|---|
| Curated | 244 | 243 | **243** (100.0%) | 0 |
| Random | 804 | 780 | **779** (99.9%) | 1 |

A host that did not answer the browser is one that resets or stalls an automated browser, or whose certificate the browser would not accept. Nothing is concluded from those.

The one difference is at a name whose addresses are recorded above as disagreeing with each other. The browser and the survey were given different addresses of the same name, and each reported its own correctly.

The same run shows where the method stops. A browser follows every redirect, and this survey stops at one that leaves the site. From 88 of the hosts the browser was sent on to a different site. At 10 of those the destination offered a hybrid group though the host measured does not, and at 3 it was the other way round. From 24 more it was sent to another host of the same site that the survey had not followed it to, and in every such case the answer there was the same.

Only these counts are kept. The per-host results include where the browser was finally sent, which for some sites depends on the country it asked from. The check is `validate/browsercheck.js`. It needs the rows with their names, which are not published.

## Does the answer depend on where you ask from?

Every measurement above was made from one network. A large provider answers each client from an edge near that client, so the fair objection is that the same survey run from another continent might have met differently configured servers. That was tested rather than left as a caveat.

Providers choose the edge a visitor is sent to in three ways, and each needs a different test:

1. **By the visitor's network.** The provider's name server is told which subnet the question is asked on behalf of (EDNS Client Subnet, RFC 7871) and answers for that subnet. Tested by asking `dns.google` about each endpoint on behalf of a published cloud subnet in each of 9 regions.
2. **By where the visitor's resolver is.** The name server ignores the subnet and answers for the location of the resolver that asked. Tested by asking public resolvers that are themselves located in 13 cities, over DNS-over-HTTPS (RFC 8484).
3. **By routing (anycast).** Every location shares one address and the network delivers each visitor to the nearest one. No name server is involved, so there is nothing to ask, and from one network only one location can be reached. This check cannot test those endpoints, and they are counted separately below.

An endpoint counts as regional only when regions were actually handed different addresses. A name server marking its answer as specific to a subnet is not taken as evidence: several anycast providers do that while giving every subnet the same address. Each endpoint was asked about from the 9 subnets and from 3 of the cities. Where the subnets all received one answer and the cities did not, the remaining cities were asked as well and the subnet answers set aside, because they are then a single observation repeated 9 times.

Where regions were handed different addresses, one address per region was probed directly: the same empty-`key_share` ClientHello, sent to that address with the site's name as SNI. Which groups a server negotiates is configured per server and per site name, not per client, so this reaches the configuration a visitor there would meet without being there. Only the outcome per region is stored. The addresses are not.

| | Endpoints |
|---|---|
| Checked (both samples, deduplicated) | 1028 |
| Regions are handed different addresses | 402 (39%) |
| — every regional edge agreed with the original measurement | 396 |
| — at least one regional edge disagreed | 3 |
| — no regional edge gave a definitive answer | 3 |
| Every region is handed the same addresses | 626 (61%) |

Across the 402 endpoints whose regions are handed different addresses, 3766 distinct regional edges were probed. 3739 gave a definitive answer and **3735 of those (99.9%) matched the original measurement**; 27 did not answer definitively and are counted as neither.

### 3 endpoints answer differently in different regions

For these, whether a visitor gets post-quantum key exchange depends on where the visitor is. The original measurement is one row of the truth, not the whole of it.

| Endpoint | Edge | Original measurement | Regions offering a hybrid group | Regions not offering one |
|---|---|---|---|---|
| site-0347 | AWS ELB | no hybrid group | sa-east | na-east, na-west, eu-west, eu-central, ap-northeast, ap-south, ap-southeast, af-south, us-nyc, de-fra, jp-nrt |
| site-0411 | Cloudflare | hybrid group | eu-west, eu-central, ap-northeast, ap-south, ap-southeast, sa-east, af-south, de-fra, jp-nrt | na-east, na-west, us-nyc |
| site-0475 | unidentified | hybrid group | eu-west, eu-central, ap-northeast, ap-south, ap-southeast, af-south, de-fra, jp-nrt | na-east, na-west, sa-east, us-nyc |

### 4 endpoints are served by different providers in different regions

A second way the vantage point matters: the name resolves to one company's edge in some regions and another's elsewhere, so even the terminator attributed above is the one seen from where the survey ran.

| Endpoint | Providers seen across regions | Regional edges offering a hybrid group |
|---|---|---|
| site-0051 | Akamai, Fastly | 5 of 5 |
| site-0197 | Cloudflare, Fastly | 4 of 4 |
| site-0217 | AWS CloudFront, Akamai | 5 of 5 |
| site-0347 | AWS CloudFront, AWS ELB | 1 of 2 |

### What this does not settle

- **Anycast.** 626 endpoints are handed the same addresses in every region. Some are simply hosted in one place, where there is nothing to vary. The rest are on anycast networks, where every location shares one address and the network decides which location answers; 376 of them sit behind a managed edge. From a single network only one of those locations can ever be reached, so this check is silent about the others, and only the same sample measured from other networks could speak for them. The draw is published and seeded for that reason.
- **The regions are approximations.** A cloud subnet or a public resolver in a region stands in for a visitor there. A provider that steers by network rather than geography may send a residential connection in the same city somewhere else.
- **The probes still leave from one network.** Each regional edge is reached directly, but the connection arrives from where the survey ran. An edge that chose its key exchange groups by the client's address would not be caught. That is not how TLS is normally configured, and it is not excluded.
- **One day.** Both passes describe the day they ran.

| Region code | Stands for | How it was asked |
|---|---|---|
| na-east | North America, east (N. Virginia) | client subnet `3.80.0.0/24` via `dns.google` |
| na-west | North America, west (Oregon) | client subnet `34.208.0.0/24` via `dns.google` |
| eu-west | Europe, west (Ireland) | client subnet `34.240.0.0/24` via `dns.google` |
| eu-central | Europe, central (Frankfurt) | client subnet `3.120.0.0/24` via `dns.google` |
| ap-northeast | Asia Pacific, north-east (Tokyo) | client subnet `13.112.0.0/24` via `dns.google` |
| ap-south | Asia Pacific, south (Mumbai) | client subnet `13.232.0.0/24` via `dns.google` |
| ap-southeast | Asia Pacific, south-east (Sydney) | client subnet `13.210.0.0/24` via `dns.google` |
| sa-east | South America (Sao Paulo) | client subnet `18.228.0.0/24` via `dns.google` |
| af-south | Africa (Cape Town) | client subnet `13.244.0.0/24` via `dns.google` |
| us-nyc | New York | public resolver located there, `us-nyc.doh.sb` |
| de-fra | Frankfurt | public resolver located there, `de-fra.doh.sb` |
| jp-nrt | Tokyo | public resolver located there, `jp-nrt.doh.sb` |
| us-chi | Chicago | public resolver located there, `us-chi.doh.sb` |
| us-sjc | San Jose | public resolver located there, `us-sjc.doh.sb` |
| ca-yyz | Toronto | public resolver located there, `ca-yyz.doh.sb` |
| uk-lon | London | public resolver located there, `uk-lon.doh.sb` |
| nl-ams | Amsterdam | public resolver located there, `nl-ams.doh.sb` |
| sg-sin | Singapore | public resolver located there, `sg-sin.doh.sb` |
| au-syd | Sydney | public resolver located there, `au-syd.doh.sb` |
| in-blr | Bengaluru | public resolver located there, `in-blr.doh.sb` |
| kr-sel | Seoul | public resolver located there, `kr-sel.doh.sb` |
| hk-hkg | Hong Kong | public resolver located there, `hk-hkg.doh.sb` |

## Caveats

- A hybrid group means recorded traffic stays safe even if the elliptic-curve half falls, because the ML-KEM half carries the security independently. That is why it is the highest-value single change available.
- This measures **key exchange only**. Certificate chains are still almost universally classical.
- **No site is named.** Adoption status can be seen by anyone with `openssl s_client` and is not remotely exploitable today, but the names are withheld all the same, to protect the sites. Hiding a name is not anonymity: a row still says which sector a site is in and who serves it, and for a company that runs its own network that can be enough for someone who knows it to recognise it. Exploitable misconfiguration is never published per site, named or numbered.
- Which hosts belong to one site is decided by a rule of thumb and a short list, not the full Public Suffix List. A registry suffix that both miss makes its registrants look like one site, and a redirect from one of them to another would be followed. The rule covers the second-level labels registries commonly use under a country code.
- A host that sends browsers on to a different site is measured as it stands. For such a host the row describes the redirector, which carries the first request of a visit, and says nothing about the site the visitor ends up on.
- Rank bands come from a single day's list. Tranco aggregates 30 days across five providers, which makes it stable, but rank is still a proxy for importance.
- The unit of analysis is a **TLS endpoint**, not an organisation or a website. A ranked domain list contains a great deal of infrastructure — CDN, API and ad-serving hostnames — which are legitimate endpoints but are not sites anyone visits, and which inherit their operator's configuration wholesale. That inflates the apparent adoption of large operators relative to a sample of distinct organisations, and it is part of why the sector table above is drawn from the curated sample instead.
- One organisation can appear as several endpoints with different answers. The apex and canonical host are reported as one row here, but a login host or API subdomain may well differ from both.
- The headline figures come from a **single network vantage point**. The regional check above bounds how much that matters where it can be tested: of 3739 regional edges that answered, 99.9% matched the original measurement. It cannot speak for the other locations of anycast networks, nor for another day. A re-run of the published sample from other networks is the only complete answer.
- Connections were made over IPv4. An endpoint's IPv6 configuration is not necessarily the same.
- Resolving names through a public resolver stops the access network answering in a site's place. It does not stop interference on the path: a network that resets connections by server name makes those sites unreachable from it, which appears here as non-response rather than as a wrong answer.
- The first probe asks what a server is *willing* to negotiate, with a small ClientHello and no key share. Endpoints that accepted were then sent a hello of the size a post-quantum browser sends, and answered it from this network. A network whose own middleboxes mishandle that larger hello is a problem on the client's side of the connection, and nothing here measures it.
- **What is stored about each endpoint is deliberately reduced.** A published row has no name, no exact rank, no redirect chain, no address and no error text. It keeps the provider that was identified and how sure that is, and leaves out the signals the identification was computed from, because for a company that runs its own network those signals carry its domain. So the attributions here cannot be re-derived from the published rows, and everything else in this report can.
