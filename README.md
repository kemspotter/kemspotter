# kemspotter

![kemspotter: is your server ready for the post-quantum web?](.github/banner.png)

> **Found a wrong result or a fault?** The source is open.
> [Report it](https://github.com/kemspotter/kemspotter/issues), or read the
> code and send a fix. [CONTRIBUTING.md](CONTRIBUTING.md) says how.

**Is the traffic to your server being recorded today, to be decrypted later?**

A large enough quantum computer would undo the key exchange that protects
almost every connection on the web. None exists yet, and encrypted traffic can
be recorded now and opened when one does. The fix is a hybrid key exchange,
which adds a quantum-resistant half (ML-KEM) beside the classical one. Browsers
already offer it. `kemspotter` tells you whether a server answers in kind.

It is one small program with no dependencies. Its question about the new key
exchange is the first message of a TLS handshake: it reads the reply and hangs
up before any key is agreed. To find the server a visitor really reaches, and
to read its certificate, it also makes the request and the handshake that any
browser makes. It never logs in, and it asks for nothing that the server does
not hand to every visitor.

```
$ kemspotter example.com

example.com:443  grade B
----------------------------------------------------------------
  terminator: Cloudflare (high confidence: header Cf-Ray; Server: cloudflare)
  addresses: 2 of the 2 that answered for this name offer a hybrid group
  harvest exposure: none. traffic recorded today is not retroactively decryptable

  key exchange offered
    + X25519MLKEM768         ML-KEM-768 with X25519; RFC 10024. The NSA advisory points here for hybrids.
    ~ secp384r1 (P-384)      Not flagged by the advisory. Usable as a bridge, but still quantum-vulnerable.
    ! x25519                 256-bit curve. Excluded from the advisory's approved list; inferred to be weakened.
    ...

  findings
    + Post-quantum key exchange available
    ! Certificate chain is not quantum-resistant
    ...
```

This repository holds the scanner, a survey made with it, and the full data
behind that survey.

## Get it

**Prebuilt programs** for Windows, macOS and Linux are attached to each
[release](../../releases/latest). Download the archive for your system, unpack
it, and run `kemspotter` from a terminal.

| System | File |
|---|---|
| Windows, Intel or AMD | `kemspotter-windows-amd64.zip` |
| Windows on ARM | `kemspotter-windows-arm64.zip` |
| macOS, Apple silicon (M1 and later) | `kemspotter-macos-arm64.tar.gz` |
| macOS, Intel | `kemspotter-macos-amd64.tar.gz` |
| Linux, x86-64 | `kemspotter-linux-amd64.tar.gz` |
| Linux, ARM64 | `kemspotter-linux-arm64.tar.gz` |

The programs are not signed with a paid developer certificate, so the first
run needs one extra step on two systems:

- **macOS** refuses a downloaded program it cannot check with Apple. Clear the
  download mark once: `xattr -d com.apple.quarantine ./kemspotter`
- **Windows** may show a SmartScreen notice. Choose *More info*, then *Run
  anyway*.

`SHA256SUMS` in the same release lists the checksum of every archive.
Compare before you run: `sha256sum -c SHA256SUMS` on Linux,
`shasum -a 256 -c SHA256SUMS` on macOS, `Get-FileHash <file>` in PowerShell.

**From source**, with Go 1.23 or newer:

```sh
git clone https://github.com/kemspotter/kemspotter
cd kemspotter
go build -o kemspotter ./cmd/kemspotter
```

## Use it

```sh
# one server, or several
kemspotter example.com
kemspotter --retain-years 25 intranet.example:8443
kemspotter --json example.com example.org

# a survey of a list you chose: one "domain,sector" pair on each line
kemspotter --survey targets.csv --markdown report.md

# a random sample from a ranked list, for a figure about the whole list
kemspotter --sample tranco.csv --per-band 250 --seed 20261203

# both, with the check from other regions, written out as report and data
kemspotter --survey targets.csv --sample tranco.csv --regional \
           --markdown report.md --json-out rows.json

# redo the analysis from stored data, scanning nobody
kemspotter --from-json rows.json --markdown report.md

# the same, with every site numbered instead of named, for publishing
kemspotter --from-json rows.json --hide-names --markdown report.md --json-out public.json
```

`--retain-years` is how long the data behind that server has to stay
confidential. It sets the exposure window, because a payments API and a status
page do not carry the same risk from the same configuration.

A host named on the command line is resolved the way your machine resolves
everything, so hosts inside a private network work. A survey asks a public
resolver instead (`--dns`, `--resolver`), because its rows are published.

### Grades

| | |
|---|---|
| **A** | Hybrid key exchange, and nothing flagged in the certificate chain |
| **B** | Hybrid key exchange, with flagged algorithms in the chain |
| **C** | TLS 1.3 without a hybrid exchange a visitor can count on |
| **D** | No hybrid exchange in use, and a flagged curve among the classical groups offered |
| **F** | No TLS 1.3, so no hybrid exchange is possible as configured |

A server that accepts the hybrid group and then prefers a classical one when a
browser offers both is graded as if it had none. So is a name where only some
of its addresses offer it.

Under a result the program lists what grade A takes, what the server already
has of it, and what to do about the rest. The web page shows the same list.

### Fixing what it finds

| Software | What it takes |
|---|---|
| nginx on OpenSSL 3.5+ | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` |
| Apache httpd on OpenSSL 3.5+ | `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1` |
| HAProxy | `ssl-default-bind-curves X25519MLKEM768:X25519:secp256r1` |
| OpenSSL 3.5+, Go 1.24+, Caddy 2.10+ | On by default. Look for a pinned list of curves or `CurvePreferences`. |
| Behind a CDN or load balancer | Check the TLS policy. A minimum version below 1.3 on an old policy holds everything back. |

### In a build pipeline

`--fail-below` turns the grade into an exit status, so a pipeline can stop a
release, or a scheduled job can raise an alarm, when a server loses its hybrid
key exchange.

```sh
kemspotter --fail-below B www.example.com api.example.com
```

The status is 0 when every server grades B or better, and 1 when one grades
lower or cannot be measured. Each server that fails is named on standard
error. `--json` gives the same result in a form a script can read.

As a weekly job on GitHub Actions:

```yaml
name: post-quantum check
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Get kemspotter
        run: |
          base=https://github.com/kemspotter/kemspotter/releases/latest/download
          curl -sSfLO "$base/kemspotter-linux-amd64.tar.gz"
          curl -sSfLO "$base/SHA256SUMS"
          sha256sum --ignore-missing -c SHA256SUMS
          tar -xzf kemspotter-linux-amd64.tar.gz
      - name: Check the servers
        run: ./kemspotter-linux-amd64/kemspotter --fail-below B www.example.com api.example.com
```

A server inside a private network can be checked the same way from a runner
that can reach it.

### As a web page

`--serve` runs a small web page with one box. A visitor types a website's
name and sees what the scanner finds. It is the same measurement, for people
who will never open a terminal. The project runs one at
<https://checker.kemspotter.com/>. To run your own:

```sh
kemspotter --serve 127.0.0.1:8080
```

Under the grade the page lists every grade with the site's place among them,
and what an A takes with what the site already has of it. [`ladder.go`](internal/scan/ladder.go) works
that list out beside the grade, and a test holds the two together. The page
then says what to change, and lists everything the
check saw: each key exchange group the site agreed to, what the site does
with TLS 1.2, 1.1 and 1.0 and with an RSA key exchange, the certificates it
sent with their dates, and what answers for it. The questions about older
versions are asked by the page only, with one more connection each. They do
not change the grade.

Put a reverse proxy that speaks HTTPS in front of it, and say how many
proxies there are, so that visitors are told apart by the address the proxy
saw:

```sh
kemspotter --serve 127.0.0.1:8080 --behind-proxies 1
```

Tell it the address visitors use as well, and the page carries what a search
engine and a link preview need: its canonical address, the picture a shared
link shows, a description of itself as data, and a sitemap.

```sh
kemspotter --serve 127.0.0.1:8080 --behind-proxies 1 --public-url https://check.example.com/
```

A link that carries a site's name (`?host=`) is marked as not to be indexed,
so a search engine lists the checker and leaves out the sites people looked
up.

Run this way the program is pointed by strangers, so it is careful about
three things.

- **Where it connects.** Public addresses only, on ports 443 and 80. Private,
  loopback and link-local addresses are refused on every connection, after
  the name has been resolved, so neither a redirect nor a changed DNS answer
  gets round the rule. The box takes names, never bare addresses.
- **How often.** One visitor may start six checks a minute. Four sites are
  asked at a time, and an answer is reused for ten minutes, so the page
  cannot be turned into a way of pestering somebody's server.
- **What it keeps.** Nothing is written to disk and no request is logged.
  Answers and the counters behind the limits live in memory and expire.

`GET /api/check?host=example.com` returns the result as JSON, in the form
`--json` prints. `--allow-origin https://www.example.com` lets the pages of
one other site call it. The page and its two files are in `web/`.

`--pinned` puts searches to try under the box, eight at most. Each is a
button that fills the box and runs the check.

```sh
kemspotter --serve 127.0.0.1:8080 --pinned example.com,example.org
```

### As a browser extension

`extension/` holds a Chrome extension that checks the site in the current
tab. Press its button and it shows the grade. A switch turns on checking of
every site you visit, and it is off until you turn it on.

An extension cannot send the hellos the check is made of, so it asks a
checker started with `--serve` and shows the answer: the project's own, at
<https://checker.kemspotter.com/>, unless you give it another. The one thing
it sends is the site's name. It is not in the Chrome Web Store. To use it,
load the `extension` folder at `chrome://extensions` with Developer mode on. [`extension/README.md`](extension/README.md) has the
steps, what the extension sends, and each permission it asks for.

## What the survey found

[**PQC-ADOPTION.md**](PQC-ADOPTION.md), measured on 3 December 2026: a random
sample of 1,000 sites drawn in equal numbers from four rank bands of the Tranco
top million, of which 804 answered, and 245 hand-picked institutions.

An estimated **66.7%** of sites in the top million that answer offer a hybrid
key exchange (95% interval 61.1 to 72.4). The average hides the finding:

| The server that answers is | Offer it | 95% interval | Sites |
|---|---|---|---|
| A CDN that sets the default | **93.5%** | 91.1–95.3 | 537 |
| A load balancer or proxy the operator configures | **33.3%** | 20.2–49.7 | 36 |
| A server the operator runs | **25.3%** | 19.4–32.2 | 174 |

Popularity hardly matters: 80% in the top thousand against 66% in the long
tail. What matters is who sets the configuration. Almost nobody in either group
made a decision about quantum computers. One group is covered because a
provider changed a default for every customer at once, and the other is exposed
because nobody has changed anything. The part of the migration that is left is
the part somebody has to do.

Among the hand-picked institutions, 219 of the 244 that answered offer it.
Across both sets, 83 servers speak nothing newer than TLS 1.2 and cannot offer
it at all.

## How a verdict is reached

**The question.** For each hybrid group the scanner sends a ClientHello that
offers that group alone and leaves out the key share. A server that supports
the group has to answer with a HelloRetryRequest naming it. No key is
generated and nothing could be decrypted. The probe is built by hand, so it
does not depend on what the local TLS library supports.

**A no has to be earned.** A lost packet and a server without the group look
the same at first, and an early version of this survey published a dozen sites
as unprotected that were nothing of the kind. Every row now records what its
verdict rests on, as `pq_basis`:

| `pq_basis` | The server |
|---|---|
| `accepted` | answered the probe by naming a hybrid group |
| `refused` | refused every hybrid group, and answered the same probe for a classical one |
| `tls12` | completed an ordinary handshake at TLS 1.2 or below, twice |
| `passed-over` | stayed silent to the probe, then chose a classical group from a browser's hello |

A server that fits none of these is recorded as not measured and is left out
of every percentage. In this run that was one server.

**Accepting is not choosing.** Every yes is confirmed with a hello shaped like
a browser's, offering the hybrid group and a classical one together with a key
share for each (`pq_chosen`). In the random sample 576 of 579 chose the hybrid,
none chose the classical group, and 3 did not answer that hello.

**The site a browser reaches.** Redirects are followed first, so the server
measured is the one a visitor ends up on. A redirect that leaves the site is
not followed, and the site rule compares registrable domains, so a redirect to
`evil-example.com` is never taken for part of `example.com`.

**Every address.** A name can lead to several addresses that disagree. Each is
asked, and a row records how many of them offer the hybrid group.

## How the numbers are checked

- **A real browser.** `validate/browsercheck.js` points headless Chrome at
  every host in a survey and compares what it negotiates with what the scanner
  recorded. It shares no code with the scanner. In this run Chrome 158 agreed
  at 1,022 of the 1,023 hosts that answered it, and the one difference is at a
  name whose addresses disagree with each other. Only counts are published
  (`validation.json`).
- **Other parts of the world.** Every measurement is taken from one network.
  `--regional` resolves each name the way visitors in other regions would and
  asks the servers they would be sent to. 3,735 of 3,739 gave the same answer.
- **A second attempt.** A target that fails is tried again with little else in
  flight, because a survey run at speed drops some handshakes.
- **Recomputed, never trusted.** `--from-json` derives every figure again from
  the stored rows, so a hand-edited summary cannot reach a published report.

The report's last section lists what all this still does not settle.

## Two samples, two different claims

- **`--survey`** takes a list somebody chose, tagged by sector. It supports
  comparing sectors with each other. It says nothing about the web as a whole.
- **`--sample`** draws a probability sample from a ranked list, the same number
  from each rank band, from a fixed seed. Bands are weighted by their true size
  for the overall figure. This is what supports a sentence that begins "of the
  top million".

Intervals are Wilson score intervals. Adoption is measured among sites that
answer, and the share that answered is reported for each band.

## What is published and what never is

- **No site is named.** The report and the data give each site a number in
  place of its name (`--hide-names`). Which key exchange a server offers can be
  seen by anyone who connects to it, and it cannot be used to attack the server
  today. The names are withheld all the same, to protect the sites: a list
  would single them out over something each of them can fix. A numbered row
  still says which sector a site is in and who serves it.
- **No list of names is in this repository.** The hand-picked list the survey
  was given stays with whoever ran it, and so do the rows as the scan wrote
  them.
- **Exploitable misconfiguration** is never published per site. That would be
  a target list.
- **You can still check any site yourself.** That is what the scanner is for.

Published rows are reduced before they are written: no names, no exact ranks,
no addresses, no raw header values, no error text beyond a coarse category. A
test (`TestPublishedDataIsReduced`) checks the committed `survey.json` against
that rule.

Every request the scanner makes identifies itself as
`kemspotter/<version> (post-quantum readiness survey)` and carries nothing
about the person running it.

## Two mistakes worth keeping

**Measuring the wrong server.** The first version measured bare domains and
reported that several large institutions could not deploy post-quantum
cryptography. Their bare domains were old redirectors answering TLS 1.2, and
the sites behind them were fine. Redirects are now followed before anything is
measured, and the redirector is still reported separately, because the first
request of every session goes to it.

**Sending a key share nobody could have made.** The browser-shaped hello once
carried random bytes where the X25519 public value goes. Some TLS stacks check
that the value is a point on the curve, and fifteen servers that do offer the
hybrid group refused that hello with an alert. The hello now carries a real
public value whose private half is discarded as it is made.

## Repeating the survey

```sh
curl -o tranco.csv https://tranco-list.eu/download/94LZ2/1000000
kemspotter --survey targets.csv --sample tranco.csv --regional \
           --per-band 250 --seed 20261203 --json-out survey.named.json

cd validate && npm install && npm run check && cd ..
kemspotter --from-json survey.named.json --validation validation.json --hide-names \
           --markdown PQC-ADOPTION.md --json-out survey.json
```

The ranked list and the seed are published, so the random draw can be
repeated exactly. `targets.csv` is your own hand-picked list; the one this
survey used is not published. Every row is published with its name hidden, so
the analysis can be redone from `survey.json` without scanning anyone again.
`survey.named.json` holds the rows as the scan wrote them and stays on the
machine that ran it.

## Building a release

```sh
go run ./tools/release
```

writes an archive for each system and `SHA256SUMS` into `dist/`. The programs
are built with `-trimpath` and no build id, and every archived file is given
the same date, so two builds of the same source with the same Go version give
the same bytes. Anyone can rebuild a release and compare checksums.

Pushing a tag such as `v0.1.0` runs the same tool on GitHub and attaches the
result to a release ([`.github/workflows/release.yml`](.github/workflows/release.yml)).
The tag has to match the version in [`internal/version/version.go`](internal/version/version.go).

## On the inference this tool encodes

On 2 December 2026 the NSA, CISA and the Office of the National Cyber Director
told operators to accelerate the move to post-quantum cryptography. That
**256-bit curves specifically** are weakened is an inference, not a confirmed
government statement. It comes from the advisory's inventory list, which asks
operators to flag "elliptic curves other than P-384 or P-521" and EdDSA while
never naming RSA, read closely by Filippo Valsorda in
[*What to Make of the NSA Advisory*](https://words.filippo.io/nsa-advisory/).
The government's own joint statement says the advances "do not present an
immediate and widespread threat."

`kemspotter` marks those algorithms `flagged` rather than `broken`, and says
so in every finding. If the inference is wrong, the recommended action, a
hybrid key exchange, is still the right one.

## Roadmap

- **Now.** Endpoint scanning, grading, exposure windows, redirect following,
  evidence-based attribution of what answers, curated and probability samples,
  the browser check and the regional check, a gate for build pipelines and a
  web page that checks public sites.
- **Next.** Static scanning of source and lockfiles, CycloneDX CBOM output,
  SARIF for CI.
- **Later.** A runtime tracer that records which primitives an application
  really invokes under its test suite, and a migration map for systems built
  on pairing-friendly curves.

## How this was made

An AI model assisted with this project. It helped to collect the information
presented here and to build the scanner.

## Licence

Copyright (c) 2026 Nitin Jaiswal. Released under the [MIT licence](LICENSE):
use it, change it and share it freely, and keep the copyright notice with it.
It comes with no warranty. Contributions are accepted under the same licence.
[CONTRIBUTING.md](CONTRIBUTING.md) says how to report a fault and how to send
a fix.

No telemetry. Built for the public, as research.
