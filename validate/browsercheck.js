#!/usr/bin/env node
// Does a browser see what the probe sees?
//
// Every verdict in a survey comes from kemspotter's own hand-built hellos. This
// script hands the hosts a survey measured to a real browser, which has a
// complete TLS implementation and no part in producing the rows, and sets what
// the browser negotiates with each host against what the row says.
//
//   npm install
//   node browsercheck.js --survey ../survey.named.json --out ../validation.json
//   kemspotter --from-json survey.named.json --validation validation.json --hide-names \
//              --markdown PQC-ADOPTION.md --json-out survey.json
//
// It needs the rows as the scan wrote them, with their names. A file written
// with --hide-names has nothing in it to point a browser at.
//
// What it does, per measured host:
//
//   - loads https://<host>/ in headless Chrome or Edge, once;
//   - over TCP, with HTTP/3 off, so that it measures the same thing the probe
//     does;
//   - resolving names through the resolver the survey used, over HTTPS, so
//     that the browser and the survey are given addresses by the same party;
//   - fetching the main document only: every other request is cancelled, and
//     scripts do not run unless --scripts is given;
//   - reading the TLS version and the key exchange group of each document
//     response on the way, redirects included.
//
// The User-Agent is the browser's own with the word "Headless" taken out. Some
// edges reset the connection of anything that announces itself as headless,
// and that would turn a measurement of TLS into a measurement of bot rules.
//
// Only counts are written. Where the browser was finally sent depends, for
// some sites, on the country it asked from, so per-host results say where the
// check was run. --details writes them to a file for your own use: do not
// publish that file.
"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");

// ---- which hosts belong to one site -----------------------------------------
//
// The same rule as internal/scan/canonical.go, and a test on the Go side fails if the two
// lists drift apart. A redirect that stays inside the site is one the survey
// follows too; one that leaves it is where the survey stops.

const GENERIC_SECOND_LEVEL = new Set([
  "com", "co", "net", "org", "or", "ne",
  "gov", "gouv", "gob", "govt", "gv", "go",
  "edu", "ac", "sch", "res", "mil", "nic",
  "bank", "fin", "firm", "gen", "ind", "nom",
  "int", "ltd", "plc", "me", "info", "biz",
  "web", "name", "pro",
]);

const LISTED_SUFFIXES = new Set([
  "nhs.uk", "police.uk", "mod.uk",
  "ad.jp", "ed.jp", "gr.jp", "lg.jp",
  "id.au", "asn.au", "school.nz",
  "re.kr", "pe.kr", "k12.il", "muni.il",
  "jus.br", "leg.br", "mp.br",
  "gc.ca", "on.ca", "qc.ca", "bc.ca", "ab.ca",
]);

function isSuffix(name) {
  if (LISTED_SUFFIXES.has(name)) return true;
  const dot = name.indexOf(".");
  if (dot < 0) return false;
  const top = name.slice(dot + 1);
  return top.length === 2 && GENERIC_SECOND_LEVEL.has(name.slice(0, dot));
}

function registrable(host) {
  host = host.toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  if (labels.length < 2) return host;
  const last2 = labels.slice(-2).join(".");
  if (isSuffix(last2) && labels.length >= 3) return labels.slice(-3).join(".");
  return last2;
}

function siteOf(host) {
  host = host.toLowerCase().replace(/\.$/, "");
  return isSuffix(host) ? "www." + host : registrable(host);
}

function sameSite(a, b) {
  return siteOf(a) !== "" && siteOf(a) === siteOf(b);
}

// ---- what the survey says ----------------------------------------------------

// expectations lists the distinct hosts one sample measured, each with what
// its row leads a browser to expect.
function expectations(sample) {
  const out = [];
  const seen = new Set();
  for (const row of (sample && sample.rows) || []) {
    if (row.error) continue;
    const host = row.measured || row.domain;
    if (seen.has(host)) continue;
    seen.add(host);
    out.push({
      host,
      tls13: !!row.tls13,
      // A hybrid exchange is expected where the server accepts the group and
      // does not pass it over for a classical one.
      hybrid: !!row.pq_key_exchange && row.pq_chosen !== "classical",
      // The name's addresses are recorded as disagreeing with each other.
      mixed: row.addresses > 1 && row.addresses_pq > 0 && row.addresses_pq < row.addresses,
    });
  }
  return out;
}

// ---- what the browser says ---------------------------------------------------

function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch (e) {
    return "";
  }
}

const isHybrid = (group) => /MLKEM/i.test(group || "");

// visit loads one host and returns the TLS parameters of every document
// response on the way.
async function visit(browser, host, opts) {
  const page = await browser.newPage();
  const seen = [];
  let failure = "";
  try {
    await page.setUserAgent(opts.userAgent);
    if (!opts.scripts) await page.setJavaScriptEnabled(false);
    await page.setRequestInterception(true);
    page.on("request", (req) => {
      const main = req.resourceType() === "document" && req.frame() === page.mainFrame();
      (main ? req.continue() : req.abort()).catch(() => {});
    });
    page.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));

    const cdp = await page.createCDPSession();
    await cdp.send("Network.enable");
    const note = (response) => {
      const tls = response && response.securityDetails;
      if (!tls) return;
      seen.push({ host: hostOf(response.url), protocol: tls.protocol, group: tls.keyExchangeGroup || "" });
    };
    // A redirect has no response event of its own. It arrives attached to the
    // request it caused.
    cdp.on("Network.requestWillBeSent", (ev) => {
      if (ev.type === "Document" && ev.redirectResponse) note(ev.redirectResponse);
    });
    cdp.on("Network.responseReceived", (ev) => {
      if (ev.type === "Document") note(ev.response);
    });

    await page.goto("https://" + host + "/", { waitUntil: "domcontentloaded", timeout: opts.timeout });
  } catch (e) {
    failure = String((e && e.message) || e).split("\n")[0].replace(/ at https?:\S+/, "").slice(0, 80);
  } finally {
    await page.close().catch(() => {});
  }
  return { host, seen, failure };
}

// ---- setting one against the other -------------------------------------------

function compare(expected, visits) {
  const s = {
    hosts: expected.length, answered: 0, agree: 0, differ: 0, differ_mixed: 0,
    onward_same_site: 0, onward_same_site_differs: 0,
    off_site: 0, off_site_gains: 0, off_site_loses: 0,
  };
  for (const want of expected) {
    const got = visits.get(want.host);
    if (!got) continue;

    // The measured host's own answer.
    const own = got.seen.find((r) => r.host === want.host);
    if (own) {
      s.answered++;
      if (isHybrid(own.group) === want.hybrid && (own.protocol === "TLS 1.3") === want.tls13) {
        s.agree++;
      } else {
        s.differ++;
        if (want.mixed) s.differ_mixed++;
      }
    }

    // Where the browser ended up, when that was somewhere else.
    const last = got.seen[got.seen.length - 1];
    if (!last || last.host === want.host) continue;
    const there = isHybrid(last.group);
    if (sameSite(want.host, last.host)) {
      s.onward_same_site++;
      if (there !== want.hybrid) s.onward_same_site_differs++;
    } else {
      s.off_site++;
      if (there && !want.hybrid) s.off_site_gains++;
      if (!there && want.hybrid) s.off_site_loses++;
    }
  }
  return s;
}

// ---- the command line --------------------------------------------------------

const USAGE = `usage: node browsercheck.js --survey survey.json [--out validation.json]

  --survey PATH       the survey to check (kemspotter --json-out)
  --out PATH          where to write the summary (default validation.json)
  --sample WHICH      curated, ranked or both (default both)
  --chrome PATH       Chrome, Chromium or Edge; default $CHROME_PATH, then the usual places
  --doh URL|off       DNS-over-HTTPS endpoint for the browser; default: the survey's resolver
  --scripts           let pages run scripts (default: scripts are off)
  --concurrency N     pages open at once (default 6)
  --timeout SECONDS   per page (default 25)
  --details PATH      also write per-host results, for your own use. They say where
                      the browser was sent, which can depend on where you are:
                      do not publish them.
`;

function parseArgs(argv) {
  const opts = { out: "validation.json", sample: "both", concurrency: 6, timeout: 25, scripts: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = () => {
      if (i + 1 >= argv.length) throw new Error(flag + " needs a value");
      return argv[++i];
    };
    switch (flag) {
      case "--survey": opts.survey = value(); break;
      case "--out": opts.out = value(); break;
      case "--sample": opts.sample = value(); break;
      case "--chrome": opts.chrome = value(); break;
      case "--doh": opts.doh = value(); break;
      case "--details": opts.details = value(); break;
      case "--scripts": opts.scripts = true; break;
      case "--concurrency": opts.concurrency = Math.max(1, parseInt(value(), 10) || 6); break;
      case "--timeout": opts.timeout = Math.max(1, parseInt(value(), 10) || 25); break;
      case "-h": case "--help": process.stdout.write(USAGE); process.exit(0); break;
      default: throw new Error("unknown argument " + flag);
    }
  }
  if (!opts.survey) throw new Error("--survey is required");
  if (!["curated", "ranked", "both"].includes(opts.sample)) throw new Error("--sample must be curated, ranked or both");
  return opts;
}

function findBrowser(given) {
  const env = process.env;
  const candidates = [
    given,
    env.CHROME_PATH,
    env.PROGRAMFILES && path.join(env.PROGRAMFILES, "Google/Chrome/Application/chrome.exe"),
    env["PROGRAMFILES(X86)"] && path.join(env["PROGRAMFILES(X86)"], "Google/Chrome/Application/chrome.exe"),
    env.LOCALAPPDATA && path.join(env.LOCALAPPDATA, "Google/Chrome/Application/chrome.exe"),
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    env["PROGRAMFILES(X86)"] && path.join(env["PROGRAMFILES(X86)"], "Microsoft/Edge/Application/msedge.exe"),
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/usr/bin/microsoft-edge",
  ].filter(Boolean);
  if (given && !fs.existsSync(given)) throw new Error("no browser at " + given);
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) throw new Error("no Chrome, Chromium or Edge found: pass --chrome PATH or set CHROME_PATH");
  return found;
}

// dohFor picks the DNS-over-HTTPS endpoint the browser should resolve through:
// the one asked for, or the survey's own resolver when it names one. A survey
// that used the system resolver leaves the browser to do the same.
function dohFor(report, asked) {
  if (asked === "off") return "";
  if (asked) return asked;
  const resolver = report.resolution || "";
  return /^[a-z0-9.-]+\.[a-z]+$/i.test(resolver) ? "https://" + resolver + "/dns-query" : "";
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const report = JSON.parse(fs.readFileSync(opts.survey, "utf8"));
  if (report.names_hidden) {
    throw new Error(opts.survey + " carries no site names, so there is nothing in it to check. " +
      "Point --survey at the rows the scan wrote.");
  }

  const samples = {};
  if (opts.sample !== "ranked" && report.curated) samples.curated = expectations(report.curated);
  if (opts.sample !== "curated" && report.ranked) samples.ranked = expectations(report.ranked);
  const hosts = [...new Set(Object.values(samples).flat().map((e) => e.host))];
  if (hosts.length === 0) throw new Error(opts.survey + " holds no measured hosts for the sample asked for");

  // The browser resolves through the survey's resolver. Chrome reads this from
  // its profile, so the profile is written before the browser starts.
  const doh = dohFor(report, opts.doh);
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "kemspotter-browsercheck-"));
  if (doh) {
    fs.writeFileSync(path.join(profile, "Local State"),
      JSON.stringify({ dns_over_https: { mode: "secure", templates: doh } }));
  }

  const puppeteer = require("puppeteer-core");
  const browser = await puppeteer.launch({
    executablePath: findBrowser(opts.chrome),
    headless: true,
    userDataDir: profile,
    args: [
      "--disable-quic", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
      "--disable-sync", "--disable-background-networking", "--disable-default-apps", "--mute-audio",
    ],
  });

  const visits = new Map();
  let version = "";
  try {
    version = (await browser.version()).replace(/^Headless/, "").replace("/", " ");
    const visitOpts = {
      userAgent: (await browser.userAgent()).replace("HeadlessChrome", "Chrome"),
      scripts: opts.scripts,
      timeout: opts.timeout * 1000,
    };
    process.stderr.write(`  headless ${version}: ${hosts.length} hosts, ` +
      `${doh ? "names resolved through " + hostOf(doh) : "names resolved by this machine"}, ` +
      `scripts ${opts.scripts ? "on" : "off"}\n`);

    let next = 0;
    const worker = async () => {
      while (next < hosts.length) {
        const host = hosts[next++];
        let result;
        try {
          result = await visit(browser, host, visitOpts);
        } catch (e) {
          result = { host, seen: [], failure: String((e && e.message) || e).slice(0, 80) };
        }
        visits.set(host, result);
        if (visits.size % 50 === 0 || visits.size === hosts.length) {
          process.stderr.write(`\r  ${visits.size}/${hosts.length}`);
        }
      }
    };
    await Promise.all(Array.from({ length: opts.concurrency }, worker));
    process.stderr.write("\n");
  } finally {
    await browser.close().catch(() => {});
    try {
      fs.rmSync(profile, { recursive: true, force: true });
    } catch (e) { /* the browser may still hold a file; the directory is in the temp folder */ }
  }

  const summary = {
    browser: "headless " + version,
    date: new Date().toISOString().slice(0, 10),
    resolver: doh ? hostOf(doh) : "",
    scripts: opts.scripts,
  };
  for (const [name, expected] of Object.entries(samples)) {
    summary[name] = compare(expected, visits);
    const s = summary[name];
    process.stderr.write(`  ${name}: ${s.hosts} hosts, ${s.answered} answered, ${s.agree} agree, ${s.differ} differ ` +
      `(${s.differ_mixed} at names whose addresses disagree); sent off-site from ${s.off_site}\n`);
  }
  fs.writeFileSync(opts.out, JSON.stringify(summary, null, 2) + "\n");
  process.stderr.write(`  summary written to ${opts.out}\n`);

  if (opts.details) {
    const lines = [...visits.values()].map((v) => JSON.stringify(v));
    fs.writeFileSync(opts.details, lines.join("\n") + "\n");
    process.stderr.write(`  per-host results written to ${opts.details}: they can say where this was run, do not publish them\n`);
  }
}

if (require.main === module) {
  main().catch((e) => {
    process.stderr.write("browsercheck: " + ((e && e.message) || e) + "\n");
    process.exit(1);
  });
}

module.exports = { isSuffix, registrable, siteOf, sameSite, expectations, compare, dohFor };
