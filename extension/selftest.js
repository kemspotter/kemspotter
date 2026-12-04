// The extension's own checks, for the parts that need no browser:
//
//	node extension/selftest.js
//
// It prints "ok" and exits 0, or says what is wrong and exits 1.
"use strict";

const fs = require("fs");
const path = require("path");
const KS = require("./shared.js");

let failed = 0;
function same(got, want, what) {
  const a = JSON.stringify(got), b = JSON.stringify(want);
  if (a !== b) {
    failed++;
    console.error("FAIL " + what + "\n  got  " + a + "\n  want " + b);
  }
}

// Only a public-looking https site is ever named to the checker.
for (const [url, want] of [
  ["https://www.example.com/a/b?c=d#e", "www.example.com"],
  ["https://EXAMPLE.com./", "example.com"],
  ["https://example.com:443/", "example.com"],
  ["https://example.com:8443/", ""],
  ["http://example.com/", ""],
  ["https://localhost/", ""],
  ["https://intranet/", ""],
  ["https://printer.local/", ""],
  ["https://wiki.corp/", ""],
  ["https://build.internal/x", ""],
  ["https://192.168.1.10/", ""],
  ["https://[2001:db8::1]/", ""],
  ["chrome://extensions/", ""],
  ["chrome-extension://abcdefgh/popup.html", ""],
  ["file:///Users/someone/page.html", ""],
  ["about:blank", ""],
  ["", ""],
  ["not an address", ""],
]) {
  same(KS.hostOf(url), want, "hostOf(" + JSON.stringify(url) + ")");
}

// The checker's address: https, or this machine, and a slash at the end.
for (const [text, want] of [
  ["https://checker.example/", "https://checker.example/"],
  ["checker.example", "https://checker.example/"],
  ["https://checker.example/pq", "https://checker.example/"],
  ["https://checker.example/pq/", "https://checker.example/pq/"],
  ["https://checker.example/pq/?host=a.example#x", "https://checker.example/pq/"],
  ["http://127.0.0.1:8793/", "http://127.0.0.1:8793/"],
  ["http://localhost:8793", "http://localhost:8793/"],
  ["http://checker.example/", null],
  ["ftp://checker.example/", null],
  ["https://user:secret@checker.example/", null],
  ["javascript:alert(1)", null],
  ["", null],
  ["   ", null],
]) {
  const got = KS.address(text);
  same(got ? got.url : null, want, "address(" + JSON.stringify(text) + ")");
}

// Grades, verdicts and the facts under them.
same(["A", "B", "C", "D", "F", "?", "", undefined].map(KS.kind),
  ["good", "good", "bad", "bad", "bad", "none", "none", "none"], "kind");
same(KS.verdict("a.example", { grade: "B", tls13: true, pq_key_exchange: true })[0],
  "Yes. A browser gets a post-quantum key exchange from a.example.", "verdict for a B");
same(KS.verdict("a.example", { grade: "F", tls13: false })[0],
  "No. a.example does not offer TLS 1.3, which the new key exchange needs.", "verdict for an F");
same(KS.verdict("a.example", { grade: "C", tls13: true, pq_key_exchange: true })[0].slice(0, 13), "Not reliably.", "verdict for a hybrid that cannot be counted on");
same(KS.verdict("a.example", { grade: "D", tls13: true })[0].slice(0, 8), "Not yet.", "verdict for a D");
same(KS.verdict("a.example", { grade: "?" })[0].slice(0, 10), "No answer.", "verdict for no answer");
same(KS.facts({
  grade: "B", tls13: true, groups_supported: ["X25519Kyber768Draft00", "X25519MLKEM768", "x25519"],
  chain: [{ key_type: "ECDSA P-256" }], attribution: { terminator: "Edge Alpha" },
}), [["Key exchange", "X25519MLKEM768"], ["TLS 1.3", "On"], ["Certificate", "ECDSA P-256"]], "facts for a B: no provider is named in the popup");
same(KS.facts({ grade: "D", tls13: true, groups_supported: ["x25519"], attribution: { terminator: "unidentified" } }),
  [["Key exchange", "Classical only"], ["TLS 1.3", "On"]], "facts for a D");
same(KS.facts({ grade: "?" }), [], "facts for no answer");
same(KS.resultLink("https://checker.example/", "a.example"), "https://checker.example/?host=a.example", "resultLink");

// What is kept of an answer, and for how long.
const kept = KS.slim({ host: "a.example", checked: "2026-12-04T09:00:00Z", result: {
  host: "a.example", grade: "A", tls13: true, pq_key_exchange: true, groups_supported: ["X25519MLKEM768"],
  chain: [{ key_type: "RSA-2048", subject: "a.example" }, { key_type: "RSA-4096" }],
  attribution: { terminator: "Edge Alpha", evidence: ["a header"] }, findings: [{ title: "x" }],
} }, 1000);
same(kept.result.chain.length, 1, "only the leaf certificate is kept");
same(kept.result.findings, undefined, "findings are not kept");
same(kept.result.attribution, undefined, "who answers is not kept");
same(KS.fresh(kept, 1000 + KS.KEEP_MS - 1), true, "an answer is fresh for ten minutes");
same(KS.fresh(kept, 1000 + KS.KEEP_MS), false, "and no longer");
same(KS.fresh(kept, 999), false, "an answer from the future is not trusted");
same(KS.fresh(undefined, 1000), false, "nothing kept is not fresh");

// The checker is asked for one site by name, and nothing else goes with it.
(async () => {
  const calls = [];
  const fetcher = (url, opts) => {
    calls.push([url, opts]);
    return Promise.resolve({ ok: true, json: () => Promise.resolve({ host: "a.example", result: { grade: "A" } }) });
  };
  const got = await KS.ask("https://checker.example/", "a.example", fetcher);
  same(got.ok, true, "ask: a good answer");
  same(calls[0][0], "https://checker.example/api/check?host=a.example", "ask: the address asked");
  same([calls[0][1].credentials, calls[0][1].referrerPolicy], ["omit", "no-referrer"], "ask: no cookies and no referrer");
  const refused = await KS.ask("https://checker.example/", "a.example", () =>
    Promise.resolve({ ok: false, json: () => Promise.resolve({ error: "Wait a minute and try again." }) }));
  same(refused, { ok: false, error: "Wait a minute and try again." }, "ask: the checker's own refusal is passed on");
  const down = await KS.ask("https://checker.example/", "a.example", () => Promise.reject(new Error("offline")));
  same(down.ok, false, "ask: a checker that cannot be reached");

  // The line for automatic checks: one at a time, spaced out, each site once.
  const q = new KS.Queue(15000, 3);
  same(q.next(0), null, "queue: nothing to do");
  q.add({ host: "a.example", tabId: 1 });
  q.add({ host: "b.example", tabId: 2 });
  q.add({ host: "a.example", tabId: 3 });
  same(q.items.length, 2, "queue: a site is in the line once");
  same(q.next(100000), { item: { host: "a.example", tabId: 3 } }, "queue: the first starts at once, for the tab that asked last");
  same(q.next(100001), null, "queue: one at a time");
  q.done();
  same(q.next(105000), { wait: 10000 }, "queue: the next waits out the gap");
  same(q.next(115000), { item: { host: "b.example", tabId: 2 } }, "queue: and then starts");
  q.done();
  ["c", "d", "e", "f"].forEach((n) => q.add({ host: n + ".example", tabId: 9 }));
  same(q.items.map((i) => i.host), ["d.example", "e.example", "f.example"], "queue: a full line drops the oldest");
  q.clear();
  same(q.next(999999), null, "queue: cleared");

  // The package: what the manifest asks for, and no code from anywhere else.
  const dir = __dirname;
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"));
  same(manifest.manifest_version, 3, "manifest version");
  same(manifest.permissions, ["activeTab", "storage"], "permissions asked for at install");
  same(manifest.optional_permissions, ["tabs"], "permissions asked for by the switch");
  same(manifest.host_permissions, [KS.address(KS.DEFAULT_ADDRESS).origin + "/*"], "the default checker, and no other host, at install");
  same(manifest.content_scripts, undefined, "nothing is put into pages");
  for (const f of [manifest.background.service_worker, manifest.action.default_popup,
    ...Object.values(manifest.icons), "shared.js", "popup.js", "popup.css"]) {
    if (!fs.existsSync(path.join(dir, f))) {
      failed++;
      console.error("FAIL the package has no " + f);
    }
  }
  const page = fs.readFileSync(path.join(dir, "popup.html"), "utf8");
  if (/<script(?![^>]*\ssrc=)[^>]*>/.test(page) || /\son[a-z]+\s*=/.test(page) || /\sstyle\s*=/.test(page)) {
    failed++;
    console.error("FAIL popup.html has an inline script, handler or style");
  }
  for (const m of page.matchAll(/(?:src|href)="([^"#]+)"/g)) {
    const to = m[1];
    if (/^https:\/\/github\.com\/kemspotter\/kemspotter/.test(to)) continue;
    if (/^[a-z]+:/i.test(to) || to.startsWith("//") || !fs.existsSync(path.join(dir, to))) {
      failed++;
      console.error("FAIL popup.html points at " + to);
    }
  }
  for (const f of ["shared.js", "popup.js", "background.js"]) {
    const code = fs.readFileSync(path.join(dir, f), "utf8");
    if (/\beval\s*\(|new Function\s*\(|innerHTML|insertAdjacentHTML|document\.write/.test(code)) {
      failed++;
      console.error("FAIL " + f + " builds code or markup from text");
    }
    for (const id of code.matchAll(/\$\("([a-z-]+)"\)/g)) {
      if (!page.includes('id="' + id[1] + '"')) {
        failed++;
        console.error("FAIL " + f + " looks for #" + id[1] + ", which popup.html does not have");
      }
    }
  }

  if (failed) {
    console.error(failed + " failed");
    process.exit(1);
  }
  console.log("ok");
})();
