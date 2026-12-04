// Offline checks of the comparison in browsercheck.js. No browser is started
// and nothing is sent anywhere.
//
//   node selftest.js
"use strict";

const assert = require("assert");
const { isSuffix, registrable, siteOf, sameSite, expectations, compare, dohFor } = require("./browsercheck.js");

// ---- the site rule, case for case with internal/scan/canonical_test.go ----

for (const [host, want] of Object.entries({
  "example.com": "example.com",
  "www.example.com": "example.com",
  "WWW.EXAMPLE.COM": "example.com",
  "example.com.": "example.com",
  "www.example.co.uk": "example.co.uk",
  "www.example.bank.in": "example.bank.in",
  "www.example.gouv.fr": "example.gouv.fr",
  "example.gov.au": "example.gov.au",
  "www.nhs.uk": "www.nhs.uk",
  "a.clinic.nhs.uk": "clinic.nhs.uk",
  "www.example.gc.ca": "example.gc.ca",
  "group.examplebrand": "group.examplebrand",
  "docs.example.co.com": "co.com",
})) {
  assert.strictEqual(registrable(host), want, "registrable(" + host + ")");
}

assert.ok(isSuffix("gov.uk") && isSuffix("nhs.uk") && isSuffix("bank.in"));
assert.ok(!isSuffix("example.com") && !isSuffix("co.com") && !isSuffix("a.co.uk") && !isSuffix("uk"));
assert.strictEqual(siteOf("gov.uk"), "www.gov.uk");

for (const [a, b] of [
  ["example.com", "www.example.com"],
  ["gov.uk", "www.gov.uk"],
  ["www.gov.uk", "gov.uk"],
  ["nhs.uk", "www.nhs.uk"],
  ["gov.sg", "www.gov.sg"],
  ["example.bank.in", "www.example.bank.in"],
]) {
  assert.ok(sameSite(a, b), a + " and " + b + " are one site");
}
for (const [a, b] of [
  ["example.com", "example.org"],
  ["example.com", "evil-example.com"],
  ["gov.uk", "service.gov.uk"],
  ["nhs.uk", "clinic.nhs.uk"],
  ["example.bank.in", "another.bank.in"],
  ["anotherbank.com", "www.another.bank.in"],
]) {
  assert.ok(!sameSite(a, b), a + " and " + b + " are different sites");
}

// ---- what a row leads a browser to expect ----

const sample = {
  rows: [
    { domain: "a.example", measured: "www.a.example", tls13: true, pq_key_exchange: true, pq_chosen: "hybrid" },
    { domain: "www.a.example", tls13: true, pq_key_exchange: true }, // the same host again
    { domain: "b.example", tls13: true, pq_key_exchange: false },
    { domain: "c.example", tls13: false, pq_key_exchange: false },
    { domain: "d.example", tls13: true, pq_key_exchange: true, pq_chosen: "classical" },
    { domain: "e.example", tls13: true, pq_key_exchange: true, addresses: 4, addresses_pq: 1 },
    { domain: "f.example", tls13: true, pq_key_exchange: false, addresses: 2, addresses_pq: 0 },
    { domain: "g.example", error: "timeout" },
    { domain: "h.example", tls13: true, pq_key_exchange: true },
    { domain: "i.example", tls13: true, pq_key_exchange: true },
  ],
};
const expected = expectations(sample);
assert.deepStrictEqual(expected.map((e) => e.host),
  ["www.a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "h.example", "i.example"]);
const byHost = Object.fromEntries(expected.map((e) => [e.host, e]));
assert.ok(byHost["www.a.example"].hybrid && byHost["www.a.example"].tls13);
assert.ok(!byHost["d.example"].hybrid, "a group that is passed over is not one a browser gets");
assert.ok(byHost["e.example"].mixed && !byHost["f.example"].mixed && !byHost["b.example"].mixed);
assert.deepStrictEqual(expectations(undefined), []);

// ---- setting one against the other ----

const tls13 = (host, group) => ({ host, protocol: "TLS 1.3", group });
const visits = new Map(Object.entries({
  // Agrees, and stays put.
  "www.a.example": { seen: [tls13("www.a.example", "X25519MLKEM768")] },
  // Agrees. Sent on to another site, which has the hybrid group: a gain.
  "b.example": { seen: [tls13("b.example", "X25519"), tls13("www.elsewhere.example", "X25519MLKEM768")] },
  // Agrees: TLS 1.2 where the row says nothing newer. On to another host of
  // the same site, with the same answer.
  "c.example": { seen: [{ host: "c.example", protocol: "TLS 1.2", group: "P-256" }, { host: "login.c.example", protocol: "TLS 1.2", group: "P-256" }] },
  // Agrees: the row says the group is passed over, and the browser got x25519.
  "d.example": { seen: [tls13("d.example", "X25519")] },
  // Differs, at a name whose addresses disagree.
  "e.example": { seen: [tls13("e.example", "X25519")] },
  // Differs, and nothing explains it.
  "f.example": { seen: [tls13("f.example", "X25519MLKEM768")] },
  // Did not answer the browser.
  "h.example": { seen: [], failure: "net::ERR_CONNECTION_RESET" },
  // Agrees. Sent on to another site, which has no hybrid group: a loss. Then
  // on again inside that site, which changes nothing.
  "i.example": { seen: [tls13("i.example", "X25519MLKEM768"), tls13("other.example", "P-256"), tls13("www.other.example", "P-256")] },
}));

assert.deepStrictEqual(compare(expected, visits), {
  hosts: 8, answered: 7, agree: 5, differ: 2, differ_mixed: 1,
  onward_same_site: 1, onward_same_site_differs: 0,
  off_site: 2, off_site_gains: 1, off_site_loses: 1,
});

// A different answer further along the same site is counted as such.
visits.set("c.example", { seen: [{ host: "c.example", protocol: "TLS 1.2", group: "P-256" }, tls13("www.c.example", "X25519MLKEM768")] });
assert.strictEqual(compare(expected, visits).onward_same_site_differs, 1);

// A host the browser was never sent to is in no count but the first.
assert.deepStrictEqual(compare(expected, new Map()), {
  hosts: 8, answered: 0, agree: 0, differ: 0, differ_mixed: 0,
  onward_same_site: 0, onward_same_site_differs: 0,
  off_site: 0, off_site_gains: 0, off_site_loses: 0,
});

// ---- who resolves names for the browser ----

assert.strictEqual(dohFor({ resolution: "dns.google" }), "https://dns.google/dns-query");
assert.strictEqual(dohFor({ resolution: "the system resolver" }), "");
assert.strictEqual(dohFor({}), "");
assert.strictEqual(dohFor({ resolution: "dns.google" }, "off"), "");
assert.strictEqual(dohFor({ resolution: "dns.google" }, "https://resolver.example/dns-query"), "https://resolver.example/dns-query");

console.log("ok");
