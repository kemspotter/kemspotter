// kemspotter extension: what the popup and the background worker share.
//
// The extension does not run the check. A browser extension cannot send the
// hellos the check is made of, so it asks a kemspotter checker
// (kemspotter --serve) about the site in a tab and shows the answer. The one
// thing that leaves the browser is the site's name.
(function (root) {
  "use strict";

  var KS = {};

  // DEFAULT_ADDRESS is the checker the extension asks until someone sets
  // another: the one this project runs. The manifest's host_permissions name
  // the same host and no other, and a test holds the two together. Another
  // checker is reached through the optional permission, once its address is
  // saved in the popup.
  KS.DEFAULT_ADDRESS = "https://checker.kemspotter.com/";

  // An answer is kept this long, the same as the checker keeps it, so that a
  // site is not asked about again on every visit.
  KS.KEEP_MS = 10 * 60 * 1000;

  // Automatic checks start at most this often. The checker lets one visitor
  // start six checks a minute, and the button must still work.
  KS.GAP_MS = 15 * 1000;

  KS.COLOURS = { good: "#166f3f", bad: "#b42318", none: "#46507a" };

  // Names that belong to one machine or one network. They are never sent.
  var INSIDE = /\.(local|localhost|localdomain|internal|intranet|lan|home|corp|test|invalid|example|onion)$/;

  // hostOf gives the name of the site at a tab's address, or "" when it is not
  // a site the check can reach: an https page, on the usual port, at a name
  // that is not an address and does not belong to a private network.
  KS.hostOf = function (url) {
    var u;
    try {
      u = new URL(url);
    } catch (e) {
      return "";
    }
    if (u.protocol !== "https:" || (u.port && u.port !== "443")) return "";
    var host = u.hostname.toLowerCase().replace(/\.$/, "");
    if (host.indexOf(".") < 0) return ""; // one label: a machine on this network
    if (/^[0-9.]+$/.test(host) || host.indexOf(":") >= 0 || host.charAt(0) === "[") return "";
    if (INSIDE.test(host)) return "";
    return host;
  };

  // address tidies what someone typed as the checker's address. It has to be
  // https, except on this machine, and it ends in a slash. null means the text
  // is no such address.
  KS.address = function (text) {
    var typed = String(text || "").trim();
    if (!typed) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(typed)) typed = "https://" + typed;
    var u;
    try {
      u = new URL(typed);
    } catch (e) {
      return null;
    }
    var here = u.hostname === "127.0.0.1" || u.hostname === "localhost";
    if (u.protocol !== "https:" && !(u.protocol === "http:" && here)) return null;
    if (u.username || u.password) return null;
    var path = u.pathname.replace(/[^/]*$/, "");
    return { url: u.origin + path, origin: u.origin, host: u.host };
  };

  // kind says how a grade is shown: good, bad, or none when there is no grade.
  KS.kind = function (grade) {
    if (grade === "A" || grade === "B") return "good";
    if (grade === "C" || grade === "D" || grade === "F") return "bad";
    return "none";
  };

  // verdict is the sentence over an answer, in the checker page's own words.
  KS.verdict = function (host, r) {
    if (r.grade === "A" || r.grade === "B") {
      return ["Yes. A browser gets a post-quantum key exchange from " + host + ".",
        "Traffic recorded today stays closed to a quantum computer built later."];
    }
    if (r.grade === "?") {
      return ["No answer. " + host + " could not be measured.", "The full result says why."];
    }
    if (!r.tls13) {
      return ["No. " + host + " does not offer TLS 1.3, which the new key exchange needs.",
        "Traffic recorded today could be opened later."];
    }
    if (r.pq_key_exchange) {
      return ["Not reliably. " + host + " can do a post-quantum key exchange, and a visitor cannot count on getting it.",
        "The full result says what stands in the way."];
    }
    return ["Not yet. " + host + " speaks TLS 1.3 without a post-quantum key exchange.",
      "This is usually one configuration change away."];
  };

  // facts picks the few lines the popup shows under the verdict.
  KS.facts = function (r) {
    var out = [];
    if (r.grade === "?") return out;
    var hybrid = (r.groups_supported || []).filter(function (g) {
      return /MLKEM|Kyber/i.test(g);
    });
    var best = hybrid.filter(function (g) { return /MLKEM/i.test(g); })[0] || hybrid[0];
    out.push(["Key exchange", best || "Classical only"]);
    out.push(["TLS 1.3", r.tls13 ? "On" : "Off"]);
    var leaf = (r.chain || [])[0];
    if (leaf && leaf.key_type) out.push(["Certificate", leaf.key_type]);
    return out;
  };

  // resultLink is the checker page for one site, where the whole answer is.
  KS.resultLink = function (address, host) {
    return address + "?host=" + encodeURIComponent(host);
  };

  // ask sends one site's name to the checker and gives back
  // { ok, answer } or { ok: false, error }. fetcher is fetch, or a stand-in.
  KS.ask = function (address, host, fetcher) {
    return (fetcher || fetch)(address + "api/check?host=" + encodeURIComponent(host), {
      headers: { Accept: "application/json" },
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body || !body.result) {
          return { ok: false, error: (body && body.error) || "The checker could not answer. Try again in a moment." };
        }
        return { ok: true, answer: body };
      });
    }).catch(function () {
      return { ok: false, error: "The checker could not be reached. Try again in a moment." };
    });
  };

  // slim keeps what the popup and the badge need from an answer.
  KS.slim = function (answer, now) {
    var r = answer.result || {};
    return {
      host: answer.host || r.host,
      checked: answer.checked,
      kept: now,
      result: {
        host: r.host, grade: r.grade, tls13: r.tls13, pq_key_exchange: r.pq_key_exchange,
        groups_supported: r.groups_supported, chain: (r.chain || []).slice(0, 1),
      },
    };
  };

  // fresh says whether a kept answer can still be shown.
  KS.fresh = function (kept, now) {
    return !!kept && typeof kept.kept === "number" && now - kept.kept < KS.KEEP_MS && now >= kept.kept;
  };

  // Queue decides when automatic checks start: one at a time, no closer
  // together than gap, each site once, and the newest wins when the line is
  // full. It holds no timers, so that it can be tested with a made-up clock.
  KS.Queue = function (gap, limit) {
    this.gap = gap;
    this.limit = limit || 8;
    this.items = [];
    this.running = false;
    this.last = -Infinity;
  };
  KS.Queue.prototype.add = function (item) {
    for (var i = 0; i < this.items.length; i++) {
      if (this.items[i].host === item.host) {
        this.items[i] = item;
        return;
      }
    }
    this.items.push(item);
    while (this.items.length > this.limit) this.items.shift();
  };
  // next gives the item to start now, or the wait in milliseconds before one
  // may start, or null when there is nothing to do.
  KS.Queue.prototype.next = function (now) {
    if (this.running || !this.items.length) return null;
    var wait = this.last + this.gap - now;
    if (wait > 0) return { wait: wait };
    this.running = true;
    this.last = now;
    return { item: this.items.shift() };
  };
  KS.Queue.prototype.done = function () {
    this.running = false;
  };
  KS.Queue.prototype.clear = function () {
    this.items = [];
  };

  if (typeof module !== "undefined" && module.exports) module.exports = KS;
  root.KS = KS;
})(typeof self !== "undefined" ? self : this);
