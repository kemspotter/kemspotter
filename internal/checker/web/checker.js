// The checker's page: send the name in the box to this page's own server and
// show what comes back. Everything from the server goes into the page as
// text, never as markup. Nothing is stored in the browser.
(function () {
  "use strict";

  var form = document.getElementById("ask");
  var box = document.getElementById("host");
  var go = document.getElementById("go");
  var status = document.getElementById("status");
  var result = document.getElementById("result");
  var waiting = document.getElementById("waiting");
  var bar = document.getElementById("progress");
  var busy = false;
  var ticking = 0;

  // The bar under the box. The server answers once, at the end, so the page
  // cannot know how far a check has got. The bar shows time passing against
  // how long a check usually takes: quick at first, slower after, and never
  // full until the answer is here.
  function startBar() {
    var began = Date.now();
    bar.value = 0;
    bar.hidden = false;
    clearInterval(ticking);
    ticking = setInterval(function () {
      var seconds = (Date.now() - began) / 1000;
      bar.value = Math.round(95 * (1 - Math.exp(-seconds / 6)));
    }, 200);
  }
  function stopBar() {
    clearInterval(ticking);
    bar.value = 100;
    bar.hidden = true;
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.setAttribute("class", cls);
    if (text != null) node.textContent = text;
    return node;
  }
  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }
  function say(text, wrong) {
    status.textContent = text;
    status.setAttribute("class", wrong ? "status wrong" : "status");
  }

  // ---- the two locks ----
  //
  // A hybrid key exchange is two locks on one door: a classical one and a
  // post-quantum one. The picture beside the box shows both. They are dim
  // until a site is asked, a band of light runs down them while it is being
  // asked, and then the locks the site really has are lit. A site without
  // the new exchange lights one lock, and the other stays an outline.

  // One padlock on a grid of dots, 13 across and 16 down. Each entry is a
  // column, a row, and 1 for the lock or 2 for its keyhole.
  var LOCK = (function () {
    var cells = [];
    for (var r = 0; r < 16; r++) {
      for (var c = 0; c < 13; c++) {
        var kind = 0;
        if (r >= 7) {
          var corner = (r === 7 || r === 15) && (c === 0 || c === 12);
          if (!corner) kind = 1;
          if ((c === 6 && r >= 9 && r <= 12) || (r === 10 && (c === 5 || c === 7))) kind = 2;
        } else {
          var far = Math.sqrt((c - 6) * (c - 6) + (r - 6.5) * (r - 6.5));
          if (far >= 3.5 && far <= 5.6) kind = 1;
        }
        if (kind) cells.push([c, r, kind]);
      }
    }
    return cells;
  })();

  // drawLock puts one lock on a canvas. lit is how bright it is, from 0 to 1.
  // band is the row a band of light is passing, or -9 for none. time makes
  // the dots shimmer a little, and 0 holds them still.
  function drawLock(pen, x, y, pitch, colour, lit, band, time) {
    pen.fillStyle = colour;
    for (var i = 0; i < LOCK.length; i++) {
      var c = LOCK[i][0];
      var r = LOCK[i][1];
      var a = LOCK[i][2] === 2 ? lit * 0.14 : lit;
      if (time) a *= 0.84 + 0.16 * Math.sin(time / 520 + c * 1.9 + r * 2.7);
      var near = Math.abs(r - band);
      if (near < 3 && LOCK[i][2] === 1) a = Math.max(a, 1 - near / 3);
      pen.globalAlpha = Math.max(0, Math.min(1, a));
      pen.beginPath();
      pen.arc(x + c * pitch, y + r * pitch, pitch * 0.36, 0, 6.2832);
      pen.fill();
    }
    pen.globalAlpha = 1;
  }

  var PALE = "#f3eee2";
  var GOLD = "#ffd166";
  var art = document.getElementById("locks");
  var pen = art && art.getContext ? art.getContext("2d") : null;
  var still = !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var mood = "idle"; // idle, asking, good or bad
  var since = 0;

  function paint(now) {
    if (!pen) return;
    var age = now - since;
    var time = still ? 0 : now;
    var band = -9;
    var left = 0.3;
    var right = 0.3;
    if (mood === "asking") {
      left = right = 0.2;
      if (!still) band = ((age / 85) % 24) - 4;
    } else if (mood === "good") {
      left = right = 1;
      if (!still && age < 1400) band = age / 60 - 4; // one pass of light, then rest
    } else if (mood === "bad") {
      left = 1;
      right = 0.13;
    }
    pen.clearRect(0, 0, 290, 170);
    drawLock(pen, 15, 10, 10, PALE, left, band, time);
    drawLock(pen, 155, 10, 10, GOLD, right, band, mood === "bad" ? 0 : time);
    if (!still) requestAnimationFrame(paint);
  }
  function setMood(next) {
    mood = next;
    since = window.performance ? performance.now() : 0;
    if (still) paint(since);
  }
  if (pen) {
    // Sharp on a dense screen: more pixels, drawn at the same size.
    var dense = Math.min(window.devicePixelRatio || 1, 3);
    art.width = 290 * dense;
    art.height = 170 * dense;
    pen.scale(dense, dense);
    if (still) paint(0);
    else requestAnimationFrame(paint);
  }

  // The groups that mix a post-quantum half with a classical one.
  var HYBRID = /MLKEM|Kyber/i;

  // The sentence over the answer. The grade settles it, so that this page
  // and the program never say different things about one site.
  function verdict(host, r) {
    if (r.grade === "A" || r.grade === "B") {
      return ["Yes. A browser gets a post-quantum key exchange from " + host + ".",
        "Traffic recorded today stays closed to a quantum computer built later."];
    }
    if (r.grade === "?") {
      return ["No answer. " + host + " could not be measured.", "The reason is in the list below."];
    }
    if (!r.tls13) {
      return ["No. " + host + " does not offer TLS 1.3, which the new key exchange needs.",
        "Traffic recorded today could be opened later."];
    }
    if (r.pq_key_exchange) {
      return ["Not reliably. " + host + " can do a post-quantum key exchange, and a visitor cannot count on getting it.",
        "The list below says what stands in the way."];
    }
    return ["Not yet. " + host + " speaks TLS 1.3 without a post-quantum key exchange.",
      "This is usually one configuration change away."];
  }

  // Text from the server may carry the address of a provider's own page. The
  // text still goes into the page as text. An address that starts with
  // https:// becomes a link, and nothing else does.
  function withLinks(node, text) {
    String(text)
      .split(/(https:\/\/[^\s<>"')]+)/)
      .forEach(function (part, i) {
        if (i % 2 === 0) {
          if (part) node.appendChild(document.createTextNode(part));
          return;
        }
        var tail = (/[.,;:]+$/.exec(part) || [""])[0];
        if (tail) part = part.slice(0, part.length - tail.length);
        var link = el("a", null, part);
        link.setAttribute("href", part);
        link.setAttribute("rel", "noopener noreferrer");
        node.appendChild(link);
        if (tail) node.appendChild(document.createTextNode(tail));
      });
    return node;
  }

  // ---- what to change ----
  //
  // Shown when the grade is on red. The steps are put together from what the
  // check saw. The lines of configuration are in the page already, one block
  // for each kind of server; the block for whatever answers for this site is
  // shown first and the rest are folded away under it.

  // serverKind says which block fits what answers for the site.
  function serverKind(by) {
    var name = String((by && by.terminator) || "");
    if (!name || name === "unidentified") return "";
    if (/nginx|openresty/i.test(name)) return "nginx";
    if (/apache/i.test(name)) return "apache";
    if (/haproxy/i.test(name)) return "haproxy";
    if (/caddy/i.test(name)) return "default";
    if (/self-hosted/i.test(name)) return "";
    return "edge";
  }

  function remedy(r, good) {
    var box = document.getElementById("remedy");
    var known = "ABCDF".indexOf(r.grade) >= 0 && r.grade !== "";
    if (good || !known) {
      box.hidden = true;
      return;
    }
    var by = r.attribution || {};
    var kind = serverKind(by);
    var edge = kind === "edge";
    var pq = r.addresses_pq || 0;
    var steps = clear(document.getElementById("remedy-steps"));
    var step = function (text) {
      steps.appendChild(withLinks(el("li"), text));
    };

    if (edge) {
      step(by.terminator + " answers for this site, so the change is made in its settings and not on a server of your own.");
    }
    if (!r.tls13) {
      step("Turn on TLS 1.3 for this site. The new key exchange exists only in TLS 1.3, so nothing else helps until this is done.");
      step(edge
        ? "Then see that the hybrid group X25519MLKEM768 is on. With many providers it comes on by itself once TLS 1.3 is allowed."
        : "Then offer the hybrid group X25519MLKEM768, first in the server's list of groups.");
    } else if (r.pq_key_exchange && r.pq_chosen === "classical") {
      step("Put the hybrid group X25519MLKEM768 first in the server's list of groups. It is on offer already, and the server picks an older group when a browser offers both.");
    } else if (r.pq_key_exchange && r.addresses > 1 && pq < r.addresses) {
      step("Make the same change on every server behind this name. " + pq + " of the " + r.addresses + " addresses that answered offer the hybrid group, so the change has reached only part of them.");
    } else if (edge) {
      step("Turn on the hybrid group X25519MLKEM768 in the TLS settings for this site.");
    } else {
      step("Offer the hybrid group X25519MLKEM768, first in the server's list of groups.");
    }
    // What the scanner knows about this provider in particular.
    (r.findings || []).forEach(function (f) {
      if (f.fix && /^Capability gap/i.test(f.title || "")) step(f.fix);
    });
    step("Run this check again. An answer is reused for ten minutes, so give it that long after the change.");

    // Sort the blocks: the one for this site on top, the rest folded away.
    var yours = document.getElementById("remedy-yours");
    var rest = document.getElementById("remedy-rest");
    var others = document.getElementById("remedy-others");
    Array.prototype.forEach.call(box.querySelectorAll(".remedy-line"), function (line) {
      var mine = !kind || line.getAttribute("data-for") === kind;
      (mine ? yours : rest).appendChild(line);
      Array.prototype.forEach.call(line.querySelectorAll(".need-tls13"), function (node) {
        node.hidden = !!r.tls13;
      });
    });
    others.hidden = !kind;
    others.open = false;
    document.getElementById("remedy-guess").hidden = !kind || edge || by.confidence === "high";
    box.hidden = false;
  }

  // ---- everything the check saw ----

  var KIND = {
    "pq-hybrid": "hybrid",
    "pq-hybrid-draft": "hybrid, from an early draft",
    ecdh: "classical",
    ffdhe: "classical, finite field",
  };
  var SAID = { accepted: "Accepted", refused: "Not accepted", unknown: "No answer in time" };
  // What the verdict on the hybrid exchange rests on, as the scanner records it.
  var BASIS = {
    accepted: "Asked for a hybrid group and nothing else, the server agreed to use one.",
    refused: "The server turned down every hybrid group, and agreed to the same question about a classical group. The second answer shows that the question works on this server.",
    "passed-over": "The server gave no answer to a hello that offered only a hybrid group. Sent a browser's hello, which offers both kinds, it took the classical key.",
    tls12: "Ordinary handshakes settled on nothing newer than TLS 1.2, which cannot carry a hybrid group.",
  };

  function wholeDays(from, to) {
    return Math.round((to - from) / 86400000);
  }
  function plainDay(d) {
    return d.toUTCString().slice(5, 16); // 22 Feb 2027
  }
  function marked(good) {
    return el("span", "dot " + (good ? "good" : "other"));
  }

  function details(answer, r, host) {
    // The groups the server agreed to, one line each.
    var groups = answer.groups || [];
    var list = clear(document.getElementById("groups"));
    document.getElementById("groups-note").textContent = groups.length
      ? "Each group is asked about on a connection of its own. The server agreed to these."
      : r.tls13
        ? "The server agreed to none of the groups the check asks about."
        : "Groups are asked about at TLS 1.3, which this server does not offer, so there is nothing to list.";
    groups.forEach(function (g) {
      var li = el("li");
      li.appendChild(marked(g.risk === "good"));
      var body = el("div");
      var head = el("p", "head");
      head.appendChild(el("code", null, g.name));
      head.appendChild(el("span", "id", g.id));
      head.appendChild(el("span", "kind", (KIND[g.kind] || g.kind) + (g.risk === "flagged" ? ", flagged" : "")));
      body.appendChild(head);
      if (g.note) body.appendChild(el("p", null, g.note));
      li.appendChild(body);
      list.appendChild(li);
    });

    // What the server does with each version of the protocol.
    var p = r.protocol;
    document.getElementById("more-protocol").hidden = !p;
    if (p) {
      var versions = clear(document.getElementById("protocol"));
      var retired = function (said) {
        return (SAID[said] || "Not asked") + (said === "accepted" ? ". This version was retired in 2021" : "");
      };
      if (p.version) fact(versions, "A handshake settles on", p.version + (p.cipher_suite ? ", " + p.cipher_suite : ""));
      fact(versions, "TLS 1.3", r.tls13 ? "Offered" : "Not offered");
      fact(versions, "TLS 1.2", SAID[p.tls12] || "Not asked");
      fact(versions, "TLS 1.1", retired(p.tls11));
      fact(versions, "TLS 1.0", retired(p.tls10));
      fact(versions, "RSA key exchange", p.static_rsa === "accepted" ? "Accepted at TLS 1.2. It has no forward secrecy" : (SAID[p.static_rsa] || "Not asked") + " at TLS 1.2");
    }

    // The certificates, as the server sent them.
    var chain = r.chain || [];
    document.getElementById("more-chain").hidden = !chain.length;
    var certs = clear(document.getElementById("chain"));
    var now = Date.now();
    chain.forEach(function (c) {
      var li = el("li");
      li.appendChild(marked(c.risk === "good"));
      var body = el("div");
      var head = el("p", "head");
      head.appendChild(el("strong", null, c.role === "leaf" ? "The site's certificate" : "An issuer's certificate"));
      body.appendChild(head);
      var rows = el("dl", "facts");
      fact(rows, "Issued to", c.subject || "No name given", true);
      fact(rows, "Issued by", c.issuer);
      fact(rows, "Public key", c.key_type);
      fact(rows, "Signature", c.signature_algorithm);
      var from = new Date(c.valid_from);
      var until = new Date(c.valid_until);
      if (c.valid_from && c.valid_until && !isNaN(from) && !isNaN(until)) {
        var left = wholeDays(now, until);
        fact(rows, "Valid for", wholeDays(from, until) + " days, until " + plainDay(until) + (left >= 0 ? ". " + left + " days are left" : ". It ran out " + -left + " days ago"));
      }
      body.appendChild(rows);
      if (c.why) body.appendChild(el("p", null, c.why));
      li.appendChild(body);
      certs.appendChild(li);
    });

    // Who answers for the site, and what the answer rests on.
    var who = clear(document.getElementById("who"));
    var by = r.attribution || {};
    var named = by.terminator && by.terminator !== "unidentified";
    fact(who, "Answered by", named ? by.terminator + (by.confidence ? " (" + by.confidence + " confidence)" : "") : "Not identified");
    if ((by.evidence || []).length) fact(who, "Told by", by.evidence.join("; "));
    if (by.software && by.software !== by.terminator) fact(who, "Server software", by.software);
    var hops = (r.canonical || {}).Chain || [];
    if (hops.length > 1) fact(who, "Path a browser takes", hops.join(" \u2192 "), true);
    if (r.addresses > 1) fact(who, "Addresses", (r.addresses_pq || 0) + " of the " + r.addresses + " that answered offer a hybrid group");
    fact(who, "The answer rests on", BASIS[r.pq_basis]);
    if (answer.took_ms) fact(who, "Time taken", (answer.took_ms / 1000).toFixed(1) + " seconds");

    document.getElementById("json").setAttribute("href", "api/check?host=" + encodeURIComponent(host));
  }

  // A button that copies this page's address, which carries the site's name.
  var copy = document.getElementById("copy");
  var copyText = copy.textContent;
  if (!navigator.clipboard) copy.hidden = true;
  copy.addEventListener("click", function () {
    navigator.clipboard.writeText(location.href).then(
      function () {
        copy.textContent = "Copied";
        setTimeout(function () {
          copy.textContent = copyText;
        }, 2000);
      },
      function () {
        copy.textContent = "Could not copy. Use the address bar";
      }
    );
  });

  // ---- the answer at a glance ----

  function tile(id, state, says) {
    document.getElementById(id).setAttribute("class", state ? "tile " + state : "tile");
    document.getElementById(id + "-says").textContent = says;
  }
  function glance(r, good, known) {
    // What the grade rests on.
    var kex = "Could not be read";
    if (good) kex = "Post-quantum hybrid";
    else if (known && !r.tls13) kex = "None of the new kind below TLS 1.3";
    else if (known && r.pq_key_exchange && r.pq_chosen === "classical") kex = "Hybrid on offer, classical given";
    else if (known && r.pq_key_exchange) kex = "Hybrid on some addresses only";
    else if (known) kex = "Classical only";
    tile("tile-kex", known ? (good ? "good" : "bad") : "", kex);

    // The site's own certificate. No public site has a post-quantum one yet,
    // so this is information and is marked in neither colour.
    var leaf = (r.chain || [])[0];
    tile("tile-cert", leaf && leaf.risk === "good" ? "good" : "", leaf ? leaf.key_type + ", classical" : "Not read");

    var p = r.protocol;
    var old = [];
    if (p && p.tls10 === "accepted") old.push("TLS 1.0");
    if (p && p.tls11 === "accepted") old.push("TLS 1.1");
    var off = p && p.tls10 === "refused" && p.tls11 === "refused";
    tile("tile-old", off ? "good" : "", !p ? "Not asked" : old.length ? old.join(" and ") + " still on" : off ? "Switched off" : "No clear answer");

    // The three steps, with the ending this site earns.
    var story = document.getElementById("story");
    story.hidden = !known;
    story.setAttribute("class", "story " + (good ? "good" : "bad"));
    document.getElementById("story-says").textContent = good
      ? "The copy stays locked."
      : r.pq_key_exchange
        ? "The copy may be opened."
        : "The copy can be opened.";
  }

  // ---- passing a good result on ----
  //
  // Two links that open a new post on X and on LinkedIn, with the address of
  // this result filled in. They are offered for a good grade only: this page
  // is not for holding somebody else's site up as a bad example.

  // where is the address of this page with nothing typed, as the page itself
  // gives it when it has been told, and as the browser has it if not.
  function where() {
    var told = document.querySelector('link[rel="canonical"]');
    return told && told.href ? told.href : location.origin + location.pathname;
  }
  function offerPosts(host, grade) {
    var onX = document.getElementById("share-x");
    var onLinkedIn = document.getElementById("share-in");
    onX.hidden = onLinkedIn.hidden = !grade;
    if (!grade) return;
    var link = where() + "?host=" + encodeURIComponent(host);
    var text = host + " offers a post-quantum key exchange. Grade " + grade + " on kemspotter.";
    onX.setAttribute("href", "https://x.com/intent/tweet?text=" + encodeURIComponent(text) + "&url=" + encodeURIComponent(link) + "&via=os_engineer");
    onLinkedIn.setAttribute("href", "https://www.linkedin.com/sharing/share-offsite/?url=" + encodeURIComponent(link));
  }

  // ---- every grade, and what an A takes ----
  //
  // The grades are listed with this site's place marked. The words are the
  // ones lower on the page, copied, so that the two lists cannot drift apart.
  // Under them is what grade A asks for and what the site has of it, as the
  // server worked it out beside the grade.
  function ladder(grade, needs) {
    var box = document.getElementById("ladder");
    var rungs = clear(document.getElementById("rungs"));
    var list = clear(document.getElementById("needs"));
    box.hidden = !needs || !needs.length;
    if (box.hidden) return;

    var rows = document.getElementById("grades").children;
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i].cloneNode(true);
      if (row.firstElementChild.textContent === grade) {
        row.setAttribute("class", "here");
        row.lastElementChild.insertBefore(el("b", "here-tag", "This site"), row.lastElementChild.firstChild);
      }
      rungs.appendChild(row);
    }

    var have = 0;
    needs.forEach(function (need) {
      if (need.met) have++;
      var li = el("li", need.met ? "met" : "unmet");
      li.appendChild(el("span", "tick"));
      var words = el("div");
      var name = el("b");
      name.appendChild(el("span", "sr", need.met ? "In place. " : "Missing. "));
      name.appendChild(document.createTextNode(need.name));
      words.appendChild(name);
      words.appendChild(el("span", "says", need.says + " Without it the grade is " + need.without + "."));
      if (!need.met && need.do) {
        var todo = el("span", "do");
        todo.appendChild(el("b", null, "What to do. "));
        todo.appendChild(document.createTextNode(need.do));
        words.appendChild(todo);
      }
      li.appendChild(words);
      list.appendChild(li);
    });
    var left = needs.length - have;
    document.getElementById("needs-says").textContent = left === 0
      ? "This site has all " + needs.length + ". Nothing is left to do for an A."
      : "This site has " + have + " of the " + needs.length + ". " + (left === 1 ? "One is left." : left + " are left.");
  }

  function fact(list, name, value, mono) {
    if (!value) return;
    var row = el("div");
    row.appendChild(el("dt", null, name));
    row.appendChild(el("dd", mono ? "name" : null, value));
    list.appendChild(row);
  }

  function show(answer) {
    var r = answer.result || {};
    var host = r.host || answer.host;
    var words = verdict(host, r);

    // Green for the grades that mean a browser gets the new exchange, red for
    // the ones that mean it does not, and neither when there was no answer.
    var badge = document.getElementById("grade");
    var known = "ABCDF".indexOf(r.grade) >= 0 && r.grade !== "";
    var good = r.grade === "A" || r.grade === "B";
    badge.textContent = known ? r.grade : "–";
    badge.setAttribute("class", known ? (good ? "grade good" : "grade bad") : "grade");
    badge.setAttribute("aria-label", known ? "Grade " + r.grade + (good ? ", good" : ", not good") : "No grade");
    remedy(r, good);
    ladder(known ? r.grade : "", answer.needs);
    glance(r, good, known);
    setMood(known ? (good ? "good" : "bad") : "idle");
    document.title = (known ? r.grade + " \u00b7 " : "") + host + " \u00b7 kemspotter";
    var head = document.getElementById("verdict");
    head.textContent = words[0];
    document.getElementById("verdict-sub").textContent = words[1];

    var facts = clear(document.getElementById("facts"));
    var can = r.canonical || {};
    var chain = can.Chain || [];
    fact(facts, "Measured", host, true);
    if (can.Redirected && chain.length && chain[0] !== host) {
      fact(facts, "Reached from", chain[0] + ", which sends a browser there", false);
    }
    var hybrid = (r.groups_supported || []).filter(function (g) {
      return HYBRID.test(g);
    });
    if (r.grade !== "?") {
      fact(facts, "TLS 1.3", r.tls13 ? "Offered" : "Not offered");
      fact(facts, "Hybrid groups", hybrid.length ? hybrid.join(", ") : "None", hybrid.length > 0);
      if (r.pq_chosen === "hybrid") fact(facts, "A browser is given", "The hybrid group");
      if (r.pq_chosen === "classical") fact(facts, "A browser is given", "A classical group, although the hybrid one is on offer");
      // The count is left out of the answer when it is nought.
      if (r.addresses > 1) fact(facts, "Addresses", (r.addresses_pq || 0) + " of the " + r.addresses + " that answered offer a hybrid group");
    }
    var by = r.attribution || {};
    if (by.terminator && by.terminator !== "unidentified") {
      fact(facts, "Answered by", by.terminator + (by.confidence ? " (" + by.confidence + " confidence)" : ""));
    }

    var findings = clear(document.getElementById("findings"));
    (r.findings || []).forEach(function (f) {
      var li = el("li");
      li.appendChild(el("span", "dot " + (f.risk === "good" ? "good" : "other")));
      var body = el("div");
      body.appendChild(el("strong", null, f.title));
      if (f.detail) body.appendChild(el("p", null, f.detail));
      if (f.fix) {
        var fix = el("p", "fix");
        fix.appendChild(el("b", null, "What to do. "));
        withLinks(fix, f.fix);
        body.appendChild(fix);
      }
      li.appendChild(body);
      findings.appendChild(li);
    });

    details(answer, r, host);

    var when = new Date(answer.checked);
    offerPosts(host, good ? r.grade : "");
    document.getElementById("when").textContent =
      (isNaN(when) ? "" : "Asked on " + when.toUTCString().replace("GMT", "UTC") + ". ") +
      "A site can change its configuration at any time.";

    result.hidden = false;
    head.focus();
  }

  function check(name) {
    if (busy) return;
    name = name.trim();
    if (!name) {
      say("Type a website's name, such as example.com.", true);
      box.focus();
      return;
    }
    busy = true;
    go.disabled = true;
    result.hidden = true;
    document.getElementById("waiting-host").textContent = name;
    waiting.hidden = false;
    say("Asking " + name + ". This takes a few seconds.");
    startBar();
    setMood("asking");

    var done = function () {
      busy = false;
      go.disabled = false;
      waiting.hidden = true;
      stopBar();
    };
    fetch("api/check?host=" + encodeURIComponent(name), { headers: { Accept: "application/json" } })
      .then(function (res) {
        return res.json().then(function (body) {
          return { ok: res.ok, body: body };
        });
      })
      .then(function (got) {
        done();
        if (!got.ok || !got.body || !got.body.result) {
          say((got.body && got.body.error) || "The checker could not answer. Try again in a moment.", true);
          setMood("idle");
          return;
        }
        say("");
        try {
          history.replaceState(null, "", "?host=" + encodeURIComponent(got.body.host));
        } catch (e) {
          // a page opened from a file has no address to rewrite
        }
        show(got.body);
      })
      .catch(function () {
        done();
        say("The checker could not be reached. Try again in a moment.", true);
        setMood("idle");
      });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    check(box.value);
  });

  // A pinned search fills the box and runs.
  Array.prototype.forEach.call(document.querySelectorAll(".pin"), function (pin) {
    pin.addEventListener("click", function () {
      box.value = pin.getAttribute("data-host");
      check(box.value);
    });
  });

  // A link that carries a name runs the check on arrival.
  var asked = new URLSearchParams(location.search).get("host");
  if (asked) {
    box.value = asked;
    check(asked);
  }
})();
