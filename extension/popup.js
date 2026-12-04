// kemspotter extension: the popup.
//
// Pressing the button sends the name of the site in this tab to the checker
// and shows the answer. The switch under it turns checking of every site on
// or off. Everything is written into the page as text.
(function () {
  "use strict";

  var $ = function (id) {
    return document.getElementById(id);
  };
  var state = { address: null, auto: false, tabId: null, host: "", busy: false };

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.setAttribute("class", cls);
    if (text != null) node.textContent = text;
    return node;
  }
  function say(id, text, wrong) {
    var node = $(id);
    node.textContent = text || "";
    node.setAttribute("class", wrong ? "status wrong" : "status");
  }

  function paint(grade) {
    if (state.tabId == null) return;
    var kind = KS.kind(grade);
    chrome.action.setBadgeText({ tabId: state.tabId, text: kind === "none" ? "" : grade }).catch(function () {});
    chrome.action.setBadgeBackgroundColor({ tabId: state.tabId, color: KS.COLOURS[kind] }).catch(function () {});
    if (chrome.action.setBadgeTextColor) {
      chrome.action.setBadgeTextColor({ tabId: state.tabId, color: "#ffffff" }).catch(function () {});
    }
  }

  function show(kept) {
    var r = kept.result || {};
    var host = r.host || kept.host || state.host;
    var kind = KS.kind(r.grade);
    var badge = $("grade");
    badge.textContent = kind === "none" ? "–" : r.grade;
    badge.setAttribute("class", kind === "none" ? "grade" : "grade " + kind);
    badge.setAttribute("aria-label", kind === "none" ? "No grade" : "Grade " + r.grade + (kind === "good" ? ", good" : ", not good"));
    var words = KS.verdict(host, r);
    $("verdict").textContent = words[0];
    $("verdict-sub").textContent = words[1];
    var facts = $("facts");
    facts.textContent = "";
    KS.facts(r).forEach(function (fact) {
      var row = el("div");
      row.appendChild(el("dt", null, fact[0]));
      row.appendChild(el("dd", null, fact[1]));
      facts.appendChild(row);
    });
    if (state.address) $("full").setAttribute("href", KS.resultLink(state.address.url, host));
    $("result").hidden = false;
    $("site").setAttribute("class", "block done");
    $("check").textContent = "Check again";
    paint(r.grade);
  }

  function autoSays() {
    var where = state.address ? state.address.host : "the checker";
    $("auto-says").textContent = state.auto
      ? "On. The name of every https site you visit is sent to " + where + ". " +
        "That includes sites inside a company network whose names look public."
      : "Off. A site is checked only when you press the button.";
  }

  function render() {
    $("host").textContent = state.host || "No website";
    $("cannot").hidden = !!state.host;
    $("check").hidden = !state.host;
    $("check").disabled = state.busy || !state.address;
    $("auto").checked = state.auto;
    $("auto").disabled = !state.address;
    $("address").value = state.address ? state.address.url : "";
    if (!state.address) {
      openSettings(true);
      say("status", state.host ? "Set the checker's address first." : "");
    }
    autoSays();
  }

  function openSettings(open) {
    $("settings").hidden = !open;
    $("open-settings").setAttribute("aria-expanded", open ? "true" : "false");
  }

  // ---- the button ----

  function check() {
    if (state.busy || !state.host || !state.address) return;
    // Asked for while the press is still being handled, as the browser needs.
    // It answers at once when the permission is already held.
    var allowed = chrome.permissions.request({ origins: [state.address.pattern] });
    openSettings(false);
    state.busy = true;
    $("check").disabled = true;
    $("progress").hidden = false;
    say("status", "Asking about " + state.host + ". This takes a few seconds.");
    var finish = function () {
      state.busy = false;
      $("check").disabled = false;
      $("progress").hidden = true;
    };
    allowed.then(function (yes) {
      if (!yes) {
        finish();
        say("status", "The extension was not allowed to reach the checker.", true);
        return;
      }
      var host = state.host;
      KS.ask(state.address.url, host).then(function (got) {
        finish();
        if (!got.ok) {
          say("status", got.error, true);
          return;
        }
        say("status", "");
        var kept = KS.slim(got.answer, Date.now());
        var put = {};
        put[host] = kept;
        chrome.storage.session.set(put).catch(function () {});
        show(kept);
      });
    }, function () {
      finish();
      say("status", "The extension was not allowed to reach the checker.", true);
    });
  }

  // ---- the switch ----

  function setAuto(on) {
    if (!state.address) return;
    if (!on) {
      state.auto = false;
      chrome.storage.sync.set({ auto: false });
      chrome.permissions.remove({ permissions: ["tabs"] }).catch(function () {});
      autoSays();
      return;
    }
    // Reading the address of every tab is a permission of its own. It is asked
    // for here, at the moment the switch is turned on, and handed back when
    // the switch is turned off.
    chrome.permissions.request({ permissions: ["tabs"], origins: [state.address.pattern] }).then(function (yes) {
      state.auto = !!yes;
      $("auto").checked = state.auto;
      chrome.storage.sync.set({ auto: state.auto });
      autoSays();
    }, function () {
      state.auto = false;
      $("auto").checked = false;
      autoSays();
    });
  }

  // ---- the checker's address ----

  function saveAddress(text) {
    var next = KS.address(text);
    if (!next) {
      say("address-says", "That is not an address the extension can use. It has to start with https://.", true);
      return;
    }
    next.pattern = pattern(next);
    chrome.permissions.request({ origins: [next.pattern] }).then(function (yes) {
      if (!yes) {
        say("address-says", "The extension was not allowed to reach that address.", true);
        return;
      }
      state.address = next;
      chrome.storage.sync.set({ address: next.url });
      say("address-says", "Saved. Checks are sent to " + next.host + ".");
      say("status", "");
      $("result").hidden = true;
      $("site").setAttribute("class", "block");
      $("check").textContent = "Check this site";
      render();
    }, function () {
      say("address-says", "The extension was not allowed to reach that address.", true);
    });
  }

  // The permission to reach the checker names its host and no port.
  function pattern(address) {
    var u = new URL(address.url);
    return u.protocol + "//" + u.hostname + "/*";
  }

  // ---- start ----

  $("check").addEventListener("click", check);
  $("auto").addEventListener("change", function () {
    setAuto($("auto").checked);
  });
  $("open-settings").addEventListener("click", function () {
    openSettings($("settings").hidden);
  });
  $("address-form").addEventListener("submit", function (e) {
    e.preventDefault();
    saveAddress($("address").value);
  });

  Promise.all([
    chrome.storage.sync.get({ address: KS.DEFAULT_ADDRESS, auto: false }),
    chrome.tabs.query({ active: true, currentWindow: true }),
  ]).then(function (got) {
    var address = KS.address(got[0].address);
    if (address) address.pattern = pattern(address);
    state.address = address;
    state.auto = !!got[0].auto && !!address;
    var tab = got[1][0];
    if (tab) {
      state.tabId = tab.id;
      state.host = KS.hostOf(tab.url || "");
    }
    render();
    if (!state.host) return;
    chrome.storage.session.get(state.host).then(function (kept) {
      if (KS.fresh(kept[state.host], Date.now())) show(kept[state.host]);
    });
  });
})();
