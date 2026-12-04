// kemspotter extension: the background worker.
//
// It does one job, and only when the switch in the popup is on: as a tab
// finishes loading a site, it asks the checker about that site and puts the
// grade on the toolbar button. With the switch off it asks nothing. It cannot
// even see a tab's address then, because the permission to read addresses is
// asked for when the switch is turned on and handed back when it is turned
// off.
importScripts("shared.js");

(function () {
  "use strict";

  var queue = new KS.Queue(KS.GAP_MS);
  var timer = null;

  function settings() {
    return chrome.storage.sync.get({ address: KS.DEFAULT_ADDRESS, auto: false });
  }

  function paint(tabId, grade) {
    var kind = KS.kind(grade);
    chrome.action.setBadgeText({ tabId: tabId, text: kind === "none" ? "" : grade }).catch(function () {});
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: KS.COLOURS[kind] }).catch(function () {});
    if (chrome.action.setBadgeTextColor) {
      chrome.action.setBadgeTextColor({ tabId: tabId, color: "#ffffff" }).catch(function () {});
    }
  }
  function unpaint(tabId) {
    chrome.action.setBadgeText({ tabId: tabId, text: "" }).catch(function () {});
  }

  function recall(host) {
    return chrome.storage.session.get(host).then(function (got) {
      return KS.fresh(got[host], Date.now()) ? got[host] : null;
    });
  }

  // A tab has an address the worker can read only while the switch is on.
  function consider(tabId, url) {
    if (!url) return;
    settings().then(function (s) {
      if (!s.auto || !s.address) return;
      var host = KS.hostOf(url);
      if (!host) {
        unpaint(tabId);
        return;
      }
      recall(host).then(function (kept) {
        if (kept) {
          paint(tabId, kept.result.grade);
          return;
        }
        unpaint(tabId);
        queue.add({ host: host, tabId: tabId, address: s.address });
        pump();
      });
    });
  }

  function pump() {
    var step = queue.next(Date.now());
    if (!step) return;
    if (step.wait) {
      clearTimeout(timer);
      timer = setTimeout(pump, step.wait);
      return;
    }
    var item = step.item;
    KS.ask(item.address, item.host).then(function (got) {
      queue.done();
      if (got.ok) {
        var kept = KS.slim(got.answer, Date.now());
        var put = {};
        put[item.host] = kept;
        chrome.storage.session.set(put).catch(function () {});
        // The tab may have moved on while the check ran.
        chrome.tabs.get(item.tabId).then(function (tab) {
          if (KS.hostOf(tab.url || "") === item.host) paint(item.tabId, kept.result.grade);
        }).catch(function () {});
      }
      pump();
    });
  }

  chrome.tabs.onUpdated.addListener(function (tabId, change, tab) {
    if (change.status === "complete") consider(tabId, tab.url);
  });
  chrome.tabs.onActivated.addListener(function (active) {
    chrome.tabs.get(active.tabId).then(function (tab) {
      consider(tab.id, tab.url);
    }).catch(function () {});
  });

  // Turning the switch off empties the line at once.
  chrome.storage.onChanged.addListener(function (changes, area) {
    if (area === "sync" && changes.auto && !changes.auto.newValue) {
      queue.clear();
      clearTimeout(timer);
    }
  });
})();
