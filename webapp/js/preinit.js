(function () {
  var STORAGE_KEY = "tma_bootstrap_state";
  var foundState = null;
  var hadHashState = false;
  var hadQueryState = false;

  function safeDecode(val) {
    try {
      return decodeURIComponent(val);
    } catch (_) {
      return val;
    }
  }

  var rawHash = (window.location.hash || "").replace(/^#/, "");
  var keptHashParts = [];
  if (rawHash) {
    var hashSegs = rawHash.split("#");
    for (var i = 0; i < hashSegs.length; i++) {
      var seg = hashSegs[i];
      if (!seg) continue;
      var parts = seg.split("&");
      for (var j = 0; j < parts.length; j++) {
        var part = parts[j];
        if (!part) continue;
        if (part === "state" || part.indexOf("state=") === 0) {
          hadHashState = true;
          if (!foundState && part.indexOf("state=") === 0) {
            var hVal = safeDecode(part.slice(6));
            if (hVal) foundState = hVal;
          }
        } else {
          keptHashParts.push(part);
        }
      }
    }
  }

  var rawSearch = (window.location.search || "").replace(/^\?/, "");
  var keptSearchParts = [];
  if (rawSearch) {
    var qParts = rawSearch.split("&");
    for (var k = 0; k < qParts.length; k++) {
      var qPart = qParts[k];
      if (!qPart) continue;
      if (qPart === "state" || qPart.indexOf("state=") === 0) {
        hadQueryState = true;
        if (!foundState && qPart.indexOf("state=") === 0) {
          var qVal = safeDecode(qPart.slice(6));
          if (qVal) foundState = qVal;
        }
      } else {
        keptSearchParts.push(qPart);
      }
    }
  }

  if (foundState) {
    window.__TMA_BOOTSTRAP_STATE__ = foundState;
    try {
      if (window.sessionStorage) {
        window.sessionStorage.setItem(STORAGE_KEY, foundState);
      }
    } catch (_) {}

    if ((hadHashState || hadQueryState) && window.history && typeof window.history.replaceState === "function") {
      var newSearch = keptSearchParts.length ? "?" + keptSearchParts.join("&") : "";
      var newHash = keptHashParts.length ? "#" + keptHashParts.join("&") : "";
      try {
        window.history.replaceState(null, "", window.location.pathname + newSearch + newHash);
      } catch (_) {}
    }
  } else {
    try {
      if (window.sessionStorage) {
        var cached = window.sessionStorage.getItem(STORAGE_KEY);
        if (cached) {
          window.__TMA_BOOTSTRAP_STATE__ = cached;
        }
      }
    } catch (_) {}
  }
})();
