// Synchronous Frame-0 theme initializer (zero FOUC) + live chrome.storage sync.
// Loaded as a classic blocking script in <head> before stylesheets paint.
(function cairnThemeInit() {
  var KEY = "cairn_theme_v1";
  var root = document.documentElement;

  function apply(raw) {
    var v = String(raw || "").trim().toLowerCase();
    if (v === "light" || v === "dark") {
      root.setAttribute("data-theme", v);
    } else {
      root.removeAttribute("data-theme");
    }
  }

  try {
    apply(window.localStorage ? window.localStorage.getItem(KEY) : "");
  } catch (_) {
    /* ignore */
  }

  try {
    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(KEY, function (res) {
        if (!res || !Object.prototype.hasOwnProperty.call(res, KEY)) return;
        var val = String(res[KEY] || "auto").trim().toLowerCase();
        apply(val);
        try {
          if (window.localStorage) window.localStorage.setItem(KEY, val);
        } catch (_) {
          /* ignore */
        }
      });
      if (chrome.storage.onChanged && chrome.storage.onChanged.addListener) {
        chrome.storage.onChanged.addListener(function (changes, area) {
          if (area !== "local" || !changes || !changes[KEY]) return;
          var next = String(changes[KEY].newValue || "auto").trim().toLowerCase();
          apply(next);
          try {
            if (window.localStorage) window.localStorage.setItem(KEY, next);
          } catch (_) {
            /* ignore */
          }
        });
      }
    }
  } catch (_) {
    /* ignore */
  }
})();
