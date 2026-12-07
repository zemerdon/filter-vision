/* Optional client-side theme: no login, network requests, or server writes. */
(function () {
  "use strict";
  var storageKey = "filter-vision-theme";
  var root = document.documentElement;
  var picker = document.getElementById("fv-theme-select");
  if (!picker) return;

  function normalize(value) {
    return value === "original" || value === "purple" || value === "purble"
      ? value : "purble";
  }
  function apply(value) {
    var theme = normalize(value);
    root.setAttribute("data-theme", theme);
    picker.value = theme;
  }

  var remembered = "purble";
  try {
    remembered = window.localStorage.getItem(storageKey);
  } catch (_error) {
    /* The chooser works for this page even when browser storage is blocked. */
  }
  apply(remembered);

  picker.addEventListener("change", function () {
    var selected = normalize(picker.value);
    apply(selected);
    try {
      window.localStorage.setItem(storageKey, selected);
    } catch (_error) {
      /* Storage is optional: never block the user from switching theme. */
    }
  });
})();
