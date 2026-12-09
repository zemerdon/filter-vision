/* Filter Vision display-only preferences inspired by Media Vision UI Settings.
 * All values are whitelisted and stored in this browser, never on the server.
 * No scripts, URLs, CSS text or HTML is accepted from stored JSON. */
(function () {
  "use strict";
  var key = "filter-vision-ui-layout";
  var root = document.documentElement;
  var densities = ["comfortable", "compact", "ultraCompact"];
  var fonts = ["small", "normal", "large"];
  /* Auto follows main density. Explicit sidebar spacing remains an override. */
  var sidebars = ["auto", "normal", "compact", "ultraCompact"];
  var spacing = {
    table: {property: "--fv-cell-y", min: 2, max: 18, presets: [11, 7, 4]},
    page: {property: "--fv-page-x", min: 8, max: 48, presets: [30, 24, 17]},
    controls: {property: "--fv-controls-x", min: 4, max: 24, presets: [15, 12, 9]},
    sidebar: {property: "--fv-sidebar-y", min: 2, max: 18, presets: [10, 7, 4]},
    forms: {property: "--fv-form-gap", min: 4, max: 28, presets: [16, 12, 8]}
  };
  var defaults = {
    density: "comfortable", font: "normal", sidebar: "auto",
    borders: true, reduceMotion: false, spacing: {}
  };
  var state = read();

  function validChoice(value, options, fallback) {
    return options.indexOf(value) === -1 ? fallback : value;
  }
  function validSpacing(value, limits) {
    return typeof value === "number" && Number.isInteger(value) &&
      value >= limits.min && value <= limits.max;
  }
  function sanitize(raw) {
    var clean = {
      density: defaults.density, font: defaults.font,
      sidebar: defaults.sidebar, borders: true, reduceMotion: false,
      spacing: {}
    };
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return clean;
    clean.density = validChoice(raw.density, densities, defaults.density);
    clean.font = validChoice(raw.font, fonts, defaults.font);
    clean.sidebar = validChoice(raw.sidebar, sidebars, defaults.sidebar);
    clean.borders = raw.borders !== false;
    clean.reduceMotion = raw.reduceMotion === true;
    var values = raw.spacing;
    if (values && typeof values === "object" && !Array.isArray(values)) {
      Object.keys(spacing).forEach(function (name) {
        if (validSpacing(values[name], spacing[name])) {
          clean.spacing[name] = values[name];
        }
      });
    }
    return clean;
  }
  function read() {
    try {
      return sanitize(JSON.parse(window.localStorage.getItem(key)));
    } catch (_error) {
      return sanitize(null);
    }
  }
  function presetValue(name) {
    var option = spacing[name];
    var index = densities.indexOf(state.density);
    if (name === "sidebar" && state.sidebar !== "auto") {
      index = sidebars.indexOf(state.sidebar) - 1;
    }
    return option.presets[Math.max(0, index)];
  }
  function byId(id) {
    return document.getElementById(id);
  }
  function setOutput(name) {
    var limits = spacing[name];
    var custom = state.spacing[name];
    var slider = byId("fv-spacing-" + name);
    var output = document.querySelector('[data-spacing-value="' + name + '"]');
    var reset = document.querySelector('[data-spacing-reset="' + name + '"]');
    if (!slider) return;
    slider.value = validSpacing(custom, limits) ? custom : presetValue(name);
    if (output) output.textContent = validSpacing(custom, limits) ?
      custom + "px" : "Preset · " + presetValue(name) + "px";
    if (reset) reset.disabled = !validSpacing(custom, limits);
  }
  function apply() {
    state = sanitize(state);
    root.setAttribute("data-fv-density", state.density);
    root.setAttribute("data-fv-font", state.font);
    root.setAttribute("data-fv-sidebar", state.sidebar);
    root.setAttribute("data-fv-borders", state.borders ? "shown" : "hidden");
    root.setAttribute("data-fv-motion", state.reduceMotion ? "reduced" : "normal");
    Object.keys(spacing).forEach(function (name) {
      var option = spacing[name];
      var value = state.spacing[name];
      if (validSpacing(value, option)) {
        root.style.setProperty(option.property, value + "px");
      } else {
        root.style.removeProperty(option.property);
      }
      setOutput(name);
    });
    var choices = {
      "fv-ui-density": state.density,
      "fv-ui-font": state.font,
      "fv-ui-sidebar": state.sidebar
    };
    Object.keys(choices).forEach(function (id) {
      var element = byId(id);
      if (element) element.value = choices[id];
    });
    var borders = byId("fv-ui-borders");
    if (borders) borders.checked = state.borders;
    var motion = byId("fv-ui-motion");
    if (motion) motion.checked = state.reduceMotion;
  }
  function save() {
    var message = byId("fv-ui-feedback");
    try {
      window.localStorage.setItem(key, JSON.stringify(state));
      if (message) message.textContent = "Saved in this browser. Applies across Filter Vision.";
    } catch (_error) {
      if (message) message.textContent =
        "Browser storage is unavailable. These settings apply to this page only.";
    }
  }
  function update(prop, value) {
    state[prop] = value;
    apply();
    save();
  }

  apply();
  [
    ["fv-ui-density", "density", densities],
    ["fv-ui-font", "font", fonts],
    ["fv-ui-sidebar", "sidebar", sidebars]
  ].forEach(function (item) {
    var element = byId(item[0]);
    if (!element) return;
    element.addEventListener("change", function () {
      if (item[1] === "density") {
        // Selecting an overall density synchronizes every menu. A separate
        // sidebar choice AFTER this action is still an explicit override.
        state.sidebar = "auto";
        // A density choice is a complete preset: old custom axis spacing
        // must not leave Compact-sized panels inside Ultra Compact mode.
        // Users can deliberately customize the axes AFTER this selection.
        state.spacing = {};
      }
      update(item[1], validChoice(element.value, item[2], defaults[item[1]]));
    });
  });
  [
    ["fv-ui-borders", "borders"],
    ["fv-ui-motion", "reduceMotion"]
  ].forEach(function (item) {
    var element = byId(item[0]);
    if (!element) return;
    element.addEventListener("change", function () {
      update(item[1], element.checked === true);
    });
  });
  Object.keys(spacing).forEach(function (name) {
    var limits = spacing[name];
    var slider = byId("fv-spacing-" + name);
    var reset = document.querySelector('[data-spacing-reset="' + name + '"]');
    if (slider) slider.addEventListener("input", function () {
      var next = Number(slider.value);
      if (!validSpacing(next, limits)) return;
      state.spacing[name] = next;
      apply();
      save();
    });
    if (reset) reset.addEventListener("click", function () {
      delete state.spacing[name];
      apply();
      save();
    });
  });
  var resetAll = byId("fv-ui-reset");
  if (resetAll) resetAll.addEventListener("click", function () {
    state = sanitize(null);
    apply();
    save();
  });
})();
