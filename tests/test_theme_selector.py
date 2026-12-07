"""Original, Amethyst (legacy purple key), and Purble are visual-only and CSP-safe."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src/filter_vision/static"


def test_theme_dropdown_on_all_pages_and_purble_is_default(client):
    for url in ("/", "/accounts", "/analyze", "/rules", "/activity",
                "/updates", "/settings"):
        result = client.get(url)
        assert result.status_code == 200, url
        assert 'id="fv-theme-select"' in result.text
        assert '<html lang="en" data-theme="purble">' in result.text
        assert '<option value="original">Original</option>' in result.text
        assert '<option value="purple">Amethyst</option>' in result.text
        assert '<option value="purble" selected>Purble</option>' in result.text
        assert 'href="/static/theme.css?v=2"' in result.text
        assert 'src="/static/theme-select.js?v=3" defer' in result.text
        assert 'data-theme="purple"' not in result.text
        assert result.text.index('class="topbar-version"') < result.text.index(
            'id="fv-theme-select"')
        csp = result.headers["content-security-policy"]
        assert "script-src 'self'" in csp
        assert "'unsafe-inline'" not in csp


def test_theme_assets_served_as_static_without_server_mutation(client, app):
    with app.state.store.db() as db:
        before = tuple(db.execute(
            "SELECT COUNT(*) FROM accounts").fetchone()) + tuple(
            db.execute("SELECT COUNT(*) FROM rule_scopes").fetchone())
    for path, content_type, needle in (
        ("theme.css", "text/css", ':root[data-theme="purple"]'),
        ("theme-select.js", "javascript", 'filter-vision-theme'),
    ):
        result = client.get(f"/static/{path}")
        assert result.status_code == 200
        assert content_type in result.headers["content-type"]
        assert needle in result.text
        assert result.headers.get("x-content-type-options") == "nosniff"
    assert "document.documentElement" in (STATIC / "theme-select.js").read_text()
    js = (STATIC / "theme-select.js").read_text()
    assert "addEventListener" in js
    assert "localStorage" in js
    assert "fetch(" not in js
    assert "eval(" not in js
    assert "innerHTML" not in js
    with app.state.store.db() as db:
        after = tuple(db.execute(
            "SELECT COUNT(*) FROM accounts").fetchone()) + tuple(
            db.execute("SELECT COUNT(*) FROM rule_scopes").fetchone())
    assert after == before


def test_original_theme_palette_and_favicon_remain_unchanged():
    unchanged_css = (STATIC / "style.css").read_bytes()
    assert hashlib.sha256(unchanged_css).hexdigest() == (
        "77c66b49ffd3adfc4e5588c7807dbcd551bcab5782f7d465310001ef76444ff9")
    theme = (STATIC / "theme.css").read_text()
    assert ":root[data-theme=\"purple\"]" in theme
    assert '--line:#3b354b' in theme
    assert '--teal:#bfa4eb' in theme
    assert "#bfa4eb" in theme
    assert "input" in theme and "table" in theme
    assert "@media(max-width:680px)" in theme
    assert ':root[data-theme="purble"]' in theme
    purble = theme.split("/* Purble:", 1)[1]
    # Only button accents change background; page, nav and cards inherit
    # the unchanged original background declarations.
    for surface in (".sidebar{background", ".panel{background",
                    "body{background", "thead{background",
                    ".account-defaults{background", ".service-stats>div{background"):
        assert surface not in purble
    assert "--bg:" not in purble
    assert "--panel:" not in purble
    assert "--panel2:" not in purble
    assert "border-color:#80619f" in purble


def test_theme_javascript_switches_and_remembers_choice_without_mutations():
    node = shutil.which("node")
    if not node:
        import pytest
        pytest.skip("Node.js unavailable on test host")
    javascript = (STATIC / "theme-select.js").read_text()
    runner = r"""
const vm = require("node:vm");
const assert = require("node:assert/strict");
const src = require("node:fs").readFileSync(process.argv[1], "utf8");
function simulate(initial, throwOnStorage = false) {
  const attributes = {};
  const handlers = {};
  const picker = {value: "original",
    addEventListener: (event, listener) => { handlers[event] = listener; }};
  const storage = {
    getItem: (_key) => {
      if (throwOnStorage) throw new Error("blocked");
      return initial;
    },
    setItem: (key, value) => {
      if (throwOnStorage) throw new Error("blocked");
      storage.key = key; storage.value = value;
    }
  };
  const context = {
    document: {
      documentElement: {setAttribute: (key, value) => {attributes[key] = value;}},
      getElementById: (_id) => picker
    },
    window: {localStorage: storage}
  };
  vm.runInNewContext(src, context);
  return {picker, attributes, handlers, storage};
}
const first = simulate(null);
assert.equal(first.attributes["data-theme"], "purble");
assert.equal(first.picker.value, "purble");
first.picker.value = "purple";
first.handlers.change();
assert.equal(first.attributes["data-theme"], "purple");
assert.equal(first.storage.key, "filter-vision-theme");
assert.equal(first.storage.value, "purple");
const purble = simulate("purble");
assert.equal(purble.picker.value, "purble");
assert.equal(purble.attributes["data-theme"], "purble");
purble.picker.value = "purple";
purble.handlers.change();
assert.equal(purble.storage.value, "purple");
purble.picker.value = "purble";
purble.handlers.change();
assert.equal(purble.storage.value, "purble");
const restoredPurble = simulate(purble.storage.value);
assert.equal(restoredPurble.picker.value, "purble");
assert.equal(restoredPurble.attributes["data-theme"], "purble");
const restored = simulate("purple");
assert.equal(restored.picker.value, "purple");
const explicitlyOriginal = simulate("original");
assert.equal(explicitlyOriginal.attributes["data-theme"], "original");
assert.equal(explicitlyOriginal.picker.value, "original");
restored.picker.value = "original";
restored.handlers.change();
assert.equal(restored.attributes["data-theme"], "original");
assert.equal(restored.storage.value, "original");
const invalid = simulate("arbitrary-code");
assert.equal(invalid.attributes["data-theme"], "purble");
assert.equal(invalid.picker.value, "purble");
const empty = simulate("");
assert.equal(empty.attributes["data-theme"], "purble");
const blocked = simulate("purple", true);
assert.equal(blocked.picker.value, "purble");
blocked.picker.value = "purple";
blocked.handlers.change();
assert.equal(blocked.attributes["data-theme"], "purple");
assert.equal(blocked.picker.value, "purple");
"""
    result = subprocess.run(
        [node, "-e", runner, str(STATIC / "theme-select.js")],
        capture_output=True, text=True, timeout=12, check=False)
    assert result.returncode == 0, result.stderr[:1600]


def test_theme_assets_in_exact_release_archive():
    import tarfile
    from filter_vision import __version__
    artifact = ROOT / "dist" / f"filter-vision-v{__version__}.tar.gz"
    if not artifact.exists():
        import pytest
        pytest.skip("Versioned archive not built")
    with tarfile.open(artifact) as archive:
        for filename in ("theme.css", "theme-select.js"):
            member = archive.extractfile(
                f"filter-vision/src/filter_vision/static/{filename}")
            assert member is not None
            assert member.read() == (STATIC / filename).read_bytes()
