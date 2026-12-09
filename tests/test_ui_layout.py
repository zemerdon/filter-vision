"""Filter Vision UI layout preferences: read-only display state and compact rows."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).parents[1]
STATIC = ROOT / "src/filter_vision/static"


def test_settings_expose_media_vision_adapted_options_without_server_writes(client, app):
    page = client.get("/settings")
    assert page.status_code == 200
    html = page.text
    assert 'id="ui-appearance"' in html
    for fragment in (
        'value="comfortable"', 'value="compact"', 'value="ultraCompact"',
        'id="fv-ui-density"', 'id="fv-ui-font"', 'id="fv-ui-sidebar"',
        'id="fv-ui-borders"', 'id="fv-ui-motion"',
        'value="auto" selected>Follow display density',
        'id="fv-ui-reset"', 'id="fv-ui-feedback"',
        'Spacing &amp; Padding (advanced)',
    ):
        assert fragment in html
    for name in ("table", "page", "controls", "sidebar", "forms"):
        assert f'data-spacing-range="{name}"' in html
        assert f'data-spacing-reset="{name}"' in html
        assert f'data-spacing-value="{name}"' in html
    assert html.index('id="ui-appearance"') < html.index('id="cleaner-service"')
    assert 'method="post" action="/settings/ui"' not in html
    assert "'unsafe-inline'" not in page.headers["content-security-policy"]


def test_ui_preferences_assets_on_every_page(client):
    for route in ("/", "/accounts", "/rules", "/activity", "/analyze",
                  "/updates", "/settings"):
        response = client.get(route)
        assert response.status_code == 200
        assert 'href="/static/ui-layout.css?v=2"' in response.text
        assert 'src="/static/ui-layout.js?v=2" defer' in response.text
        assert 'id="fv-theme-select"' in response.text
    for name, mime in (("ui-layout.css", "text/css"),
                       ("ui-layout.js", "javascript")):
        response = client.get("/static/" + name)
        assert response.status_code == 200
        assert mime in response.headers["content-type"]
        assert response.headers.get("x-content-type-options") == "nosniff"


def test_single_row_rules_and_safe_bulk_actions(client, app):
    with app.state.store.db() as con:
        con.execute(
            "INSERT INTO rules(id,label,kind,field,pattern,created_at)"
            " VALUES(24, 'Example & Company', 'sender_domain', 'From',"
            " 'a-really-long-domain.example.invalid', 1)")
    html = client.get("/rules").text
    assert 'class="rules-table saved-rules-table"' in html
    assert 'class="rule-row"' in html
    assert 'class="rule-manage-cell"' in html
    assert 'class="btn small-btn rule-row-edit"' in html
    assert 'href="/rules/24/edit"' in html
    assert 'aria-label="Edit rule #24"' in html
    assert 'title="a-really-long-domain.example.invalid"' in html
    assert 'title="Example &amp; Company"' in html
    assert 'action="/rules/24/duplicate"' not in html
    assert 'action="/rules/24/toggle"' not in html
    assert 'action="/rules/24/delete"' not in html
    for word in ("Delete selected", "Enable selected", "Disable selected",
                 "Duplicate selected", 'action="/rules/bulk"'):
        assert word in html
    assert 'name="selected" value="24"' in html
    assert 'data-rule-count="rules-bulk-form"' in html


def test_density_css_preserves_original_palette_and_touch_layout():
    unchanged = (STATIC / "style.css").read_bytes()
    assert hashlib.sha256(unchanged).hexdigest() == (
        "77c66b49ffd3adfc4e5588c7807dbcd551bcab5782f7d465310001ef76444ff9")
    css = (STATIC / "ui-layout.css").read_text()
    for key in ('data-fv-density="compact"', 'data-fv-density="ultraCompact"',
                'data-fv-font="large"', 'data-fv-sidebar="ultraCompact"',
                'data-fv-borders="hidden"', 'data-fv-motion="reduced"'):
        assert key in css
    assert ".saved-rules-table{table-layout:fixed" in css
    assert "text-overflow:ellipsis" in css
    assert "white-space:nowrap" in css
    assert "@media(max-width:740px)" in css
    assert "@media(max-width:680px)" in css
    assert "min-height:40px" in css
    assert "account-actions form+form" in css


def test_preferences_js_validates_choices_and_persists_visual_only_settings():
    node = shutil.which("node")
    if not node:
        import pytest
        pytest.skip("Node.js unavailable")
    runner = r"""
const vm = require("node:vm");
const assert = require("node:assert/strict");
const src = require("node:fs").readFileSync(process.argv[1], "utf8");
function run(initial, blocked = false, settings = true) {
  const attr = {};
  const props = {};
  const events = {};
  const elements = {};
  const names = ["fv-ui-density","fv-ui-font","fv-ui-sidebar",
    "fv-ui-borders","fv-ui-motion","fv-ui-reset","fv-ui-feedback"];
  if (settings) for (const id of names) {
    elements[id] = {value:"",checked: false, textContent: "",
      addEventListener: (event,callback) => { events[id+":"+event] = callback; }};
  }
  const values = {};
  const resets = {};
  if (settings) for(const name of ["table","page","controls","sidebar","forms"]) {
    elements["fv-spacing-"+name] = {value:0,
      addEventListener:(event,cb)=>{events[name+":"+event] = cb;}};
    values[name] = {textContent:""};
    resets[name] = {disabled:false,
      addEventListener:(event,cb)=>{events[name+":"+event] = cb;}};
  }
  const store = {
    getItem: () => {if(blocked)throw Error("blocked");return initial;},
    setItem: (key,value) => {if(blocked)throw Error("blocked");store.key=key;store.value=value;}
  };
  const document = {
    documentElement: {
      setAttribute:(key,value)=>{attr[key]=value;},
      style:{setProperty:(key,value)=>{props[key]=value;},
        removeProperty:(key)=>{delete props[key];}}
    },
    getElementById:(id)=>elements[id]||null,
    querySelector:(query)=>{
      let match = query.match(/data-spacing-(value|reset)="(\w+)"/);
      if(!match)return null;
      return (match[1]==="value"?values:resets)[match[2]]||null;
    }
  };
  vm.runInNewContext(src, {document,window:{localStorage:store}});
  return {attr,props,events,elements,values,resets,store};
}
const first=run(null);
assert.equal(first.attr["data-fv-density"],"comfortable");
assert.equal(first.attr["data-fv-borders"],"shown");
assert.equal(first.attr["data-fv-sidebar"],"auto");
assert.equal(first.elements["fv-spacing-sidebar"].value,10);
assert.equal(first.elements["fv-spacing-table"].value,11);
first.elements["fv-ui-density"].value="ultraCompact";
first.events["fv-ui-density:change"]();
assert.equal(first.attr["data-fv-density"],"ultraCompact");
assert.equal(first.elements["fv-spacing-table"].value,4);
assert.equal(first.attr["data-fv-sidebar"],"auto");
assert.equal(first.elements["fv-spacing-sidebar"].value,4);
assert.equal(first.elements["fv-ui-sidebar"].value,"auto");
assert.equal(JSON.parse(first.store.value).density,"ultraCompact");
first.elements["fv-ui-font"].value="large";
first.events["fv-ui-font:change"]();
assert.equal(first.attr["data-fv-font"],"large");
first.elements["fv-ui-sidebar"].value="compact";
first.events["fv-ui-sidebar:change"]();
assert.equal(first.attr["data-fv-sidebar"],"compact");
assert.equal(first.elements["fv-spacing-sidebar"].value,7);
first.elements["fv-ui-density"].value="compact";
first.events["fv-ui-density:change"]();
assert.equal(first.attr["data-fv-sidebar"],"auto");
assert.equal(first.elements["fv-spacing-sidebar"].value,7);
first.elements["fv-ui-density"].value="ultraCompact";
first.events["fv-ui-density:change"]();
assert.equal(first.elements["fv-spacing-sidebar"].value,4);
first.elements["fv-ui-borders"].checked=false;
first.events["fv-ui-borders:change"]();
assert.equal(first.attr["data-fv-borders"],"hidden");
first.elements["fv-ui-motion"].checked=true;
first.events["fv-ui-motion:change"]();
assert.equal(first.attr["data-fv-motion"],"reduced");
first.elements["fv-spacing-table"].value=6;
first.events["table:input"]();
assert.equal(first.props["--fv-cell-y"],"6px");
assert.equal(first.resets.table.disabled,false);
first.events["table:click"]();
assert.equal(first.props["--fv-cell-y"],undefined);
assert.equal(first.elements["fv-spacing-table"].value,4);
first.elements["fv-spacing-page"].value=21;
first.events["page:input"]();
const restored=run(first.store.value);
assert.equal(restored.attr["data-fv-density"],"ultraCompact");
assert.equal(restored.attr["data-fv-sidebar"],"auto");
assert.equal(restored.elements["fv-spacing-sidebar"].value,4);
assert.equal(restored.attr["data-fv-font"],"large");
assert.equal(restored.attr["data-fv-borders"],"hidden");
assert.equal(restored.props["--fv-page-x"],"21px");
const nav=run(first.store.value,false,false);
assert.equal(nav.attr["data-fv-density"],"ultraCompact");
assert.equal(nav.attr["data-fv-sidebar"],"auto");
assert.equal(nav.props["--fv-page-x"],"21px");
const evil=run(JSON.stringify({density:"\" onload=alert(1)",font:"huge",
  sidebar:"unknown",borders:"false",reduceMotion:"true",spacing:{page:999,table:"55"}}));
assert.equal(evil.attr["data-fv-density"],"comfortable");
assert.equal(evil.attr["data-fv-font"],"normal");
assert.equal(evil.attr["data-fv-sidebar"],"auto");
assert.equal(evil.attr["data-fv-borders"],"shown");
assert.equal(evil.attr["data-fv-motion"],"normal");
assert.equal(evil.props["--fv-cell-y"],undefined);
// Deliberate density choice clears earlier advanced slider overrides.
first.elements["fv-ui-density"].value="compact";
first.events["fv-ui-density:change"]();
assert.equal(first.props["--fv-page-x"],undefined);
assert.equal(first.elements["fv-spacing-page"].value,24);
assert.equal(first.attr["data-fv-sidebar"],"auto");
assert.equal(Object.keys(JSON.parse(first.store.value).spacing).length,0);
first.elements["fv-ui-density"].value="ultraCompact";
first.events["fv-ui-density:change"]();
assert.equal(first.elements["fv-spacing-page"].value,17);
const legacyExplicit=run(JSON.stringify({density:"ultraCompact",sidebar:"compact"}));
assert.equal(legacyExplicit.attr["data-fv-density"],"ultraCompact");
assert.equal(legacyExplicit.attr["data-fv-sidebar"],"compact");
assert.equal(legacyExplicit.elements["fv-spacing-sidebar"].value,7);
const explicitNormal=run(JSON.stringify({density:"ultraCompact",sidebar:"normal"}));
assert.equal(explicitNormal.elements["fv-spacing-sidebar"].value,10);
const blocked=run(null,true);
blocked.elements["fv-ui-density"].value="compact";
blocked.events["fv-ui-density:change"]();
assert.equal(blocked.attr["data-fv-density"],"compact");
assert.match(blocked.elements["fv-ui-feedback"].textContent,/unavailable/);
first.events["fv-ui-reset:click"]();
assert.equal(first.attr["data-fv-density"],"comfortable");
assert.equal(first.attr["data-fv-borders"],"shown");
assert.equal(first.props["--fv-page-x"],undefined);
"""
    result = subprocess.run(
        [node, "-e", runner, str(STATIC / "ui-layout.js")],
        capture_output=True, text=True, timeout=18, check=False)
    assert result.returncode == 0, result.stderr[:2000]
    js = (STATIC / "ui-layout.js").read_text()
    for forbidden in ("fetch(", "innerHTML", "eval(", "XMLHttpRequest",
                      "document.cookie", "location.href"):
        assert forbidden not in js


def test_layout_assets_in_exact_release_archive():
    from filter_vision import __version__
    path = ROOT / "dist" / f"filter-vision-v{__version__}.tar.gz"
    if not path.exists():
        import pytest
        pytest.skip("Release archive not yet rebuilt")
    with tarfile.open(path) as bundle:
        for name in ("ui-layout.js", "ui-layout.css"):
            member = bundle.extractfile(
                f"filter-vision/src/filter_vision/static/{name}")
            assert member is not None
            assert member.read() == (STATIC / name).read_bytes()

def test_all_page_sections_follow_distinct_density_tiers():
    """Every page and complex report should consume shared density tokens."""
    import re
    css = (STATIC / "ui-layout.css").read_text()
    sections = {}
    for mode in ("comfortable", "compact", "ultraCompact"):
        marker = (":root{" if mode == "comfortable"
                  else f':root[data-fv-density="{mode}"]' + "{")
        assert css.count(marker) == 1
        block = css.split(marker, 1)[1].split("}", 1)[0]
        sections[mode] = {
            key: int(value) for key, value in
            re.findall(r'(--fv-[\w-]+):([0-9]+)px', block)
        }
    targets = (
        "--fv-panel-y", "--fv-panel-x", "--fv-panel-gap",
        "--fv-section-gap", "--fv-stat-height", "--fv-stats-gap",
        "--fv-detail-gap", "--fv-card-y", "--fv-subpanel-y",
        "--fv-heading-size", "--fv-disclosure-gap", "--fv-sidebar-y",
        "--fv-form-control-y", "--fv-page-top", "--fv-cell-y",
        "--fv-control-height", "--fv-small-control-height",
    )
    for name in targets:
        comfortable, compact, ultra = (
            sections[mode][name] for mode in
            ("comfortable", "compact", "ultraCompact"))
        assert comfortable > compact > ultra, name
    for selector in (
        ".panel{", ".stats{", ".stats .stat{", ".activity-stats .stat{",
        ".heading{", ".topbar{", ".sidebar{", ".service-stats>div{",
        ".manual-run-card{", ".manual-evaluate-form{", ".rules-bulk-toolbar{",
        ".rules-table .rule-tools .btn,", ".rule-edit-form,",
        ".email-preview{", ".email-body{", ".coverage-plan{",
        ".ui-appearance-grid{", ".ui-spacing-grid{",
        ".updates-changelog-content", ".account-table tr,.rules-table tr{",
    ):
        assert selector in css, selector
    assert ".btn,.btn.small-btn{min-height:40px}" in css
    assert ".saved-rules-table .rule-row-edit{min-height:40px}" in css
    assert 'data-fv-sidebar="normal"' in css
    assert 'data-fv-sidebar="ultraCompact"' in css
    for filename, selector in (
        ("header-discovery.css", ".header-discovery-stats .panel"),
        ("rule-consolidation.css", ".consolidation-stats .panel"),
    ):
        feature = (STATIC / filename).read_text()
        assert selector in feature
        assert "var(--fv-detail-gap)" in feature
        assert "var(--fv-stats-gap)" in feature
        assert "var(--fv-subpanel-y)" in feature


def test_all_nested_menus_load_the_current_density_assets(client):
    paths = (
        "/", "/accounts", "/analyze", "/analyze/headers", "/rules",
        "/rules/consolidate", "/activity", "/updates", "/settings",
    )
    for route in paths:
        result = client.get(route)
        assert result.status_code == 200, route
        assert 'href="/static/ui-layout.css?v=2"' in result.text, route
        assert 'src="/static/ui-layout.js?v=2" defer' in result.text, route
        assert 'data-theme="purble"' in result.text
    for name in ("ui-layout.css", "ui-layout.js"):
        response = client.get("/static/"+name)
        assert response.status_code == 200 and response.content
