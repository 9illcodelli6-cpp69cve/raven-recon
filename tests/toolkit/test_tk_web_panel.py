"""Static checks for the Toolkit view in web/index.html.

The page holds the API session token, so anything the toolkit API returns must
reach the DOM as text only.  These tests read the three marked segments (markup,
CSS, script) and assert the wiring and the safety properties:

* the view and its sidebar entry exist and follow the page-view convention;
* the script talks only to the two toolkit routes, only through the existing
  token-bearing ``_RAV`` helper, and never touches the token itself;
* no HTML sinks, no ``eval``, no inline handlers, no new external resources;
* labels are bound to inputs, the result region is a live region, focus styles
  exist and the CSS uses theme tokens only.

Standard library only.  When ``node`` happens to be installed, three extra tests
run the script segment against a tiny fake DOM (no browser, no network) to check
behaviour rather than text; they are skipped otherwise.
"""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from raven import toolkit

ROOT = Path(__file__).resolve().parents[2]
HTML = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
NODE = shutil.which("node")

VIEW_START, VIEW_END = "<!-- toolkit view: start -->", "<!-- toolkit view: end -->"
NAV_START, NAV_END = "<!-- toolkit nav: start -->", "<!-- toolkit nav: end -->"
CODE_START, CODE_END = "/* toolkit view: start */", "/* toolkit view: end */"
OPS_ROUTE, RUN_ROUTE = "/api/v7/toolkit/operations", "/api/v7/toolkit/run"

_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
         "param", "source", "track", "wbr"}


def _between(start, end, nth=0):
    """Text between the nth ``start`` marker and the ``end`` marker that follows it."""
    at = -1
    for _ in range(nth + 1):
        at = HTML.index(start, at + 1)
    return HTML[at + len(start):HTML.index(end, at)]


VIEW = _between(VIEW_START, VIEW_END)
NAV = _between(NAV_START, NAV_END)
CSS = _between(CODE_START, CODE_END, 0)
JS = _between(CODE_START, CODE_END, 1)
MARKUP = VIEW + NAV


class _Fragment(HTMLParser):
    """Collects elements, text and nesting errors of a well-formed fragment."""

    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.elements = []      # (tag, {attr: value}, [attr names in order])
        self.stack = []
        self.errors = []
        self.text = []
        self.feed(text)
        self.close()

    def _record(self, tag, attrs):
        self.elements.append((tag, dict(attrs), [name for name, _ in attrs]))

    def handle_starttag(self, tag, attrs):
        self._record(tag, attrs)
        if tag not in _VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self._record(tag, attrs)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()
        else:
            self.errors.append(tag)

    def handle_data(self, data):
        self.text.append(data)

    def by_id(self, ident):
        return [attrs for _, attrs, _ in self.elements if attrs.get("id") == ident]

    def with_class(self, name):
        return [(tag, attrs) for tag, attrs, _ in self.elements
                if name in (attrs.get("class") or "").split()]


VIEW_DOM = _Fragment(VIEW)
NAV_DOM = _Fragment(NAV)


def _function_body(src, header):
    """Text of the function starting at ``header`` up to its matching closing brace."""
    start = src.index(header)
    depth = 0
    for i in range(src.index("{", start + len(header) - 1), len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError(f"unbalanced braces after {header!r}")


def _css_rules():
    plain = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
    return [(sel.strip(), body.strip()) for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", plain)]


# --------------------------------------------------------------------------- markers

def test_markers_are_balanced():
    for marker in (VIEW_START, VIEW_END, NAV_START, NAV_END):
        assert HTML.count(marker) == 1, marker
    assert HTML.count(CODE_START) == 2 and HTML.count(CODE_END) == 2
    assert HTML.index(VIEW_START) < HTML.index(VIEW_END)
    assert HTML.index(NAV_START) < HTML.index(NAV_END)
    starts = [m.start() for m in re.finditer(re.escape(CODE_START), HTML)]
    ends = [m.start() for m in re.finditer(re.escape(CODE_END), HTML)]
    assert starts[0] < ends[0] < starts[1] < ends[1]


def test_segments_do_not_nest_other_markers():
    for segment in (VIEW, NAV, CSS, JS):
        assert "toolkit view:" not in segment and "toolkit nav:" not in segment


def test_css_segment_is_inside_the_style_block():
    at = HTML.index(CODE_START)
    assert HTML.index("<style>") < at < HTML.index("</style>")
    assert "<" not in CSS


def test_script_segment_is_inside_the_main_closure_after_the_helper():
    at = HTML.index(CODE_START, HTML.index("</style>"))
    assert HTML.index("(function(){\n'use strict';") < HTML.index("var _RAV={") < at
    assert at < HTML.index("var _INLINE_HANDLERS=")
    assert "</script" not in JS.lower() and "<script" not in JS.lower()


def test_view_markup_sits_with_the_other_page_views():
    at = HTML.index(VIEW_START)
    assert HTML.index('id="view-settings"') < at < HTML.index("<!-- RIGHT PANEL -->")


def test_script_segment_is_one_isolated_closure():
    code = re.sub(r"/\*.*?\*/", "", JS, flags=re.S).strip()
    assert code.startswith("(function(){") and code.endswith("})();")
    # nothing leaks to the page or to the inline-handler export
    for needle in ("window.", "window[", "_INLINE_HANDLERS", "globalThis"):
        assert needle not in JS


# --------------------------------------------------------------------------- view + nav

def test_view_exists_and_follows_the_page_view_convention():
    assert not VIEW_DOM.errors and not VIEW_DOM.stack
    tag, attrs, _ = VIEW_DOM.elements[0]
    assert tag == "div" and attrs.get("id") == "view-toolkit"
    assert attrs.get("class", "").split() == ["page-view"]
    assert VIEW_DOM.with_class("pv-header") and VIEW_DOM.with_class("pv-body")
    assert [a for _, a in VIEW_DOM.with_class("pv-title")]
    assert "Toolkit" in "".join(VIEW_DOM.text)
    # the generic router shows whichever .page-view is called view-<name>
    assert "el.id === 'view-'+name" in HTML


def test_view_ids_are_unique_in_the_document():
    ids = [attrs["id"] for _, attrs, _ in VIEW_DOM.elements + NAV_DOM.elements if "id" in attrs]
    assert {"view-toolkit", "tk-search", "tk-list", "tk-form", "tk-result", "tk-notice",
            "tk-refresh", "navToolkit"} <= set(ids)
    for ident in ids:
        assert len(re.findall(r'\bid="%s"' % re.escape(ident), HTML)) == 1, ident


def test_every_element_the_script_looks_up_exists_in_the_markup():
    looked_up = set(re.findall(r"\$\('([^']+)'\)", JS))
    assert looked_up, "sanity: the script should look elements up by id"
    static_ids = {attrs["id"] for _, attrs, _ in VIEW_DOM.elements + NAV_DOM.elements if "id" in attrs}
    assert looked_up <= static_ids, looked_up - static_ids
    assert "getElementById" in JS and "querySelector(" not in JS


def test_nav_entry_exists_in_the_sidebar():
    assert not NAV_DOM.errors and not NAV_DOM.stack
    tag, attrs, _ = NAV_DOM.elements[0]
    assert tag == "div" and attrs.get("data-nav") == "toolkit"
    assert attrs.get("class", "").split() == ["nav-item"]
    assert "Toolkit" in "".join(NAV_DOM.text)
    assert HTML.count('data-nav="toolkit"') == 1
    assert HTML.index('<div class="sidebar">') < HTML.index(NAV_START) < HTML.index("<!-- /sidebar -->")
    # sidebar entries are wired generically by the router
    assert "document.querySelectorAll('.nav-item[data-nav]')" in HTML


def test_nav_entry_is_keyboard_reachable():
    _, attrs, _ = NAV_DOM.elements[0]
    assert attrs.get("tabindex") == "0" and attrs.get("role") == "button"
    assert "nav.addEventListener('keydown'" in JS
    assert "e.key==='Enter'" in JS and "e.key===' '" in JS


def test_view_loads_operations_when_opened_and_on_refresh():
    assert "nav.addEventListener('click',function(){if(!ops.length)load();});" in JS
    assert "$('tk-refresh').addEventListener('click',load);" in JS
    assert "$('tk-search').addEventListener('input',list);" in JS


# --------------------------------------------------------------------------- API wiring

def test_both_api_paths_are_referenced_through_the_helper():
    assert "_RAV.get('%s')" % OPS_ROUTE in JS
    assert "_RAV.post('%s',{operation:o.id,params:params})" % RUN_ROUTE in JS
    assert JS.count("_RAV.") == 2


def test_no_other_route_is_referenced_anywhere_in_the_toolkit_segments():
    assert set(re.findall(r"/api/[\w/.-]*", JS)) == {OPS_ROUTE, RUN_ROUTE}
    for segment in (VIEW, NAV, CSS):
        assert "/api/" not in segment
    lowered = (JS + MARKUP).lower()
    for needle in ("/api/send", "/api/collect", "terminal", "/workbench", "emergency",
                   "ravensec", "/api/v7/agent", "/api/v7/program", "do_send"):
        assert needle not in lowered, needle


def test_script_never_reads_the_token_or_opens_its_own_connection():
    for needle in ("RAVEN_TOKEN", "X-RAVEN-Token", "fetch(", "XMLHttpRequest", "WebSocket",
                   "EventSource", "sendBeacon", "localStorage", "sessionStorage",
                   "document.cookie", "postMessage", "window.open", "location.", "FormData",
                   "importScripts", "import("):
        assert needle not in JS, needle


def test_existing_helper_is_the_token_bearing_one():
    helper = HTML[HTML.index("var _RAV={"):HTML.index("};", HTML.index("var _RAV={"))]
    assert helper.count("'X-RAVEN-Token':t") == 2
    assert "get:function(p)" in helper and "post:function(p,b)" in helper


def test_run_validates_json_and_required_fields_before_posting():
    body = _function_body(JS, "function runOp(o,inputs,msg,run){")
    post = body.index("_RAV.post(")
    assert body.index("JSON.parse(v)") < post
    assert body.index("fail('is required')") < post
    assert body.index("if(bad){bad.focus();return;}") < post
    assert "is not valid JSON" in body
    # one request at a time, and a late answer for another operation is dropped
    assert "run.disabled=true" in body and "if(my!==seq)return;" in body


# --------------------------------------------------------------------------- no HTML sinks

@pytest.mark.parametrize("needle", [
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
    "Function(", "DOMParser", "createContextualFragment", "srcdoc", "javascript:",
    "setInterval(", "createElementNS", ".src=", "_cellText", "_esc(", "_setPage", "_tableFrom",
])
def test_no_markup_or_code_sinks_in_the_script(needle):
    assert needle not in JS


def test_timers_only_take_functions():
    calls = re.findall(r"setTimeout\((.{0,12})", JS)
    assert calls and all(c.startswith("function(") for c in calls)


def test_api_values_are_written_as_text():
    assert "e.textContent=String(text)" in _function_body(JS, "function el(tag,cls,text){")
    assert "document.createTextNode(" in JS
    # element names and classes are never built from operation data
    for tag in set(re.findall(r"el\('([a-z]+)'", JS)):
        assert tag in {"div", "span", "small", "strong", "label", "input", "select", "option",
                       "textarea", "button", "form", "table", "thead", "tbody", "tr", "th",
                       "td", "pre", "details", "summary", "a"}, tag
    assert not re.search(r"\bel\((?!')", JS.replace("function el(tag,cls,text)", ""))
    assert "__proto__:null" in JS  # severity lookups cannot hit Object.prototype


def test_attributes_set_by_the_script_are_fixed_and_harmless():
    names = set(re.findall(r"setAttribute\('([^']+)'", JS))
    assert names <= {"aria-current", "aria-expanded", "aria-label", "aria-sort", "aria-busy", "role"}
    assert not re.search(r"setAttribute\((?!')", JS)


def test_no_inline_event_handlers_in_the_markup():
    for dom in (VIEW_DOM, NAV_DOM):
        for tag, attrs, names in dom.elements:
            assert not [n for n in names if n.startswith("on")], (tag, names)
            assert len(names) == len(set(names)), (tag, names)
            for value in attrs.values():
                assert "javascript:" not in (value or "").lower()
    assert not re.search(r"\son[a-z]+\s*=", MARKUP)
    assert not re.search(r"""\bon[a-z]+\s*=\s*["']""", JS)


def test_no_new_external_resources():
    for segment in (VIEW, NAV, CSS, JS):
        assert "://" not in segment and "url(" not in segment
    assert "@import" not in CSS and "@font-face" not in CSS
    for tag, attrs, _ in VIEW_DOM.elements + NAV_DOM.elements:
        assert tag not in {"script", "link", "img", "iframe", "object", "embed", "style",
                           "base", "meta", "video", "audio", "source", "form", "a"}, tag
        assert "src" not in attrs and "href" not in attrs and "style" not in attrs
    # document-wide: the only off-origin references are the pre-existing font links
    hosts = set(re.findall(r"""<(?:link|script|img|iframe)\b[^>]*?(?:href|src)=["']https?://([^/"']+)""", HTML))
    assert hosts <= {"fonts.googleapis.com", "fonts.gstatic.com"}


# --------------------------------------------------------------------------- form

def test_static_inputs_have_bound_labels():
    labels = {attrs.get("for") for tag, attrs, _ in VIEW_DOM.elements if tag == "label"}
    controls = [(tag, attrs) for tag, attrs, _ in VIEW_DOM.elements if tag in ("input", "select", "textarea")]
    assert controls
    for tag, attrs in controls:
        assert attrs.get("id") and attrs["id"] in labels, (tag, attrs)
    for tag, attrs, _ in VIEW_DOM.elements:
        if tag == "button":
            assert attrs.get("type") == "button"


def test_generated_inputs_get_bound_labels():
    body = _function_body(JS, "function field(p,inputs,msg){")
    assert JS.count("el('label'") == 1 and "el('label','pv-form-lbl',p.name)" in body
    assert "id='tk-p'+(++uid)" in body and "lab.htmlFor=id;" in body and "inp.id=id;" in body
    # the hidden file input has no visible label, so it carries an accessible name
    assert "fi.setAttribute('aria-label','File for '+p.name)" in body and "fi.hidden=true" in body


def test_every_registry_param_type_has_a_control():
    body = _function_body(JS, "function field(p,inputs,msg){") + _function_body(JS, "function setVal(inp,v){")
    for kind in toolkit.PARAM_TYPES:
        assert "'%s'" % kind in body, kind
    assert "inp.type='checkbox'" in body                      # boolean
    assert "el('select','pv-form-select')" in body            # enum
    assert "inp.type=t==='string'?'text':'number'" in body    # string / integer / number
    assert "el('textarea','pv-form-input mono')" in body      # text, json, headers, list
    assert "One item per line" in body and "Name: value (one per line)" in body


def test_required_marker_summary_and_example_button():
    assert "if(p.required)lab.appendChild(el('span','tk-req',' * required'));" in JS
    body = _function_body(JS, "function pick(o){")
    assert "o.summary" in body and "'Run'" in body and "run.type='submit'" in body
    assert "if(ex&&typeof ex==='object')act.appendChild(btn('Fill example'" in body
    assert "p.description" in JS


def test_list_values_are_split_one_per_line():
    body = _function_body(JS, "function runOp(o,inputs,msg,run){")
    assert r"v.split(/\r?\n/)" in body and ".filter(Boolean)" in body


def test_load_file_reads_locally_into_the_textarea():
    body = _function_body(JS, "function field(p,inputs,msg){")
    assert "if(t==='text'){" in body and "btn('Load file'" in body
    assert "fi.type='file'" in body and "new FileReader()" in body and "r.readAsText(f)" in body
    assert "inp.value=String(r.result)" in body
    assert "f.size>MAX_FILE" in body and "MAX_FILE=%d" % toolkit.MAX_INPUT_CHARS in JS
    assert "_RAV" not in body and "readAsDataURL" not in JS and "readAsArrayBuffer" not in JS


# --------------------------------------------------------------------------- list

def test_operation_groups_match_the_registry():
    labels = {"analyzers": "Analyzers", "importers": "Importers", "reportkit": "Report kit",
              "reqlab": "Request lab"}
    assert set(labels) == set(toolkit.GROUPS)
    order = [JS.index("['%s','%s']" % (group, labels[group])) for group in toolkit.GROUPS]
    assert order == sorted(order)


def test_empty_state_search_and_load_error_notice():
    assert "No toolkit operations are available" in JS
    assert "No operations match this search" in JS
    assert "d.load_errors" in JS and "Some toolkit modules failed to load: " in JS
    body = _function_body(JS, "function list(){")
    assert "$('tk-search').value.trim().toLowerCase()" in body
    assert "o.id,o.title,o.summary" in body and "o.tags" in body
    assert VIEW_DOM.by_id("tk-search")[0].get("type") == "search"
    assert VIEW_DOM.by_id("tk-notice")[0].get("role") == "status"


# --------------------------------------------------------------------------- results

def test_result_region_is_a_live_region():
    assert VIEW_DOM.by_id("tk-result")[0].get("aria-live") == "polite"
    assert "out.setAttribute('aria-busy','true')" in JS and "out.removeAttribute('aria-busy')" in JS
    assert "msg.setAttribute('role','alert')" in JS


def test_errors_show_the_code_and_message():
    body = _function_body(JS, "function show(d){")
    assert "d.ok!==true" in body and "e.code" in body and "e.message" in body
    assert "'Error'" in body and "no valid response from the local API" in body


def test_signals_caption_and_summary():
    body = _function_body(JS, "function signals(out,all){")
    assert "'Signals are review candidates, not verdicts'" in body
    assert JS.count("Signals are review candidates, not verdicts") == 1
    assert "'Signals: '+rows.length" in body and "count[k]=(count[k]||0)+1" in body
    assert "d.returns!=='signals'" in JS


def test_signal_table_is_sortable_with_expandable_rows():
    body = _function_body(JS, "function signals(out,all){")
    columns = re.search(r"var cols=\[(.*?)\];", body).group(1)
    assert re.findall(r"\['(\w+)','\w+'\]", columns) == ["severity", "title", "location", "confidence"]
    assert "rows.sort(" in body and "'aria-sort'" in body
    assert "'ascending':'descending'" in body
    assert "'aria-expanded'" in body and "c.colSpan=5" in body
    assert "el('table','pv-table')" in body


def test_text_and_json_results():
    show = _function_body(JS, "function show(d){")
    assert "d.returns==='text'&&typeof r==='string'" in show and "tree(r," in show
    assert "el('pre','tk-pre')" in _function_body(JS, "function text(out,s){")
    tree = _function_body(JS, "function tree(v,key,open){")
    assert "el('details','tk-node')" in tree and "el('summary'" in tree
    assert "addEventListener('toggle'" in tree      # children are built lazily


def test_large_results_are_paged():
    assert re.search(r"\bPAGE=200\b", JS)
    pager = _function_body(JS, "function pager(total,add,host,from){")
    assert "Math.min(total,i+PAGE)" in pager and "'Show more ('" in pager
    assert "pager(rows.length,line,more)" in JS                              # signal rows
    assert "pager(keys.length," in JS                                        # JSON tree children
    assert "pager(Math.ceil(s.length/CHUNK)," in JS                          # text blocks
    assert "s.length>20000" in JS                                            # one huge string leaf


def test_copy_and_download_json():
    show = _function_body(JS, "function show(d){")
    assert "btn('Copy','pv-btn ghost',copy)" in show
    assert "btn('Download JSON','pv-btn ghost',download)" in show
    copy = _function_body(JS, "function copy(e){")
    assert "navigator.clipboard.writeText(s)" in copy and "document.execCommand('copy')" in copy
    down = _function_body(JS, "function download(){")
    assert "new Blob([JSON.stringify(env,null,2)],{type:'application/json'})" in down
    assert "URL.createObjectURL(" in down and "a.download=" in down
    assert down.index("a.click()") < down.index("URL.revokeObjectURL(url)")
    assert JS.count("createObjectURL(") == JS.count("revokeObjectURL(") == 1
    assert r".replace(/[^\w.-]+/g,'_')+'.json'" in down    # file name cannot carry a path


# --------------------------------------------------------------------------- CSS

def test_css_rules_only_touch_the_toolkit():
    rules = _css_rules()
    assert len(rules) >= 15
    for selectors, _ in rules:
        for selector in selectors.split(","):
            assert re.search(r"\.tk-|#view-toolkit|#navToolkit", selector), selector


def test_css_uses_theme_tokens_only():
    root = HTML[HTML.index(":root {"):HTML.index("}", HTML.index(":root {"))]
    defined = set(re.findall(r"--([\w-]+)\s*:", root))
    used = set(re.findall(r"var\(--([\w-]+)\)", CSS))
    assert used and used <= defined, used - defined
    for _, body in _css_rules():
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b|\b(?:rgb|rgba|hsl|hsla)\(", body), body
        for prop, value in re.findall(r"([\w-]+)\s*:\s*([^;]+)", body):
            if prop in ("color", "background", "border-color", "outline", "border"):
                assert "var(--" in value or value.strip() in ("transparent", "none", "inherit") \
                    or value.strip().endswith("transparent"), (prop, value)


def test_focus_styles_exist_and_are_not_removed():
    focus = [body for selectors, body in _css_rules() if ":focus-visible" in selectors]
    assert focus and "outline:2px solid var(--orange)" in focus[0]
    selectors = [s for s, _ in _css_rules() if ":focus-visible" in s][0]
    assert "#view-toolkit :focus-visible" in selectors and "#navToolkit:focus-visible" in selectors
    assert "outline:none" not in CSS.replace(" ", "")


def test_page_stays_under_the_existing_size_budget():
    # tests/test_ui_theme.py caps the page at 180 kB; keep the toolkit share modest.
    assert len(HTML.encode("utf-8")) < 180_000
    assert len((VIEW + NAV + CSS + JS).encode("utf-8")) < 18_000


# --------------------------------------------------------------------------- behaviour (optional, needs node)

_FAKE_DOM = r"""
'use strict';
const assert=require('assert');
class El{
  constructor(tag){this.tagName=tag;this.children=[];this.parent=null;this._text='';this.attrs={};this.listeners={};this.className='';this.value='';}
  get firstChild(){return this.children[0]||null;}
  get nextSibling(){if(!this.parent)return null;return this.parent.children[this.parent.children.indexOf(this)+1]||null;}
  set textContent(v){this.children.forEach(c=>{c.parent=null;});this.children=[];this._text=String(v);}
  get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
  set innerHTML(v){throw new Error('innerHTML assigned');}
  set outerHTML(v){throw new Error('outerHTML assigned');}
  insertAdjacentHTML(){throw new Error('insertAdjacentHTML called');}
  appendChild(c){if(c.parent)c.parent.removeChild(c);c.parent=this;this.children.push(c);return c;}
  removeChild(c){const i=this.children.indexOf(c);if(i<0)throw new Error('not a child');this.children.splice(i,1);c.parent=null;return c;}
  insertBefore(c,ref){if(c.parent)c.parent.removeChild(c);const i=ref?this.children.indexOf(ref):-1;c.parent=this;this.children.splice(i<0?this.children.length:i,0,c);return c;}
  setAttribute(k,v){if(/^on/i.test(k))throw new Error('handler attribute: '+k);this.attrs[k]=String(v);}
  getAttribute(k){return k in this.attrs?this.attrs[k]:null;}
  removeAttribute(k){delete this.attrs[k];}
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);}
  fire(t,extra){const e=Object.assign({type:t,currentTarget:this,target:this,preventDefault(){this.prevented=true;}},extra||{});(this.listeners[t]||[]).forEach(f=>f(e));return e;}
  click(){if(this.disabled)return;this.fire('click');if(this.tagName==='button'&&this.type==='submit'){let f=this.parent;while(f&&f.tagName!=='form')f=f.parent;if(f)f.fire('submit');}}
  focus(){document.active=this;}
  select(){}
  walk(fn){fn(this);this.children.forEach(c=>{if(c.walk)c.walk(fn);});}
  find(pred){const out=[];this.walk(n=>{if(n!==this&&pred(n))out.push(n);});return out;}
  querySelectorAll(sel){const cls=sel.slice(1);return this.find(n=>n.className.split(/\s+/).indexOf(cls)>=0);}
}
class Txt{constructor(t){this._t=String(t);this.parent=null;}get textContent(){return this._t;}}
const byId={};
const document={active:null,body:new El('body'),createElement:t=>new El(String(t).toLowerCase()),
  createTextNode:t=>new Txt(t),getElementById:id=>byId[id]||null,execCommand:()=>true};
for(const id of STATIC_IDS)byId[id]=new El(id==='tk-search'?'input':'div');
const calls=[],blobs=[],revoked=[];let opsReply,runReply,copied=null;
const _RAV={get(p){calls.push(['GET',p]);return opsReply();},
  post(p,b){calls.push(['POST',p,JSON.parse(JSON.stringify(b))]);return runReply(b);}};
const navigator={clipboard:{writeText(s){copied=s;return Promise.resolve();}}};
const URL={createObjectURL(b){blobs.push(b);return 'blob:'+blobs.length;},revokeObjectURL(u){revoked.push(u);}};
function Blob(parts,opt){this.parts=parts;this.type=opt.type;}
function FileReader(){const l={};this.addEventListener=(t,f)=>{l[t]=f;};this.readAsText=f=>{this.result=f.body;Promise.resolve().then(()=>l.load());};}
const setTimeout=f=>{f();};
const window=undefined,fetch=undefined,XMLHttpRequest=undefined;
const tick=()=>new Promise(r=>setImmediate(r));
const $=id=>byId[id];
const HOSTILE='<img src=x onerror=alert(1)>"\'&</scr'+'ipt>';
const posts=()=>calls.filter(c=>c[0]==='POST');
const formButton=t=>$('tk-form').find(n=>n.tagName==='button'&&n.textContent===t)[0];
const resultButton=t=>$('tk-result').find(n=>n.tagName==='button'&&n.textContent===t)[0];
const showMore=()=>$('tk-result').find(n=>n.tagName==='button'&&/^Show more/.test(n.textContent));
const PARAMS=[
  {name:'body',type:'text',required:true,description:HOSTILE},
  {name:'label',type:'string',required:false,description:''},
  {name:'n',type:'integer',required:false,description:'',default:2},
  {name:'ratio',type:'number',required:false,description:''},
  {name:'flag',type:'boolean',required:false,description:'',default:true},
  {name:'mode',type:'enum',required:false,description:'',choices:['a','b',HOSTILE],default:'a'},
  {name:'data',type:'json',required:false,description:''},
  {name:'headers',type:'headers',required:false,description:''},
  {name:'items',type:'list',required:false,description:''}];
const OPS={count:4,groups:['analyzers','importers','reportkit','reqlab'],load_errors:{ops_extra:'ImportError'},operations:[
  {id:'analyzers.fake',group:'analyzers',title:HOSTILE,summary:HOSTILE,returns:'signals',tags:['csp'],params:PARAMS,
   example:{body:'x: 1',n:5,flag:false,mode:'b',data:{a:[1,2]},headers:{'X-A':'1','X-B':'2'},items:['one','two']}},
  {id:'reqlab.fake',group:'reqlab',title:'Encode',summary:'s',returns:'text',tags:[],params:[{name:'data',type:'text',required:true,description:''}]},
  {id:'reportkit.fake',group:'reportkit',title:'Score',summary:'s',returns:'json',tags:['score'],params:[]},
  {id:'weird.thing',group:'weird',title:'Odd',summary:'',returns:'json',params:[]}]};
async function open(id){
  opsReply=()=>Promise.resolve(OPS);$('navToolkit').click();await tick();
  $('tk-list').querySelectorAll('.tk-op').find(b=>b.tkOp.id===id).click();
}
"""

_SCENARIO_FORM = r"""
(async()=>{
  opsReply=()=>Promise.resolve({count:0,groups:[],operations:[],load_errors:{}});
  $('navToolkit').click();await tick();
  assert.deepStrictEqual(calls[0],['GET','/api/v7/toolkit/operations']);
  assert.ok($('tk-list').textContent.includes('No toolkit operations are available'));
  assert.strictEqual($('tk-notice').textContent,'');
  await open('analyzers.fake');
  assert.ok($('tk-notice').textContent.includes('ops_extra'));
  assert.deepStrictEqual($('tk-list').querySelectorAll('.tk-group').map(g=>g.textContent),
    ['Analyzers (1)','Report kit (1)','Request lab (1)','Other (1)']);
  assert.ok($('tk-list').textContent.includes(HOSTILE));
  assert.strictEqual($('tk-list').querySelectorAll('.tk-op')[0].getAttribute('aria-current'),'true');
  $('tk-search').value='score';$('tk-search').fire('input');
  assert.strictEqual($('tk-list').querySelectorAll('.tk-op').length,1);
  $('tk-search').value='zzz';$('tk-search').fire('input');
  assert.ok($('tk-list').textContent.includes('No operations match this search'));
  const form=$('tk-form').find(n=>n.tagName==='form')[0];
  const labels=form.find(n=>n.tagName==='label'),inputs=form.find(n=>n.tkP),by={};
  assert.strictEqual(labels.length,9);assert.strictEqual(inputs.length,9);
  labels.forEach((l,i)=>{assert.ok(inputs[i].id);assert.strictEqual(l.htmlFor,inputs[i].id);});
  assert.strictEqual(new Set(inputs.map(i=>i.id)).size,9);
  inputs.forEach(i=>{by[i.tkP.name]=i;});
  assert.strictEqual(by.body.tagName,'textarea');assert.strictEqual(by.body.required,true);
  assert.ok(labels[0].textContent.includes('required'));assert.ok(!labels[1].textContent.includes('required'));
  assert.strictEqual(by.label.type,'text');assert.strictEqual(by.n.type,'number');assert.strictEqual(by.n.value,'2');
  assert.strictEqual(by.ratio.step,'any');assert.strictEqual(by.flag.type,'checkbox');assert.strictEqual(by.flag.checked,true);
  assert.strictEqual(by.mode.tagName,'select');assert.strictEqual(by.mode.children.length,4);assert.strictEqual(by.mode.value,'a');
  for(const k of ['data','headers','items'])assert.strictEqual(by[k].tagName,'textarea');
  assert.strictEqual($('tk-form').find(n=>n.tagName==='button'&&n.textContent==='Load file').length,1);
  // validation stops the request before it is sent
  runReply=()=>Promise.resolve({ok:true,operation:'analyzers.fake',returns:'signals',elapsed_ms:1,result:[]});
  const msg=form.find(n=>n.attrs.role==='alert')[0];
  formButton('Run').click();await tick();
  assert.strictEqual(posts().length,0);assert.ok(msg.textContent.includes('body is required'));assert.strictEqual(document.active,by.body);
  by.body.value='hello';by.data.value='{not json';formButton('Run').click();await tick();
  assert.strictEqual(posts().length,0);assert.ok(msg.textContent.includes('data is not valid JSON'));
  by.data.value='';by.n.value='1.5';formButton('Run').click();await tick();
  assert.strictEqual(posts().length,0);assert.ok(msg.textContent.includes('n must be an integer'));
  // Fill example, then a locally read file
  formButton('Fill example').click();
  assert.strictEqual(by.body.value,'x: 1');assert.strictEqual(by.n.value,'5');assert.strictEqual(by.flag.checked,false);
  assert.strictEqual(by.mode.value,'b');assert.strictEqual(by.items.value,'one\ntwo');assert.strictEqual(by.label.value,'');
  assert.strictEqual(by.headers.value,'X-A: 1\nX-B: 2');assert.deepStrictEqual(JSON.parse(by.data.value),{a:[1,2]});
  const fi=form.find(n=>n.type==='file')[0];
  assert.strictEqual(fi.hidden,true);
  fi.files=[{size:9,body:'FROM FILE'}];fi.fire('change');await tick();
  assert.strictEqual(by.body.value,'FROM FILE');
  fi.files=[{size:5e6,body:'BIG'}];fi.fire('change');await tick();
  assert.strictEqual(by.body.value,'FROM FILE');assert.ok(msg.textContent.includes('limit'));
  by.ratio.value='0.5';by.items.value=' one \r\n\r\ntwo\n';
  let release;runReply=()=>new Promise(r=>{release=r;});
  formButton('Run').click();
  assert.strictEqual(formButton('Run').disabled,true);assert.strictEqual($('tk-result').getAttribute('aria-busy'),'true');
  assert.strictEqual(calls.length,3);    // no upload, no second request while one runs
  assert.deepStrictEqual(posts()[0],['POST','/api/v7/toolkit/run',{operation:'analyzers.fake',params:{body:'FROM FILE',n:5,ratio:0.5,
    flag:false,mode:'b',data:JSON.stringify({a:[1,2]},null,2),headers:'X-A: 1\nX-B: 2',items:['one','two']}}]);
  release({ok:true,operation:'analyzers.fake',returns:'signals',elapsed_ms:1,result:[]});await tick();
  assert.strictEqual(formButton('Run').disabled,false);assert.strictEqual($('tk-result').getAttribute('aria-busy'),null);
  assert.ok($('tk-result').textContent.includes('Signals are review candidates, not verdicts'));
  // keyboard on the sidebar entry
  let navClicks=0;$('navToolkit').addEventListener('click',()=>{navClicks++;});
  assert.ok($('navToolkit').fire('keydown',{key:'Enter'}).prevented);assert.ok($('navToolkit').fire('keydown',{key:' '}).prevented);
  $('navToolkit').fire('keydown',{key:'a'});assert.strictEqual(navClicks,2);
  // a failed reload is reported and leaves the empty state
  opsReply=()=>Promise.reject(new Error('down'));$('tk-refresh').click();await tick();
  assert.ok($('tk-notice').textContent.includes('Could not load'));
  assert.ok($('tk-list').textContent.includes('No toolkit operations are available'));
  console.log(JSON.stringify({ok:true}));
})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});
"""

_SCENARIO_SIGNALS = r"""
(async()=>{
  await open('analyzers.fake');
  $('tk-form').find(n=>n.tkP&&n.tkP.name==='body')[0].value='x';
  const sigs=[];
  for(let i=0;i<1000;i++)sigs.push({analyzer:'fake',kind:'k'+i,title:HOSTILE+i,severity:['info','low','medium','high'][i%4],
    confidence:(i%10)/10,evidence:HOSTILE,location:'loc'+i,detail:{x:HOSTILE},references:['ref '+i]});
  sigs.push({title:'odd',severity:'constructor',confidence:'x',location:null});sigs.push(null);
  runReply=()=>Promise.resolve({ok:true,operation:'analyzers.fake',returns:'signals',elapsed_ms:3,result:sigs});
  formButton('Run').click();await tick();
  const res=$('tk-result');
  assert.ok(res.textContent.includes('Signals are review candidates, not verdicts'));
  const summary=res.find(n=>n.className==='tk-sevs')[0].children.map(c=>c.textContent);
  assert.deepStrictEqual(summary.slice(0,5),['Signals: 1001','high 250','medium 250','low 250','info 250']);
  const tbody=res.find(n=>n.tagName==='tbody')[0];
  assert.strictEqual(tbody.children.length,200);            // first page only
  assert.strictEqual(showMore().length,1);assert.ok(showMore()[0].textContent.includes('801 left'));
  showMore()[0].click();assert.strictEqual(tbody.children.length,400);assert.strictEqual(showMore().length,1);
  assert.strictEqual(tbody.children[0].children[2].textContent,HOSTILE+'0');   // text, not markup
  assert.strictEqual(tbody.children[0].children[1].children[0].className,'pv-badge gray');
  const ths=res.find(n=>n.tagName==='th');assert.strictEqual(ths.length,5);
  ths[1].children[0].click();
  assert.strictEqual(ths[1].getAttribute('aria-sort'),'ascending');assert.strictEqual(tbody.children.length,200);
  ths[1].children[0].click();
  assert.strictEqual(ths[1].getAttribute('aria-sort'),'descending');
  assert.strictEqual(tbody.children[0].children[1].textContent,'high');
  assert.strictEqual(tbody.children[0].children[1].children[0].className,'pv-badge red');
  ths[4].children[0].click();
  assert.strictEqual(ths[1].getAttribute('aria-sort'),null);assert.strictEqual(ths[4].getAttribute('aria-sort'),'ascending');
  assert.strictEqual(tbody.children[200-1].children[4].textContent,'0.10');
  ths[2].children[0].click();ths[3].children[0].click();
  assert.strictEqual(tbody.children[0].children[2].textContent,'odd');          // empty location sorts first
  const toggle=tbody.children[1].children[0].children[0];
  assert.strictEqual(toggle.getAttribute('aria-expanded'),'false');toggle.click();
  assert.strictEqual(toggle.getAttribute('aria-expanded'),'true');assert.strictEqual(tbody.children.length,201);
  assert.ok(tbody.children[2].textContent.includes('evidence: '+HOSTILE));
  toggle.click();assert.strictEqual(tbody.children.length,200);toggle.click();toggle.click();
  resultButton('Copy').fire('click');await tick();
  assert.strictEqual(JSON.parse(copied).length,1002);
  resultButton('Download JSON').click();
  assert.strictEqual(blobs.length,1);assert.strictEqual(blobs[0].type,'application/json');
  assert.strictEqual(JSON.parse(blobs[0].parts[0]).operation,'analyzers.fake');
  assert.deepStrictEqual(revoked,['blob:1']);
  // signals wrapped in an object: table plus the collapsed full result
  runReply=()=>Promise.resolve({ok:true,operation:'analyzers.fake',returns:'signals',elapsed_ms:1,result:{signals:sigs.slice(0,3),stats:{n:3}}});
  formButton('Run').click();await tick();
  assert.strictEqual(res.find(n=>n.tagName==='tbody')[0].children.length,3);
  assert.ok(res.find(n=>n.tagName==='summary').some(s=>s.textContent==='full result: {2}'));
  // a result the server cut is shown as JSON, not as a table
  runReply=()=>Promise.resolve({ok:true,operation:'analyzers.fake',returns:'signals',elapsed_ms:1,truncated:true,result:{note:'cut',limit_chars:5,preview:'[{'}});
  formButton('Run').click();await tick();
  assert.ok(res.textContent.includes('cut by the server'));assert.strictEqual(res.find(n=>n.tagName==='table').length,0);
  console.log(JSON.stringify({ok:true}));
})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});
"""

_SCENARIO_RESULTS = r"""
(async()=>{
  await open('analyzers.fake');
  const res=$('tk-result');
  $('tk-form').find(n=>n.tkP&&n.tkP.name==='body')[0].value='x';
  runReply=()=>Promise.resolve({ok:false,operation:'analyzers.fake',error:{code:'invalid_input',message:HOSTILE}});
  formButton('Run').click();await tick();
  assert.ok(res.textContent.includes('Error [invalid_input]: '+HOSTILE));
  assert.strictEqual(res.find(n=>n.tagName==='table'||n.tagName==='button').length,0);
  runReply=()=>Promise.resolve({error:'forbidden'});formButton('Run').click();await tick();
  assert.ok(res.textContent.includes('Error: forbidden'));
  runReply=()=>Promise.reject(new Error('net'));formButton('Run').click();await tick();
  assert.ok(res.textContent.includes('no valid response'));assert.strictEqual(formButton('Run').disabled,false);
  // text result, paged
  await open('reqlab.fake');
  assert.strictEqual(res.textContent,'');assert.strictEqual(formButton('Fill example'),undefined);
  const big='A'.repeat(450000)+HOSTILE;
  $('tk-form').find(n=>n.tkP)[0].value='   ';     // whitespace is real content for a text field
  runReply=()=>Promise.resolve({ok:true,operation:'reqlab.fake',returns:'text',elapsed_ms:1,result:big});
  formButton('Run').click();await tick();
  assert.strictEqual(posts()[posts().length-1][2].params.data,'   ');
  const pre=res.find(n=>n.tagName==='pre')[0];
  assert.strictEqual(pre.textContent.length,200000);
  showMore()[0].click();showMore()[0].click();
  assert.strictEqual(pre.textContent,big);assert.strictEqual(showMore().length,0);
  resultButton('Copy').fire('click');await tick();assert.strictEqual(copied,big);
  // JSON tree: lazy and paged
  await open('reportkit.fake');
  const arr=[];for(let i=0;i<450;i++)arr.push({i:i,s:HOSTILE});
  runReply=()=>Promise.resolve({ok:true,operation:'reportkit.fake',returns:'json',elapsed_ms:1,result:{score:9.8,none:null,list:arr,nested:{deep:'v'}}});
  formButton('Run').click();await tick();
  assert.deepStrictEqual(posts()[posts().length-1][2],{operation:'reportkit.fake',params:{}});
  const root=res.find(n=>n.tagName==='details')[0];
  assert.strictEqual(root.open,true);assert.strictEqual(root.children[0].textContent,'{4}');
  assert.ok(root.textContent.includes('score: 9.8')&&root.textContent.includes('none: null'));
  const list=root.children.find(c=>c.tagName==='details'&&c.children[0].textContent==='list: [450]');
  assert.strictEqual(list.children.length,1);               // built only when opened
  list.open=true;list.fire('toggle');list.fire('toggle');
  assert.strictEqual(list.children.length,202);             // summary + 200 items + Show more
  list.children[201].click();list.children[401].click();
  assert.strictEqual(list.children.length,451);
  // an answer that arrives after another operation was opened is dropped
  let release;runReply=()=>new Promise(r=>{release=r;});
  formButton('Run').click();await open('reqlab.fake');
  release({ok:true,operation:'reportkit.fake',returns:'json',elapsed_ms:1,result:{stale:true}});await tick();
  assert.strictEqual(res.textContent,'');
  assert.deepStrictEqual([...new Set(calls.map(c=>c[0]+' '+c[1]))].sort(),
    ['GET /api/v7/toolkit/operations','POST /api/v7/toolkit/run']);
  console.log(JSON.stringify({ok:true}));
})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});
"""


def _run_scenario(scenario):
    static_ids = sorted(attrs["id"] for _, attrs, _ in VIEW_DOM.elements + NAV_DOM.elements
                        if "id" in attrs and attrs["id"] != "view-toolkit")
    script = "const STATIC_IDS=%s;\n%s\n%s\n%s" % (json.dumps(static_ids), _FAKE_DOM, JS, scenario)
    out = subprocess.run([NODE, "-"], input=script, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[-3000:]
    assert json.loads(out.stdout.strip().splitlines()[-1]) == {"ok": True}


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_script_segment_parses():
    out = subprocess.run([NODE, "--check", "-"], input=JS, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[-2000:]


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_behaviour_list_form_validation_and_request():
    _run_scenario(_SCENARIO_FORM)


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_behaviour_signals_table_paging_sorting_and_export():
    _run_scenario(_SCENARIO_SIGNALS)


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_behaviour_errors_text_json_and_stale_answers():
    _run_scenario(_SCENARIO_RESULTS)
