"""Static and scripted checks of the Active scan page in web/index.html.

The page holds the API token and shows text a hostile target wrote, so API values may reach the
DOM as text only. The scripted part runs the real script segment in node on a tiny fake DOM.
"""
import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parents[2] / "web" / "index.html").read_text(encoding="utf-8")
NODE = shutil.which("node")
CODE = ("/* active view: start */", "/* active view: end */")


def between(start, end, nth=0):
    at = -1
    for _ in range(nth + 1):
        at = HTML.index(start, at + 1)
    return HTML[at + len(start):HTML.index(end, at)]


VIEW = between("<!-- active view: start -->", "<!-- active view: end -->")
NAV = between("<!-- active nav: start -->", "<!-- active nav: end -->")
CSS, JS = between(*CODE), between(*CODE, nth=1)
PARTS = between("/* result parts: start */", "/* result parts: end */", nth=1)     # shared with the Autopilot and agent pages


class Parsed(HTMLParser):
    void = {"input", "circle", "path", "br"}

    def __init__(self, text):
        super().__init__()
        self.elements, self.stack, self.bad = [], [], []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))
        if tag not in self.void:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def handle_endtag(self, tag):
        if not self.stack or self.stack.pop() != tag:
            self.bad.append(tag)


DOM = Parsed(VIEW)
MENU = Parsed(NAV)
IDS = {a["id"] for _, a in DOM.elements + MENU.elements if "id" in a}


def test_segments_sit_where_the_router_and_the_closure_expect_them():
    assert HTML.count(CODE[0]) == HTML.count(CODE[1]) == 2
    assert HTML.index("<style>") < HTML.index(CODE[0]) < HTML.index("</style>")
    script = HTML.index(CODE[0], HTML.index("</style>"))
    assert HTML.index("var _RAV={") < script < HTML.index("var _INLINE_HANDLERS=")
    assert HTML.index('id="view-toolkit"') < HTML.index('id="view-active"') < HTML.index("<!-- RIGHT PANEL -->")
    assert HTML.index('<div class="sidebar">') < HTML.index('id="navActive"') < HTML.index("<!-- /sidebar -->")
    assert DOM.elements[0] == ("div", {"class": "page-view", "id": "view-active"})
    assert not DOM.bad and not DOM.stack and not MENU.bad and not MENU.stack
    for ident in IDS:
        assert len(re.findall(rf'\bid="{ident}"', HTML)) == 1, ident


def test_script_uses_only_existing_elements_routes_and_the_token_helper():
    assert set(re.findall(r"\$\('([^']+)'\)", JS)) <= IDS
    assert set(re.findall(r"/api/[\w/]*", JS)) == {"/api/v7/active/catalog", "/api/v7/active/scan", "/api/v7/active/tool",
                                                   "/api/v7/active/jobs/", "/api/jobs/"}
    for word in ("RAVEN_TOKEN", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "document.cookie", "window.",
                 "sendBeacon", "location."):
        assert word not in JS, word


@pytest.mark.parametrize("sink", ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(",
                                  "DOMParser", "srcdoc", "javascript:", ".src=", "_esc(", "_tableFrom", "setInterval("])
def test_no_markup_or_code_sinks(sink):
    assert sink not in JS


def test_elements_attributes_and_links_are_never_built_from_data():
    assert not re.search(r"\bel\((?!')", JS.replace("function el(tag,cls,text)", ""))
    assert set(re.findall(r"setAttribute\('([^']+)'", JS)) <= {"aria-label", "aria-describedby"}
    assert re.findall(r"\.href=(\w+)", JS) == ["url"] and JS.count("createObjectURL") == JS.count("revokeObjectURL") == 1
    assert all(c.startswith("function(") for c in re.findall(r"setTimeout\((.{9})", JS))
    assert not re.search(r"\son[a-z]+\s*=", VIEW + NAV) and "://" not in VIEW + NAV + CSS + JS and "url(" not in CSS


def test_labels_password_fields_and_live_regions():
    labels = {a.get("for") for t, a in DOM.elements if t == "label"}
    for tag, a in DOM.elements:
        if tag in ("input", "select", "textarea") and a["id"] not in ("ac-intrusive", "ac-state", "ac-allhosts"):   # wrapped by their label
            assert a["id"] in labels, a
        if tag == "button":
            assert a["type"] == "button"
    by_id = {a["id"]: a for _, a in DOM.elements if "id" in a}
    for ident in ("ac-session", "ac-second"):
        assert by_id[ident]["type"] == "password" and by_id[ident]["autocomplete"] == "new-password"
    assert by_id["ac-msg"]["role"] == "alert" and by_id["ac-status"]["role"] == "status"
    nav = MENU.elements[0][1]
    assert nav["data-nav"] == "active" and nav["tabindex"] == "0" and nav["role"] == "button"


def test_css_is_scoped_keeps_focus_visible_and_uses_theme_colours():
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", CSS)
    for selectors, body in rules:
        assert all(re.search(r"\.ac-|#ac-|#view-active|#navActive", s) for s in selectors.split(",")), selectors
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", body)
    assert "#view-active :focus-visible" in rules[0][0] and "outline:2px solid" in rules[0][1]


FAKE = r"""
'use strict';const assert=require('assert');
class El{constructor(t){this.tagName=t;this.children=[];this.attrs={};this.l={};this.className='';this._t='';this._v='';this.hidden=false;this.checked=false;}
  get value(){return this.tagName==='select'&&!this.children.some(c=>c.value===this._v)?'':this._v;}set value(v){this._v=String(v);}
  get textContent(){return this._t+this.children.map(c=>c.textContent).join('');}set textContent(v){this._t=String(v);this.children=[];}
  appendChild(c){if(this.tagName==='select'&&!this.children.length)this._v=c._v;this.children.push(c);return c;}
  removeChild(c){this.children.splice(this.children.indexOf(c),1);}
  setAttribute(k,v){this.attrs[k]=v;}addEventListener(t,f){(this.l[t]=this.l[t]||[]).push(f);}
  fire(t,e){e=Object.assign({preventDefault(){e.prevented=true;}},e);(this.l[t]||[]).forEach(f=>f(e));return e;}
  click(){if(!this.disabled)this.fire('click');}focus(){document.active=this;}select(){}
  all(f,o=[]){this.children.forEach(c=>{if(f(c))o.push(c);c.all(f,o);});return o;}}
const byId={},calls=[],TAGS=__TAGS__;let replies=[],confirms=[],answer=true,copied;
const document={createElement:t=>new El(t),getElementById:i=>byId[i],body:new El('body'),execCommand:()=>true};
for(const i in TAGS)byId[i]=new El(TAGS[i]);
const _RAV={get(p){calls.push(['GET',p]);return Promise.resolve(replies.shift());},post(p,b){calls.push(['POST',p,b]);return Promise.resolve(replies.shift());}};
const confirm=t=>{confirms.push(t);return answer;},navigator={clipboard:{writeText(s){copied=s;return Promise.resolve();}}};
const setTimeout=f=>{f();},window=undefined,fetch=undefined;
const tick=async()=>{for(let i=0;i<6;i++)await new Promise(r=>setImmediate(r));};
const $=i=>byId[i],X='<img src=x onerror=alert(1)>';
const CAT={checks:[{id:'a.one',title:X,risk:'safe',tags:['inj']},{id:'b.two',title:'Two',risk:'intrusive',tags:['time']},{id:'c.three',title:'Three',risk:'state_changing',tags:[]}],
  tools:[{name:'crawl',help:X,description:'Crawls.',params:[{name:'url',kind:'str',required:true,help:X},{name:'n',kind:'int',default:3},{name:'deep',kind:'bool',default:true},
    {name:'m',kind:'choice',choices:['x','y'],default:'y'},{name:'l',kind:'list',default:['p','q']},{name:'f',kind:'text',file:true,binary:true}]}],
  formats:['auto','har'],errors:{broken:'ImportError'},scope:['a.test'],limits:{max_rate:3,max_budget:5000,default_budget:2000,budget_left:4000}};
"""

SCENARIO = r"""
(async()=>{
  replies=[CAT];$('navActive').click();await tick();
  assert.ok($('ac-notice').textContent.includes('a.test')&&$('ac-notice').textContent.includes('broken'));
  assert.strictEqual($('ac-rate').value,'3');assert.strictEqual($('ac-budget').value,'2000');
  const boxes=()=>$('ac-checks').all(n=>n.tagName==='input');
  assert.deepStrictEqual(boxes().map(b=>!!b.disabled),[false,true,true]);
  assert.ok($('ac-checks').textContent.includes(X));
  // nothing to scan: no request, the field gets the focus
  $('ac-start').click();assert.ok($('ac-msg').textContent.includes('at least one URL'));assert.strictEqual(document.active,$('ac-urls'));
  $('ac-urls').value=' http://a.test/?q=1 \n\n';$('ac-session').value='nocolon';$('ac-start').click();
  assert.ok($('ac-msg').textContent.includes('Name: value'));assert.strictEqual(calls.length,1);
  // risk switches unlock checks and ask before sending
  $('ac-session').value='Cookie: s=1:2';$('ac-second').value='X-T: b';
  $('ac-state').checked=true;$('ac-state').fire('change');
  assert.deepStrictEqual(boxes().map(b=>!!b.disabled),[false,true,false]);
  $('ac-filter').value='inj';$('ac-filter').fire('input');$('ac-all').click();assert.strictEqual($('ac-count').textContent,'1 selected');
  answer=false;$('ac-start').click();assert.ok(confirms[0].includes('change data'));assert.strictEqual(calls.length,1);
  answer=true;
  const res={findings:[{severity:'high',confidence:'confirmed',title:X,method:'GET',url:'http://a.test/?q='+X,param:'q',point:'query',evidence:X,
    reproduce:["curl 'http://a.test/"+X+"'"],remediation:X,check_id:'a.one',saved_id:'f1'}],signals:[{severity:'low',title:X,url:'u'}],skipped:[X],errors:[],stats:{stopped:'budget'},lines:[],data:null};
  replies=[{job_id:'abc123',state:'QUEUED'},{state:'RUNNING',requests:2,budget:2000,progress:[X]},{job_id:'abc123',state:'DONE',requests:9,budget:2000,progress:['end'],result:res}];
  $('ac-start').click();assert.strictEqual($('ac-start').disabled,true);assert.strictEqual($('ac-cancel').disabled,false);await tick();
  assert.deepStrictEqual(calls[1],['POST','/api/v7/active/scan',{allow:['state_changing'],urls:['http://a.test/?q=1'],checks:['a.one'],headers:{Cookie:'s=1:2'},
    identities:{second:{'X-T':'b'}},rate:3,budget:2000,confirm_state_changing:true}]);
  assert.strictEqual(calls[2][1],'/api/v7/active/jobs/abc123');
  assert.strictEqual($('ac-status').textContent,'DONE · 9 of at most 2000 requests');assert.strictEqual($('ac-start').disabled,false);
  const out=$('ac-out');
  assert.ok(out.textContent.includes('Findings: 1')&&out.textContent.includes('Evidence: '+X)&&out.textContent.includes('Stopped early: budget')&&out.textContent.includes('Not tested (1)'));
  assert.deepStrictEqual(out.all(n=>/pv-badge/.test(n.className)).map(n=>n.textContent),['high','confirmed']);
  assert.strictEqual(out.all(n=>n.tagName==='img').length,0);
  out.all(n=>n.tagName==='button'&&n.textContent==='Copy')[0].click();await tick();assert.strictEqual(copied,res.findings[0].reproduce[0]);
  // tool form generated from PARAMS
  $('ac-state').checked=false;$('ac-session').value=$('ac-second').value='';
  $('ac-mode').value='crawl';$('ac-mode').fire('change');
  assert.strictEqual($('ac-scan').hidden,true);assert.strictEqual($('ac-help').textContent,'Crawls.');
  const inp={};$('ac-params').all(n=>n.acP).forEach(n=>{inp[n.acP.name]=n;});
  const labels=$('ac-params').all(n=>n.tagName==='label');assert.deepStrictEqual(labels.map(l=>l.htmlFor),Object.values(inp).map(i=>i.id));
  assert.strictEqual(inp.n.value,'3');assert.strictEqual(inp.deep.checked,true);assert.strictEqual(inp.m.value,'y');assert.strictEqual(inp.l.value,'p\nq');
  $('ac-start').click();assert.ok($('ac-msg').textContent.includes('url is required'));
  inp.url.value='http://a.test/';inp.n.value='1.5';$('ac-start').click();assert.ok($('ac-msg').textContent.includes('whole number'));
  inp.n.value='4';inp.f.acData='AAE=';
  replies=[{job_id:'def456'},{state:'RUNNING',requests:1,progress:[]}];
  let hold;_RAV.get=p=>{calls.push(['GET',p]);return new Promise(r=>{hold=r;});};
  $('ac-start').click();await tick();
  assert.deepStrictEqual(calls.filter(c=>c[0]==='POST')[1],['POST','/api/v7/active/tool',{allow:[],tool:'crawl',
    params:{url:'http://a.test/',n:4,deep:true,m:'y',l:['p','q'],f:'AAE='},rate:3,budget:2000}]);
  replies=[{ok:true}];$('ac-cancel').click();await tick();
  assert.deepStrictEqual(calls[calls.length-1],['POST','/api/jobs/def456/cancel',{}]);
  hold({job_id:'def456',state:'CANCELLED',requests:1,progress:[],error:'cancelled',result:{findings:[],lines:[X],data:{k:X}}});await tick();
  assert.ok($('ac-msg').textContent.includes('cancelled')&&out.textContent.includes(X)&&out.textContent.includes('Full data'));
  // refused by the API; the wide session switch is sent only when it is on
  assert.ok(calls.filter(c=>c[0]==='POST').every(c=>!('session_all_hosts' in c[2])));$('ac-allhosts').checked=true;
  replies=[{error:'rate: at most 3'}];$('ac-start').click();await tick();
  assert.strictEqual($('ac-msg').textContent,'rate: at most 3');assert.strictEqual(calls[calls.length-1][2].session_all_hosts,true);assert.strictEqual($('ac-start').disabled,false);
  let n=0;$('navActive').addEventListener('click',()=>{n++;});
  assert.ok($('navActive').fire('keydown',{key:'Enter'}).prevented&&$('navActive').fire('keydown',{key:' '}).prevented);assert.strictEqual(n,2);
  console.log('ok');
})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});
"""


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_page_behaviour():
    tags = {a["id"]: t for t, a in DOM.elements + MENU.elements if "id" in a}
    out = subprocess.run([NODE, "-"], input=FAKE.replace("__TAGS__", json.dumps(tags)) + PARTS + JS + SCENARIO,
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-3000:]


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_the_forms_of_all_real_tools_send_what_the_app_accepts(tmp_path, monkeypatch):
    """Every tool of the catalogue, opened in the generated form, with the defaults and with every field filled."""
    from raven.active import app, registry
    from .app_env import running_app
    tools = registry.tools
    with running_app(tmp_path, monkeypatch) as env:
        monkeypatch.setattr(registry, "tools", tools)
        cat = app.list_catalog()
        tags = {a["id"]: t for t, a in DOM.elements + MENU.elements if "id" in a}
        scenario = r"""
(async()=>{
  const real=CAT_;replies=[real];$('navActive').click();await tick();const out=[];
  for(const t of real.tools)for(const all of [false,true]){
    $('ac-mode').value=t.name;$('ac-mode').fire('change');
    for(const n of $('ac-params').all(x=>x.acP)){const p=n.acP;
      if(p.kind==='bool'){if(all)n.checked=true;}
      else if(p.kind==='choice'){if(all)n.value=p.choices[p.choices.length-1];}
      else if(p.binary){if(p.required||all)n.acData='AAE=';}
      else if((all&&!n.value)||(p.required&&!n.value))n.value=p.kind==='int'||p.kind==='float'?'3':/url/.test(p.name)?URL_:'x';}
    const before=calls.length;replies=[{error:'stop here'}];$('ac-start').click();await tick();
    if(calls.length!==before+1)throw new Error(t.name+': '+$('ac-msg').textContent);
    out.push(calls[before][2]);}
  console.log(JSON.stringify(out));
})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});"""
        source = FAKE.replace("__TAGS__", json.dumps(tags)) + f"const CAT_={json.dumps(cat)},URL_={json.dumps(env.url)};" + PARTS + JS + scenario
        out = subprocess.run([NODE, "-"], input=source, capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr[-3000:]
        sent = json.loads(out.stdout)
        assert len(sent) == 2 * len(cat["tools"]) > 40
        for payload in sent:
            plan = app.plan_tool(payload.pop("tool"), payload)
            assert set(plan.params) >= set(payload["params"]), plan.kind
    by_name = {t["name"]: {p["name"] for p in t["params"]} for t in cat["tools"]}
    assert {"limit", "check", "reusable", "scheme"} <= by_name["race"] and {"prove_writes", "effect_field", "other_ids"} <= by_name["authz"]


@pytest.mark.skipif(not NODE, reason="node is not installed")
def test_whole_inline_script_parses():
    for script in re.findall(r"<script>(.*?)</script>", HTML, re.S):
        out = subprocess.run([NODE, "--check", "-"], input=script, capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr[-2000:]
