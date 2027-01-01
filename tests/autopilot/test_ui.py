"""The Autopilot page in web/index.html: static checks, the real script in node on a fake DOM, and that same
script against the running app on loopback. Layout and a real browser are not covered.
"""
import json
import re
import subprocess

import pytest

from raven.api import server
from raven.autopilot import app
from raven.autopilot.hunt import HuntResult, Step
from tests.active.test_app_ui import FAKE, HTML, NODE, PARTS, Parsed, between
from tests.autopilot.test_app import env, live  # noqa: F401  (fixtures)

CODE = ("/* autopilot view: start */", "/* autopilot view: end */")
VIEW = between("<!-- autopilot view: start -->", "<!-- autopilot view: end -->")
NAV = between("<!-- autopilot nav: start -->", "<!-- autopilot nav: end -->")
AGENT = between('<div class="page-view" id="view-ravensec">', "<!-- ── LEARNING PAGE")
CSS, JS = between(*CODE), between(*CODE, nth=1)
DOM, MENU, AGENT_DOM = Parsed(VIEW), Parsed(NAV), Parsed(AGENT)
TAGS = {"view-ravensec": "div", **{a["id"]: t for t, a in DOM.elements + MENU.elements + AGENT_DOM.elements if "id" in a}}
BY_ID = {a["id"]: a for _, a in DOM.elements + MENU.elements + AGENT_DOM.elements if "id" in a}
node = pytest.mark.skipif(not NODE, reason="node is not installed")


# ── static ───────────────────────────────────────────────────────────────────

def test_segments_and_ids():
    assert HTML.count(CODE[0]) == HTML.count(CODE[1]) == 2
    assert HTML.index(CODE[0]) < HTML.index("</style>") < HTML.index("var _RAV={") < HTML.index(CODE[0], HTML.index("</style>")) < HTML.index("var _INLINE_HANDLERS=")
    assert not DOM.bad and not DOM.stack and not MENU.bad and not MENU.stack
    for ident in {a["id"] for _, a in DOM.elements + MENU.elements if "id" in a}:
        assert len(re.findall(rf'\bid="{ident}"', HTML)) == 1, ident
    assert set(re.findall(r"\$\('([^']+)'\)", JS)) <= set(TAGS)


def test_routes_exist_and_only_the_token_helper_is_used():
    routes = set(re.findall(r"/api/[\w/-]*", JS))
    assert routes == {"/api/jobs/", "/api/v7/active/jobs/", *("/api/v7/autopilot/" + r for r in ("status", "mode", "start", "decide", "resume-host", "tighten"))}
    for word in ("RAVEN_TOKEN", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "document.cookie", "window.", "sendBeacon",
                 "location.", "console."):
        assert word not in JS, word


@pytest.mark.parametrize("sink", ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(", "DOMParser", "srcdoc",
                                  "javascript:", ".src=", ".href=", "_esc(", "_tableFrom", "setInterval("])
def test_no_markup_or_code_sinks(sink):
    assert sink not in JS


def test_no_inline_handlers_and_no_elements_from_data():
    assert not re.search(r"\son[a-z]+\s*=", VIEW + NAV + AGENT) and "url(" not in CSS
    assert not re.search(r"\bel\((?!')", JS.replace("function el(tag,cls,text)", ""))
    assert set(re.findall(r"setAttribute\('([^']+)'", JS)) == {"aria-checked", "aria-label"}


def test_labels_roles_and_keyboard():
    wrapped = {m for m in re.findall(r'<label class="ac-check"><input type="checkbox" id="([^"]+)"', VIEW)}
    labels = {a.get("for") for t, a in DOM.elements if t == "label"} | wrapped
    for tag, a in DOM.elements:
        if tag in ("input", "select", "textarea"):
            assert a["id"] in labels, a
        if tag == "button":
            assert a["type"] == "button"
    group = next(a for _, a in DOM.elements if a.get("role") == "radiogroup")
    assert group["aria-label"]
    manual, auto = BY_ID["ap-manual"], BY_ID["ap-auto"]
    assert manual["role"] == auto["role"] == "radio" and (manual["aria-checked"], auto["aria-checked"]) == ("true", "false")
    assert "tabindex" not in manual and auto["tabindex"] == "-1"
    assert BY_ID["ap-msg"]["role"] == "alert" and BY_ID["ap-state"]["role"] == BY_ID["ap-status"]["role"] == "status"
    assert "role" not in BY_ID["ap-use"] and "role" not in BY_ID["ap-count"]                # numbers that change all the time are not read out
    assert BY_ID["ap-pending"]["aria-labelledby"] == "ap-ask" and BY_ID["ap-pending"]["role"] == "group"
    for ident in ("ap-session", "ap-second"):
        assert BY_ID[ident]["type"] == "password" and BY_ID[ident]["autocomplete"] == "new-password"
    assert VIEW.index('id="ap-auto"') < VIEW.index('id="ap-limits"') < VIEW.index("</fieldset>") < VIEW.index('id="ap-steps"')


def test_css_is_scoped():
    rules = re.findall(r"([^{}]+)\{([^{}]*)\}", CSS)
    for selectors, _ in rules:
        assert all(re.search(r"\.ap-|#ap-|#view-autopilot|#navAutopilot|#rsModeGo", s) for s in selectors.split(",")), selectors
    assert "outline:2px solid" in rules[0][1]


def test_no_text_says_that_every_request_always_waits():
    for text in re.findall(r"[^.<>]*\b(?:every|all)\b[^.]*\bApprove\b[^.]*\.", HTML, re.I):
        assert "Manual" in text or "Auto" in text, text
    assert "In Manual every" in AGENT and "_apLook();" in between("function loadRavenSec(){", "if(_rsBound)return;")


def test_the_words_the_server_uses():
    """The page tells these apart by their text: a new wording there must show here."""
    source = "".join(open(m.__file__, encoding="utf-8").read() for m in (app, __import__("raven.autopilot.guard", fromlist=["x"])))
    for reason in re.search(r"OWN=\[(.*?)\]", JS)[1].split("','"):
        assert reason.strip("'") in source
    assert "a hunt is running with other limits" in source and '"Auto stays off: ' in source
    tones = re.search(r"TONE=\{(.*?)\}", JS, re.S)[1]
    hunt = open(__import__("raven.autopilot.hunt", fromlist=["x"]).__file__, encoding="utf-8").read()
    for state in ("done", "partly done", "failed", "held", "refused"):
        assert state in tones and f'"{state}"' in hunt
    assert "declined" in hunt


# ── the script on a fake DOM ─────────────────────────────────────────────────

PAGE = FAKE.replace("const setTimeout=f=>{f();},", """
let timers=[],now=1e6;Date.now=()=>now;
const setTimeout=(f,ms)=>{timers=[[f,ms]];return 1;},clearTimeout=()=>{timers=[];};
const""" + " ").replace("const _RAV={", "const _unused={") + r"""
for(const i in byId){byId[i].style={display:''};}
$('ap-robots').checked=$('ap-sub').checked=$('ap-browser').checked=true;$('ap-rate').value='3';
const later=async(ms)=>{const t=timers;timers=[];if(!t.length)return false;now+=t[0][1];t[0][0]();await tick();return true;};
const show=v=>{for(const i of ['view-autopilot','view-ravensec'])byId[i].style.display=i===v?'flex':'none';};
$('navAutopilot').addEventListener('click',()=>show('view-autopilot'));
"""

WORLD = r"""
const clone=x=>JSON.parse(JSON.stringify(x));
let S=__STATUS__,gate=null;const on={__proto__:null};
const gets=()=>calls.filter(c=>c[0]==='GET').length,posts=()=>calls.filter(c=>c[0]==='POST');
const reply=v=>v instanceof Error?Promise.reject(v):Promise.resolve(clone(v));
const _RAV={get(p){calls.push(['GET',p]);const s=clone(S);return gate?new Promise(r=>gate.push(()=>r(s))):S.fail?reply(new Error('x')):reply(S);},
  post(p,b){calls.push(['POST',p,clone(b)]);const f=on[p.split('/').pop()];const v=f?f(b):{error:'no handler '+p};return v&&v.then?v:reply(v);}};
const buttons=(n,t)=>n.all(x=>x.tagName==='button'&&x.textContent===t),press=(n,t)=>{const b=buttons(n,t);assert.strictEqual(b.length,1,t);b[0].click();};
const has=(i,t)=>assert.ok($(i).textContent.includes(t),i+' has not "'+t+'": '+$(i).textContent);
const hasNot=(i,t)=>assert.ok(!$(i).textContent.includes(t),i+' has "'+t+'"');
const setMode=b=>{if(b.preview)return {preview:true,blockers:S.blockers,rules:S.rules};S.mode=b.mode;S.seconds_left=b.mode==='auto'?600:0;S.reason=b.mode==='auto'?'':'the operator switched to Manual';return S;};
const step=(id,x)=>Object.assign(clone(STEP),{id:id,step:'s1',since:1},x),RUN={job_id:'abc123',state:'RUNNING',requests:4,pending:null,steps:[],error:null,result:null};
const open=async()=>{$('navAutopilot').click();await tick();};
"""


def run_page(scenario, status=None, tmp=None):
    guard = {"mode": "manual", "reason": "Manual is the default", "seconds_left": 0, "requests": 0, "max_requests": 3000, "paused": {}, "held": 0,
             "blockers": ["say that you read the program's rules"], "audit_error": "", "audit": {"lines": 0, "head": "0"}, "log": [],
             "held_items": [], "max_minutes_allowed": 1440, "run": None, "resumable": [],
             "rules": {"include": ["a.test"], "exclude": [], "ports": [443], "rate": 3.0, "max_requests": 3000, "max_minutes": 120,
                       "automation": "unknown", "reviewed": False, "allow": ["safe"], "deny_paths": [], "deny_checks": [], "headers": [],
                       "window": None, "respect_robots": True, "blockers": [], "notes": []}}
    step = Step("s1", "Crawl", "pages", ("https://a.test/",), "safe", 40).to_dict()
    world = WORLD.replace("__STATUS__", json.dumps(status or guard)).replace("clone(STEP)", json.dumps(step))
    source = PAGE.replace("__TAGS__", json.dumps(TAGS)) + world + "\n" + PARTS + JS + "\n(async()=>{" + scenario \
        + "\nconsole.log('ok');process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});"
    out = subprocess.run([NODE, "-"], input="'use strict';" + source, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-3000:] + out.stdout[-500:]


def test_the_fake_status_has_the_shape_of_the_real_one(env):  # noqa: F811
    real = app.status()
    assert set(real) == {"mode", "reason", "seconds_left", "requests", "max_requests", "paused", "held", "rules", "blockers", "audit_error",
                         "audit", "log", "held_items", "max_minutes_allowed", "run", "resumable"}
    assert {"findings", "chains", "skills", "held", "not_tested", "errors", "stopped"} <= set(HuntResult().to_dict())


@node
def test_opens_in_manual_and_sends_one_read():
    run_page(r"""
  assert.strictEqual(calls.length,0);await open();
  assert.deepStrictEqual(calls,[['GET','/api/v7/autopilot/status']]);assert.strictEqual(timers.length,0);
  assert.strictEqual($('ap-manual').attrs['aria-checked'],'true');assert.strictEqual($('ap-auto').attrs['aria-checked'],'false');
  assert.deepStrictEqual([$('ap-manual').tabIndex,$('ap-auto').tabIndex],[0,-1]);
  has('ap-state','Manual: you approve each step');hasNot('ap-state','Auto ended');has('ap-use','In scope: a.test');
  assert.strictEqual($('ap-cancel').disabled,true);assert.strictEqual($('ap-start').disabled,false);assert.strictEqual($('ap-nav-mode').textContent,'');
  assert.strictEqual($('ap-max').value,'3000');
  // arrows move the focus and choose nothing; the menu entry takes Enter and Space
  assert.ok($('ap-manual').fire('keydown',{key:'ArrowRight'}).prevented);assert.strictEqual(document.active,$('ap-auto'));
  $('ap-auto').fire('keydown',{key:'ArrowLeft'});assert.strictEqual(document.active,$('ap-manual'));assert.strictEqual(posts().length,0);
  assert.ok($('navAutopilot').fire('keydown',{key:'Enter'}).prevented&&$('navAutopilot').fire('keydown',{key:' '}).prevented);await tick();assert.strictEqual(gets(),3);""")


@node
def test_auto_needs_a_yes_sends_the_limits_and_goes_back():
    run_page(r"""
  await open();on.mode=setMode;
  $('ap-policy').value='Be nice.';$('ap-reviewed').checked=true;$('ap-rate').value='2.5';$('ap-exclude').value=' b.a.test \n\n';$('ap-deny').value='/x\n/y';
  $('ap-header').value='X-Bug-Bounty: me:1\nUser-Agent: me';$('ap-window').value=' 08:00-18:00 ';
  answer=false;$('ap-auto').click();await tick();
  assert.strictEqual(confirms.length,1);assert.strictEqual(posts().length,0);assert.strictEqual(S.mode,'manual');assert.strictEqual($('ap-auto').attrs['aria-checked'],'false');
  answer=true;$('ap-auto').click();$('ap-auto').click();await tick();
  assert.strictEqual(posts().length,1);assert.strictEqual(confirms.length,2);
  assert.deepStrictEqual(posts()[0][2],{mode:'auto',reviewed:true,intrusive:false,graphql_read:false,respect_robots:true,policy:'Be nice.',exclude:['b.a.test'],deny_paths:['/x','/y'],
    rate:2.5,max_requests:3000,max_minutes:120,window:'08:00-18:00',headers:{'X-Bug-Bounty':'me:1','User-Agent':'me'}});
  assert.strictEqual($('ap-auto').attrs['aria-checked'],'true');assert.strictEqual($('ap-nav-mode').textContent,'AUTO');has('ap-use','About 10 min left');
  assert.strictEqual($('ap-limits').disabled,true);assert.ok(!$('ap-manual').disabled);has('rsMode','Auto: runs alone inside the scope');
  $('ap-auto').click();await tick();assert.strictEqual(posts().length,1);
  $('ap-manual').click();await tick();assert.deepStrictEqual(posts()[1][2],{mode:'manual'});assert.strictEqual(confirms.length,2);
  assert.strictEqual($('ap-limits').disabled,false);hasNot('ap-state','Auto ended');has('rsMode','Manual: you approve each request');
  S.reason='Emergency Stop';await open();has('ap-state','Auto ended: Emergency Stop.');""")


@node
def test_wrong_input_sends_nothing():
    run_page(r"""
  await open();on.mode=setMode;
  for(const [id,bad,word] of [['ap-rate','fast','number above 0'],['ap-rate','-1','number above 0'],['ap-max','1.5','whole number'],['ap-minutes','0','whole number'],['ap-header','nocolon','Name: value']]){
    const old=$(id).value;$(id).value=bad;$('ap-auto').click();has('ap-msg',word);assert.strictEqual(document.active,$(id));$('ap-start').click();$(id).value=old;}
  for(const id of ['ap-session','ap-second']){$(id).value='SECRETVALUE';$('ap-start').click();has('ap-msg','Name: value');hasNot('ap-msg','SECRET');$(id).value='';}
  await tick();assert.strictEqual(posts().length,0);assert.strictEqual(confirms.length,0);""")


@node
def test_what_stands_against_auto_is_listed_once():
    run_page(r"""
  await open();
  on.mode=b=>b.preview?{preview:true,blockers:[X,'second'],rules:S.rules}:{error:'Auto stays off: '+X+'; second'};
  $('ap-auto').click();await tick();
  assert.deepStrictEqual(posts().map(c=>!!c[2].preview),[false,true]);has('ap-msg','Auto stays off until this is settled');
  assert.deepStrictEqual($('ap-blockers').children.map(c=>c.textContent),[X,'second']);assert.strictEqual($('ap-blockers').hidden,false);
  assert.strictEqual($('ap-auto').attrs['aria-checked'],'false');
  // the button: blockers, then what was read, then nothing
  S.rules.notes=['the program states at most 2 requests per second'];$('ap-check').click();await tick();
  has('ap-msg','Auto cannot start with these limits yet');has('ap-blockers','Read in the rules: the program states');
  on.mode=()=>({preview:true,blockers:[],rules:S.rules});$('ap-check').click();await tick();has('ap-msg','Nothing stands against Auto. In scope: a.test');
  on.mode=()=>({error:'max_minutes must be between 1 and 1440'});$('ap-check').click();await tick();has('ap-msg','max_minutes must be');assert.strictEqual(S.mode,'manual');
  // a hunt runs under other limits
  on.mode=()=>({error:'a hunt is running with other limits: stop it first, or keep its limits'});$('ap-auto').click();await tick();
  has('ap-msg','the running hunt began with other limits');assert.strictEqual(posts().filter(c=>c[2].preview).length,4);""")


@node
def test_an_overtaken_answer_never_draws_an_old_mode():
    run_page(r"""
  await open();S.mode='auto';S.seconds_left=600;await open();on.mode=setMode;
  // a read is slow, Manual is pressed, the old read answers last
  gate=[];$('ap-refresh').click();await tick();const old=gate[0];gate=null;
  $('ap-manual').click();await tick();assert.strictEqual($('ap-manual').attrs['aria-checked'],'true');
  old();await tick();assert.strictEqual($('ap-manual').attrs['aria-checked'],'true');assert.strictEqual($('ap-nav-mode').textContent,'');
  // two reads answer in the wrong order
  gate=[];$('ap-refresh').click();await tick();S.requests=77;$('ap-refresh').click();await tick();const g=gate;gate=null;
  g[1]();await tick();has('ap-use','77 of 3000');g[0]();await tick();has('ap-use','77 of 3000');
  // the overtaken read starts no second chain of reads beside the newest one
  S.run=clone(RUN);await open();gate=[];$('ap-refresh').click();await tick();$('ap-refresh').click();await tick();
  gate[0]();await tick();assert.strictEqual(timers.length,0);gate[1]();await tick();assert.strictEqual(timers.length,1);gate=null;S.run=null;await open();
  // a read that answers while the switch is still under way
  let go;on.mode=b=>new Promise(r=>{go=()=>r(clone(setMode(b)));});
  $('ap-auto').click();$('ap-refresh').click();await tick();assert.strictEqual($('ap-nav-mode').textContent,'');
  // Manual after Auto is the last word, whichever the server took first
  const auto=go;$('ap-manual').click();go();await tick();on.mode=setMode;auto();await tick();
  assert.strictEqual(S.mode,'manual');assert.deepStrictEqual(posts().map(c=>c[2].mode),['manual','auto','manual','manual']);
  assert.strictEqual($('ap-manual').attrs['aria-checked'],'true');""")


@node
def test_errors_are_said_and_the_state_is_read_again():
    run_page(r"""
  S.fail=1;await open();has('ap-state','Could not reach the local API');has('rsMode','could not be read');delete S.fail;await open();has('ap-state','Manual');
  S.mode='auto';S.seconds_left=60;await open();
  on.mode=()=>new Error('down');S.fail=1;$('ap-manual').click();await tick();has('ap-msg','It is not certain that Manual is on');has('ap-state','may be out of date');
  // a failed or refused read does not end the polling
  assert.ok(await later());const ok=S;S={error:'workspace is broken'};assert.ok(await later());has('ap-state','workspace is broken');S=ok;delete S.fail;
  assert.ok(await later());has('ap-state','Auto is on');
  S.mode='manual';on.mode=setMode;on.start=()=>({error:X+': outside the scope'});await open();$('ap-start').click();assert.strictEqual($('ap-start').disabled,true);await tick();
  has('ap-msg',X);assert.strictEqual($('ap-start').disabled,false);
  on.mode=()=>({error:'window must look like "08:00-18:00" (UTC)'});$('ap-start').click();await tick();has('ap-msg','window must look like');
  assert.strictEqual(posts().filter(c=>c[1].endsWith('/start')).length,1);""")


@node
def test_start_sends_the_limits_first_and_the_hunt_once():
    run_page(r"""
  await open();on.mode=setMode;on.start=()=>{S.run=clone(RUN);return {job_id:'abc123',state:'QUEUED',mode:S.mode};};
  $('ap-urls').value=' https://a.test/x?q=1 \n\na.test';$('ap-session').value='Cookie: s=1:2';$('ap-second').value='Cookie: s=3';$('ap-sub').checked=false;$('ap-deny').value='/pay';
  $('ap-start').click();$('ap-start').click();await tick();
  assert.deepStrictEqual(posts().map(c=>c[1].split('/').pop()),['mode','start']);
  assert.strictEqual(posts()[0][2].mode,'manual');assert.deepStrictEqual(posts()[0][2].deny_paths,['/pay']);
  assert.deepStrictEqual(posts()[1][2],{urls:['https://a.test/x?q=1','a.test'],subdomains:false,browser:true,headers:{Cookie:'s=1:2'},identities:{second:{Cookie:'s=3'}}});
  assert.strictEqual($('ap-start').disabled,true);assert.strictEqual($('ap-cancel').disabled,false);
  // in Auto the limits are set already
  S.run=null;S.mode='auto';await open();$('ap-session').value=$('ap-second').value='';$('ap-start').click();await tick();
  assert.deepStrictEqual(posts().slice(2).map(c=>c[1].split('/').pop()),['start']);assert.ok(!('headers' in posts()[2][2])&&!('identities' in posts()[2][2]));
  on.cancel=()=>{S.run.state='CANCELLED';S.run.error='cancelled';return {ok:true};};$('ap-cancel').click();await tick();
  assert.deepStrictEqual(posts().pop().slice(1),['/api/jobs/abc123/cancel',{}]);has('ap-status','CANCELLED');has('ap-out','cancelled');assert.strictEqual($('ap-start').disabled,false);
  const all=Object.values(byId).map(n=>n.textContent).join('');assert.ok(!all.includes('s=1:2')&&!all.includes('s=3'));""")


@node
def test_a_waiting_step_is_answered_once():
    run_page(r"""
  await open();S.run=clone(RUN);S.run.pending=step('p1',{title:X,why:X,urls:['https://a.test/'+X],risk:'state_changing',checks:['sqli.error']});await open();
  const frame=$('ap-pending'),box=$('ap-ask-more');assert.strictEqual(frame.hidden,false);has('ap-ask','Approve this step? '+X);has('ap-ask-more','at most 40 requests');has('ap-ask-more','state changing');has('ap-ask-more','sqli.error');
  assert.strictEqual(box.all(n=>n.tagName==='img').length,0);
  const first=buttons(box,'Approve')[0];await later();assert.strictEqual(buttons(box,'Approve')[0],first);   // polling leaves the buttons alone
  on.decide=b=>{S.run.pending=step('p2',{title:'Next'});return {ok:true};};
  first.click();first.click();await tick();
  assert.deepStrictEqual(posts().map(c=>c[2]),[{action_id:'p1',answer:'yes'}]);has('ap-ask','Next');assert.strictEqual(document.active,frame);
  press(box,'Approve');await tick();assert.strictEqual(posts().length,1);                                    // the rest of a double click
  now+=1000;on.decide=()=>{S.run.pending=step('p3',{requests:0});return {ok:true};};press(box,'Skip');await tick();assert.deepStrictEqual(posts()[1][2],{action_id:'p2',answer:'no'});
  hasNot('ap-ask-more','at most');
  now+=1000;on.decide=()=>({ok:false});press(box,'Approve');await tick();has('ap-msg','no longer waits');
  now+=1000;on.decide=()=>({error:'the scope changed since this hunt began'});press(box,'Approve');await tick();has('ap-msg','scope changed');
  now+=1000;on.decide=()=>new Error('x');press(box,'Approve');await tick();has('ap-msg','not certain that your answer arrived');assert.ok(!buttons(box,'Approve')[0].disabled);
  now+=1000;on.decide=()=>{S.run.pending=null;S.run.state='DONE';return {ok:true};};press(box,'Stop the hunt');await tick();
  assert.deepStrictEqual(posts().pop()[2],{action_id:'p3',answer:'stop'});assert.strictEqual(frame.hidden,true);assert.strictEqual(buttons(box,'Approve').length,0);""")


@node
def test_polling_only_while_the_page_is_open():
    run_page(r"""
  await open();assert.strictEqual(timers.length,0);
  S.run=clone(RUN);await open();assert.strictEqual(timers[0][1],1500);let n=gets();await later();assert.strictEqual(gets(),n+1);
  show('view-ravensec');for(let i=0;i<5;i++)assert.ok(await later());assert.strictEqual(gets(),n+1);
  show('view-autopilot');document.hidden=true;await later();assert.strictEqual(gets(),n+1);
  document.hidden=false;await later();assert.strictEqual(gets(),n+2);                       // back again, also without the menu
  S.run.state='DONE';await later();assert.strictEqual(timers.length,0);
  S.mode='auto';await open();assert.strictEqual(timers[0][1],5000);
  S.run={job_id:'abc123',state:null,requests:0,pending:null,steps:[],error:null,result:null};S.mode='manual';await later();
  assert.strictEqual(timers.length,0);assert.strictEqual($('ap-start').disabled,false);assert.strictEqual(posts().length,0);""")


@node
def test_steps_held_items_and_paused_hosts():
    run_page(r"""
  await open();S.run=clone(RUN);
  S.run.steps=['done','partly done','failed','declined','refused','held'].map((s,i)=>Object.assign(step('s'+i,{title:i?'T':X}),{state:s,note:i?'n':'',sent:i}));
  S.held=70;S.held_items=[{title:X,reason:'yours to start',urls:['https://a.test/'+X]},{title:'Tool race',reason:'needs a write'}];
  S.paused={'a.test':'a.test keeps refusing'};await open();
  const box=$('ap-steps'),tones=box.all(n=>/pv-badge/.test(n.className)).map(n=>n.textContent+':'+n.className.split(' ')[1]);
  assert.deepStrictEqual(tones,['paused:amber','done:green','partly done:amber','failed:red','declined:gray','refused:red','held:amber']);
  has('ap-steps','Held for you, not sent (70, the newest 2 are shown)');has('ap-steps',X+': yours to start');assert.strictEqual(box.all(n=>n.tagName==='img').length,0);
  // unchanged lists are not rebuilt; a list the operator closed stays closed
  const d=box.all(n=>n.tagName==='details')[0],b=buttons(box,'Resume')[0];assert.strictEqual(d.open,true);assert.strictEqual(b.attrs['aria-label'],'Resume a.test');
  await later();assert.strictEqual(buttons(box,'Resume')[0],b);
  d.open=false;d.fire('toggle');S.run.steps.push(Object.assign(step('s9'),{state:'done',sent:1}));await later();assert.strictEqual(box.all(n=>n.tagName==='details')[0].open,false);
  on['resume-host']=()=>{S.paused={};return S;};press(box,'Resume');await tick();assert.deepStrictEqual(posts()[0][2],{host:'a.test'});assert.strictEqual(buttons(box,'Resume').length,0);
  S.paused={'a.test':'again'};await later();on['resume-host']=()=>({error:'this host is not paused'});press(box,'Resume');await tick();has('ap-msg','not paused');assert.ok(!buttons(box,'Resume')[0].disabled);
  // in Auto the list and the way back stay in reach
  S.mode='auto';await open();has('ap-steps','Held for you');assert.ok(!$('ap-manual').disabled);""")


def _result():
    """A result with the real chain and finding shapes, as the status hands it out."""
    from raven.active.http import Req
    from raven.active.model import Finding
    from raven.active.tools.chains import Chain
    from raven.active.graph import facts
    evil = "<img src=x onerror=alert(1)>"
    finding = Finding(check_id="redirect.open", title="Open redirect " + evil, severity="medium", confidence="firm", url="https://a.test/go?next=1",
                      param="next", point="query", evidence=evil, request=Req("https://a.test/go?next=1"), remediation="Fix " + evil)
    links = facts([finding])[0][:1]
    chain = Chain("r", "Token theft", "medium", "high", "tentative", links, [], "an account", "send one request", "the token is bound", links[0].id)
    long = Finding(check_id="x", title="Long", severity="info", confidence="firm", url="https://a.test/", evidence="e",
                   request=Req("https://a.test/?q=" + "a" * 3000))
    res = HuntResult(stopped="budget", chains=[chain.to_dict()], not_tested=[evil], errors=["broke"], held=[{"title": "From the run", "reason": "r"}])
    res.findings = [{**finding.to_dict(), "proof": {"verdict": "reproduced", "reason": "3 of 3", "rounds": 3}},
                    {**long.to_dict(), "proof": {"verdict": "not_run", "reason": "by hand"}}]
    res.skills = [{"name": n, "mode": m, "because": b, "ran": r, "description": "D " + n} for n, m, b, r in (
        ("ran-alone", "auto", ["has:form"], ["xss.reflected"]), ("for-you", "guided", ["has:login"], []), ("always-there", "guided", ["always"], []))]
    return app._small({k: v for k, v in res.to_dict().items() if k != "steps"})


@node
def test_result_shows_proof_chains_and_the_skills_left_to_do():
    run_page("S.run=Object.assign(clone(RUN),{state:'DONE',result:" + json.dumps(_result()) + r"""});await open();
  const out=$('ap-out'),t=out.textContent;
  for(const w of ['Findings: 2','Stopped early: budget','Open redirect '+X,'Evidence: '+X,'Fix: Fix '+X,'Second look: 3 of 3','Token theft (medium to high, tentative)','Gives: an account',
    'To prove it: send one request','Against it: the token is bound','GET https://a.test/go?next= [next]','for-you (has:login): D for-you','Not tested (1)','Errors (1)','too long to show here'])assert.ok(t.includes(w),w+'\n'+t);
  for(const w of ['ran-alone','always-there','undefined','[object','aaaaaaaaaa'])assert.ok(!t.includes(w),w);
  assert.deepStrictEqual(out.all(n=>/pv-badge/.test(n.className)).map(n=>n.textContent+':'+n.className.split(' ')[1]),['medium:amber','proven again:green','info:gray','not re-run:gray']);
  assert.strictEqual(out.all(n=>n.tagName==='img').length,0);has('ap-steps','From the run');
  const first=out.children[0];await open();assert.strictEqual(out.children[0],first);                       // drawn once
  S.run=Object.assign(clone(RUN),{job_id:'def456',state:'FAILED',error:'ValueError: '+X});await open();has('ap-out','ended with an error');hasNot('ap-out','Findings');
  $('ap-check').click();on.mode=()=>({error:'z'});await open();hasNot('ap-msg','ended with an error');""")


@node
def test_result_shows_evidence_ledger_signals_and_coverage():
    """The status shortens a finding, so the exchange comes from the saved result, once, and only when it is opened."""
    sha = "b" * 64
    answer = {"status": 200, "headers": [["Content-Type", "text/html"]], "length": 5, "sha256": sha, "excerpt": "<img src=x onerror=alert(1)>", "offset": 0}
    exchange = {"v": 1, "at": "t", "who": "session", "accounts": {"session": ["Cookie"]}, "no_replay": "", "request": {"method": "GET", "url": "https://a.test/1", "headers": [["A", "b"]], "body": ""},
                "response": answer, "compare": [{"role": "control", "who": "second", "request": {"method": "GET", "url": "https://a.test/2", "headers": [["Accept", "deep"]], "body": ""}, "response": None}]}
    row = {"check_id": "c", "title": "T", "severity": "high", "confidence": "firm", "url": "https://a.test/1", "method": "GET", "evidence": "e",
           "proof": {"verdict": "reproduced"}, "reproduce": [], "detail": {"exchange": exchange, "not_tested": ["writes"], "source": {"at": "app.py:3", "handler": "h", "guards": ["login"]}}}
    res = HuntResult(signals=[{"severity": "medium", "title": "S", "url": "https://a.test/", "urls": ["https://a.test/", "https://a.test/b"], "pages": 2}],
                     coverage={"requests": 2, "checks": 3, "pairs": 6, "tested": 4, "gaps": []}, named_hosts=[{"origin": "https://b.a.test", "source": "CSP"}])
    res.findings = [{**row, "ledger": "dismissed", "title": "Old", "check_id": "d"}, {**row, "ledger": "back", "last_seen": "2026-12-01T00:00:00Z"}]
    small = app._small({k: v for k, v in res.to_dict().items() if k != "steps"})
    assert small["findings"][1]["detail"]["exchange"]["compare"][0]["request"]["headers"] != [["Accept", "deep"]]
    run_page("const FULL=" + json.dumps({"result": res.to_dict()}) + ";S.run=Object.assign(clone(RUN),{state:'DONE',result:" + json.dumps(small) + r"""});
  const was=_RAV.get;let down=true;_RAV.get=p=>{if(!p.includes('/active/jobs/'))return was(p);calls.push(['JOB',p]);return down?Promise.reject(new Error('x')):Promise.resolve(FULL);};
  await open();const out=$('ap-out'),folds=w=>out.all(x=>x.tagName==='details'&&x.children[0].textContent.startsWith(w)),show=d=>{d.open=true;d.fire('toggle');};
  for(const w of ['Findings: 2','Compared with earlier runs: 1 back, 1 dismissed.','It was gone in an earlier run','Last seen 2026-12-01','Source: app.py:3 h [login]','Not tested:writes','4 of 6 tests really ran','Dismissed by you (1)','https://b.a.test: named by CSP'])has('ap-out',w);
  hasNot('ap-out','Old');show(folds('Dismissed')[0]);has('ap-out','Old');show(folds('Signals worth')[0]);has('ap-out','On 2 pages');
  const jobs=()=>calls.filter(c=>c[0]==='JOB');assert.strictEqual(jobs().length,0);
  const x=folds('The recorded exchange');show(x[0]);await tick();assert.ok(x[0].textContent.includes('Could not reach'));down=false;
  show(x[0]);show(x[1]);await tick();assert.ok(x[0].textContent.includes('SHA-256'));assert.deepStrictEqual(jobs().map(c=>c[1]),Array(2).fill('/api/v7/active/jobs/abc123'));
  for(const w of ['Accept: deep',X,'session used Cookie','Its answer was not recorded','a control that must not show it, sent as second'])assert.ok(x[1].textContent.includes(w),w+x[1].textContent);
  assert.strictEqual(out.all(n=>n.tagName==='img').length,0);""")


@node
def test_limits_come_back_after_a_reload_and_nothing_crosses_scopes():
    run_page(r"""
  Object.assign(S.rules,{deny_paths:['/pay'],rate:1,allow:['safe','intrusive'],headers:[['X-Bug-Bounty','me']],window:'08:00-18:00',respect_robots:false,notes:['n']});await open();
  assert.deepStrictEqual(['ap-deny','ap-rate','ap-header','ap-window'].map(i=>$(i).value),['/pay','1','X-Bug-Bounty: me','08:00-18:00']);
  assert.ok($('ap-intrusive').checked&&!$('ap-robots').checked&&!$('ap-reviewed').checked);has('ap-policy-note','Paste it again');
  // what the operator types is not overwritten by a poll
  $('ap-deny').value='/mine';$('ap-session').value='Cookie: a=1';$('ap-reviewed').checked=true;$('ap-policy').value='Rules of A';await open();assert.strictEqual($('ap-deny').value,'/mine');
  S.rules=Object.assign(clone(S.rules),{include:['b.test'],deny_paths:[],notes:[]});await open();
  assert.deepStrictEqual(['ap-deny','ap-session','ap-policy'].map(i=>$(i).value),['','','']);assert.ok(!$('ap-reviewed').checked);has('ap-msg','scope is another one');""")


@node
def test_graphql_queries_need_their_own_tick():
    assert "checked" not in BY_ID["ap-graphql"] and "cannot tell" in VIEW[VIEW.index('id="ap-graphql-note"'):][:400]
    run_page(r"""
  await open();on.mode=setMode;assert.ok(!$('ap-graphql').checked);
  $('ap-auto').click();await tick();assert.strictEqual(posts()[0][2].graphql_read,false);assert.ok(!confirms[0].includes('GraphQL'));
  $('ap-manual').click();await tick();$('ap-graphql').checked=true;$('ap-auto').click();await tick();
  assert.strictEqual(posts()[2][2].graphql_read,true);assert.ok(confirms[1].includes('GraphQL queries go out by POST'));
  S.rules.allow=['safe','graphql_read'];await open();has('ap-use','GraphQL queries by POST are allowed');
  // another scope sets the field to what the server holds
  S.rules=Object.assign(clone(S.rules),{include:['b.test'],allow:['safe']});await open();assert.ok(!$('ap-graphql').checked);""")


@node
def test_limits_are_tightened_while_a_hunt_runs():
    run_page(r"""
  await open();assert.strictEqual($('ap-tighten').hidden,true);
  S.mode='auto';S.run=clone(RUN);await open();assert.strictEqual($('ap-tighten').hidden,false);assert.strictEqual($('ap-limits').disabled,true);
  $('ap-t-go').click();await tick();has('ap-msg','at least one limit');assert.strictEqual(document.active,$('ap-t-rate'));
  $('ap-t-max').value='1.5';$('ap-t-go').click();await tick();has('ap-msg','whole number');assert.strictEqual(posts().length,0);
  $('ap-t-max').value='500';$('ap-t-deny').value=' /pay \n\n/x';
  on.tighten=()=>({error:'limits can only get stricter while a hunt runs: 500 requests instead of 100'});$('ap-t-go').click();await tick();
  has('ap-msg','The limits did not change: limits can only get stricter');assert.strictEqual($('ap-t-max').value,'500');
  on.tighten=()=>{S.rules.max_requests=500;return S;};$('ap-t-go').click();await tick();
  assert.deepStrictEqual(posts().map(c=>[c[1],c[2]]),Array(2).fill(['/api/v7/autopilot/tighten',{max_requests:500,deny_paths:['/pay','/x']}]));
  has('ap-msg','Tightened. In scope: a.test');has('ap-msg','500 requests');assert.strictEqual($('ap-t-max').value+$('ap-t-deny').value,'');assert.strictEqual(S.mode,'auto');
  on.tighten=()=>new Error('x');$('ap-t-rate').value='1';$('ap-t-go').click();await tick();has('ap-msg','not certain that the limits changed');
  S.run.state='DONE';await open();assert.strictEqual($('ap-tighten').hidden,true);""")


@node
def test_a_saved_hunt_is_resumed_with_its_accounts():
    run_page(r"""
  S.resumable=[{id:'hunt-1',state:'interrupted',why:X,targets:['https://a.test/'],accounts:{headers:['cookie'],identities:['bob'],login:false}},
    {id:'hunt-2',state:'stopped',why:'',targets:[],accounts:{headers:[],identities:[],login:false}},{id:'hunt-3',state:'waiting',why:'',targets:[],accounts:{headers:[],identities:['b','c']}}];
  await open();const box=$('ap-saved'),b=i=>buttons(box,'Resume')[i];
  has('ap-saved','needs again: cookie, second account');has('ap-saved',X);has('ap-saved','starts in Manual');assert.strictEqual(box.all(n=>n.tagName==='img').length,0);
  const kept=b(0);await open();assert.strictEqual(b(0),kept);
  b(0).click();await tick();has('ap-msg','had a session (cookie)');assert.strictEqual(document.active,$('ap-session'));
  $('ap-session').value='Cookie: s=1';b(0).click();await tick();has('ap-msg','had a second account');assert.strictEqual(document.active,$('ap-second'));
  b(2).click();await tick();has('ap-msg','had 2 more accounts');assert.strictEqual(posts().length,0);
  $('ap-second').value='Cookie: s=2';on.start=()=>({error:'another process works on this hunt'});b(0).click();b(0).click();await tick();has('ap-msg','another process');assert.ok(!b(0).disabled);
  on.start=()=>{S.run=clone(RUN);S.resumable=[];return {job_id:'abc123',state:'QUEUED',mode:'manual'};};b(0).click();await tick();
  assert.deepStrictEqual(posts().map(c=>[c[1],c[2]]),Array(2).fill(['/api/v7/autopilot/start',{resume:'hunt-1',headers:{Cookie:'s=1'},identities:{bob:{Cookie:'s=2'}}}]));
  assert.strictEqual(box.textContent,'');assert.strictEqual($('ap-start').disabled,true);""")


@node
def test_next_steps_are_shown_with_commands_to_copy():
    evil = "<img src=x onerror=alert(1)>"
    steps = [{"title": "POST /order " + evil, "reason": "it may write", "url": "https://a.test/order", "method": "POST", "value": 87, "could_show": ["a lower price"], "before": ["use your own order"],
              "by_hand": ["change the price"], "commands": ["raven-active race --request next/01-post-order.txt " + evil, "raven-active scan"], "request": "curl -X POST 'https://a.test/order' \u202e" + evil, "file": "next/01-post-order.txt"},
             {"title": "POST /big", "reason": "r", "commands": ["c" * 1500], "before": [], "by_hand": [], "could_show": [], "request": "r" * 3000, "file": "next/02-big.txt"}]
    res = HuntResult(next_steps=steps)
    small = app._small({k: v for k, v in res.to_dict().items() if k != "steps"})
    assert small["next_steps"][1]["commands"][0].endswith("...")
    run_page("const FULL=" + json.dumps({"result": res.to_dict()}) + ";S.run=Object.assign(clone(RUN),{state:'DONE',result:" + json.dumps(small) + r"""});
  const was=_RAV.get;_RAV.get=p=>{if(!p.includes('/active/jobs/'))return was(p);calls.push(['JOB',p]);return Promise.resolve(clone(FULL));};
  await open();const out=$('ap-out'),folds=t=>out.all(n=>n.tagName==='details'&&n.children[0].textContent.includes(t)),show=d=>{d.open=true;d.fire('toggle');};
  show(folds('Next steps for you (2)')[0]);const one=folds('1. POST /order')[0];show(one);
  for(const w of ['Why it waits: it may write','Could show: a lower price','First: use your own order','By hand: change the price','Save this request as next/01-post-order.txt','your sessions where it says <...>',X,'⟨U+202E⟩'])assert.ok(one.textContent.includes(w),w+one.textContent);
  assert.strictEqual(out.all(n=>n.tagName==='img').length,0);assert.strictEqual(calls.filter(c=>c[0]==='JOB').length,0);
  const c=buttons(one,'Copy');assert.deepStrictEqual(c.map(b=>b.attrs['aria-label']),['Copy the request','Copy command 1','Copy command 2']);
  c[1].click();await tick();assert.strictEqual(copied,FULL.result.next_steps[0].commands[0]);c[0].click();await tick();assert.strictEqual(copied,FULL.result.next_steps[0].request);
  const two=folds('2. POST /big')[0];show(two);await tick();assert.strictEqual(calls.filter(c=>c[0]==='JOB').length,1);
  buttons(two,'Copy')[1].click();await tick();assert.strictEqual(copied.length,1500);assert.strictEqual(posts().length,0);""")


@node
def test_the_agent_page_shows_the_same_switch():
    run_page(r"""
  show('view-ravensec');S.mode='auto';await _apLook();await tick();has('rsMode','Auto: runs alone inside the scope, set on the Autopilot page');
  assert.strictEqual(gets(),1);assert.strictEqual(posts().length,0);
  $('rsModeGo').click();await tick();assert.strictEqual($('view-autopilot').style.display,'flex');assert.strictEqual(gets(),2);""")


# ── the same script against the running app ──────────────────────────────────

LIVE = r"""
const http=require('http');
const _RAV={go(m,p,b){return new Promise((ok,no)=>{const r=http.request({host:'127.0.0.1',port:PORT,path:p,method:m,headers:{'X-RAVEN-Token':TOKEN,'Content-Type':'application/json'}},
    s=>{let t='';s.on('data',d=>t+=d);s.on('end',()=>{calls.push([m,p,b,s.statusCode]);ok(JSON.parse(t));});});r.on('error',no);r.end(b===undefined?undefined:JSON.stringify(b));});},
  get(p){return this.go('GET',p);},post(p,b){return this.go('POST',p,b);}};
const nap=ms=>new Promise(r=>globalThis.setTimeout(r,ms));
const until=async(f,w)=>{for(let i=0;i<400;i++){if(f())return;await later();await nap(15);}throw new Error('timed out: '+w+' '+['ap-state','ap-msg','ap-status','ap-ask','ap-steps'].map(i=>$(i).textContent).join(' | '));};
const press=(n,t)=>{now+=1000;n.all(x=>x.tagName==='button'&&x.textContent===t)[0].click();};
const text=i=>$(i).textContent;
"""


@node
def test_the_page_drives_the_real_app(live):  # noqa: F811
    """Manual with limits, one yes, Auto takes the running hunt over, result, Manual again. Loopback only."""
    from raven.active import registry
    live.lab.routes["/robots.txt"] = lambda r: (404, {}, "")
    live.lab.routes["/"] = lambda r: '<html><a href="/p?q=2">b</a><a href="/pay/now">pay</a><form method="post" action="/order"><input name="price" value="30"></form></html>'
    del registry._CHECKS["t.slow"]
    scenario = r"""
  show('');$('navAutopilot').click();await until(()=>text('ap-state').includes('Manual'),'status');
  $('ap-auto').click();await until(()=>$('ap-blockers').children.length,'blockers');assert.ok(text('ap-msg').includes('Auto stays off'));
  $('ap-rate').value='20';$('ap-deny').value='/pay';$('ap-header').value='X-Bug-Bounty: me';$('ap-policy').value='Automated testing is allowed.';$('ap-reviewed').checked=true;
  $('ap-check').click();await until(()=>text('ap-msg').includes('Nothing stands against Auto'),'check');
  $('ap-urls').value=ROOT;$('ap-sub').checked=$('ap-browser').checked=false;$('ap-session').value='X-Session: '+OWNER;$('ap-second').value='X-Session: '+OTHER;
  $('ap-start').click();await until(()=>text('ap-ask').includes('Read robots.txt'),'first question');
  press($('ap-ask-more'),'Approve');await until(()=>text('ap-ask').includes('Fingerprint'),'second question');
  $('ap-t-deny').value='/never';$('ap-t-rate').value='19';$('ap-t-go').click();await until(()=>text('ap-msg').includes('Tightened')&&text('ap-use').includes('/never'),'tightened');
  $('ap-t-rate').value='20';$('ap-t-go').click();await until(()=>text('ap-msg').includes('can only get stricter'),'a wider limit');
  $('ap-rate').value='7';$('ap-auto').click();await until(()=>text('ap-msg').includes('other limits'),'other limits');
  $('ap-rate').value='20';$('ap-auto').click();await until(()=>text('ap-nav-mode')==='AUTO','auto');
  await until(()=>text('ap-status')==='DONE','end');assert.ok(text('ap-out').includes('Echoed <input>'),text('ap-out'));
  assert.ok(text('ap-out').includes('tests really ran')&&text('ap-out').includes('Compared with earlier runs: '),text('ap-out'));
  const x=$('ap-out').all(n=>n.tagName==='details'&&n.textContent==='The recorded exchange')[0];x.open=true;x.fire('toggle');
  await until(()=>x.textContent.includes('SHA-256'),'exchange');assert.ok(/Proof, sent as /.test(x.textContent)&&/HTTP 200/.test(x.textContent)&&!x.textContent.includes('...'),x.textContent);
  const open=d=>{d.open=true;d.fire('toggle');},fold=t=>$('ap-out').all(n=>n.tagName==='details'&&n.children[0].textContent.includes(t))[0];
  open(fold('Next steps for you'));open(fold('POST /order'));assert.ok(/The price comes from the browser/.test(fold('POST /order').textContent)&&/raven-active scan/.test(fold('POST /order').textContent),fold('POST /order').textContent);
  $('ap-manual').click();await until(()=>text('ap-nav-mode')==='','manual');
  // a hunt that is stopped can be resumed from the list
  $('ap-start').click();await until(()=>text('ap-ask').includes('Read robots.txt'),'second hunt');press($('ap-ask-more'),'Approve');await until(()=>text('ap-ask').includes('Fingerprint'),'its next step');
  press($('ap-ask-more'),'Stop the hunt');await until(()=>text('ap-saved').includes('Resume'),'the list');press($('ap-saved'),'Resume');
  await until(()=>text('ap-ask').includes('Read robots.txt')&&text('ap-saved')==='','resumed');press($('ap-ask-more'),'Stop the hunt');await until(()=>!$('ap-start').disabled,'the end');
  assert.ok(Object.values(byId).every(n=>!n.textContent.includes(OWNER)&&!n.textContent.includes(OTHER)));
  assert.deepStrictEqual(calls.filter(c=>c[3]!==200).map(c=>[c[1].split('/').pop(),c[3]]),[['mode',400],['tighten',400],['mode',400]]);"""
    values = {"PORT": live.port, "TOKEN": server.SESSION_TOKEN, "ROOT": live.root_url, "OWNER": "owner-session-value-123456",
              "OTHER": "other-session-value-654321"}
    source = PAGE.replace("__TAGS__", json.dumps(TAGS)) + "".join(f"const {k}={json.dumps(v)};" for k, v in values.items()) + LIVE + PARTS + JS \
        + "\n(async()=>{" + scenario + "\nconsole.log('ok');process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});"
    out = subprocess.run([NODE, "-"], input=source, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-3000:] + out.stdout[-500:]
    assert live.lab.hits and not any(h.path.startswith("/pay") for h in live.lab.hits)
    assert all(h.headers.get("x-bug-bounty") == "me" for h in live.lab.hits)
