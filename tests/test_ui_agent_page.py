"""The agent page and the shared result parts in web/index.html: static checks, the real script in node on a fake DOM,
and the same script against the running app on loopback with a scripted model. Layout and a real browser are not covered.
"""
import json
import re
import subprocess
import threading
from http.server import ThreadingHTTPServer

import pytest

from raven.api import server
from raven.claude import agent as ag
from raven.claude import client as cl
from raven.claude.keystore import KeyStore
from raven.claude.ledger import CostLedger
from tests.active.app_env import running_app
from tests.active.test_app_ui import FAKE, HTML, NODE, PARTS, Parsed, between
from tests.active.test_app_ui import JS as SCAN_JS
from tests.active.test_app_ui import NAV as SCAN_NAV
from tests.active.test_app_ui import VIEW as SCAN_VIEW
from tests.claude_env import APIStatusError, Client, call, fake_sdk, resp, text

CODE = ("/* agent page: start */", "/* agent page: end */")
VIEW = between('<div class="page-view" id="view-ravensec">', "<!-- ── LEARNING PAGE")
CSS, JS = between(*CODE), between(*CODE, nth=1)
CORE = JS[JS.index("var _rsView=(function(){"):JS.index("function rsRead(url){")]
ESCAPE = re.search(r"^function _cellText\(v\)\{.*$", HTML, re.M)[0]
DOM = Parsed(VIEW)
TAGS = {"view-ravensec": "div", **{a["id"]: t for t, a in DOM.elements if "id" in a}}
SETTINGS = between("var _clBound=false", "function loadSettings(){")
node = pytest.mark.skipif(not NODE, reason="node is not installed")


# ── static ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("sink", ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(", "DOMParser", "srcdoc",
                                  "javascript:", ".src=", ".href=", "window.", "RAVEN_TOKEN", "fetch(", "localStorage", "setInterval("])
def test_no_markup_or_code_sinks(sink):
    assert sink not in CORE and sink not in PARTS


def test_no_element_or_attribute_name_is_built_from_data():
    for js in (CORE, PARTS):
        assert not re.search(r"\bel\((?!')", js.replace("function el(tag,cls,text)", ""))
        assert set(re.findall(r"setAttribute\(('[^']+'|[^',]+)", js)) <= {"'href'", "'aria-label'", "'dir'", "'scope'"}
    assert re.findall(r"setAttribute\('href',([^)]*)\)", CORE) == ["'#'"]
    assert not re.search(r"\son[a-z]+\s*=", VIEW) and "url(" not in CSS + between("/* result parts: start */", "/* result parts: end */")


def test_ids_labels_and_live_regions():
    by_id = {a["id"]: a for _, a in DOM.elements if "id" in a}
    for ident in by_id:
        assert len(re.findall(rf'\bid="{ident}"', HTML)) == 1, ident
    assert set(re.findall(r"\$\('([^']+)'\)", CORE)) <= set(by_id)
    labels = {a.get("for") for t, a in DOM.elements if t == "label"}
    for tag, a in DOM.elements:
        if tag in ("input", "select", "textarea"):
            assert a["id"] in labels or a.get("aria-label"), a
        if tag == "button":
            assert a["type"] == "button", a
    assert by_id["rsPending"] | {"role": "group", "aria-labelledby": "rsAsk", "tabindex": "-1"} == by_id["rsPending"]
    assert by_id["rsAsk"]["role"] == by_id["rsMsg"]["role"] == by_id["rsError"]["role"] == "alert"
    assert by_id["rsState"]["role"] == by_id["rsSayMsg"]["role"] == "status" and "role" not in by_id["rsUse"]    # numbers that change are not read out
    assert by_id["rsSay"]["maxlength"] == str(ag.MAX_SAY) and by_id["rsSay"]["aria-describedby"] == "rsSayHint"
    assert VIEW.index('id="rsTimeline"') < VIEW.index('id="rsPending"') < VIEW.index('id="rsSay"')


def _ratio(a, b):
    def light(h):
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in c]
        return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]
    hi, lo = sorted((light(a), light(b)), reverse=True)
    return (hi + .05) / (lo + .05)


def test_text_colours_of_these_views_can_be_read():
    """WCAG AA for small text on the page's ground. It covers plain text, not tinted badges and buttons."""
    colour = dict(re.findall(r"--([\w-]+):\s*(#[0-9a-f]{6});", HTML))
    views = CSS + between("/* result parts: start */", "/* result parts: end */") + between("/* active view: start */", "/* active view: end */") \
        + between("/* autopilot view: start */", "/* autopilot view: end */") + re.search(r"^\.pv-form-hint\{.*$", HTML, re.M)[0]
    used = set(re.findall(r"(?<![-\w])color:var\(--([\w-]+)\)", views))
    assert {"txt2", "amber"} <= used
    for name in used:
        assert _ratio(colour[name], colour["bg"]) >= 4.5, name
    assert "#view-ravensec :focus-visible{outline:2px solid" in CSS


def test_words_the_server_uses():
    """The card drops the notes it shows by itself; they are told apart by how they begin."""
    source = "".join(open(m, encoding="utf-8").read() for m in (ag.__file__, __import__("raven.claude.tools", fromlist=["x"]).__file__))
    for words in ("The agent says, not checked by RAVEN:", "Fields you would not see above", "The whole body is in the file ", "Auto held it for you"):
        assert words in source and words in CORE, words
    assert 'f"Body: {len(data)} bytes, sha256 {' in source and "'Body: '+p.size+' bytes, sha256 '+p.sha256" in CORE


# ── on a fake DOM ────────────────────────────────────────────────────────────

PAGE = FAKE.replace("const setTimeout=f=>{f();},", """
let timers=[],now=1e6;Date.now=()=>now;
const setTimeout=(f,ms)=>{timers=[[f,ms]];return 1;},clearTimeout=()=>{timers=[];};
const""" + " ").replace("const _RAV={", "const _unused={") + r"""
Object.defineProperty(document,'activeElement',{get(){return document.active||document.body;}});
El.prototype.scrollIntoView=function(){this.scrolled=true;};
for(const i in byId)byId[i].style={display:''};
const later=async ms=>{const t=timers;timers=[];if(!t.length)return false;now+=1000;t[0][0]();await tick();return true;};
const open=d=>{d.open=true;d.fire('toggle');},folds=(n,w)=>n.all(x=>x.tagName==='details'&&x.children[0].textContent.startsWith(w));
const buttons=(n,t)=>n.all(x=>x.tagName==='button'&&x.textContent===t),links=(n,t)=>n.all(x=>x.tagName==='a'&&x.textContent===t);
const has=(i,t)=>assert.ok($(i).textContent.includes(t),i+' has not "'+t+'": '+$(i).textContent),hasNot=(i,t)=>assert.ok(!$(i).textContent.includes(t),i+' has "'+t+'"');
"""
AGENT_PAGE = r"""
const _apLook=()=>{},on={__proto__:null},clone=x=>JSON.parse(JSON.stringify(x));let R=null,gate=null;
const reply=v=>v instanceof Error?Promise.reject(v):Promise.resolve(clone(v));
const posts=()=>calls.filter(c=>c[0]==='POST');
const _RAV={get(p){calls.push(['GET',p]);if(p.endsWith('/status'))return reply({configured:true,enabled:true,costs:{today_usd:1.5,daily_cap_usd:5,days:[]}});
    if(p.includes('/file?'))return reply(on.file?on.file(p):{error:'file not found'});
    if(p.endsWith('/agent'))return reply({runs:[{id:'aa11',objective:X,state:'INTERRUPTED',resumable:true,cost_usd:0.123}]});
    const v=clone(R);return gate?new Promise(r=>gate.push(()=>r(v))):reply(v);},
  post(p,b){calls.push(['POST',p,clone(b)]);const f=on[p.split('/').pop()];return reply(f?f(b):{error:'no handler '+p});}};
const run=(x)=>Object.assign({id:'aa11',engine:'claude',model:'Claude',objective:'Look at '+X,state:'RUNNING',steps:[],pending:null,answer:null,error:null,files:[],turns:3,max_turns:40,resumable:false,
  notebook:{facts:[],dead_ends:[],leads:[]},unproven:[],unread:0,shortened:0,usage:{cost_usd:0.21,budget_usd:3,unconfirmed_usd:0,requests:4,input_tokens:900,output_tokens:80,cache_read_tokens:0}},x);
const SHA='a'.repeat(64),ask=(x)=>Object.assign({id:'p1',tool:'http_request',input:'POST https://a.test/x\n\n{"a":1}',says:'To see '+X,size:7,sha256:SHA,hidden:null,
  notes:['The agent says, not checked by RAVEN: “To see '+X+'”','Body: 7 bytes, sha256 '+SHA+', shown in full.','POST may change data on the target — approve only if the program allows it.']},x);
"""


def run_js(source, scenario):
    source += "\n(async()=>{" + scenario + "\nconsole.log('ok');process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});"
    out = subprocess.run([NODE, "-"], input=source, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-3000:] + out.stdout[-500:]


def run_page(scenario):
    run_js(PAGE.replace("__TAGS__", json.dumps(TAGS)) + AGENT_PAGE + ESCAPE + "\n" + PARTS + JS, scenario)


@node
def test_the_card_keeps_the_agents_words_apart_from_ravens_notes():
    run_page(r"""
  R=run({state:'WAITING_APPROVAL',pending:ask({hidden:{chars:900,file:'approval-aaaaaaaaaaaa.txt',fields:[{name:'role',value:'admin'+X,why:'not shown',weighty:true},
    {name:'id',value:'2',why:'given twice or spelled with escapes',weighty:false}]}})});
  R.pending.notes.push('Fields you would not see above as they will be read: role = admin','The whole body is in the file approval-aaaaaaaaaaaa.txt of this run.','Look twice: a token of b.test.');
  _rsView.open('aa11');await tick();
  const box=$('rsAskMore'),part=c=>box.all(n=>(' '+n.className+' ').includes(' '+c+' '));assert.strictEqual($('rsPending').hidden,false);has('rsAsk','Approval needed: http_request');
  const says=part('rs-says')[0];assert.ok(says.textContent.includes('not checked by RAVEN')&&says.textContent.includes('To see '+X));
  const notes=part('rs-notes')[0].children.map(n=>n.textContent);
  assert.deepStrictEqual(notes,['POST may change data on the target — approve only if the program allows it.','Look twice: a token of b.test.']);      // shown once, and never the agent's words
  assert.ok(box.textContent.includes('Body: 7 bytes, SHA-256 '+SHA));
  const warn=part('rs-hidden')[0];assert.ok(warn.textContent.includes('900 characters')&&warn.textContent.includes('role = admin'+X)&&warn.textContent.includes('id = 2 (given twice'));
  assert.deepStrictEqual(part('rs-weighty').length,1);
  assert.ok(box.children.indexOf(warn)<box.children.indexOf(part('rs-acts')[0]));                                       // above Approve
  assert.strictEqual(box.all(n=>n.tagName==='img').length,0);
  on.file=p=>({name:decodeURIComponent(p.split('name=')[1]),content:'whole \u202e'+X,truncated:true});
  links(warn,'Read the whole body')[0].click();await tick();
  assert.ok(calls.some(c=>c[1]==='/api/v7/claude/agent/aa11/file?name=approval-aaaaaaaaaaaa.txt'));has('rsPage','whole ⟨U+202E⟩'+X);has('rsPage','Only the first 500,000 bytes');assert.strictEqual(document.active,$('rsPage'));
  assert.strictEqual(posts().length,0);
  // no file, no reason, another tool
  R.pending=ask({id:'p2',tool:'run_command',input:'ls',says:'',notes:[],hidden:{chars:5,fields:[],file:null}});await later();
  has('rsAskMore','It gave no reason');has('rsAskMore','Command: 7 bytes');has('rsAskMore','could not be saved');
  // the local model's card has none of these parts
  R=run({id:'bb22',engine:undefined,state:'WAITING_APPROVAL',usage:undefined,pending:{id:'p',tool:'shell',input:'id',notes:[X]}});_rsView.open('bb22');await tick();
  has('rsAskMore',X);hasNot('rsAskMore','SHA-256');hasNot('rsAskMore','agent says');assert.strictEqual($('rsSayBox').hidden,true);""")


@node
def test_a_card_is_drawn_once_and_answered_once():
    run_page(r"""
  R=run({state:'WAITING_APPROVAL',pending:ask()});_rsView.open('aa11');await tick();
  const box=$('rsAskMore'),field=()=>box.all(n=>n.id==='rsDenyReason')[0];
  const yes=buttons(box,'Approve & run')[0];field().value='typed';now+=1000;await later();R.steps.push({type:'note',text:'x'});await later();
  assert.strictEqual(buttons(box,'Approve & run')[0],yes);assert.strictEqual(field().value,'typed');                     // polling leaves the card alone
  on.approve=b=>{R.pending=ask({id:'p2'});return {ok:true};};yes.click();yes.click();await tick();
  assert.deepStrictEqual(posts(),[['POST','/api/v7/claude/agent/aa11/approve',{action_id:'p1',reason:'typed'}]]);
  assert.strictEqual(field().value,'');assert.strictEqual(document.active,$('rsPending'));                                // on the next card, on no button
  buttons(box,'Approve & run')[0].click();await tick();assert.strictEqual(posts().length,1);                             // the rest of a double click
  now+=1000;on.deny=()=>({error:'no matching pending action'});field().value='no';buttons(box,'Deny')[0].click();await tick();
  has('rsMsg','Not decided: no matching');assert.ok(!buttons(box,'Deny')[0].disabled);assert.strictEqual(field().value,'no');
  now+=1000;on.deny=()=>new Error('x');buttons(box,'Deny')[0].click();await tick();has('rsMsg','not certain that your answer arrived');
  now+=1000;on.deny=()=>{R.pending=null;R.state='RUNNING';return {ok:true};};buttons(box,'Deny')[0].click();await tick();
  assert.deepStrictEqual(posts().pop()[2],{action_id:'p2',reason:'no'});assert.strictEqual($('rsPending').hidden,true);assert.strictEqual(box.children.length,0);""")


@node
def test_steps_are_added_and_never_redrawn():
    run_page(r"""
  R=run({steps:[{type:'action',tool:'http_request',input:'GET https://a.test/ '+X},{type:'observation',tool:'http_request',text:X,obs:'obs-1',is_error:true},
    {type:'decision',approved:false,reason:'Auto held it for you: '+X},{type:'decision',approved:false,reason:'no'},{type:'decision',approved:true,reason:''},
    {type:'note',role:'claude',text:X},{type:'note',role:'operator',text:'leave /shop'},{type:'note',text:'note '+X}]});_rsView.open('aa11');await tick();
  const box=$('rsTimeline'),badge=()=>box.all(n=>/pv-badge/.test(n.className)).map(n=>n.textContent);
  assert.deepStrictEqual(badge(),['objective','http_request','Claude','You']);has('rsTimeline','Result · http_request · obs-1 · error');has('rsTimeline','◷ held');has('rsTimeline','✖ denied — no');has('rsTimeline','✔ approved');
  assert.strictEqual(box.all(n=>n.tagName==='img').length,0);assert.strictEqual(links(box,'https://a.test/')[0].attrs.href,'#');
  const d=folds(box,'Result')[0];d.open=true;R.steps.push({type:'answer',text:'the end'});R.state='DONE';await later();
  assert.strictEqual(folds(box,'Result')[0],d);assert.strictEqual(d.open,true);has('rsTimeline','the end');assert.strictEqual(badge().length,5);assert.strictEqual(timers.length,0);
  // an overtaken answer, and one for a run that is not open any more, draw nothing
  R=run({state:'RUNNING',objective:'first'});gate=[];_rsView.open('aa11');const old=gate[0];R=run({id:'cc33',objective:'second'});_rsView.open('cc33');gate[1]();await tick();old();await tick();gate=null;
  has('rsTimeline','second');hasNot('rsTimeline','first');
  R={error:'not found'};_rsView.open('dd44');await tick();has('rsMsg','not found');assert.strictEqual($('rsStart').disabled,false);""")


@node
def test_steering_and_resume():
    run_page(r"""
  R=run({state:'RUNNING',unread:1});_rsView.open('aa11');await tick();
  assert.strictEqual($('rsSayBox').hidden,false);assert.strictEqual($('rsResume').hidden,true);has('rsSayHint','approves nothing');has('rsSayHint','1 message not read yet');
  _rsView.send();has('rsSayMsg','Write a message first');assert.strictEqual(posts().length,0);
  $('rsSay').value=' leave /shop ';on.say=()=>({ok:true});_rsView.send();_rsView.send();await tick();
  assert.deepStrictEqual(posts(),[['POST','/api/v7/claude/agent/aa11/say',{text:' leave /shop '}]]);assert.strictEqual($('rsSay').value,'');has('rsSayMsg','Sent.');
  $('rsSay').value='again';on.say=()=>({error:'this run has ended'});_rsView.send();await tick();has('rsSayMsg','Not sent: this run has ended');assert.strictEqual($('rsSay').value,'again');
  on.say=()=>new Error('x');_rsView.send();await tick();has('rsSayMsg','not certain');assert.ok(!$('rsSaySend').disabled);
  R=run({state:'INTERRUPTED',resumable:true,error:'overloaded '+X});await later();
  has('rsError','overloaded '+X);assert.strictEqual($('rsResume').hidden,false);assert.strictEqual($('rsCancel').style.display,'none');has('rsSayHint','go on in the same conversation');
  _rsView.resume();has('rsSayMsg','not sent yet');assert.strictEqual(posts().filter(c=>/resume/.test(c[1])).length,0);           // a typed message is not lost
  $('rsSay').value='';on.resume=()=>({error:'Emergency Stop is engaged'});_rsView.resume();await tick();has('rsSayMsg','Not resumed: Emergency Stop');
  on.resume=()=>{R=run({state:'RUNNING'});return R;};_rsView.resume();_rsView.resume();await tick();
  assert.strictEqual(posts().filter(c=>/resume/.test(c[1])).length,2);assert.strictEqual($('rsResume').hidden,true);has('rsState','RUNNING');has('rsError','');assert.ok(timers.length);
  // text for one run does not go to another
  $('rsSay').value='for aa11';R=run({id:'cc33'});_rsView.open('cc33');await tick();assert.strictEqual($('rsSay').value,'');
  R=run({id:'cc33',state:'FAILED'});await later();assert.strictEqual($('rsSayBox').hidden,true);
  assert.deepStrictEqual($('rsRuns').children.map(o=>o.textContent),['Previous runs…','INTERRUPTED (can be resumed) · $0.12 · '+X]);
  _rsView.reset();assert.strictEqual($('rsTimeline').textContent+$('rsState').textContent,'');""")


@node
def test_notebook_unproven_notes_and_costs():
    run_page(r"""
  R=run({steps:[{type:'observation',tool:'http_request',text:'a',obs:'obs-1'}],usage:{cost_usd:0.5,budget_usd:3,unconfirmed_usd:0.4,requests:4,input_tokens:900,output_tokens:80},
    notebook:{facts:[{id:'fact-1',text:X,observation:'obs-1'},{id:'fact-2',text:'old',observation:'obs-9'}],dead_ends:[],leads:[{id:'lead-3',text:'try /api',observation:null}]},
    unproven:[{title:X,url:'https://a.test/',severity:'high',description:X,missing:['control_observation_id: '+X]}]});_rsView.open('aa11');await tick();
  const box=$('rsNotes');has('rsNotes','Notebook (2 facts, 1 open lead)');has('rsNotes','Unproven notes (1)');has('rsNotes','not saved as findings');has('rsNotes','Missing:control_observation_id: '+X);
  assert.strictEqual(box.all(n=>n.tagName==='img').length,0);assert.strictEqual(links(box,'obs-9').length,0);
  const d=folds($('rsTimeline'),'Result')[0];links(box,'obs-1')[0].click();assert.strictEqual(d.open,true);assert.strictEqual(document.active,d.children[0]);
  const first=box.children[0];first.open=true;await later();assert.strictEqual(box.children[0],first);                      // unchanged: not redrawn
  R.notebook.facts.push({id:'fact-4',text:'n',observation:'obs-1'});await later();assert.notStrictEqual(box.children[0],first);assert.strictEqual(box.children[0].open,true);
  has('rsUse','turn 3 of 40');has('rsUse','about $0.50 of $3.00');has('rsUse','$0.40 of it for calls that got lost');has('rsCost','Claude today: $1.50 of $5.00 a day');
  _rsView.costs({costs:{error:'unreadable'}});has('rsCost','unreadable');_rsView.costs({costs:{today_usd:0,daily_cap_usd:null}});has('rsCost','no daily limit');""")


@node
def test_settings_save_the_daily_limit_and_never_drop_it_by_accident():
    tags = {a["id"]: t for t, a in Parsed(between('id="claude-status"', 'id="native-active"')).elements if "id" in a}
    run_js(PAGE.replace("__TAGS__", json.dumps({"claude-status": "div", **tags})) + r"""
const loadSettings=()=>{};let S={configured:true,enabled:true,budget_usd:3,max_turns:40,costs:{today_usd:1.25,daily_cap_usd:5,days:[{day:'2027-01-01',usd:1.25,calls:7,kinds:{agent:1,chat:0.25}}]}};
const _RAV={get(){return Promise.resolve(S);},post(p,b){calls.push([p,b]);return Promise.resolve(S);}};const sent=()=>calls[calls.length-1][1];
""" + PARTS + "var _clBound=false" + SETTINGS, r"""
  loadClaude();await tick();assert.strictEqual($('claude-cap').value,'5');has('claude-costs','Used today: $1.25 of $5.00');
  const d=folds($('claude-costs'),'Costs by day')[0];open(d);assert.ok(d.textContent.includes('2027-01-01: $1.25, 7 calls (agent $1.00, chat $0.25)'));
  $('claude-opts').click();await tick();assert.strictEqual(sent().daily_cap_usd,5);
  $('claude-cap').value='2.5';$('claude-opts').click();assert.strictEqual(sent().daily_cap_usd,2.5);
  $('claude-cap').value='';$('claude-opts').click();assert.strictEqual(sent().daily_cap_usd,null);await tick();
  const n=calls.length;$('claude-cap').validity={badInput:true};$('claude-opts').click();assert.strictEqual(calls.length,n);has('claude-msg','must be a number');$('claude-cap').validity=null;
  S=Object.assign({},S,{costs:{error:'unreadable'}});loadClaude();await tick();$('claude-opts').click();assert.ok(!('daily_cap_usd' in sent()));has('claude-costs','unreadable');""")


@node
def test_result_parts_on_odd_and_hostile_data():
    run_js(PAGE.replace("__TAGS__", "{}") + PARTS, r"""
  const out=()=>new El('div'),P=_Parts;
  assert.strictEqual(P.plain('a\u202eb\u200b\u0000\u{e0041}\n\tسلام'),'a⟨U+202E⟩b⟨U+200B⟩⟨U+0000⟩⟨U+E0041⟩\n\tسلام');assert.strictEqual(P.plain(null),'');
  for(const d of [null,{},{exchange:null,source:3,not_tested:'x'},{source:{}}]){const b=out();P.extras(b,{detail:d});assert.strictEqual(b.children.length,0);}
  for(const x of [{v:1,error:'not kept'},{v:1,request:'...',response:'...'}]){const b=out();P.extras(b,{detail:{exchange:x}});open(b.children[0]);assert.ok(/not kept|could not be read/.test(b.textContent));}
  let b=out();P.extras(b,{ledger:'back',last_seen:'2026-12-20T10:00:00Z',detail:{not_tested:[X],source:{at:'src/'+X+':14',handler:'removeUser',guards:[],note:'other method'}}});
  for(const w of ['Source: src/'+X+':14 removeUser [no guard seen] (other method)','the fix did not hold. Last seen 2026-12-20.','Not tested:'+X])assert.ok(b.textContent.includes(w),w+b.textContent);
  const s=P.sort([{ledger:'new'},{ledger:'dismissed'},{ledger:'seen before'},{}],2);assert.deepStrictEqual([s[0].length,s[1].length,s[2]],[3,1,'Compared with earlier runs: 1 new, 1 seen before, 1 dismissed, 2 of earlier runs no longer there.']);
  assert.strictEqual(P.sort([{}])[2],'');assert.strictEqual(P.signals([],'S'),null);assert.strictEqual(P.signals([{finding:true,title:'t'}],'S'),null);
  const g=P.signals([{severity:'low',title:'L',url:'https://a.test/1'},{severity:'high',title:X,url:'https://a.test/1',urls:['https://a.test/1','https://a.test/2'],pages:70,location:'header:server',evidence:X}],'Signals');
  assert.strictEqual(g.children[1].children.length,0);open(g);const t=g.textContent;assert.ok(t.includes('Signals (2)')&&t.indexOf(X)<t.indexOf('L')&&t.includes('On 70 pages, 2 are listed')&&!t.includes('https://a.test/2'));
  open(folds(g.children[1],'On 70')[0]);assert.ok(g.textContent.includes('https://a.test/2'));
  for(const c of [null,'x',{},{cells:0}]){b=out();P.coverage(b,c);assert.strictEqual(b.children.length,0);}
  b=out();P.coverage(b,{requests:4,checks:5,pairs:20,tested:8,gaps:[{why:'it answered 404',requests:2,checks:5,examples:['GET '+X]}],engine:{cells:9,outcomes:{clean:9},endpoints:3,endpoints_tested:2,endpoints_untested:1,untested:[],by_check:{}}});
  assert.ok(b.textContent.includes('8 of 20 tests really ran')&&b.textContent.includes('Without a finished test: 1 endpoint.'));open(folds(b,'Why')[0]);assert.ok(b.textContent.includes('it answered 404 (such as GET '+X));
  assert.strictEqual([b,g].flatMap(n=>n.all(x=>x.tagName==='img')).length,0);""")


# ── against the running app ──────────────────────────────────────────────────

WIRE = r"""
const http=require('http');
const _RAV={go(m,p,b){return new Promise((ok,no)=>{const r=http.request({host:'127.0.0.1',port:PORT,path:p,method:m,headers:{'X-RAVEN-Token':TOKEN,'Content-Type':'application/json'}},
    s=>{let t='';s.on('data',d=>t+=d);s.on('end',()=>{calls.push([m,p,b,s.statusCode]);ok(JSON.parse(t));});});r.on('error',no);r.end(b===undefined?undefined:JSON.stringify(b));});},
  get(p){return this.go('GET',p);},post(p,b){return this.go('POST',p,b);}};
const nap=ms=>new Promise(r=>globalThis.setTimeout(r,ms)),seenText=()=>Object.keys(byId).map(i=>i+'='+$(i).textContent.slice(0,300)).join('\n');
const until=async(f,w)=>{for(let i=0;i<400;i++){if(f())return;await later();await nap(15);}throw new Error('timed out: '+w+'\n'+seenText());};
"""


@pytest.fixture
def live(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch) as env:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        env.port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            yield env
        finally:
            httpd.shutdown()
            httpd.server_close()


def run_live(env, tags, code, scenario, **values):
    values |= {"PORT": env.port, "TOKEN": server.SESSION_TOKEN, "URL_": env.url}
    run_js(PAGE.replace("__TAGS__", json.dumps(tags)) + "".join(f"const {k}={json.dumps(v)};" for k, v in values.items()) + WIRE + code, scenario)


@node
def test_the_page_drives_a_real_agent_run(live, monkeypatch):
    """Card of a long body, its file, Deny with a reason, an API error, a message, resume, notebook, unproven note, costs."""
    fake_sdk(monkeypatch)
    body = json.dumps({"pad": "x" * 6000, "role": "admin", "tail": "y" * 1500})
    client = Client(
        resp(call("a", "get_scope"), call("b", "note", kind="lead", text="try the api <b>")),
        resp(call("c", "http_request", method="POST", url=live.url, body=body, purpose="check <i>roles</i>")),
        APIStatusError(400),
        resp(call("d", "record_finding", title="Bad <b>", url=live.url, severity="high", **{"class": "idor"}, description="d", proof=[])),
        resp(text("finished <b>")), ledger=CostLedger(live.root))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setattr(server, "_CLAUDE_KEYSTORE", KeyStore(live.root))
    monkeypatch.setattr(server, "_CLAUDE_AGENTS", None)
    monkeypatch.setattr(server, "_claude_client", lambda: client)
    monkeypatch.setitem(server._RAVEN_SETTINGS, "claude_enabled", True)
    run_live(live, TAGS, "const _apLook=()=>{};" + ESCAPE + "\n" + PARTS + JS, r"""
  const en=$('rsEngine');en.selectedOptions=[{disabled:false}];en.querySelector=()=>({dataset:{}});loadRavenSec();await nap(50);
  $('rsObjective').value='Look at roles';$('rsStart').click();await until(()=>$('rsAsk').textContent,'card');
  has('rsAskMore','check <i>roles</i>');has('rsAskMore','What runs if you approve:POST '+URL_);has('rsAskMore','characters of this body are not shown above');has('rsAskMore','role = admin');has('rsNotes','Notebook (1 open lead)');
  links($('rsAskMore'),'Read the whole body')[0].click();await until(()=>$('rsPage').textContent.includes('"role": "admin"'),'file');assert.ok($('rsPage').textContent.length>7500);
  now+=1000;$('rsAskMore').all(n=>n.id==='rsDenyReason')[0].value='not this <b>';buttons($('rsAskMore'),'Deny')[0].click();
  await until(()=>$('rsState').textContent.includes('INTERRUPTED'),'interrupted');has('rsTimeline','✖ denied — not this <b>');assert.strictEqual($('rsResume').hidden,false);
  $('rsSay').value='use account two';$('rsSaySend').click();await until(()=>$('rsSayHint').textContent.includes('1 message not read yet'),'message');
  $('rsResume').click();await until(()=>$('rsState').textContent.includes('DONE'),'end');
  has('rsTimeline','Youuse account two');has('rsTimeline','finished <b>');has('rsNotes','Unproven notes (1)');has('rsNotes','cite at least one observation_id');
  await until(()=>/Claude today: \$0\.0\d, no daily limit/.test($('rsCost').textContent),'costs');
  assert.ok(Object.values(byId).every(n=>!n.all(x=>['b','i','img'].includes(x.tagName)).length));
  assert.deepStrictEqual(calls.filter(c=>c[3]!==200).map(c=>c[1]),[]);""")
    said = json.dumps(client.calls[-2]["messages"])
    assert "use account two" in said and "not this <b>" in said and len(client.calls) == 5
    assert not any(h.method == "POST" for h in live.lab.hits)


@node
def test_the_page_shows_a_real_scan_twice(live):
    """Evidence, coverage, grouped signals and the ledger as the engine writes them."""
    tags = {a["id"]: t for t, a in Parsed(SCAN_VIEW).elements + Parsed(SCAN_NAV).elements if "id" in a}
    live.lab.routes["/p"] = lambda r: (200, {"Content-Type": "text/html", "Server": "demo/1.2"}, f"<p>{r.query.get('q', '')}</p> Somebody")
    from raven.active import registry
    for other in ("t.slow", "t.noisy", "t.writes"):
        registry._CHECKS.pop(other)
    run_live(live, tags, PARTS + SCAN_JS, r"""
  const out=$('ac-out'),go=async()=>{$('ac-start').click();await until(()=>!$('ac-start').disabled&&out.children.length,'scan');};
  $('navActive').click();await until(()=>$('ac-checks').children.length,'catalog');
  $('ac-urls').value=URL_+'\n'+URL_.replace('/p?','/o?');await go();
  has('ac-out','Findings: 2');has('ac-out','Compared with earlier runs: 2 new.');has('ac-out','2 of 2 endpoints have at least one finished test');
  const x=folds(out,'The recorded exchange')[0];assert.ok(!out.textContent.includes('SHA-256'));open(x);
  for(const w of ['Proof, sent as ','zzmark','HTTP 200','SHA-256','Comparison: the original request'])assert.ok(x.textContent.includes(w),w+x.textContent);
  const c=folds(out,'What was tested')[0];open(c);assert.ok(c.textContent.includes('foundthe check reported something')||/found2the check reported/.test(c.textContent),c.textContent);
  const g=folds(out,'Signals, grouped by host')[0];if(g){open(g);assert.ok(/Where: |https?:/.test(g.textContent));}
  await go();has('ac-out','Compared with earlier runs: 2 seen before.');has('ac-out','Last seen 20');
  assert.deepStrictEqual(out.all(n=>/pv-badge/.test(n.className)).slice(0,3).map(n=>n.textContent),['high','confirmed','seen before']);
  assert.strictEqual(out.all(n=>['p','img','input'].includes(n.tagName)).length,0);assert.ok(g,'no signals');""")
