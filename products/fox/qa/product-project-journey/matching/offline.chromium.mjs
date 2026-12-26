/** Local DOM exercise only. Requires a network-disabled QA container.
 * All HTTPS requests are fulfilled by this fixture. No real sign-in or APEX. */
import assert from 'node:assert/strict';
import test from 'node:test';
import {createRequire} from 'node:module';
import {readFileSync} from 'node:fs';
import {SCOPE,sha256} from '../../lib/contracts.mjs';
import {checkProfile,runMatchingJourney} from './browser.mjs';

const require=createRequire('/opt/fox-qa/package.json');
const {chromium}=require('playwright');
const sample={schema_version:1,scope:'fox-matching-journey-v1',
  package_sha256:'a'.repeat(64),native_sha256:'b'.repeat(64),routes:[
    {kind:'amount',label:'Charges',home:7,query:9206,matches:9310,details:17,editor:8712,
      origin:'A'.repeat(24),filters:['P9206_REF_1'],menu:null,reports:[],key_cells:[],max_bytes:null},
    {kind:'text',label:'Notes',home:15,query:9207,matches:9311,details:19,editor:8813,
      origin:'B'.repeat(24),filters:['P9207_CHOICE_1'],menu:9402,reports:[33,47],key_cells:[[0,2],[2,3]],max_bytes:30}
  ]};
const bytes=process.env.FOX_MATCHING_PROFILE?readFileSync(process.env.FOX_MATCHING_PROFILE):Buffer.from(JSON.stringify(sample));
const profile=JSON.parse(bytes);
const binding={...SCOPE,workspace:'FOX_QA_123456_ABCDEF01',parsing_schema:'FOX_QA_123456_ABCDEF01',
  workspace_id:'7001',alias:'F2A_QA_DEMO',application_id:601,synthetic_qa_approved:true,clean_install:true,
  profile_sha256:sha256(bytes),package_sha256:profile.package_sha256,native_sha256:profile.native_sha256,
  import_receipt_sha256:'d'.repeat(64)};
const esc=v=>String(v).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('"','&quot;');
const hidden=(name,value)=>'<input type="hidden" name="'+name+'" id="'+name+'" value="'+esc(value)+'">';
const button=(name,dest)=>'<button type="submit" name="dest" value="'+dest+'">'+esc(name)+'</button>';
const link=(text,dest)=>'<a href="?dest='+dest+'">'+esc(text)+'</a>';
const table=rows=>'<div class="a-IRR-container">'+(rows.length
  ?'<span class="a-IRR-pagination-label">1 - '+rows.length+' of '+rows.length+'</span><table class="a-IRR-table"><tbody>'+rows.map(cells=>'<tr>'+cells.map(x=>'<td>'+x+'</td>').join('')+'</tr>').join('')+'</tbody></table>'
  :'<div class="a-IRR-noDataMsg">No rows</div>')+'</div>';

function render(r,state,shared,req,fault) {
  const args=req.method()==='POST'?new URLSearchParams(req.postData()):new URL(req.url()).searchParams;
  const dest=args.get('dest')||'home';
  let step=profile.routes[0].home,html='',problem='';
  const amount=r.kind==='amount',valueName='P'+r.editor+'_VALUE';
  const caption=amount?'amount':'text';
  const key='P'+r.query+'_KEY';
  const showQuery=()=>{
    step=r.query;
    html='<select id="P'+step+'_ORIGIN"><option value="'+r.origin+'">Field</option></select>'+
      '<input id="'+key+'" name="'+key+'">'+r.filters.map(id=>'<select id="'+id+'" name="'+id+'">'+
        ['All','One','Two'].map((s,i)=>'<option value="'+i+'"'+(args.get(id)===String(i)?' selected':'')+'>'+s+'</option>').join('')+'</select>').join('')+
      button('Execute query','execute')+button('Open matching parents','matches')+
      table(state.ids.map(i=>[i,state.key]));
  };
  const renderDetails=()=>{
    step=r.details;
    const values=state.id===4?[]:state.id===3?[amount?'25':'Demo B1']:[shared.value,amount?'4':'Demo A2'];
    html=hidden('P'+step+'_PARENT_ID',fault==='parent'?99:state.id)+
      table(values.map((v,i)=>[link('Edit '+caption,'edit'+i),esc(v)]))+
      button('Back to matches','matches')+(r.menu?button('Other details','menu'):'');
  };
  const editor=()=>{
    step=r.editor;
    html=hidden('P'+step+'_PARENT_ID',state.id)+hidden('P'+step+'_ROW_ID',400+state.row)+
      hidden('P'+step+'_NONCE','C'.repeat(32))+
      '<input id="'+valueName+'" name="'+valueName+'" value="'+esc(state.original)+'">'+
      button('Save '+caption,'save')+button('Reopen saved value','edit0')+button('Cancel','details');
  };
  if (dest==='home'||dest==='module') {
    if (dest==='module') step=r.home;
    html=step===r.home?button('Run query '+r.query,'query'):button('Open '+r.label,'module');
  } else if (dest==='query'||dest==='execute') {
    if (dest==='execute') {
      if (!args.get(key)) problem='Enter a search key';
      else {
        state.key=args.get(key);
        const allowed=r.filters.every(f=>['0',state.key==='A'?'1':'2'].includes(args.get(f)));
        state.ids=allowed?(state.key==='A'?[1,2]:state.key==='B'?[3]:state.key==='D'?[4]:[]):[];
      }
    }
    showQuery();
  } else if (dest==='matches') {
    step=r.matches;
    html=table(state.ids.map(id=>[link('Open details','open'+id),id,state.key,
      amount?(id===4?0:id===3?25:Number(shared.value)+4):'']))+button('Back to search','query');
  } else if (dest.startsWith('open')||dest==='details') {
    if(dest.startsWith('open'))state.id=Number(dest.slice(4));
    renderDetails();
  } else if(dest==='menu') {
    step=r.menu;
    html=hidden('P'+step+'_PARENT_ID',state.id)+r.reports.map(p=>button('View report (page '+p+')','report'+p)).join('')+
      button('Return to details','details');
  } else if(dest.startsWith('report')) {
    step=Number(dest.slice(6));
    const [index,width]=r.key_cells[r.reports.indexOf(step)];
    const data=Array.from({length:state.id===4?0:state.id===3?1:2},()=>Array(width).fill(state.key));
    // A different cell still contains the expected key. Only the issued column counts.
    if (fault==='crossed' && data.length) data[0][index]='Z';
    html=hidden('P'+step+'_PARENT_ID',state.id)+table(data)+button('Other details','menu');
  } else if(dest.startsWith('edit')) {
    state.row=Number(dest.slice(4));
    state.original=shared.value;
    editor();
  } else if(dest==='save') {
    const value=args.get(valueName);
    if (amount&&!/^\d+$/.test(value)) problem='Enter an amount within the displayed limits.';
    if (!amount&&(!value||Buffer.byteLength(value)>r.max_bytes)) problem='Enter one nonblank line.';
    if (state.original!==shared.value&&fault!=='accept-stale')problem='Nothing saved.';
    if (problem) editor();
    else {shared.value=value;renderDetails();}
  } else throw new Error('Unexpected fixture step');
  return '<!doctype html><form method="post">'+hidden('p_flow_id',fault==='app'?602:601)+
    hidden('p_flow_step_id',step)+hidden('p_instance',state.session)+html+
    (problem?'<div class="t-Alert--danger">'+problem+'</div>':'')+'</form>';
}

test('mismatched profile, reused step and unapproved target stop before any browser action',async()=>{
  const fail=async()=>assert.fail('should not open or submit');
  for(const change of [{workspace:'UNBOUND'},{database_id:''},{application_id:0},{clean_install:false},
    {synthetic_qa_approved:false},{package_sha256:'0'.repeat(64)},{native_sha256:'0'.repeat(64)}]){
    await assert.rejects(runMatchingJourney({profileBytes:bytes,binding:{...binding,...change},
      openSession:fail,reserve:fail}),/Unapproved|Unbound/);
  }
  const bad=structuredClone(sample);
  bad.routes[0].details=bad.routes[1].editor;
  const raw=Buffer.from(JSON.stringify(bad));
  assert.throws(()=>checkProfile(raw,{...binding,package_sha256:bad.package_sha256,
    native_sha256:bad.native_sha256,profile_sha256:sha256(raw)}),/Ambiguous/);
});

test('isolated DOM only: two editors, switched module, rejection and fresh session', {timeout:180000},async()=>{
  const browser=await chromium.launch({headless:true,chromiumSandbox:false});
  try {
    for(const fault of ['app','parent','refuse','accept-stale','reset','crossed','none']){
      const shared={amount:{value:'6'},text:{value:'Demo A1'}};
      let serial=0;
      const attempts=[];
      const openSession=async({base,kind,role})=>{
        const r=profile.routes.find(x=>x.kind===kind);
        const context=await browser.newContext({serviceWorkers:'block',viewport:{width:role==='reopen'?390:1280,height:900}});
        const state={session:++serial,ids:[]};
        if (role==='reopen'&&fault==='reset')shared[kind].value=kind==='amount'?'6':'Demo A1';
        await context.route('**/*',async route=>{
          const request=route.request();
          if(!request.url().startsWith(base)||request.resourceType()!=='document')return route.abort();
          await route.fulfill({contentType:'text/html; charset=UTF-8',body:render(r,state,shared[kind],request,fault)});
        });
        const page=await context.newPage();
        page.setDefaultTimeout(2500);
        await page.goto(base);
        return {page,verifyAccount:async()=>true,close:async()=>context.close()};
      };
      const run=()=>runMatchingJourney({profileBytes:bytes,binding,openSession,
        reserve:async({attempt})=>{attempts.push(attempt);return fault!=='refuse';}});
      if(fault==='none'){
        const result=await run();
        assert.equal(result.business_accepted,false);
        assert.equal(result.observations.length,2);
        assert.equal(serial,6);
        assert.equal(attempts.length,7);
        assert.deepEqual(shared,{amount:{value:'7'},text:{value:'Edited'}});
        assert.equal(result.observations.reduce((n,x)=>n+x.reports,0),
          profile.routes.reduce((n,r)=>n+r.reports.length,0));
      } else {
        await assert.rejects(run(),/Matching journey stopped/);
        if(['app','parent'].includes(fault))assert.equal(attempts.length,0);
        if(fault==='refuse')assert.equal(attempts.length,1);
        if(fault==='accept-stale')assert.ok(attempts.at(-1).endsWith('-stale'));
        if(fault==='reset')assert.equal(serial,3);
      }
      assert.equal(attempts.length,new Set(attempts).size);
      assert.equal(browser.contexts().length,0);
    }
  } finally {await browser.close();}
});
