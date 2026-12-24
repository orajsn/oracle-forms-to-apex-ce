// Synthetic browser fixture: no real backend, model, database or customer source.
import {test} from 'node:test';import assert from 'node:assert/strict';import {createRequire} from 'node:module';import {mkdir} from 'node:fs/promises';import path from 'node:path';import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'),modules=process.env.FOX_TEST_NODE_MODULES,browserModules=process.env.FOX_TEST_BROWSER_MODULES;
const consent='I agree to process these files on the FOX server and generate a partial APEX package using synthetic data.';
const pid='a'.repeat(32),hash='b'.repeat(64),sid='ss-'+'c'.repeat(32),rid='fox-'+'d'.repeat(20);
test('guided review adds another FMB by navigation only and resets consent',{timeout:90000},async()=>{
 assert.ok(modules&&browserModules);
 const {build}=createRequire(path.join(modules,'../package.json'))('esbuild');
 const {chromium}=createRequire(path.join(browserModules,'../package.json'))('playwright');
 const entry=`import React from 'react';import {createRoot} from 'react-dom/client';import Workbench from './web/ProjectWorkbench';import './web/style.css';import './web/xmlMapping.css';const root=createRoot(document.getElementById('root'));const source={project_id:'${pid}',source_hash:'${hash}',selected_source_set_id:'${sid}'};window.showWorkbench=(flags={})=>root.render(<Workbench exportOnly project={{id:'${pid}',name:'Synthetic two-form project',customer:'Synthetic'}} source={source} plan={null} runs={[]} versions={[{id:'${sid}',label:'Synthetic original',source_hash:'${hash}',file_count:1}]} capabilities={{upload:{enabled:true},select_version:{enabled:true}}} processingNotice="Synthetic" onUpload={async()=>{throw Error('Unexpected source upload');}} onSelectVersion={async()=>{throw Error('Unexpected version selection');}} onRefresh={async()=>({status:'confirmed'})} {...flags}/>);`;
 const built=await build({absWorkingDir:root,stdin:{contents:entry,resolveDir:root,loader:'tsx'},bundle:true,write:false,outfile:'fixture.js',nodePaths:[modules],format:'iife'});
 const js=built.outputFiles.find(f=>f.path.endsWith('.js')).text,css=built.outputFiles.find(f=>f.path.endsWith('.css')).text;
 const output=process.env.FOX_UI_ARTIFACT_DIR;assert.ok(output);await mkdir(output,{recursive:true});
 const browser=await chromium.launch({...(process.platform==='win32'?{channel:'msedge'}:{}),headless:true});
 try{
  const page=await browser.newPage({viewport:{width:1200,height:900}}),errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>route.fulfill({contentType:'text/html',body:'<div id="root"></div>'}));
  await page.goto('http://localhost');await page.clock.install();
  await page.addStyleTag({content:css});await page.addScriptTag({content:js});
  await page.evaluate(({pid,hash,sid})=>{
   window.calls=[];
   window.fetch=async(input,init={})=>{
    const url=new URL(String(input),location.href),method=init.method||'GET';
    window.calls.push({path:url.pathname,method});
    if(method!=='GET')throw Error('Navigation must not submit processing');
    let body;
    if(url.pathname===`/api/projects/${pid}/native-preparations`)body={enabled:true,formats:['.fmb'],max_file_bytes:20971520,jobs:[],model_processing_started:false};
    else if(url.pathname===`/api/projects/${pid}/xml-mapping`)body={project_id:pid,source_hash:hash,selected_source_set_id:sid,source_binding:'e'.repeat(64),catalog_sha256:'e'.repeat(64),available:true,reason:null,source_count:1,code_unit_count:1,scope_notice:'Synthetic navigation fixture',runs:[]};
    else throw Error('Unexpected synthetic route: '+url.pathname);
    return new Response(JSON.stringify(body),{status:200});
   };
   window.showWorkbench();
  },{pid,hash,sid});
  const review=page.getByRole('button',{name:'Review selected form',exact:true});
  const add=page.getByRole('button',{name:'Add another FMB',exact:true});
  const source=page.getByLabel('Select a saved source version');
  const terms=page.getByLabel(consent,{exact:true});
  const start=page.getByRole('button',{name:'Generate APEX package',exact:true});
  const noPost=async()=>assert.equal(await page.evaluate(()=>window.calls.filter(c=>c.method!=='GET').length),0);
  await review.click();await page.getByRole('button',{name:'Refresh mapping status',exact:true}).waitFor();
  await terms.waitFor();
  assert.equal(await add.count(),1);assert.match(await add.getAttribute('class'),/fw-secondary/);
  assert.equal(await start.isDisabled(),true);await terms.check();
  await page.waitForFunction(()=>!document.querySelector('[aria-label="Generate APEX package"]').disabled);
  for(const width of [1200,390]){
   await page.setViewportSize({width,height:844});
   assert.equal(await add.isEnabled(),true);await noPost();
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
   await page.screenshot({path:path.join(output,'add-another-fmb-review-'+width+'.png'),fullPage:true});
   await add.click();await page.getByRole('region',{name:'Upload project sources',exact:true}).waitFor();
   await page.getByLabel('Forms FMB file').waitFor();
   assert.equal(await source.inputValue(),sid);assert.equal(await page.getByRole('checkbox').count(),0);
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true);
   await noPost();await review.click();await terms.waitFor();
   assert.equal(await terms.isChecked(),false);assert.equal(await start.isDisabled(),true);
   assert.equal(await source.inputValue(),sid);await noPost();
   await terms.check();
  }
  // Prop-level locks must preserve the review and prevent opening upload.
  for(const flags of [{busy:true},{unknownOutcome:true}]){
   await page.evaluate(flags=>window.showWorkbench(flags),flags);
   await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).find(b=>b.textContent.trim()==='Add another FMB')?.disabled);
   assert.equal(await add.isDisabled(),true);
   assert.equal(await page.getByRole('region',{name:'Upload project sources',exact:true}).count(),0);
   await noPost();
   await page.evaluate(()=>window.showWorkbench());
   await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent.trim()==='Add another FMB'&&!b.disabled));
   assert.equal(await add.isEnabled(),true);
  }
  // A retained unknown mapping outcome fences file intake even without a host prop.
  await page.evaluate(({pid,hash,sid})=>{
   sessionStorage.setItem('fox.xml-mapping.uncertain:'+JSON.stringify([pid,hash,sid]),'123e4567-e89b-42d3-a456-426614174000');
   window.showWorkbench();
  },{pid,hash,sid});
  await page.getByText('Check the mapping request first.',{exact:true}).waitFor();
  assert.equal(await add.isDisabled(),true);await noPost();
  assert.deepEqual(errors,[]);
 }finally{await browser.close();}
});
test('SQL recovery reads bound status without replaying an ambiguous preparation',{timeout:90000},async()=>{
 assert.ok(modules&&browserModules);
 const {build}=createRequire(path.join(modules,'../package.json'))('esbuild');
 const {chromium}=createRequire(path.join(browserModules,'../package.json'))('playwright');
 const entry=`import React from 'react';import {createRoot} from 'react-dom/client';import Sql from './web/ApexSqlDownload';import './web/style.css';import './web/projectWorkbench.css';import './web/xmlMapping.css';const root=createRoot(document.getElementById('root'));window.showSql=(run)=>root.render(<div className="fox-workbench xml-mapping"><Sql run={run} zip={'/api/projects/'+run.project_id+'/xml-mapping/runs/'+run.id+'/download'} disabled={false}/></div>);window.unmountSql=()=>root.render(null);`;
 const built=await build({absWorkingDir:root,stdin:{contents:entry,resolveDir:root,loader:'tsx'},bundle:true,write:false,outfile:'fixture.js',nodePaths:[modules],format:'iife'});
 const js=built.outputFiles.find(f=>f.path.endsWith('.js')).text,css=built.outputFiles.find(f=>f.path.endsWith('.css')).text;
 const output=process.env.FOX_UI_ARTIFACT_DIR;assert.ok(output);await mkdir(output,{recursive:true});
 const browser=await chromium.launch({...(process.platform==='win32'?{channel:'msedge'}:{}),headless:true});
 try{
  const page=await browser.newPage({viewport:{width:390,height:844}}),errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>route.fulfill({contentType:'text/html',body:'<div id="root"></div>'}));
  await page.goto('http://localhost');await page.clock.install();
  await page.addStyleTag({content:css});await page.addScriptTag({content:js});
  const run={id:rid,project_id:pid,source_hash:hash,selected_source_set_id:sid,package_sha256:'e'.repeat(64),current_source:true,apex_sql:{state:'available'}};
  await page.evaluate(run=>{
   window.sqlRun=run;window.sqlFixture={calls:[],state:{state:'queued'},override:{},lost:true};
   window.fetch=async(input,init={})=>{
    const f=window.sqlFixture,url=new URL(String(input),location.href),method=init.method||'GET';
    f.calls.push({method,path:url.pathname,digest:url.searchParams.get('package_sha256'),credentials:init.credentials,body:init.body?JSON.parse(init.body):null});
    if(method==='POST'){
     if(f.lost)throw Error('Synthetic lost POST response');
     return new Response(JSON.stringify(f.state),{status:200});
    }
    if(f.holdRead){
     f.holdRead=false;
     await new Promise(resolve=>{f.releaseRead=resolve;});
    }
    return new Response(JSON.stringify({id:run.id,project_id:run.project_id,source_hash:run.source_hash,selected_source_set_id:run.selected_source_set_id,package_sha256:run.package_sha256,apex_sql:f.state,...f.override}),{status:200});
   };
   window.showSql(run);
  },run);
  const check=page.getByRole('button',{name:'Check SQL status',exact:true});
  const retry=page.getByRole('button',{name:'Retry SQL preparation',exact:true});
  const download=page.getByRole('link',{name:'Download APEX SQL',exact:true});
  const counts=()=>page.evaluate(()=>({posts:window.sqlFixture.calls.filter(c=>c.method==='POST').length,gets:window.sqlFixture.calls.filter(c=>c.method==='GET').length}));
  const noDownload=async()=>{assert.equal(await download.count(),0);assert.equal(await page.getByRole('link',{name:'Download setup ZIP',exact:true}).count(),0);};
  await page.getByRole('button',{name:'Prepare APEX SQL',exact:true}).click();
  await check.waitFor();assert.deepEqual(await counts(),{posts:1,gets:0});await noDownload();
  await check.click();await page.getByText(/SQL preparation queued/).waitFor();
  assert.equal((await counts()).posts,1);assert.ok((await counts()).gets>=1);await noDownload();
  await page.screenshot({path:path.join(output,'sql-recovery-mobile.png'),fullPage:true});
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  await page.evaluate(()=>{window.sqlFixture.state={state:'building'};});
  await check.click();await page.getByText(/Building the APEX SQL export/).waitFor();await noDownload();assert.equal((await counts()).posts,1);
  // A remount must reconcile the pending marker even when overview still says available.
  await page.evaluate(()=>window.unmountSql());await page.waitForFunction(()=>!document.querySelector('section'));
  const beforeRemount=await counts();await page.evaluate(()=>window.showSql(window.sqlRun));
  await page.waitForFunction(n=>window.sqlFixture.calls.filter(c=>c.method==='GET').length>n,beforeRemount.gets);
  await check.waitFor();assert.equal((await counts()).posts,1);await noDownload();
  await page.evaluate(()=>{window.sqlFixture.state={state:'ready',app_id:567891234,sha256:'f'.repeat(64),sample:true,apex_version:'26.1.6'};});
  await check.click();await download.waitFor();
  assert.equal(await download.getAttribute('href'),`/api/projects/${pid}/xml-mapping/runs/${rid}/apex-sql/application.sql`);
  assert.equal((await counts()).posts,1);
  // Every status read uses the compact authenticated endpoint, never the full run route.
  const reads=await page.evaluate(()=>window.sqlFixture.calls.filter(c=>c.method==='GET'));
  for(const read of reads){assert.equal(read.path,`/api/projects/${pid}/xml-mapping/runs/${rid}/apex-sql`);assert.equal(read.digest,run.package_sha256);assert.equal(read.credentials,'same-origin');}
  // New isolated attempts exercise non-admission and fail-closed binding checks.
  const reset=async()=>{
   await page.evaluate(()=>window.unmountSql());await page.waitForFunction(()=>!document.querySelector('section'));
   await page.evaluate(()=>{sessionStorage.clear();window.sqlFixture.state={state:'available'};window.sqlFixture.override={};window.sqlFixture.lost=true;window.showSql(window.sqlRun);});
   await page.getByRole('button',{name:'Prepare APEX SQL',exact:true}).click();await check.waitFor();
  };
  await reset();const beforeAvailable=await counts();await check.click();await retry.waitFor();
  assert.equal((await counts()).posts,beforeAvailable.posts);await noDownload();
  await page.evaluate(()=>{window.sqlFixture.lost=false;window.sqlFixture.state={state:'queued'};});
  await retry.click();await check.waitFor();assert.equal((await counts()).posts,beforeAvailable.posts+1);await noDownload();
  // A delayed server response claiming no build cannot roll a queued request back.
  await page.evaluate(()=>{window.sqlFixture.state={state:'available'};});
  await check.click();await page.getByRole('alert').waitFor();
  assert.equal(await retry.count(),0);
  const beforeSlow=await counts();
  await page.evaluate(()=>{window.sqlFixture.holdRead=true;});
  await check.click();
  await page.waitForFunction(()=>Boolean(window.sqlFixture.releaseRead));
  await page.clock.fastForward(31000);
  await page.getByRole('alert').waitFor();
  assert.equal(await check.isEnabled(),true);
  await page.evaluate(()=>{window.sqlFixture.state={state:'building'};});
  await check.click();await page.getByText(/Building the APEX SQL export/).waitFor();
  await page.evaluate(()=>{window.sqlFixture.state={state:'available'};window.sqlFixture.releaseRead();});
  await page.getByText(/Building the APEX SQL export/).waitFor();
  assert.equal(await retry.count(),0);assert.equal((await counts()).posts,beforeSlow.posts);
  // One automatic check updates this run. A stale overview cannot displace the ready result.
  await page.evaluate(()=>{window.sqlFixture.state={state:'ready',app_id:567891234,sha256:'f'.repeat(64),sample:true,apex_version:'26.1.6'};});
  await page.clock.fastForward(5100);await download.waitFor();
  await page.evaluate(()=>window.showSql({...window.sqlRun,apex_sql:{state:'queued'}}));
  await page.clock.fastForward(5100);assert.equal(await download.count(),1);
  assert.equal((await counts()).posts,beforeSlow.posts);
  for(const override of [{project_id:'1'.repeat(32)},{id:'fox-'+'1'.repeat(20)},{source_hash:'1'.repeat(64)},{selected_source_set_id:'ss-'+'1'.repeat(32)},{package_sha256:'1'.repeat(64)}]){
   await reset();await page.evaluate(override=>{window.sqlFixture.override=override;window.sqlFixture.state={state:'ready',app_id:567891234,sha256:'f'.repeat(64),sample:true,apex_version:'26.1.6'};},override);
   const before=await counts();await check.click();await page.getByRole('alert').waitFor();
   await noDownload();assert.equal(await retry.count(),0);assert.equal((await counts()).posts,before.posts);
  }
  await reset();await page.evaluate(()=>{window.sqlFixture.state={state:'attention'};});
  const beforeAttention=await counts();await check.click();await page.getByText(/SQL preparation needs operator review/).waitFor();
  await noDownload();assert.equal(await retry.count(),0);assert.equal((await counts()).posts,beforeAttention.posts);
  assert.deepEqual(errors,[]);
 }finally{await browser.close();}
});
test('mapping and whole workbench protect uncertain requests and source-bound results',{timeout:90000},async()=>{
 assert.ok(modules&&browserModules);const {build}=createRequire(path.join(modules,'../package.json'))('esbuild'),{chromium}=createRequire(path.join(browserModules,'../package.json'))('playwright');
 const entry=`import React from 'react';import {createRoot} from 'react-dom/client';import Mapping from './web/XmlMappingConversion';import Workbench from './web/ProjectWorkbench';import './web/style.css';const root=createRoot(document.getElementById('root'));const source={project_id:'${pid}',source_hash:'${hash}',selected_source_set_id:'${sid}'};window.showMapping=(s=source)=>root.render(<div className="fox-workbench"><Mapping key={s.source_hash} projectId="${pid}" source={s} busy={false}/></div>);window.showWorkbench=(runs=[])=>root.render(<Workbench exportOnly={true} project={{id:'${pid}',name:'Synthetic project',customer:'Synthetic'}} source={source} plan={null} runs={runs} versions={[{id:'${sid}',label:'Current',source_hash:'${hash}',file_count:1}]} capabilities={{upload:{enabled:true},select_version:{enabled:true}}} processingNotice="Synthetic" onUpload={async()=>({status:'confirmed'})} onSelectVersion={async()=>({status:'confirmed'})} onRefresh={async()=>({status:'confirmed'})}/>);`;
 const built=await build({absWorkingDir:root,stdin:{contents:entry,resolveDir:root,loader:'tsx'},bundle:true,write:false,outfile:'fixture.js',nodePaths:[modules],format:'iife'}),js=built.outputFiles.find(f=>f.path.endsWith('.js')).text,css=built.outputFiles.find(f=>f.path.endsWith('.css')).text;
 const output=process.env.FOX_UI_ARTIFACT_DIR;assert.ok(output);await mkdir(output,{recursive:true});const browser=await chromium.launch({...(process.platform==='win32'?{channel:'msedge'}:{}),headless:true});
 try{const page=await browser.newPage({viewport:{width:1200,height:900}}),errors=[];page.on('pageerror',e=>errors.push(e.message));await page.route('**/*',route=>route.fulfill({contentType:'text/html',body:'<div id="root"></div>'}));await page.goto('http://localhost');await page.clock.install();
 await page.addInitScript(({pid,hash,sid,rid})=>{const sha='e'.repeat(64);window.f={mode:'normal',posts:0,runs:[],getCount:0};window.overview=()=>({project_id:pid,source_hash:hash,selected_source_set_id:sid,source_binding:sha,catalog_sha256:sha,available:true,reason:null,source_count:1,code_unit_count:3,scope_notice:'Synthetic fixture',runs:window.f.runs});window.run=(request_id)=>({id:rid,request_id,project_id:pid,source_hash:hash,selected_source_set_id:sid,state:'GENERATED',message:'Synthetic saved run',created:1,updated:2,conversion_profile:'xml-mapping-v1',format_validated:true,generated_units:2,unsupported_units:1,total_units:3,current_source:true,download_url:`/api/projects/${pid}/xml-mapping/runs/${rid}/download`,package_sha256:sha,runtime_verified:false,business_behavior_accepted:false});window.fetch=async(input,init={})=>{const response=o=>new Response(JSON.stringify(o),{status:200});if(init.method==='POST'){window.f.posts++;const body=JSON.parse(init.body);window.f.request=body.request_id;window.f.lastBody=body;if(window.f.mode==='reject409')return new Response(JSON.stringify({detail:'Another run is active'}),{status:409,headers:{'X-FOX-Admission':'not-admitted'}});if(window.f.mode==='delayedpost')return new Promise(resolve=>{window.f.releasePost=()=>resolve(response(window.run(body.request_id)));});if(window.f.mode==='stallpost')return new Promise(()=>{});if(window.f.mode==='lost'){window.f.runs=[window.run(body.request_id)];throw Error('response lost');}return response(window.run(body.request_id));}window.f.getCount++;if(window.f.mode==='stallget')return new Promise(()=>{});if(window.f.mode==='delayedget')return new Promise(resolve=>{window.f.releaseGet=()=>resolve(response(window.overview()));});if(window.f.mode==='malformed')return response({...window.overview(),runs:[null]});return response(window.overview());};},{pid,hash,sid,rid});await page.reload();await page.addStyleTag({content:css});await page.addScriptTag({content:js});
 await page.evaluate(()=>window.showMapping());await page.getByText('Synthetic fixture').waitFor();const start=page.getByRole('button',{name:'Generate APEX package'});assert.equal(await page.getByRole('region',{name:'Form review'}).count(),0,'legacy response');
 // Current source inventory, capped details, and stale/malformed reports are synthetic.
 // Large multi-module jobs may take longer than the former one-minute budget.
 // Continue reading the same run at a slower cadence, then stop without a POST.
 await page.evaluate(()=>{
  window.polls=0;window.prePollFetch=window.fetch;
  window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),state:'PROCESSING',
   message:'Long build in progress',format_validated:false,generated_units:null,unsupported_units:null,
   total_units:null,download_url:null,package_sha256:null}];
  window.fetch=async(url,init={})=>{
   if(String(url).endsWith('/runs/'+window.f.runs[0]?.id)){
    if(init.method&&init.method!=='GET')throw Error('Unexpected mutation');
    window.polls++;
    return new Response(JSON.stringify(window.f.runs[0]),{status:200});
   }
   return window.prePollFetch(url,init);
  };
 });
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Long build in progress').waitFor();
 for(let i=1;i<=40;i++){
  await page.clock.fastForward(i<=20?3100:9100);
  await page.waitForFunction(n=>window.polls===n,i,{timeout:2000});
  if(i===20){await page.clock.fastForward(3100);assert.equal(await page.evaluate(()=>window.polls),20);}
 }
 await page.getByText(/Automatic checks have stopped/).waitFor();
 await page.clock.fastForward(18000);
 assert.deepEqual(await page.evaluate(()=>[window.polls,window.f.posts]),[40,0]);
 await page.evaluate(()=>{window.fetch=window.prePollFetch;window.f.runs=[];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Long build in progress').waitFor({state:'hidden'});
 await page.evaluate(({hash})=>{const old=window.overview;window.f.review={source_binding:'e'.repeat(64),source_hash:hash,total:1,modules:[{file:'ORDER.xml',name:'ORDER',kind:'FormModule',blocks:2,items:4,triggers:1,reference_count:2,references:[{kind:'form',name:'DETAIL',status:'not_supplied',block:'ORDERS',item:'OPEN',event:'WHEN-BUTTON-PRESSED'},{kind:'database',name:'ORDERS',status:'review',block:'ORDERS',item:null,event:null}]}]};window.overview=()=>({...old(),...(window.f.review===null?{}:{form_review:window.f.review})});},{hash});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('region',{name:'Form review'}).waitFor();await page.getByText('Related files and where used (2)').click();await page.getByText('No matching source was supplied. Add the related file or review this later.').waitFor();await page.getByText('Where used: Block ORDERS · Field OPEN · Event WHEN-BUTTON-PRESSED').waitFor();assert.equal(await page.getByRole('checkbox').count(),1);await page.screenshot({path:path.join(output,'form-review-desktop.png'),fullPage:true});await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await page.screenshot({path:path.join(output,'form-review-mobile.png'),fullPage:true});await page.setViewportSize({width:1200,height:900});
 await page.evaluate(()=>{window.f.review.source_binding='f'.repeat(64)});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await start.isDisabled(),true);await page.evaluate(()=>{window.f.review.source_binding='e'.repeat(64);window.f.review.modules[0].file='../bad.xml'});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await start.isDisabled(),true);
 await page.evaluate(()=>{window.f.review.modules[0].file='ORDER.xml';window.f.review.modules[0].references[1].status='not_supplied'});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await start.isDisabled(),true);
 await page.evaluate(()=>{window.f.review.modules[0].references[1].status='review';window.f.review.modules[0].reference_count=13});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await start.isDisabled(),true);
 await page.evaluate(()=>{
  const m=window.f.review.modules[0];m.file='ORDER.xml';m.reference_count=144;
  m.references=Array.from({length:144},(_,i)=>({...m.references[1],name:'TABLE_'+i,status:'review'}));
 });
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Related files and where used (144)').click();
 await page.getByRole('button',{name:'Show more (138 remaining)'}).click();
 await page.getByText('Database: TABLE_17',{exact:true}).waitFor();
 await page.getByLabel('Find a reference').fill('table_143');
 await page.getByText('Database: TABLE_143',{exact:true}).waitFor();
 assert.equal(await page.getByText('Database: TABLE_17',{exact:true}).count(),0);
 await page.getByLabel('Find a reference').fill('not-found');
 await page.getByText('No matching references. Try a different name.').waitFor();
 // Synthetic routine evidence: malformed responses fail closed; corrected responses remain read-only.
 await page.evaluate(()=>{window.f.review.modules[0].call_review={total:1,sites:[{name:'PKG.RUN',block:'ORDERS',item:'SAVE',event:'WHEN-BUTTON-PRESSED',button:true,unit:null,evidence:'unknown'}]}});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await start.isDisabled(),true);
 await page.evaluate(()=>{const evidence=['forms_builtin','package_unknown','spec_only','body_only','member_unconfirmed','declarations','local_unit','library_candidate'];window.f.review.modules[0].call_review={total:8,sites:evidence.map((e,i)=>({name:i===0?'DO_KEY':'PKG.RUN_'+i,block:'ORDERS',item:'SAVE_'+i,event:'WHEN-BUTTON-PRESSED',button:true,unit:null,evidence:e}))}});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 const routines=page.locator('summary').filter({hasText:'Routine and button impacts (8)'});
 await routines.focus();await page.keyboard.press('Enter');
 await page.getByText('Forms built-in. Ask the form owner to check the equivalent behavior in APEX.').waitFor();
 await page.getByText('Button SAVE_1',{exact:true}).waitFor();
 await page.getByText(/If it uses a database package/).waitFor();
 await page.getByText(/matching body .*pkb/).waitFor();
 await page.getByText(/matching specification .*pks/).waitFor();
 await page.getByText(/routine name was not confirmed/).waitFor();
 await page.getByText(/routine name appears in both/).waitFor();
 await page.getByRole('button',{name:/Show more routines/}).click();
 await page.getByText(/matching program unit/).waitFor();
 await page.getByText(/readable attached library/).waitFor();
 await page.getByLabel('Find a routine or caller').fill('SAVE_7');await page.getByText('PKG.RUN_7',{exact:true}).waitFor();
 await page.getByLabel('Find a routine or caller').fill('');await page.screenshot({path:path.join(output,'routine-desktop.png'),fullPage:true});
 await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await page.screenshot({path:path.join(output,'routine-mobile.png'),fullPage:true});await page.setViewportSize({width:1200,height:900});
 assert.equal(await page.getByRole('checkbox').count(),1);assert.equal(await page.evaluate(()=>window.f.posts),0);
 await page.evaluate(()=>{window.f.review=null});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic fixture').waitFor();
 assert.equal(await start.isDisabled(),true);assert.equal(await page.getByRole('checkbox').count(),1);assert.equal(await page.evaluate(()=>window.f.posts),0);await page.getByLabel(consent,{exact:true}).check();assert.equal(await start.isDisabled(),false);await page.getByLabel(consent,{exact:true}).uncheck();assert.equal(await start.isDisabled(),true);assert.equal(await page.evaluate(()=>window.f.posts),0);await page.getByLabel(consent,{exact:true}).check();
 // Old same-source GET returns after successful POST; it must never erase the result.
 await page.evaluate(()=>{window.f.mode='delayedget';const buttons=[...document.querySelectorAll('button')];buttons.find(x=>x.textContent==='Refresh mapping status').click();window.f.mode='normal';buttons.find(x=>x.textContent==='Generate APEX package').click();});await page.waitForFunction(()=>Boolean(window.f.releaseGet));await page.getByText('Synthetic saved run').waitFor();await page.evaluate(()=>window.f.releaseGet());await page.waitForTimeout(50);assert.equal(await page.getByText('Synthetic saved run').count(),1);assert.equal(await page.evaluate(()=>window.f.posts),1);assert.deepEqual(await page.evaluate(()=>({scope:window.f.lastBody.approved_synthetic_scope,processing:window.f.lastBody.approved_local_source_processing,hash:window.f.lastBody.source_hash,sid:window.f.lastBody.selected_source_set_id})),{scope:true,processing:true,hash,sid});await page.getByText('Runtime verification: not reported · Business behavior: not accepted',{exact:true}).waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).getAttribute('href'),`/api/projects/${pid}/xml-mapping/runs/${rid}/download`);
 await page.screenshot({path:path.join(output,'mapping-desktop.png'),fullPage:true});await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await page.screenshot({path:path.join(output,'mapping-mobile.png'),fullPage:true});
 // SQL availability is run-specific. A ZIP link alone never implies a conventional export.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),apex_sql:{state:'available'}}]});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByRole('button',{name:'Prepare APEX SQL'}).waitFor();
 assert.equal(await page.getByRole('link',{name:'Download APEX SQL'}).count(),0);
 assert.equal(await page.getByRole('link',{name:'Download setup ZIP'}).count(),0);
 await page.evaluate(()=>{window.f.runs[0].apex_sql={state:'ready',app_id:567891234,sha256:'f'.repeat(64),sample:true,apex_version:'26.1.6'}});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 const sql=page.getByRole('link',{name:'Download APEX SQL',exact:true});
 await sql.waitFor();
 assert.equal(await sql.getAttribute('href'),'/api/projects/'+pid+'/xml-mapping/runs/'+rid+'/apex-sql/application.sql');
 assert.equal(await page.getByRole('link',{name:'Download setup ZIP'}).getAttribute('href'),'/api/projects/'+pid+'/xml-mapping/runs/'+rid+'/apex-sql/bundle.zip');
 await page.getByText('1. Download schema SQL').waitFor();
 await page.getByText('2. Download sample data SQL').waitFor();
 await page.screenshot({path:path.join(output,'conventional-sql.png'),fullPage:true});
 await page.screenshot({path:path.join(output,'setup-mobile.png'),fullPage:true});
 await page.setViewportSize({width:1200,height:900});
 await page.screenshot({path:path.join(output,'setup-desktop.png'),fullPage:true});
 await page.setViewportSize({width:390,height:844});
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.evaluate(()=>{window.f.runs[0].apex_sql.sample=false;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('No sample data was generated for this run.').waitFor();
 assert.equal(await page.getByRole('link',{name:'2. Download sample data SQL'}).count(),0);
 assert.deepEqual(await page.getByRole('region',{name:'APEX SQL export'}).getByRole('link').allTextContents(),
  ['Download APEX SQL','Download setup ZIP','1. Download schema SQL']);
 await page.evaluate(()=>{window.f.runs[0].apex_sql={state:'attention'}});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText(/SQL preparation needs operator review/).waitFor();
 assert.equal(await sql.count(),0);
 assert.equal(await page.getByRole('link',{name:'Download setup ZIP'}).count(),0);
 // Shared refresh summaries belong only to a validated, still-partial run.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),generated_units:1,unsupported_units:2,query_previews:[{page:9100,entry:1,key:'ORDER_NO',callers:2,clear:'truncate',projected:9,visible:4,filters:2}]}]});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('2 repeated query actions share one read-only preview').waitFor();
 await page.getByText(/4 of 9 projected columns/).waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),1);
 await page.evaluate(()=>{window.f.runs[0].query_actions=[{preview:9100,page:null,filename:'fox-query-1234567890abcdef1234.sql',request_file:'fox-package/metadata-request-1234567890abcdef1234.sql',tables:['ORDERS','ORDER_LINES','STAGE'],reason:'MISSING_CONTRACT',routing:{maximum:16,semantics:'UNRESOLVED',case:'UPPER',key_in_group:false,key_other_handler:true,other_handlers:3}}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('To run the join, add table definitions').waitFor();
 await page.getByText('Query key: ORDER_NO').waitFor();
 await page.getByText(/16 single-byte characters/).waitFor();
 await page.getByText(/3 other Execute Query handlers are separate/).waitFor();
 await page.getByText(/key field itself runs different code/).waitFor();
 await page.getByText('Setup for preview 9100').click();
 await page.getByText('fox-query-1234567890abcdef1234.sql').waitFor();
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.getByText('fox-package/metadata-request-1234567890abcdef1234.sql').waitFor();
 await page.screenshot({path:path.join(output,'query-needs-schema.png'),fullPage:true});
 // Synthetic binding diagnostics: old receipts remain valid, new issues are bounded and fail closed.
 await page.evaluate(()=>Object.assign(window.f.runs[0].query_actions[0],{reason:'COLUMN_MISSING_OR_AMBIGUOUS',binding_issues:{missing:['ABSENT'],ambiguous:['DUPLICATE'],total:2}}));
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Missing from both input tables: ABSENT.').waitFor();
 await page.getByText('Found in both input tables; the owner must clarify which to use: DUPLICATE.').waitFor();
 await page.getByText(/Check the two input tables/).waitFor();
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.screenshot({path:path.join(output,'query-binding-mobile.png'),fullPage:true});
 await page.setViewportSize({width:1200,height:900});
 await page.screenshot({path:path.join(output,'query-binding-desktop.png'),fullPage:true});
 await page.setViewportSize({width:390,height:844});
 await page.evaluate(()=>{window.f.runs[0].query_actions[0].binding_issues={missing:Array.from({length:12},(_,i)=>'COLUMN_'+String(i).padStart(2,'0')),ambiguous:[],total:13};});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Additional column issues are listed in query-actions.json in the package.').waitFor();
 for(const invalid of [
  {missing:['A'],ambiguous:['A'],total:2},
  {missing:['B','A'],ambiguous:[],total:2},
  {missing:['bad'],ambiguous:[],total:1},
  {missing:['A'],ambiguous:[],total:2},
  {missing:['A'],ambiguous:[],total:1,extra:true},
  {missing:[],ambiguous:[],total:0}
 ]){
  await page.evaluate(value=>{window.f.runs[0].query_actions[0].binding_issues=value;},invalid);
  await page.getByRole('button',{name:'Refresh mapping status'}).click();
  await page.getByRole('alert').waitFor();
  assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 }
 await page.evaluate(()=>{delete window.f.runs[0].query_actions[0].binding_issues;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Check the query definitions').waitFor();
 for(const [reason,label] of [['OWNER_REVIEW_REQUIRED','Columns match. Confirm who needs the results.'],['SHARED_STAGE_REQUIRED','Shared results need a different workflow']]){
  await page.evaluate(reason=>{window.f.runs[0].query_actions[0].reason=reason;},reason);
  await page.getByRole('button',{name:'Refresh mapping status'}).click();
  await page.getByText(label).waitFor();
 }
 await page.evaluate(()=>Object.assign(window.f.runs[0].query_actions[0],{page:9200,reason:null,key_reject_length:7}));
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Run query 9200 generated').waitFor();
 await page.getByText(/Only the key field choice rejects exactly 7 characters/).waitFor();
 await page.evaluate(()=>{window.f.runs[0].query_actions[0].inferred=true;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Prototype generated · Inferred tables').waitFor();
 // Old inferred runs have no choice guidance. New choices remain synthetic and text-only.
 assert.equal(await page.getByText(/These drop-downs are synthetic query filters/).count(),0);
 assert.equal(await page.getByText(/separate synthetic reference table/).count(),0);
 const choice={label:'Status <img src=x>',options:2,first:'Open',second:'Closed'};
 await page.evaluate(choice=>{window.f.runs[0].query_actions[0].choices=[choice];},choice);
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText(/These drop-downs are synthetic query filters/).waitFor();
 await page.getByText(/Status <img src=x> \(2 options\)/).waitFor();
 await page.getByText(/select Open, then choose Execute query for two rows/).waitFor();
 await page.getByText(/Select Closed and execute again for no rows/).waitFor();
 assert.equal(await page.locator('.xml-mapping-run img').count(),0);
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.screenshot({path:path.join(output,'query-choices-mobile.png'),fullPage:true});
 await page.setViewportSize({width:1200,height:900});
 await page.screenshot({path:path.join(output,'query-choices-desktop.png'),fullPage:true});
 await page.setViewportSize({width:390,height:844});
 for(const invalid of [null,[],Array(7).fill(choice),[{...choice,extra:true}],[{...choice,label:' '}],[{...choice,label:'x'.repeat(161)}],[{...choice,options:1}],[{...choice,options:41}],[{...choice,options:2.5}],[{...choice,first:' '}],[{...choice,first:'x'.repeat(81)}],[{...choice,second:'Open'}],[{...choice,second:'x'.repeat(81)}]]){
  await page.evaluate(value=>{window.f.runs[0].query_actions[0].choices=value;},invalid);
  await page.getByRole('button',{name:'Refresh mapping status'}).click();
  await page.getByRole('alert').waitFor();
  assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 }
 await page.evaluate(choice=>{const a=window.f.runs[0].query_actions[0];a.choices=[choice];delete a.inferred;},choice);
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 await page.evaluate(()=>{const a=window.f.runs[0].query_actions[0];delete a.choices;a.inferred=true;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Prototype generated · Inferred tables').waitFor();
 const reference={label:'Reference <img src=x>'};
 await page.evaluate(reference=>{window.f.runs[0].query_actions[0].reference_lists=[reference,{label:'Category'}];},reference);
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText(/separate synthetic reference table, not customer data or Forms edit events/).waitFor();
 await page.getByText(/Enter A and select Example one/).waitFor();
 await page.getByText(/Enter B with Example two and execute again for one row/).waitFor();
 await page.getByText('Reference <img src=x>',{exact:true}).waitFor();
 assert.equal(await page.locator('.xml-mapping-run img').count(),0);
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.screenshot({path:path.join(output,'query-reference-mobile.png'),fullPage:true});
 await page.setViewportSize({width:1200,height:900});
 await page.screenshot({path:path.join(output,'query-reference-desktop.png'),fullPage:true});
 await page.setViewportSize({width:390,height:844});
 for(const invalid of [null,[],Array(7).fill(reference),[{label:' '}],[{label:'x'.repeat(161)}],[{label:'ok',extra:true}],[{}],['label']]){
  await page.evaluate(value=>{window.f.runs[0].query_actions[0].reference_lists=value;},invalid);
  await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();
  assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 }
 await page.evaluate(reference=>{const a=window.f.runs[0].query_actions[0];a.reference_lists=[reference];delete a.inferred;},reference);
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 await page.evaluate(()=>{const a=window.f.runs[0].query_actions[0];delete a.reference_lists;a.inferred=true;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Prototype generated · Inferred tables').waitFor();
 for(const matching of [{kind:'amount',page:9300,details:1,editor:8700},{kind:'amount',page:9300,details:1,editor:8700,other_details:1},{kind:'text',page:9399,details:8999,editor:8849,other_details:50}]){
  await page.evaluate(m=>{window.f.runs[0].query_actions[0].matching_parent=m;},matching);
  await page.getByRole('button',{name:'Refresh mapping status'}).click();
  await page.getByText('Try matching parents').waitFor();
  await page.getByText('Uses only the last successful search in this session, not browser report filters.').waitFor();
  await page.getByText(`Open matching parents (page ${matching.page}).`).waitFor();
  await page.getByText(`Choose Open details on one saved synthetic row (page ${matching.details}).`).waitFor();
  await page.getByText(`Edit ${matching.kind} (page ${matching.editor}) and Save.`).waitFor();
  assert.equal(await page.getByText(/re-check the recalculated total/).count(),matching.kind==='amount'?1:0);
  const otherDetails=page.getByText(/From Open details, choose Other details/);
  // Successive amount fixtures share every other label. Wait for the
  // optional paragraph to render before testing its exact cardinality.
  if(matching.other_details!==undefined)await otherDetails.waitFor();
  assert.equal(await otherDetails.count(),matching.other_details===undefined?0:1);
  if(matching.other_details!==undefined)await page.getByText(`From Open details, choose Other details to view ${matching.other_details} additional read-only ${matching.other_details===1?'report':'reports'} for the same saved parent without choosing it again.`).waitFor();
  const originalSize=page.viewportSize();
  for(const width of [1200,390]){
   await page.setViewportSize({width,height:844});
   const guide=page.getByText('Try matching parents').locator('..');
   assert.ok(await guide.evaluate(e=>e.scrollWidth<=e.clientWidth+2&&e.getBoundingClientRect().right<=innerWidth+2));
   await guide.screenshot({path:path.join(output,'matching-'+matching.kind+'-'+width+'.png')});
  }
  await page.setViewportSize(originalSize);
 }
 const validMatch={kind:'amount',page:9300,details:1,editor:8700};
 for(const invalid of [null,{}, {...validMatch,extra:true},{...validMatch,kind:'other'}, {...validMatch,page:9299},{...validMatch,page:9400},{...validMatch,details:0},{...validMatch,details:9000},{...validMatch,editor:8699},{...validMatch,editor:8800},{...validMatch,kind:'text',editor:8799},{...validMatch,kind:'text',editor:8850},{...validMatch,page:9300.5},...([null,0,51,1.5,'1',true].map(other_details=>({...validMatch,other_details})))]){
  await page.evaluate(m=>{window.f.runs[0].query_actions[0].matching_parent=m;},invalid);
  await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();
  assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 }
 await page.evaluate(m=>{const a=window.f.runs[0].query_actions[0];a.matching_parent=m;delete a.inferred;},validMatch);
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();
 await page.evaluate(()=>{const a=window.f.runs[0].query_actions[0];delete a.matching_parent;a.inferred=true;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Prototype generated · Inferred tables').waitFor();
 await page.getByText('Connect customer tables later').click();
 await page.getByText(/Review column-mapping.csv/).waitFor();
 assert.equal(await page.getByText('2 repeated query actions share one read-only preview').count(),0);
 await page.screenshot({path:path.join(output,'prototype-default.png'),fullPage:true});
 await page.getByText(/Shared updates and keyboard events/).waitFor();
 await page.screenshot({path:path.join(output,'query-generated.png'),fullPage:true});
 await page.evaluate(()=>{window.f.runs[0].query_actions[0].preview=9101;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByRole('alert').waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 await page.evaluate(()=>{delete window.f.runs[0].query_actions;});
 await page.evaluate(()=>{window.f.runs[0].query_previews[0].callers=3;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByRole('alert').waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Field coverage is attached to the saved run and does not infer missing legacy data.
 assert.equal(await page.getByText('Which fields does this rate save?').count(),0);
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),rate_field_coverage:{workspaces:[{block:'RATE',counts:{saved:2,parent_linked:1,pending:1,control:1},items:[{name:'PRICE',label:'Price <img src=x>',status:'saved',database_item:true,note:'Stored in the rate.'},{name:'CUSTOMER',label:'Customer',status:'parent_linked',database_item:true,note:'Copied from selected parent.'},{name:'AUDIT',label:'Audit',status:'pending',database_item:true,note:'Audit event needs mapping.'},{name:'NEXT',label:'Next '+String.fromCodePoint(0x1F7E2).repeat(80),status:'control',database_item:false,note:'Navigation control.'}],limited:true},{block:'OTHER_RATE',counts:{saved:3,parent_linked:0,pending:0,control:0},items:[],limited:true}],limited:true}}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Which fields does this rate save?').click();await page.getByText('Saved: 2 · Parent-linked only: 1 · Pending: 1 · Controls: 1').waitFor();await page.getByText('Linked from the parent only').waitFor();await page.getByText(/Audit event needs mapping/).waitFor();await page.getByText('Screen controls').waitFor();assert.equal(await page.getByText('Totals include fields omitted from this view.').count(),2);await page.getByText('Saved: 3 · Parent-linked only: 0 · Pending: 0 · Controls: 0').waitFor();await page.getByText('Some rate workspaces are omitted.').waitFor();assert.equal(await page.locator('.xml-mapping-run img').count(),0);assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await page.screenshot({path:path.join(output,'rate-field-coverage-mobile.png'),fullPage:true});
 for(const change of ['counts','note','limit']){await page.evaluate(change=>{const w=window.f.runs[0].rate_field_coverage.workspaces[0];if(change==='counts')w.counts.saved=0;if(change==='note'){w.counts.saved=2;w.items[2].note='';}if(change==='limit'){w.items[2].note='Needs mapping.';w.limited=false;}},change);await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);}
 await page.evaluate(()=>{window.f.runs=[window.run('123e4567-e89b-42d3-a456-426614174000')];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic saved run').waitFor();assert.equal(await page.getByText('Which fields does this rate save?').count(),0);
 // Numeric input mapping is per saved run, with source notes shown as text.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),rate_numbers:{items:[{block:'RATE',item:'PRICE',label:'Price',stored:true,note:'Saved as a number.'},{block:'RATE',item:'TAX',label:'Tax <img src=x>',stored:false,note:'Source rule needs review.'}],limited:true}}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic saved run').waitFor();await page.getByText('Numeric inputs in the rate editor').click();await page.getByText(/Included in saved rate values/).waitFor();await page.getByText(/Not included in saved rate values/).waitFor();await page.getByText('Some numeric input details are omitted.').waitFor();assert.equal(await page.locator('.xml-mapping-run img').count(),0);await page.screenshot({path:path.join(output,'rate-numbers-mobile.png'),fullPage:true});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.evaluate(()=>{window.f.runs[0].rate_numbers.items[0].stored='yes';});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Parent copies are saved-run details, and unlinked behavior remains explicit.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),parent_rates:{items:[{child:'RATE',parent:'CUSTOMER',linked:true,fields:[{parent:'CUSTOMER.ID',child:'RATE.CUSTOMER_ID'},{parent:'CUSTOMER.BRANCH',child:'RATE.BRANCH'}],note:'Selected parent values.'},{child:'OTHER <img src=x>',parent:'CUSTOMER',linked:false,fields:[],note:'Source behavior needs mapping.'}],limited:true}}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Parent values on saved rates').click();await page.getByText('CUSTOMER.ID → RATE.CUSTOMER_ID').waitFor();await page.getByText('CUSTOMER.BRANCH → RATE.BRANCH').waitFor();await page.getByText(/Parent values still need mapping/).waitFor();await page.getByText('Some parent value details are omitted.').waitFor();assert.equal(await page.locator('.xml-mapping-run img').count(),0);assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await page.screenshot({path:path.join(output,'parent-rates-mobile.png'),fullPage:true});
 for(const invalid of [{items:[],limited:false},{items:[{child:'RATE',parent:'CUSTOMER',linked:true,fields:[],note:''}],limited:false},{items:[{child:' ',parent:'CUSTOMER',linked:false,fields:[],note:''}],limited:false},{items:[{child:'RATE',parent:'CUSTOMER',linked:false,fields:[],note:'x'.repeat(601)}],limited:false},{items:[{child:'RATE',parent:'CUSTOMER',linked:false,fields:Array(5).fill({parent:'A',child:'B'}),note:''}],limited:false}]){await page.evaluate(value=>{window.f.runs[0].parent_rates=value;},invalid);await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);}
 await page.evaluate(()=>{window.f.runs=[window.run('123e4567-e89b-42d3-a456-426614174000')];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic saved run').waitFor();assert.equal(await page.getByText('Parent values on saved rates').count(),0);
 // Classified details are source-specific; older runs remain readable without gap fields.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),gaps_available:true,gap_summary:{engine_mapping:1,engine_context:0,missing_source:0,review_required:0},gaps:[{source_unit_id:'unit-1',source_name:'CHECK_TOTAL',source_file:'sample.xml',source_line:42,category:'engine_mapping',reason:'unmapped',message:'This calculation needs a FOX mapping.',next_action:'Add a mapping.',owner:'FOX_ENGINE'}]}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Not yet converted: 1',{exact:false}).waitFor();await page.getByText('FOX mapping: 1',{exact:false}).waitFor();await page.getByText('Why units are not yet converted').click();await page.getByText('sample.xml, line 42',{exact:false}).waitFor();await page.getByText('Next action: Add a mapping. · Owner: FOX team').waitFor();
 await page.setViewportSize({width:1200,height:900});await page.screenshot({path:path.join(output,'classified-desktop.png'),fullPage:true});await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await page.screenshot({path:path.join(output,'classified-mobile.png'),fullPage:true});
 await page.evaluate(()=>{window.f.runs[0].gap_summary.engine_mapping=2;});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 await page.evaluate(()=>{window.f.runs=[window.run('123e4567-e89b-42d3-a456-426614174000')];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic saved run').waitFor();assert.equal(await page.getByText('Why units are not yet converted').count(),0);assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),1);
 // Read-only relationship and review-code counts are separate from converted units.
 await page.evaluate(()=>{window.f.mode='normal';window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),context_summary:{relations_generated:2,relations_not_converted:0,assignments_generated_unwired:1}}];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText(/Read-only relationship views: 2/).waitFor();await page.getByText(/Assignment rules encoded, event wiring pending: 1/).waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),1);
 await page.evaluate(()=>{window.f.runs[0].context_summary.assignments_generated_unwired=2;});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Review rules remain unconverted, and malformed/overlapping totals are rejected.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),policy_summary:{rules_generated_unwired:1}}];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText(/Policy rules encoded, event wiring pending: 1/).waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),1);await page.screenshot({path:path.join(output,'policy-mobile.png'),fullPage:true});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.evaluate(()=>{window.f.runs[0].context_summary={relations_generated:0,relations_not_converted:0,assignments_generated_unwired:1};});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Connected draft checks are generated artifacts, never installed-runtime proof.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),buffer_summary:{record_validation_flows:1}}];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText(/Connected draft-record checks: 1/).waitFor();await page.getByText(/Installed APEX runtime verification is still pending/).waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),1);await page.screenshot({path:path.join(output,'draft-mobile.png'),fullPage:true});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await page.evaluate(()=>{window.f.runs[0].buffer_summary.record_validation_flows=3;});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Only an actual saved write-event summary advertises synthetic persistence.
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),synthetic_save_summary:{screens:1,before_write_events:2}}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText(/Save is available on 1 synthetic draft screen/).waitFor();
 await page.evaluate(()=>{window.f.runs[0].synthetic_save_summary.screens=3;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByRole('alert').waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Generated source lookups retain a disabled datasource prerequisite.
 await page.evaluate(()=>{
  window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),
    item_validation_summary:{wired:1,partial:0,encoded_only:0},
    interface_summary:{records:8,csv_available:true,json_available:true,size_limited:false,detail_limited:false}}];
 });await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText(/Connected field validations: 1/).waitFor();
 assert.equal(await page.getByRole('link',{name:'Download interface register (CSV)'}).getAttribute('href'),
   '/api/projects/'+pid+'/xml-mapping/runs/'+rid+'/interfaces.csv');
 await page.evaluate(()=>{window.f.runs[0].interface_summary={records:8,csv_available:false,json_available:true,size_limited:true,detail_limited:true};});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText(/Some call sites or helper paths exceed/).waitFor();
 assert.equal(await page.getByRole('link',{name:'Download interface register (CSV)'}).count(),0);
 await page.evaluate(()=>{window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),lookup_summary:{generated_lookup_handlers:1,original_reads_enabled:false}}];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText(/Source lookup handlers generated: 1/).waitFor();await page.getByText(/Original database reads are disabled until/).waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),1);
 await page.evaluate(()=>{window.f.runs[0].lookup_summary.original_reads_enabled=true;});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Malformed history cannot display a download or unlock a retained request.
 await page.evaluate(({pid,hash,sid})=>{window.f.mode='malformed';sessionStorage.setItem('fox.xml-mapping.uncertain:'+JSON.stringify([pid,hash,sid]),'123e4567-e89b-42d3-a456-426614174000');},{pid,hash,sid});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);assert.equal(await page.evaluate(()=>sessionStorage.length),1);
 // The whole workbench opens on Upload while Convert is unmounted, retaining the fence.
 await page.evaluate(()=>window.showWorkbench());await page.getByText('Check the mapping request first.').waitFor();assert.equal(await page.getByLabel('Select a saved source version').isDisabled(),true);assert.equal(await page.getByLabel('Choose project source files').isDisabled(),true);assert.equal(await page.getByRole('button',{name:'Refresh',exact:true}).isDisabled(),false);
 await page.reload();await page.addStyleTag({content:css});await page.addScriptTag({content:js});await page.evaluate(()=>window.showWorkbench());await page.getByText('Check the mapping request first.').waitFor();assert.equal(await page.getByLabel('Choose project source files').isDisabled(),true);
 // Stalled GET finishes at deadline, permits manual refresh.
 await page.evaluate(()=>{window.f.mode='stallget';window.showMapping();});await page.clock.fastForward(8100);await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('button',{name:'Refresh mapping status'}).isDisabled(),false);
 // Stalled POST retains UUID, performs a GET only and never retries POST.
 await page.evaluate(()=>window.showWorkbench());await page.getByText('Synthetic project').waitFor();await page.evaluate(()=>{sessionStorage.clear();window.f.mode='normal';window.f.runs=[];window.showMapping();});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic fixture').waitFor();await page.getByLabel(consent,{exact:true}).check();await page.evaluate(()=>{window.f.mode='stallpost';});await start.click();assert.equal(await start.isDisabled(),true);await page.clock.fastForward(90100);await page.getByText(/previous request outcome is unknown/i).waitFor();assert.equal(await page.evaluate(()=>sessionStorage.length),1);assert.equal(await page.evaluate(()=>window.f.posts),1);assert.equal(await start.isDisabled(),true);
 await page.evaluate(()=>{window.f.mode='normal';window.f.runs=[window.run(window.f.request)];});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic saved run').waitFor();assert.equal(await page.evaluate(()=>sessionStorage.length),0);assert.equal(await page.evaluate(()=>window.f.posts),1);
 await page.evaluate(({pid,hash,sid})=>{sessionStorage.setItem('fox.xml-mapping.uncertain:'+JSON.stringify([pid,hash,sid]),'123e4567-e89b-42d3-a456-426614174000');window.f.runs=[{...window.run(window.f.request),request_id:null,selected_source_set_id:null,state:'ATTENTION',message:'Saved evidence needs attention',current_source:false,format_validated:false,generated_units:null,unsupported_units:null,total_units:null,package_sha256:null,download_url:null}];},{pid,hash,sid});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Saved evidence needs attention').waitFor();assert.equal(await page.evaluate(()=>sessionStorage.length),1);assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 // Confirmed non-admission releases only this request; it never auto-resubmits.
 await page.evaluate(()=>window.showWorkbench());await page.getByText('Synthetic project').waitFor();await page.evaluate(()=>{sessionStorage.clear();window.f.runs=[];window.f.mode='normal';window.showMapping();});await page.getByText('Synthetic fixture').waitFor();await page.getByLabel(consent,{exact:true}).check();const postsBefore=await page.evaluate(()=>window.f.posts);await page.evaluate(()=>{window.f.mode='reject409';});await start.click();await page.waitForFunction(()=>sessionStorage.length===0);await page.getByText('Synthetic fixture').waitFor();await page.waitForTimeout(50);assert.equal(await start.isDisabled(),false);assert.equal(await page.evaluate(()=>window.f.posts),postsBefore+1);
 // A delayed accepted POST must not clear a newer retained request UUID.
 await page.evaluate(()=>{window.f.mode='delayedpost';});await start.click();await page.waitForFunction(()=>Boolean(window.f.releasePost));await page.evaluate(({pid,hash,sid})=>{sessionStorage.setItem('fox.xml-mapping.uncertain:'+JSON.stringify([pid,hash,sid]),'123e4567-e89b-42d3-a456-426614174099');window.f.releasePost();},{pid,hash,sid});await page.getByText('Synthetic saved run').waitFor();assert.equal(await page.evaluate(()=>sessionStorage.getItem(sessionStorage.key(0))),'123e4567-e89b-42d3-a456-426614174099');
 // An active-run timer cannot supersede a manual scope refresh and strand loading.
 await page.evaluate(()=>window.showWorkbench());await page.getByText('Synthetic project').waitFor();await page.evaluate(()=>{sessionStorage.clear();window.f.mode='normal';window.f.runs=[{...window.run('123e4567-e89b-42d3-a456-426614174000'),state:'PROCESSING',message:'Synthetic processing',format_validated:false,generated_units:null,unsupported_units:null,total_units:null,download_url:null,package_sha256:null}];window.showMapping();});await page.getByText('Synthetic processing').waitFor();await page.evaluate(()=>{window.f.mode='delayedget';window.f.releaseGet=null;});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.waitForFunction(()=>Boolean(window.f.releaseGet));const getCount=await page.evaluate(()=>window.f.getCount);await page.clock.fastForward(3100);assert.equal(await page.evaluate(()=>window.f.getCount),getCount);await page.evaluate(()=>{window.f.mode='normal';window.f.releaseGet();});await page.waitForTimeout(50);assert.equal(await page.getByRole('button',{name:'Refresh mapping status'}).isDisabled(),false);
 await page.evaluate(({pid,sid})=>window.showMapping({project_id:pid,source_hash:'f'.repeat(64),selected_source_set_id:sid}),{pid,sid});await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);// Output reads the same saved mapping result and never starts another generation.
 await page.evaluate(()=>{sessionStorage.clear();window.f.mode='normal';window.f.runs=[window.run('123e4567-e89b-42d3-a456-426614174000')];window.showWorkbench();});
 await page.getByRole('button',{name:'Review selected form'}).waitFor();
 const postsBeforeOutput=await page.evaluate(()=>window.f.posts);
 await page.evaluate(()=>window.showWorkbench([{...window.f.runs[0],selected_source_set_id:'ss-'+'3'.repeat(32),current_source:false}]));
 assert.equal(await page.getByRole('button',{name:'View saved output'}).count(),0);
 await page.evaluate(()=>window.showWorkbench([{...window.f.runs[0],state:'PROCESSING',message:'In progress',format_validated:false,generated_units:null,unsupported_units:null,total_units:null,download_url:null,package_sha256:null}]));
 await page.getByRole('button',{name:'Check conversion status'}).waitFor();
 await page.evaluate(()=>window.showWorkbench(window.f.runs));
 await page.getByRole('button',{name:'View saved output',exact:true}).click();
 await page.getByRole('region',{name:'APEX project output',exact:true}).waitFor();
 await page.getByText('Synthetic saved run').waitFor();
 assert.equal(await page.getByText('Other APEX project output will appear here').count(),0);
 // Saved generated actions are guidance, not evidence of runtime or business acceptance.
 assert.equal(await page.getByText(/Try the sample records/).count(),0);
 await page.evaluate(()=>{window.f.runs[0].workspace_examples=[
  {kind:'draft',parent_page:1,detail_page:2,launcher_page:null,editor_page:7500,catalog_count:0},
  {kind:'rate',parent_page:5,detail_page:8,launcher_page:8904,editor_page:8900,catalog_count:3}]});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Try the sample records (2 workflows)').click();
 await page.getByText(/On page 8900, try the 3 lists/).waitFor();
 await page.getByText('Validate draft records',{exact:true}).waitFor();
 for(const width of [1200,390]){
  await page.setViewportSize({width,height:844});
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  await page.getByText('Try the sample records (2 workflows)').locator('..').screenshot({path:path.join(output,'workspace-examples-'+width+'.png')});
 }
 await page.evaluate(()=>{window.f.runs[0].workspace_examples[0].editor_page=1;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByRole('alert').waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 await page.evaluate(()=>{delete window.f.runs[0].workspace_examples;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Synthetic saved run').waitFor();
 assert.equal(await page.getByText(/Check for setup conflicts/).count(),0);
 await page.evaluate(()=>{window.f.runs[0].setup_table_count=54;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Check for setup conflicts (54 tables)').click();
 const check=page.getByRole('link',{name:'Download setup check'});
 assert.equal(await check.getAttribute('href'),`/api/projects/${pid}/xml-mapping/runs/${rid}/check-setup.sql`);
 await page.getByText(/The check covers names only/).waitFor();
 for(const invalidCount of [0,257,1.1,'54']){
  await page.evaluate(n=>{window.f.runs[0].setup_table_count=n;},invalidCount);
  await page.getByRole('button',{name:'Refresh mapping status'}).click();
  await page.getByRole('alert').waitFor();
  assert.equal(await check.count(),0);
 }
 await page.evaluate(()=>{delete window.f.runs[0].setup_table_count;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByText('Synthetic saved run').waitFor();
 assert.equal(await page.getByRole('region',{name:'Project forms'}).count(),0);
 await page.evaluate(()=>{window.f.runs[0].project_forms=[{label:'Orders',page:1},{label:'Shipments',page:5}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 const projectForms=page.getByRole('region',{name:'Project forms'});
 await projectForms.getByText('2 forms in one APEX application').waitFor();
 await projectForms.getByText('Shipments · Page 5').waitFor();
 for(const width of [1200,390]){
  await page.setViewportSize({width,height:844});
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  await projectForms.screenshot({path:path.join(output,'project-forms-'+width+'.png')});
 }
 await page.evaluate(()=>{window.f.runs[0].project_forms[1].page=1;});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 await page.getByRole('alert').waitFor();
 assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 await page.evaluate(()=>{delete window.f.runs[0].project_forms;});
 await page.setViewportSize({width:1200,height:900});
 await page.evaluate(()=>{window.f.runs[0].generated_actions=[{kind:'parent_detail_total',form:'ORDERS',screen:'ORDERS',field:'TOTAL',related_screen:'LINES',related_field:'AMOUNT',page:10,destination:10,edit:{details:11,editor:8700},example_keys:'ABD'},{kind:'selected_detail_filter',form:'ORDERS',screen:'LINES',field:'ORDER_ID',related_screen:'ORDERS',related_field:'ID',page:20,destination:21,example_keys:'abd'}];});
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 const actions=page.getByText('What to try in APEX (2)');await actions.waitFor();await actions.focus();await page.keyboard.press('Enter');
 await page.getByText(/With no matching details, the total should be zero/).waitFor();await page.getByText(/The original report remains unfiltered/).waitFor();
 await page.getByText(/They have not been runtime verified or accepted by the business/).waitFor();
 await page.getByText(/Open related records on page 11/).waitFor();
 await page.getByText('Save amount',{exact:true}).waitFor();
 await page.getByText(/try A, B and D. Expect totals of 10, 25 and 0/).waitFor();
 await page.getByText(/try a, b and d. Expect 2, 1 and 0 matching rows/).waitFor();
 const guide=actions.locator('..');
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
 await guide.screenshot({path:path.join(output,'generated-actions-desktop.png')});
 await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await guide.screenshot({path:path.join(output,'generated-actions-mobile.png')});
 for(const invalid of [[{kind:'parent_detail_total',form:'ORDERS',screen:'ORDERS',field:'TOTAL',related_screen:'LINES',related_field:'AMOUNT',page:10,destination:10,edit:{details:11,editor:11}}],[{kind:'parent_detail_total',form:'ORDERS',screen:'ORDERS',field:'TOTAL',related_screen:'LINES',related_field:'AMOUNT',page:10,destination:10,example_keys:'XYZ'}],[],[{kind:'parent_detail_total',form:'ORDERS',screen:'ORDERS',field:'TOTAL',related_screen:'LINES',related_field:'AMOUNT',page:10,destination:11}],[{kind:'selected_detail_filter',form:' ',screen:'LINES',field:'ID',related_screen:'ORDERS',related_field:'ID',page:20,destination:21}],[{kind:'selected_detail_filter',form:'ORDERS',screen:'LINES',field:'ID',related_screen:'ORDERS',related_field:'ID',page:20,destination:21,extra:true}],Array(3).fill({kind:'selected_detail_filter',form:'ORDERS',screen:'LINES',field:'ID',related_screen:'ORDERS',related_field:'ID',page:20,destination:21})]){
  await page.evaluate(invalid=>{window.f.runs[0].generated_actions=invalid;},invalid);await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 }
 await page.evaluate(()=>{delete window.f.runs[0].generated_actions;});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic saved run').waitFor();assert.equal(await page.getByText(/What to try in APEX/).count(),0);
 // Saved text metadata is independently bounded, and describes synthetic output only.
 const textEdit={form:'ORDERS',parent:'ORDERS',screen:'LINES',field:'NOTE',page:10,details:11,editor:12,max_bytes:100,examples:true,selector:null};
 const otherEdit={...textEdit,field:'DESCRIPTION',page:20,details:21,editor:22,selector:23,examples:false};
 await page.evaluate(edits=>{window.f.runs[0].saved_text_edits=edits;},[textEdit,otherEdit,{...otherEdit,field:'COMMENT'}]);
 await page.getByRole('button',{name:'Refresh mapping status'}).click();
 const textGuide=page.getByText('How to try saved text in APEX (3)');await textGuide.waitFor();await textGuide.focus();await page.keyboard.press('Enter');
 await page.getByText(/Synthetic test data only/).waitFor();await page.getByText(/does not establish trigger parity/).waitFor();
 assert.equal(await page.getByText('View related records',{exact:true}).count(),1);assert.equal(await page.getByText('Choose related records',{exact:true}).count(),2);
 assert.equal(await page.getByText('Edit text',{exact:true}).count(),3);assert.equal(await page.getByText('Save text',{exact:true}).count(),3);assert.equal(await page.getByText('Try example keys A and B.').count(),1);
 await page.setViewportSize({width:1200,height:900});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await textGuide.locator('..').screenshot({path:path.join(output,'saved-text-desktop.png')});
 await page.setViewportSize({width:390,height:844});assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));await textGuide.locator('..').screenshot({path:path.join(output,'saved-text-mobile.png')});
 for(const invalid of [[],Array(51).fill(textEdit),null,[{...textEdit,extra:true}],[{...textEdit,field:' '}],[{...textEdit,form:'x'.repeat(129)}],[{...textEdit,page:0}],[{...textEdit,details:100000}],[{...textEdit,editor:1.5}],[{...textEdit,selector:10}],[{...textEdit,editor:11}],[{...textEdit,max_bytes:0}],[{...textEdit,max_bytes:4001}],[{...textEdit,examples:'true'}],[{...textEdit,selector:undefined}]]){
  await page.evaluate(invalid=>{window.f.runs[0].saved_text_edits=invalid;},invalid);await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).count(),0);
 }
 await page.evaluate(edit=>{window.f.runs[0]={...window.f.runs[0],saved_text_edits:[edit],state:'PROCESSING',format_validated:false,generated_units:null,unsupported_units:null,total_units:null,download_url:null,package_sha256:null};},textEdit);await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByRole('alert').waitFor();
 await page.evaluate(()=>{window.f.runs[0]=window.run('123e4567-e89b-42d3-a456-426614174000');});await page.getByRole('button',{name:'Refresh mapping status'}).click();await page.getByText('Synthetic saved run').waitFor();assert.equal(await page.getByText(/How to try saved text/).count(),0);
 assert.equal(await page.getByRole('checkbox').count(),0,'Output cannot consent to another generation');assert.equal(await page.getByRole('link',{name:'Download native APEXlang package'}).getAttribute('href'),`/api/projects/${pid}/xml-mapping/runs/${rid}/download`);assert.equal(await page.evaluate(()=>window.f.posts),postsBeforeOutput);await page.screenshot({path:path.join(output,'same-output-mobile.png'),fullPage:true});assert.deepEqual(errors,[]);
 }finally{await browser.close();}
});
