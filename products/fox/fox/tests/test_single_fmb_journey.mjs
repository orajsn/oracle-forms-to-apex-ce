// Modeled browser regression of the real preparation component. No Oracle/API proof.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,writeFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import path from 'node:path';

const root=fileURLToPath(new URL('../',import.meta.url));
const enabled=process.env.FOX_UI_BROWSER==='1';
const hash='a'.repeat(64), adoptedHash='b'.repeat(64);
// Drag events must carry real browser File objects, not a mocked files property.
async function dropFiles(page,files){
 const transfer=await page.evaluateHandle(specs=>{const data=new DataTransfer();for(const {name,size=24} of specs)data.items.add(new File([new Uint8Array(size)],name,{type:'application/octet-stream'}));return data;},files);
 try{await page.locator('[data-fox-fmb-drop]').dispatchEvent('drop',{dataTransfer:transfer});}finally{await transfer.dispose();}
}
test('single FMB: bounded read-only polling, once-only adoption and safe recovery',{skip:!enabled,timeout:90000},async()=>{
 const modules=path.resolve(process.env.FOX_TEST_NODE_MODULES);
 const runtime=createRequire(path.join(modules,'../package.json'));
 const dependencies=createRequire(path.join(path.resolve(process.env.FOX_UI_NODE_MODULES??modules),'../package.json'));
 const {chromium}=runtime('playwright'),{build}=dependencies('esbuild');
 const out=path.resolve(process.env.FOX_TEST_EVIDENCE_DIR);
 await mkdir(out,{recursive:false});
 const entry=`import React,{useState} from 'react';import{createRoot}from'react-dom/client';import Workbench from './web/ProjectWorkbench';import './web/style.css';function Harness(){const[source,setSource]=useState({project_id:'synthetic-p',source_hash:'${hash}',selected_source_set_id:null});return <Workbench exportOnly={true} project={{id:'synthetic-p',name:'Single FMB synthetic QA',customer:'Isolated QA'}} source={source} plan={null} runs={[]} capabilities={{upload:{enabled:true}}} processingNotice="" onUpload={async(files,mode,context)=>{window.sent=(window.sent||[]).concat({names:files.map(f=>f.name),mode,source:context.source_hash});const refreshed_binding={...source,source_hash:'${'e'.repeat(64)}',selected_source_set_id:'ss-${'f'.repeat(32)}'};setSource(refreshed_binding);return {status:'confirmed',refreshed_binding};}} onRefresh={async()=>{window.refreshCount=(window.refreshCount??0)+1;if(window.refreshFails)return{status:'unconfirmed'};setSource({project_id:'synthetic-p',source_hash:window.refreshMismatch?'${hash}':'${adoptedHash}',selected_source_set_id:'ss-${'d'.repeat(32)}'});return{status:'confirmed',safe_to_continue:true,refreshed_binding:{project_id:'synthetic-p',source_hash:window.refreshMismatch?'${hash}':'${adoptedHash}',selected_source_set_id:'ss-${'d'.repeat(32)}'}};}}/>;}createRoot(document.getElementById('root')).render(<Harness/>);`;
 const built=await build({stdin:{contents:entry,resolveDir:root,loader:'tsx'},nodePaths:[modules,path.resolve(process.env.FOX_UI_NODE_MODULES??modules)],bundle:true,write:false,outfile:'preview.js',format:'iife',platform:'browser',logLevel:'silent'});
 const js=built.outputFiles.find(f=>f.path.endsWith('.js')).text,css=built.outputFiles.find(f=>f.path.endsWith('.css')).text;
 const browser=await chromium.launch({channel:'msedge',headless:true});
 const receipts=[];
 async function scenario(name,run,options={}){
  const context=await browser.newContext({viewport:{width:1440,height:1000},reducedMotion:'reduce'});
  const page=await context.newPage(),errors=[],calls=[];
  let state='QUEUED',id='',getFailure=false,uncertain=false,stale=false,malformed=false,adoptionReject=false,uploadGate=null,releaseUpload=()=>{};
  const reviews=Object.fromEntries(['overridden','all','effective'].map(v=>[v,{finding_count:0,findings:[],findings_truncated:false}]));
  const makeJob=()=>({job_id:id,name:'synthetic.fmb',status:state,preparation_mode:'development_preserve',credential_review:reviews,source_set_sha256:stale?'c'.repeat(64):hash,selected_source_set_id:null,model_submission_allowed:false,business_accepted:false});
  const fixtureJob=overrides=>({...makeJob(),job_id:'native-retained',status:'PREPARED_DEVELOPMENT_REVIEW_REQUIRED',...overrides});
  if(options.pendingId)await context.addInitScript(pending=>{
   sessionStorage.setItem('fox-native-preparation-pending:synthetic-p',pending);
   sessionStorage.setItem('fox-native-preparation-pending:another-project','native-other-project');
  },options.pendingId);
  page.on('pageerror',e=>errors.push(e.message));
  await page.clock.install();
  await page.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url());
   if(url.href==='http://localhost/')return route.fulfill({contentType:'text/html',body:'<div id="root"></div>'});
   calls.push({method:req.method(),path:url.pathname,...(req.method()==='POST'?{body:req.postData()}: {})});
   if(url.pathname==='/api/projects/synthetic-p/xml-mapping'&&req.method()==='GET'){
    const revised=await page.evaluate(()=>Boolean(window.sent));
    const source_hash=revised?'e'.repeat(64):adoptedHash,source_binding='1'.repeat(64);
    const form_review={source_hash,source_binding,total:1,modules:[{file:'order.xml',name:'ORDERS',kind:'FormModule',blocks:1,items:3,triggers:1,reference_count:1,
      references:[{kind:'library',name:'PRICES',block:null,item:null,event:null,status:revised?'present':'not_supplied'}]}]};
    return route.fulfill({json:{project_id:'synthetic-p',source_hash,selected_source_set_id:'ss-'+(revised?'f':'d').repeat(32),
      source_binding,catalog_sha256:'2'.repeat(64),available:true,reason:null,source_count:revised?2:1,code_unit_count:1,scope_notice:'Synthetic fixture',runs:[],form_review}});
   }
   if(!url.pathname.startsWith('/api/projects/synthetic-p/native-preparations'))return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({detail:'Unconfigured synthetic route'})});
   const json=(body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
   if(req.method()==='POST'&&url.pathname.endsWith('/adopt'))return adoptionReject?json({detail:'Source version changed; refresh first.'},409):json({adopted:true,already_adopted:false,source_hash:adoptedHash,selected_source_set_id:'ss-'+'d'.repeat(32),processing_approved:false});
   if(req.method()==='POST'){
    id=req.postData().match(/name="request_id"\r\n\r\n([^\r]+)/)?.[1];assert.ok(id,'request identity retained');
    if(uploadGate)await uploadGate;
    return uncertain?route.abort('connectionfailed'):json(makeJob(),202);
   }
   if(getFailure)return json({detail:'Synthetic status service unavailable.'},503);
   if(options.jobs&&url.pathname.endsWith('/native-preparations'))return json({enabled:true,formats:['.fmb'],max_file_bytes:20971520,preparation_modes:['development_preserve','legacy_masked'],jobs:options.jobs.map(fixtureJob),model_processing_started:false});
   if(options.pendingId&&url.pathname.endsWith(`/${options.pendingId}`))return options.exactUnavailable?json({detail:'Synthetic retained request unavailable.'},503):json(fixtureJob({job_id:options.exactId??options.pendingId}));
   if(malformed)return json({enabled:true,jobs:[{...makeJob(),business_accepted:true}],model_processing_started:false,formats:['.fmb'],max_file_bytes:20971520});
   return json(url.pathname.endsWith('/native-preparations')?{enabled:true,formats:['.fmb'],max_file_bytes:20971520,preparation_modes:['development_preserve','legacy_masked'],jobs:id?[makeJob()]:[],model_processing_started:false}:makeJob());
  });
  try{
   await page.goto('http://localhost/');await page.addStyleTag({content:css});await page.addScriptTag({content:js});
   await page.getByLabel('Forms FMB file').or(page.getByRole('button',{name:'Next',exact:true})).first().waitFor();
   const h={page,calls,holdUpload:()=>{uploadGate=new Promise(resolve=>{releaseUpload=resolve;});},releaseUpload:()=>releaseUpload(),postCount:()=>calls.filter(c=>c.method==='POST').length,getCount:()=>calls.filter(c=>c.method==='GET').length,set:values=>{if('state'in values)state=values.state;if('getFailure'in values)getFailure=values.getFailure;if('uncertain'in values)uncertain=values.uncertain;if('stale'in values)stale=values.stale;if('malformed'in values)malformed=values.malformed;if('adoptionReject'in values)adoptionReject=values.adoptionReject;},upload:async()=>{await page.getByLabel('Forms FMB file').setInputFiles({name:'synthetic.fmb',mimeType:'application/octet-stream',buffer:Buffer.from('SYNTHETIC_NOT_ORACLE_BINARY')});await page.getByRole('button',{name:'Prepare FMB',exact:true}).click();}};
   await run(h);
   assert.deepEqual(errors,[]);
   assert.equal(calls.some(c=>c.method!=='GET'&&c.method!=='POST'),false);
   assert.equal(calls.some(c=>/\/(runs|generate|approve|accept)$/.test(c.path)),false);
   await page.screenshot({path:path.join(out,`${name}.png`),fullPage:true});
   receipts.push({name,passed:true,scope:'modeled-browser-real-component',calls,page_errors:errors});
  }catch(e){await page.screenshot({path:path.join(out,`${name}-failure.png`),fullPage:true}).catch(()=>{});receipts.push({name,passed:false,error:String(e.stack??e),calls,page_errors:errors});throw e;}
  finally{releaseUpload();await context.close();await writeFile(path.join(out,'receipts.json'),JSON.stringify(receipts,null,2));}
 }
 try{
  await scenario('resume-exact-pending-omitted-from-list',async h=>{
   const {page}=h;
   await page.waitForFunction(()=>sessionStorage.getItem('fox-native-preparation-pending:synthetic-p')===null);
   assert.ok(h.calls.some(c=>c.method==='GET'&&c.path.endsWith('/native-retained')),'mount checks retained exact ID even when list omits it');
   assert.equal(await page.evaluate(()=>sessionStorage.getItem('fox-native-preparation-pending:another-project')),'native-other-project','recovery preserves another project safety record');
   await page.getByRole('button',{name:'Next',exact:true}).waitFor();
   assert.equal(await page.getByRole('button',{name:'Next',exact:true}).isEnabled(),true);
   assert.equal(h.postCount(),0,'reopening neither uploads nor adopts');
   assert.equal(await page.getByRole('region',{name:'Convert the project',exact:true}).count(),0,'reopening never advances automatically');
  },{pendingId:'native-retained',jobs:[]});
  for(const failure of ['mismatch','unavailable'])await scenario(`resume-pending-${failure}`,async h=>{
   const {page}=h;
   await page.getByRole('alert').waitFor();
   assert.ok(h.calls.some(c=>c.method==='GET'&&c.path.endsWith('/native-retained')),'mount attempted exact retained status');
   assert.equal(await page.evaluate(()=>sessionStorage.getItem('fox-native-preparation-pending:synthetic-p')),'native-retained','unconfirmed exact status cannot clear pending identity');
   assert.equal(await page.getByLabel('Forms FMB file').isDisabled(),true);
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true);
   const next=page.getByRole('button',{name:'Next',exact:true});
   for(let i=0;i<await next.count();i++)assert.equal(await next.nth(i).isDisabled(),true,'list-ready result cannot bypass uncertain recovery');
   const check=page.getByRole('button',{name:'Check preparation status',exact:true});
   assert.equal(await check.isEnabled(),true,'explicit read-only status check remains available');
   const before=h.calls.filter(c=>c.method==='GET'&&c.path.endsWith('/native-retained')).length;
   const lookup=page.waitForResponse(r=>r.request().method()==='GET'&&new URL(r.url()).pathname.endsWith('/native-retained'));
   await check.click();await lookup;await page.getByRole('alert').waitFor();
   assert.ok(h.calls.filter(c=>c.method==='GET'&&c.path.endsWith('/native-retained')).length>before,'explicit check retries only status');
   await dropFiles(page,[{name:'must-not-replace.fmb'}]);
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true);
   assert.equal(h.postCount(),0,'unconfirmed status never replays any mutation');
  },{pendingId:'native-retained',jobs:[{job_id:'native-list-ready'}],exactId:failure==='mismatch'?'native-wrong-id':undefined,exactUnavailable:failure==='unavailable'});
  await scenario('resume-current-before-history',async h=>{
   const {page}=h;
   const next=page.getByRole('button',{name:'Next',exact:true});
   await next.waitFor();assert.equal(await next.count(),1,'only leading current ready job offers Next');
   assert.equal(await next.isEnabled(),true);
   assert.match(await next.locator('..').innerText(),/current-ready\.fmb/,'current result is primary despite earlier list entries');
   const history=page.locator('details').filter({has:page.locator('summary').filter({hasText:/^Earlier preparations \(4\)$/})});
   assert.equal(await history.count(),1);
   assert.equal(await history.evaluate(el=>el.open),false,'history starts collapsed');
   assert.equal(h.postCount(),0);
   await page.screenshot({path:path.join(out,'resume-desktop.png'),fullPage:true});
   await page.setViewportSize({width:390,height:844});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2),true,'resume fits a narrow screen');
   await page.screenshot({path:path.join(out,'resume-mobile.png'),fullPage:true});
   await history.locator('summary').first().click();
   for(const name of ['stale.fmb','other-version.fmb','already-adopted.fmb','older-current.fmb'])await history.getByText(name,{exact:true}).waitFor();
   assert.equal(await next.count(),1,'opening history never adds another primary Next');
   assert.equal(h.postCount(),0,'history is read-only');
  },{jobs:[{job_id:'native-stale',name:'stale.fmb',source_set_sha256:'c'.repeat(64)},{job_id:'native-other-version',name:'other-version.fmb',selected_source_set_id:'ss-'+'9'.repeat(32)},{job_id:'native-adopted',name:'already-adopted.fmb',already_adopted:true},{job_id:'native-current',name:'current-ready.fmb'},{job_id:'native-older-current',name:'older-current.fmb'}]});
  await scenario('happy-poll-next-convert',async h=>{
   const {page}=h;
   assert.equal(await page.getByRole('combobox').count(),0,'no preparation mode dropdown');
   const steps=page.getByRole('navigation',{name:'Conversion steps'});
   assert.equal(await steps.getByRole('button').count(),3);
   assert.equal(await steps.getByRole('button',{name:/Review and generate/}).isDisabled(),true);
   assert.equal(await steps.getByRole('button',{name:/Output/}).isDisabled(),true);
   assert.equal(await page.getByRole('button',{name:'Prepare an FMB',exact:true}).count(),0,'no redundant action on the upload step');
   assert.equal(await page.getByText('No saved version to select').count(),0,'no empty version picker on the upload step');
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true);
   await page.getByLabel('Forms FMB file').setInputFiles({name:'empty.fmb',mimeType:'application/octet-stream',buffer:Buffer.alloc(0)});
   await page.getByRole('alert').filter({hasText:'non-empty .fmb'}).waitFor();assert.equal(h.postCount(),0);
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true,'empty input is rejected before submission');
   await h.upload();await page.getByText('Queued for preparation',{exact:false}).waitFor();
   assert.equal(h.postCount(),1);
   const gets=h.getCount();
   h.set({state:'PREPARED_DEVELOPMENT_REVIEW_REQUIRED'});
   await page.clock.runFor(5100);
   await page.getByRole('button',{name:'Next',exact:true}).waitFor();
   assert.equal(h.calls.filter(c=>c.method==='POST'&&c.path.endsWith('/adopt')).length,0,'viewing extraction never adopts');
   assert.match(h.calls.find(c=>c.method==='POST').body,/name="preparation_mode"\r\n\r\ndevelopment_preserve/);
   assert.ok(h.getCount()>gets,'automatic refresh issued a GET');assert.equal(h.postCount(),1,'poll did not replay upload');
   await page.getByText('FOX has read your form. Choose Next to review it before generating APEX.',{exact:true}).waitFor();
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).count(),0);
   await page.getByRole('button',{name:'Choose a different FMB'}).click();
   await page.getByLabel('Forms FMB file').setInputFiles({name:'replacement.fmb',mimeType:'application/octet-stream',buffer:Buffer.from('SYNTHETIC')});
   assert.equal(await page.getByRole('button',{name:'Next',exact:true}).count(),0);
   await page.getByRole('button',{name:'Clear file'}).click();
   await page.getByRole('button',{name:'Next',exact:true}).waitFor();
   assert.equal(h.postCount(),1);
   const stopped=h.getCount();await page.clock.runFor(16000);assert.equal(h.getCount(),stopped,'terminal preparation stopped polling');
   await page.getByRole('button',{name:'Next',exact:true}).evaluate(button=>{button.click();button.click();});
   await page.getByRole('region',{name:'Convert the project',exact:true}).waitFor();
   assert.equal(await steps.getByRole('button',{name:/Review and generate/}).getAttribute('aria-current'),'step');
   await page.getByRole('region',{name:'Form review'}).waitFor();
   assert.equal(await page.getByRole('checkbox').count(),1);
   assert.equal(h.postCount(),2);assert.equal(await page.evaluate(()=>window.refreshCount),1);
   assert.equal(await page.getByRole('button',{name:'Continue to Convert',exact:true}).count(),0,'no separate continue click');
   assert.equal(await page.getByRole('button',{name:'Next',exact:true}).count(),0,'adoption leaves Upload');
   await page.getByRole('button',{name:'Upload',exact:false}).first().click();
   assert.equal(h.postCount(),2,'returning to preparation never replays adoption');
   const previousPosts=h.postCount();await page.clock.runFor(16000);assert.equal(h.postCount(),previousPosts);
   await page.setViewportSize({width:390,height:844});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  });
  await scenario('attach-and-reassess',async h=>{
   const {page}=h;
   h.set({state:'PREPARED_DEVELOPMENT_REVIEW_REQUIRED'});
   await h.upload();
   await page.getByRole('button',{name:'Next',exact:true}).click();
   const panel=page.getByRole('region',{name:'Form review'});
   await panel.locator('summary').click();
   await panel.getByText(/No matching source/).waitFor();
   const consent=page.getByRole('checkbox').first();
   await consent.check();
   await panel.getByRole('button',{name:'Add supporting files'}).click();
   await page.setViewportSize({width:390,height:844});
   const picker=page.getByLabel('Choose supporting files');
   await picker.setInputFiles({name:'bad.fmb',mimeType:'application/octet-stream',buffer:Buffer.from('SYNTHETIC')});
   const send=page.getByRole('button',{name:'Upload and review'});
   assert.equal(await send.isDisabled(),true);
   await picker.setInputFiles({name:'PRICES.pld',mimeType:'text/plain',buffer:Buffer.from('PROCEDURE price IS BEGIN NULL; END;')});
   assert.equal(await send.isEnabled(),true);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2),true);
   await page.screenshot({path:path.join(out,'supporting-mobile.png'),fullPage:true});
   await send.evaluate(b=>{b.click();b.click();});
   await panel.locator('summary').click();
   await panel.getByText(/matching source was supplied/i).waitFor();
   assert.doesNotMatch(await panel.innerText(),/No matching source/);
   assert.equal(await consent.isChecked(),false);
   assert.equal(await page.getByRole('button',{name:'Generate APEX package'}).isDisabled(),true);
   assert.deepEqual(await page.evaluate(()=>window.sent),[{names:['PRICES.pld'],mode:'direct',source:adoptedHash}]);
   assert.equal(h.postCount(),2,'no extra preparation or conversion');
  });
  await scenario('picker-replace-clear-keyboard',async h=>{
   const {page}=h,input=page.getByLabel('Forms FMB file'),prepare=page.getByRole('button',{name:'Prepare FMB',exact:true});
   await input.focus();assert.equal(await input.evaluate(el=>el===document.activeElement),true,'picker is keyboard focusable');
   const chooser=page.waitForEvent('filechooser');await page.keyboard.press('Enter');
   await (await chooser).setFiles({name:'FIRST.FMB',mimeType:'application/octet-stream',buffer:Buffer.from('FIRST_SYNTHETIC')});
   assert.equal(await prepare.isEnabled(),true,'uppercase extension accepted');assert.equal(h.postCount(),0,'picker selection does not upload');
   await input.setInputFiles({name:'replacement.fmb',mimeType:'application/octet-stream',buffer:Buffer.from('REPLACEMENT_SYNTHETIC')});
   assert.equal(h.postCount(),0,'replacement remains local');
   await page.getByText('replacement.fmb',{exact:true}).waitFor();
   await page.screenshot({path:path.join(out,'selected-desktop.png'),fullPage:true});
   await page.getByRole('button',{name:'Clear file',exact:true}).click();assert.equal(await prepare.isDisabled(),true);
   assert.equal(h.postCount(),0,'clear never posts');
   await input.setInputFiles({name:'wrong.xml',mimeType:'text/xml',buffer:Buffer.from('<not-a-form/>')});
   await page.getByRole('alert').waitFor();assert.equal(await prepare.isDisabled(),true);
   await input.setInputFiles({name:'final.FMB',mimeType:'application/octet-stream',buffer:Buffer.from('FINAL_SYNTHETIC')});
   assert.equal(await prepare.isEnabled(),true);assert.equal(await page.getByRole('alert').count(),0,'valid replacement clears input error');
   await prepare.focus();await page.keyboard.press('Enter');await page.getByText('Queued for preparation',{exact:false}).waitFor();
   assert.equal(h.postCount(),1);assert.match(h.calls.find(c=>c.method==='POST').body,/filename="final.FMB"/);
   assert.doesNotMatch(h.calls.find(c=>c.method==='POST').body,/FIRST_SYNTHETIC|REPLACEMENT_SYNTHETIC/,'cleared files never leak into upload');
  });
  await scenario('drop-validation-narrow',async h=>{
   const {page}=h,prepare=page.getByRole('button',{name:'Prepare FMB',exact:true});
   await page.setViewportSize({width:390,height:844});
   for(const files of [[{name:'wrong.xml'}],[{name:'empty.fmb',size:0}],[{name:'huge.fmb',size:20971521}],[{name:'one.fmb'},{name:'two.fmb'}],[]]){
    await dropFiles(page,[{name:'previous.fmb'}]);assert.equal(await prepare.isEnabled(),true);
    await dropFiles(page,files);await page.getByRole('alert').waitFor();
    assert.equal(await prepare.isDisabled(),true,'invalid drop clears previous valid selection');assert.equal(h.postCount(),0);
   }
   await dropFiles(page,[{name:'mobile.FMB'}]);assert.equal(await prepare.isEnabled(),true);
   assert.equal(h.postCount(),0,'drop does not start upload');
   await page.getByText('mobile.FMB',{exact:true}).waitFor();
   await page.screenshot({path:path.join(out,'selected-mobile.png'),fullPage:true});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'upload controls fit narrow screen');
   await prepare.click();await page.getByText('Queued for preparation',{exact:false}).waitFor();
   assert.equal(h.postCount(),1);assert.match(h.calls.find(c=>c.method==='POST').body,/filename="mobile.FMB"/);
  });
  await scenario('in-flight-upload-fences-selection',async h=>{
   const {page}=h;h.holdUpload();
   const sent=page.waitForRequest(req=>req.method()==='POST');await h.upload();await sent;
   assert.equal(await page.getByLabel('Forms FMB file').isDisabled(),true);
   assert.equal(await page.getByRole('button',{name:'Clear file',exact:true}).isDisabled(),true);
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true);
   await dropFiles(page,[{name:'must-not-replace.fmb'}]);assert.equal(h.postCount(),1);
   h.releaseUpload();await page.getByText('Queued for preparation',{exact:false}).waitFor();
   assert.equal(await page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true,'ignored busy drop does not become a second upload');
   assert.equal(h.postCount(),1);
  });
  await scenario('poll-budget',async h=>{
   await h.upload();await h.page.getByText('Queued for preparation',{exact:false}).waitFor();
   const before=h.getCount();
   for(let i=0;i<14;i++){await h.page.clock.runFor(5100);await h.page.getByRole('button',{name:'Check preparation status',exact:true}).isEnabled();await new Promise(resolve=>setTimeout(resolve,25));}
   const after=h.getCount();assert.ok(after>before,'automatic checks occurred');assert.ok(after-before<=12,'at most twelve automatic GET checks');
   assert.equal(h.calls.filter(c=>c.method==='GET'&&c.path.endsWith('/native-preparations')).length,1,'polling never reloads project history');
   assert.ok(h.calls.filter(c=>c.method==='GET').slice(1).every(c=>/\/native-preparations\/native-[\da-f-]+$/.test(c.path)),'automatic checks use the single request endpoint');
   await h.page.clock.runFor(30000);assert.equal(h.getCount(),after,'poll budget stops further checks');assert.equal(h.postCount(),1);
  });
  await scenario('unknown-upload',async h=>{
   h.set({uncertain:true});await h.upload();await h.page.getByText(/Upload outcome unknown/).waitFor();assert.equal(h.postCount(),1);
   assert.equal(await h.page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true);
   assert.equal(await h.page.getByLabel('Forms FMB file').isDisabled(),true,'unknown upload fences picker');
   await dropFiles(h.page,[{name:'must-not-upload.fmb'}]);
   assert.equal(await h.page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true,'unknown upload fences drop');
   assert.equal(h.postCount(),1,'drop during uncertain outcome never replays mutation');
   await h.page.getByRole('button',{name:'Check preparation status',exact:true}).click();await h.page.getByText('Queued for preparation',{exact:false}).waitFor();
   assert.equal(h.postCount(),1,'reconciliation never reuploads');
   await h.page.getByRole('button',{name:'Clear file',exact:true}).waitFor({state:'detached'});
   assert.equal(await h.page.getByRole('button',{name:'Prepare FMB',exact:true}).isDisabled(),true,'reconciled file is not offered for duplicate upload');
  });
  await scenario('stale-source',async h=>{
   h.set({state:'PREPARED_DEVELOPMENT_REVIEW_REQUIRED',stale:true});await h.upload();
   await h.page.getByText(/project source has changed/).waitFor();assert.equal(await h.page.getByRole('button',{name:'Next',exact:true}).isDisabled(),true);assert.equal(h.postCount(),1);
  });
  await scenario('poll-error-recovery',async h=>{
   await h.upload();await h.page.getByText('Queued for preparation',{exact:false}).waitFor();h.set({getFailure:true});
   await h.page.clock.runFor(5100);await h.page.getByRole('alert').waitFor();const after=h.getCount();
   await h.page.clock.runFor(16000);assert.equal(h.getCount(),after,'failed poll does not loop');assert.equal(h.postCount(),1);
   h.set({getFailure:false,state:'BLOCKED'});await h.page.getByRole('button',{name:'Check preparation status',exact:true}).click();await h.page.getByText(/Preparation blocked/).waitFor();
   assert.equal(await h.page.getByRole('button',{name:'Next',exact:true}).count(),0);
  });
  await scenario('malformed-status',async h=>{
   await h.upload();await h.page.getByText('Queued for preparation',{exact:false}).waitFor();h.set({malformed:true});
   await h.page.getByRole('button',{name:'Check preparation status',exact:true}).click();await h.page.getByRole('alert').filter({hasText:'could not be verified'}).waitFor();
   assert.equal(await h.page.getByRole('button',{name:'Next',exact:true}).count(),0);assert.equal(h.postCount(),1);
  });
  await scenario('adopt-refresh-unknown',async h=>{
   h.set({state:'PREPARED_DEVELOPMENT_REVIEW_REQUIRED'});await h.upload();await h.page.getByRole('button',{name:'Next',exact:true}).waitFor();await h.page.evaluate(()=>{window.refreshFails=true;});
   await h.page.getByRole('button',{name:'Next',exact:true}).click();
   await h.page.waitForFunction(()=>window.refreshCount===1);assert.equal(await h.page.getByRole('button',{name:'Continue to Convert',exact:true}).count(),0,'unconfirmed source refresh does not offer continue');assert.equal(h.postCount(),2);
   assert.equal(await h.page.getByRole('button',{name:'Next',exact:true}).isDisabled(),true,'unknown adoption refresh fences repeat mutation');
   assert.equal(await h.page.getByRole('region',{name:'Convert the project',exact:true}).count(),0);
  });
  await scenario('adoption-rejected',async h=>{
   h.set({state:'PREPARED_DEVELOPMENT_REVIEW_REQUIRED',adoptionReject:true});await h.upload();await h.page.getByRole('button',{name:'Next',exact:true}).click();
   await h.page.getByText('Source version changed; refresh first.',{exact:true}).waitFor();assert.equal(h.postCount(),2);
   assert.equal(await h.page.getByRole('button',{name:'Continue to Convert',exact:true}).count(),0);assert.equal(await h.page.evaluate(()=>window.refreshCount??0),0,'rejected adoption does not refresh a fictional new source');
  });
  await scenario('adopt-refresh-mismatched-binding',async h=>{
   h.set({state:'PREPARED_DEVELOPMENT_REVIEW_REQUIRED'});await h.upload();await h.page.evaluate(()=>{window.refreshMismatch=true;});await h.page.getByRole('button',{name:'Next',exact:true}).click();
   await h.page.waitForFunction(()=>window.refreshCount===1);await h.page.clock.runFor(1000);
   assert.equal(await h.page.getByRole('region',{name:'Convert the project',exact:true}).count(),0,'confirmed but mismatched refresh cannot advance');assert.equal(h.postCount(),2);
  });
  await scenario('credentials-block-next',async h=>{
   h.set({state:'CREDENTIAL_REVIEW_REQUIRED'});await h.upload();await h.page.getByText(/Possible credentials found/).waitFor();assert.equal(await h.page.getByRole('button',{name:'Next',exact:true}).count(),0);assert.equal(h.postCount(),1);
  });
 }finally{await browser.close();}
});
