// Real built UI + isolated fixture API only. SQL output is synthetic, not installable.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {once} from 'node:events';
import {mkdir, writeFile, stat} from 'node:fs/promises';
import {createRequire} from 'node:module';
import path from 'node:path';

test('built export walkthrough against isolated fixture API', {
 skip:process.env.FOX_E2E_FIXTURE!=='1', timeout:180000,
}, async()=>{
 const socket=process.env.FOX_TEST_SOCKET;
 const artifact=process.env.FOX_UI_ARTIFACT_DIR;
 const recover=process.env.FOX_E2E_RECOVERY==='1';
 assert.ok(socket&&path.isAbsolute(socket),'explicit absolute fixture socket required');
 assert.ok(artifact&&path.isAbsolute(artifact),'explicit fresh artifact directory required');
 assert.equal((await stat(socket)).isSocket(),true);
 // Fail on reuse: never replace a previous receipt or download.
 await mkdir(artifact,{recursive:false});
 const origin='http://127.0.0.1:18391';
 const requests=[],responses=[],errors=[],blocked=[],relayErrors=[];
 let browser,context,passed=false;
 const relay=http.createServer((req,res)=>{
  if(req.headers.host!=='127.0.0.1:18391'||!req.url?.startsWith('/')||req.url.startsWith('//')){
   res.writeHead(400);res.end();return;
  }
  const upstream=http.request({socketPath:socket,path:req.url,method:req.method,
   headers:{...req.headers,host:'127.0.0.1:18391'}},reply=>{
   // Do not follow or expose external redirects, including download redirects.
   const location=reply.headers.location;
   if(location&&new URL(location,origin).origin!==origin){
    blocked.push('external relay redirect');reply.resume();res.writeHead(502);res.end();return;
   }
   res.writeHead(reply.statusCode??502,reply.headers);reply.pipe(res);
  });
  upstream.on('error',error=>{relayErrors.push(error.code??'relay error');
   if(!res.headersSent)res.writeHead(502);res.end();});
  req.on('aborted',()=>upstream.destroy());req.pipe(upstream);
 });
 relay.listen(18391,'127.0.0.1');
 try{
  await once(relay,'listening');
  const modules=process.env.FOX_TEST_BROWSER_MODULES??'/opt/fox-qa/node_modules';
  const require=createRequire(import.meta.url);
  const {chromium}=require(path.join(path.resolve(modules),'playwright'));
  browser=await chromium.launch({headless:true});
  context=await browser.newContext({viewport:{width:1440,height:1000},
   reducedMotion:'reduce',acceptDownloads:true,serviceWorkers:'block'});
  await context.route('**/*',route=>{
   if(new URL(route.request().url()).origin!==origin){
    blocked.push('external browser request');return route.abort('blockedbyclient');
   }
   return route.continue();
  });
  const page=await context.newPage();page.setDefaultTimeout(45000);
  page.on('pageerror',e=>errors.push(e.message));
  // The initial anonymous /session 401 is expected. Check all HTTP failures
  // individually below rather than treating that one as a JavaScript error.
  page.on('console',m=>{if(m.type()==='error'&&!m.text().startsWith('Failed to load resource:'))errors.push('browser console error');});
  // Never record bodies, authentication headers, cookies, or credentials.
  page.on('request',r=>{const u=new URL(r.url());
   if(u.pathname.startsWith('/api/'))requests.push({method:r.method(),path:u.pathname});});
  page.on('response',r=>{const u=new URL(r.url());
   if(u.pathname.startsWith('/api/'))responses.push({method:r.request().method(),path:u.pathname,status:r.status()});});
  const posts=()=>requests.filter(r=>r.method==='POST');
  const count=suffix=>posts().filter(r=>r.path.endsWith(suffix)).length;
  async function screenshot(name){await page.screenshot({path:path.join(artifact,name+'.png'),fullPage:true});}
  async function mobile(name){
   await page.setViewportSize({width:390,height:844});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2),true,'no narrow-screen overflow');
   await screenshot(name);await page.setViewportSize({width:1440,height:1000});
  }
  await page.goto(origin);
  await page.getByLabel('Username').fill('synthetic-hosted-qa');
  await page.getByLabel('Password',{exact:true}).fill('synthetic-local-test-only');
  await page.getByRole('button',{name:'Sign in'}).click();
  await page.getByRole('button',{name:'New project',exact:true}).click();
  await page.getByLabel('Project name',{exact:true}).fill('Synthetic export walkthrough');
  await page.getByLabel('Customer / organization').fill('Synthetic isolated QA');
  const created=page.waitForResponse(r=>r.request().method()==='POST'&&new URL(r.url()).pathname==='/api/projects');
  await page.getByRole('button',{name:'Create project'}).click();
  const creation=await created;assert.equal(creation.ok(),true);
  const project=await creation.json();const pid=project.id;
  assert.equal(typeof pid,'string');assert.ok(pid);
  const base='/api/projects/'+encodeURIComponent(pid);
  const prepare=page.getByRole('button',{name:'Prepare FMB',exact:true});
  await prepare.waitFor();assert.equal(await prepare.isDisabled(),true,'missing input cannot submit');
  const navigation=page.getByRole('navigation',{name:'Conversion steps'});
  assert.equal(await navigation.getByRole('button').count(),3);
  assert.equal(await navigation.getByRole('button',{name:/Review and generate/}).isDisabled(),true);
  const transfer=await page.evaluateHandle(()=>{const data=new DataTransfer();
   data.items.add(new File(['SYNTHETIC_NOT_REAL_FMB'],'synthetic.fmb',{type:'application/octet-stream'}));return data;});
  try{await page.locator('[data-fox-fmb-drop]').dispatchEvent('drop',{dataTransfer:transfer});}
  finally{await transfer.dispose();}
  assert.equal(count('/native-preparations'),0,'drop does not submit');
  await prepare.click();
  await page.getByRole('button',{name:'Next',exact:true}).waitFor();
  assert.equal(count('/native-preparations'),1,'one upload; status updates require no manual poll');
  assert.equal(count('/adopt'),0,'preparation alone never adopts');
  assert.equal(await prepare.count(),0,'ready preparation has only one primary next action');
  await screenshot('prepared-desktop');await mobile('prepared-mobile');
  await page.getByRole('button',{name:'Next',exact:true}).click();
  await page.getByRole('region',{name:'Form review',exact:true}).waitFor();
  await page.getByText(/Routine and button impacts/).click();
  await page.getByText('ORDER_API.APPROVE_ORDER',{exact:true}).waitFor();
  await page.getByText(/No matching package was found/).waitFor();
  await page.getByText(/Routine and button impacts/).click();
  if(recover){
   await page.getByRole('checkbox').check();
   await page.getByRole('button',{name:'Add supporting files'}).click();
   await page.getByLabel('Choose supporting files').setInputFiles([
    {name:'order_api.pks',mimeType:'text/plain',buffer:Buffer.from('CREATE PACKAGE ORDER_API AS PROCEDURE APPROVE_ORDER; END;')},
    {name:'order_api.pkb',mimeType:'text/plain',buffer:Buffer.from('CREATE PACKAGE BODY ORDER_API AS PROCEDURE APPROVE_ORDER IS BEGIN NULL; END; END;')}
   ]);
   await page.getByRole('button',{name:'Upload and review'}).click();
   await page.getByText(/Routine and button impacts/).click();
   await page.getByText(/routine name appears in both/).waitFor();
   assert.equal(await page.getByRole('checkbox').isChecked(),false);
   // Drop only the acknowledgement AFTER the real server has admitted the job.
   await page.evaluate(()=>{
    const realFetch=window.fetch.bind(window);
    window.fetch=async(input,init)=>{
     const result=await realFetch(input,init);
     if(init?.method==='POST'&&String(input).endsWith('/xml-mapping/runs')&&result.status===202){
      window.lostAcknowledgement=true;
      throw new TypeError('Synthetic response loss after acceptance');
     }
     return result;
    };
   });
  }
  const generate=page.getByRole('button',{name:'Generate APEX package',exact:true});
  await generate.waitFor();assert.equal(await generate.isDisabled(),true);
  assert.equal(await page.getByRole('checkbox').count(),1,'exactly one processing acknowledgement');
  await page.getByRole('checkbox').check();
  await screenshot('review-desktop');await mobile('review-mobile');
  assert.equal(count('/adopt'),1);
  await generate.click();
  // No explicit Output click: queue acknowledgement must navigate automatically.
  await page.getByRole('region',{name:'APEX project output',exact:true}).waitFor();
  const sql=page.getByRole('region',{name:'APEX SQL export',exact:true});
  await sql.getByRole('button',{name:'Prepare APEX SQL',exact:true}).waitFor();
  assert.equal(count('/xml-mapping/runs'),1);
  if(recover)assert.equal(await page.evaluate(()=>window.lostAcknowledgement),true);
  assert.equal(count('/apex-sql'),0,'generation must not trigger SQL preparation');
  assert.equal(await sql.getByRole('checkbox').count(),0,'no second acknowledgement');
  assert.equal(await page.getByRole('checkbox').count(),0,'Output does not offer another generation');
  await sql.getByRole('button',{name:'Prepare APEX SQL',exact:true}).click();
  await sql.getByRole('link',{name:'Download APEX SQL',exact:true}).waitFor();
  assert.equal(count('/apex-sql'),1);
  await screenshot('output-desktop');await mobile('output-mobile');
  for(const [label,filename] of [['Download APEX SQL','application.sql'],['1. Download schema SQL','supporting-schema.sql'],['Download setup ZIP','bundle.zip']]){
   const pending=page.waitForEvent('download');await sql.getByRole('link',{name:label,exact:true}).click();
   const download=await pending;await download.saveAs(path.join(artifact,filename));
   assert.equal(await download.failure(),null);assert.ok((await stat(path.join(artifact,filename))).size>0);
  }
  const mutations=posts().length;
  await page.getByRole('button',{name:'All projects',exact:true}).click();
  await page.getByRole('button').filter({has:page.getByRole('heading',{name:'Synthetic export walkthrough',exact:true})}).click();
  await page.getByRole('button',{name:/^View saved output/}).click();
  await page.getByRole('region',{name:'APEX project output',exact:true}).waitFor();
  await page.getByRole('link',{name:'Download APEX SQL',exact:true}).waitFor();
  await screenshot('saved-output-desktop');
  assert.equal(posts().length,mutations,'dashboard return and reopen are read-only');
  const allowed=new Map([['/api/login',1],['/api/projects',1],[base+'/native-preparations',1],[base+'/xml-mapping/runs',1]]);
  const adopt=posts().filter(r=>r.path.startsWith(base+'/native-preparations/')&&r.path.endsWith('/adopt'));
  const builds=posts().filter(r=>r.path.startsWith(base+'/xml-mapping/runs/')&&r.path.endsWith('/apex-sql'));
  assert.equal(adopt.length,1);assert.equal(builds.length,1);
  allowed.set(adopt[0].path,1);allowed.set(builds[0].path,1);
  if(recover)allowed.set(base+'/sources',1);
  for(const [endpoint,total] of allowed)assert.equal(posts().filter(r=>r.path===endpoint).length,total,endpoint);
  assert.equal(posts().length,recover?7:6,'only the specified user actions and optional correction');
  assert.equal(requests.some(r=>!['GET','POST','HEAD'].includes(r.method)),false);
  const failures=responses.filter(r=>r.status>=400);
  assert.deepEqual(failures,[{method:'GET',path:'/api/session',status:401}]);
  assert.deepEqual(errors,[]);assert.deepEqual(blocked,[]);assert.deepEqual(relayErrors,[]);
  passed=true;
 }finally{
  if(!passed&&context){const page=context.pages()[0];if(page)await page.screenshot({path:path.join(artifact,'failure.png'),fullPage:true,mask:[page.locator('input[type=password]')]}).catch(()=>{});}
  await context?.close();await browser?.close();
  relay.closeAllConnections();await new Promise(resolve=>relay.close(resolve));
  await writeFile(path.join(artifact,'receipt.json'),JSON.stringify({passed,recover,
   scope:'built UI with actual isolated API and synthetic extraction/builder; no Oracle runtime or business acceptance',
   requests,responses,errors,blocked,relayErrors},null,2),{flag:'wx'});
 }
});
