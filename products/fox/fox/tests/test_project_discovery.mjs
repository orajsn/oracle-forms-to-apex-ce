// Canonical FOX main entry point, local-only synthetic browser responses.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdir,readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=fileURLToPath(new URL('../',import.meta.url));
test('project discovery: same names, retained filters, saved output and owner isolation',
 {skip:process.env.FOX_UI_BROWSER!=='1',timeout:70000},async()=>{
 const {build}=createRequire(path.join(process.env.FOX_TEST_NODE_MODULES,'../package.json'))('esbuild');
 const {chromium}=createRequire(path.join(process.env.FOX_TEST_BROWSER_MODULES,'../package.json'))('playwright');
 const out=process.env.FOX_UI_ARTIFACT_DIR;
 await mkdir(out,{recursive:true});
 const release=JSON.parse(await readFile(path.join(root,'fox/release.json'),'utf8'));
 const bundle=await build({absWorkingDir:root,entryPoints:['web/main.tsx'],bundle:true,write:false,
  outfile:'preview.js',format:'iife',platform:'browser',define:{'process.env.NODE_ENV':'"production"'}});
 const browser=await chromium.launch({headless:true});
 try{
  const page=await browser.newPage({viewport:{width:1366,height:960}}),errors=[],events=[];
  page.setDefaultTimeout(7500);
  page.on('pageerror',e=>errors.push(e.name));
  const pid='a'.repeat(32),other='b'.repeat(32),hash='c'.repeat(64),sid='ss-'+'d'.repeat(32),rid='fox-'+'e'.repeat(20);
  const projects=[
   {id:other,name:'Order processing',customer:'South team',description:'',file_count:1,run_count:0,
    discovery:{source_names:['ORDERS_fmb.xml'],version_count:1,matching_runs:0,last_activity:1690000000}},
   {id:pid,name:'Order processing',customer:'North team',description:'Order entry and customer lookups',file_count:3,run_count:3,
    discovery:{source_names:['CUSTOMER_fmb.xml','DETAIL_fmb.xml','ORDERS_fmb.xml'],version_count:2,matching_runs:1,last_activity:1710000000}},
   {id:'3'.repeat(32),name:'Inventory',customer:'West team',description:'Warehouse',file_count:0,run_count:0,
    discovery:{source_names:[],version_count:0,matching_runs:0,last_activity:1700000000}},
   {id:'4'.repeat(32),name:'Earlier project',customer:'East team',file_count:3,run_count:1},
   {id:'5'.repeat(32),name:'Unconfirmed project',customer:'Test team',
    discovery:{source_names:['/private/should-not-display'],version_count:-1,matching_runs:2,last_activity:1e23}}];
  const run={id:rid,project_id:pid,source_hash:hash,selected_source_set_id:sid,state:'GENERATED',
   conversion_profile:'xml-mapping-v1',request_id:'123e4567-e89b-42d3-a456-426614174000',
   current_source:true,message:'Saved example',created:1,updated:2,format_validated:true,package_sha256:'e'.repeat(64),
   runtime_verified:false,business_behavior_accepted:false,generated_units:1,total_units:2,unsupported_units:1,
   download_url:'/api/projects/'+pid+'/xml-mapping/runs/'+rid+'/download',
   apex_sql:{state:'ready',sha256:'3'.repeat(64),app_id:12456,apex_version:'26.1.6',sample:true}};
  let owner='synthetic-1';
  await page.route('**/*',route=>{
   const req=route.request(),url=new URL(req.url()).pathname;
   const send=json=>route.fulfill({json});
   if(url==='/')return route.fulfill({contentType:'text/html',body:'<div id="root"></div>'});
   events.push([req.method(),url]);
   if(url==='/api/release')return send(release);
   if(url==='/api/session')return send({username:owner,conversion_configured:true,conversion_profile:'native-project-v1',delivery_mode:'apexlang_package',configuration_scope:'Synthetic',configuration_checks:[]});
   if(url==='/api/logout'){owner='synthetic-2';return send({ok:true});}
   if(url==='/api/login')return send({ok:true});
   if(url==='/api/projects')return send(owner==='synthetic-1'?projects:[projects[2]]);
   const base='/api/projects/'+pid;
   if(url===base)return send({...projects[1],inventory:{source_hash:hash,selected_source_set_id:sid,conversion_profile:'native-project-v1',files:[],dependencies:[],issues:[]},project_plan:null,project_capabilities:{upload:{enabled:true}},runs:[run]});
   if(url===base+'/source-sets')return send({selected_source_set_id:sid,source_sets:[{id:sid,origin:'upload',is_selected:true,file_count:3,source_bytes:30,source_hash:hash,created:1000,run_ids:[]}],next_cursor:null});
   if(url===base+'/native-preparations')return send({enabled:false,formats:[],jobs:[],model_processing_started:false});
   if(url===base+'/xml-mapping')return send({project_id:pid,source_hash:hash,selected_source_set_id:sid,source_binding:hash,catalog_sha256:hash,available:true,reason:null,source_count:3,code_unit_count:2,scope_notice:'Fixture',runs:[run]});
   return route.fulfill({status:404,json:{detail:'Not configured in this synthetic fixture'}});
  });
  await page.goto('http://localhost');
  await page.addStyleTag({content:bundle.outputFiles.find(f=>f.path.endsWith('.css')).text});
  await page.addScriptTag({content:bundle.outputFiles.find(f=>f.path.endsWith('.js')).text});
  const search=page.getByRole('searchbox',{name:'Search projects'}),filter=page.getByRole('combobox',{name:'Filter projects'});
  const cards=page.locator('.fw-project-card');
  await page.getByRole('heading',{name:'5 projects'}).waitFor();
  assert.match(await cards.first().innerText(),/north team/i);
  assert.doesNotMatch(await page.locator('body').innerText(),/should-not-display/);
  assert.match(await cards.first().innerText(),/1 run with current files/);
  assert.match(await cards.first().innerText(),/2 runs with other files/);
  await page.screenshot({path:path.join(out,'dashboard-desktop.png'),fullPage:true});
  await page.setViewportSize({width:390,height:844});
  await search.fill('  orders.FMB ');
  await page.getByRole('heading',{name:'2 of 5 projects'}).waitFor();
  assert.equal(await cards.count(),2);
  assert.match(await cards.first().innerText(),/ORDERS_fmb.xml/);
  await filter.selectOption('with-runs');
  assert.equal(await cards.count(),1);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+2));
  await page.screenshot({path:path.join(out,'dashboard-mobile.png'),fullPage:true});
  await cards.first().press('Enter');
  await page.getByRole('button',{name:'View saved output'}).click();
  await page.getByRole('link',{name:'Download setup ZIP'}).waitFor();
  assert.equal(await page.getByRole('link',{name:'Download APEX SQL',exact:true}).getAttribute('href'),run.download_url.replace('/download','/apex-sql/application.sql'));
  await page.getByRole('button',{name:'All projects',exact:true}).click();
  await search.waitFor();
  assert.equal(await search.inputValue(),'  orders.FMB ');
  assert.equal(await filter.inputValue(),'with-runs');
  assert.equal(await cards.count(),1);
  assert(!events.some(([,url])=>url.startsWith('/api/projects/'+other)));
  assert(!events.some(([method])=>method!=='GET'));
  await filter.selectOption('no-runs');
  assert.match(await cards.first().innerText(),/south team/i);
  await search.fill('NoSuchFile.fmb');
  await page.getByText(/No projects match/).waitFor();
  await page.getByRole('button',{name:'Clear filters'}).click();
  assert.equal(await cards.count(),5);
  await search.fill('customer_fmb.xml');
  assert.equal(await cards.count(),1);
  await search.fill('warehouse');
  assert.match(await cards.first().innerText(),/Inventory/);
  await page.getByRole('button',{name:'New project'}).click();
  assert.equal(await page.getByLabel('Project name',{exact:true}).evaluate(e=>e===document.activeElement),true);
  await page.getByRole('button',{name:'Sign out'}).click();
  await page.getByLabel('Username').fill('synthetic-2');
  await page.getByLabel('Password',{exact:true}).fill('fixture-only');
  await page.getByRole('button',{name:'Sign in'}).click();
  await page.getByRole('heading',{name:'1 project',exact:true}).waitFor();
  assert.equal(await search.inputValue(),'');
  assert.equal(await filter.inputValue(),'all');
  assert.equal(await page.getByLabel('Project name',{exact:true}).count(),0);
  assert.equal(await cards.count(),1);
  assert.doesNotMatch(await page.locator('body').innerText(),/North team|South team/i);
  assert.deepEqual(errors,[]);
  assert.deepEqual(events.filter(([m])=>m!=='GET').map(([,url])=>url),['/api/logout','/api/login']);
 }finally{await browser.close();}
});
