import React,{useCallback,useEffect,useRef,useState} from 'react';
import type {MappingRun,SqlState} from './xmlMappingPresentation';
import {parseSqlState} from './xmlMappingPresentation';

type Props={run:MappingRun;zip:string;disabled:boolean};
type Phase='idle'|'posting'|'checking'|'polling'|'unknown'|'retry'|'paused'|'storage';
type View={sql:SqlState;phase:Phase};
type BoundProps=Props&{initial:SqlState;storageKey:string};
const pending=(v:SqlState)=>v.state==='queued'||v.state==='building';
const rank={available:0,queued:1,building:2,ready:3,attention:4} as const;
const MAX_POLLS=120;

function statusResponse(value:unknown,run:MappingRun):SqlState|null{
 if(!value||typeof value!=='object')return null;
 const v=value as Record<string,unknown>;
 if(Object.keys(v).length!==6||v.id!==run.id||v.project_id!==run.project_id||
    v.source_hash!==run.source_hash||v.selected_source_set_id!==run.selected_source_set_id||
    v.package_sha256!==run.package_sha256)return null;
 return parseSqlState(v.apex_sql);
}

async function request(url:string,init:RequestInit,deadline:number){
 const controller=new AbortController();
 let timer:ReturnType<typeof setTimeout>|undefined;
 try{
  return await Promise.race([
   fetch(url,{...init,credentials:'same-origin',redirect:'error',cache:'no-store',signal:controller.signal})
    .then(async r=>{if(!r.ok)throw Error();return await r.json() as unknown;}),
   new Promise<never>((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(Error());},deadline);})
  ]);
 }finally{clearTimeout(timer);}
}

export default function ApexSqlDownload(props:Props){
 const {run}=props;
 if(!run.apex_sql)return null;
 // The same run ID must never inherit state from another version or package.
 const storageKey='fox.sql.pending:'+JSON.stringify([run.project_id,run.id,run.selected_source_set_id,run.source_hash,run.package_sha256]);
 return <BoundExport {...props} initial={run.apex_sql} storageKey={storageKey} key={storageKey}/>;
}

function BoundExport({run,zip,disabled,initial,storageKey}:BoundProps){
 const endpoint=zip.slice(0,-'/download'.length)+'/apex-sql';
 const [view,setView]=useState<View>({sql:initial,phase:'idle'});
 const current=useRef(view),revision=useRef(0),checks=useRef(0);
 const marker=useRef<string|null>(null);
 const publish=useCallback((sql:SqlState,phase:Phase)=>{
  current.current={sql,phase};setView(current.current);
 },[]);

 // Do not remove or replace a newer attempt while an earlier response is in flight.
 const remember=useCallback((next:string|null)=>{
  if(sessionStorage.getItem(storageKey)!==marker.current)throw Error();
  if(next===null)sessionStorage.removeItem(storageKey);
  else sessionStorage.setItem(storageKey,next);
  marker.current=next;
 },[storageKey]);

 const accept=useCallback((next:SqlState,phase:Phase='idle')=>{
  if(rank[next.state]<rank[current.current.sql.state])throw Error();
  if(marker.current){
   if(pending(next))remember(next.state+':'+marker.current.split(':')[1]);
   else remember(null);
  }
  publish(next,phase);
 },[publish,remember]);

 async function check(manual:boolean){
  const {sql,phase}=current.current;
  if(phase==='posting'||phase==='checking'||phase==='polling'||sql.state==='ready'||sql.state==='attention')return;
  const rev=++revision.current;
  if(manual)checks.current=0;
  publish(sql,manual?'checking':'polling');
  try{
   const body=await request(endpoint+'?package_sha256='+run.package_sha256,{method:'GET'},30000);
   if(rev!==revision.current)return;
   const next=statusResponse(body,run);
   if(!next)throw Error();
   if(next.state==='available'){
    if(sql.state!=='available'||!marker.current?.startsWith('request:'))throw Error();
    // Keep the marker until an explicit retry. Reload must recheck the server.
    publish(next,'retry');
   }else accept(next,pending(next)&&checks.current>=MAX_POLLS?'paused':'idle');
  }catch{if(rev===revision.current)publish(sql,'unknown');}
 }

 useEffect(()=>{
  // Restore only this run's marker. Never re-submit on mount, focus, or refresh.
  try{
   const saved=sessionStorage.getItem(storageKey);
   marker.current=saved;
   if(saved&&initial.state==='available'){
    const stage=saved.split(':')[0];
    if(!/^(request|queued|building):[0-9a-f-]{36}$/.test(saved)){publish(initial,'storage');}
    else{
     publish(stage==='queued'||stage==='building'?{state:stage}:initial,'idle');
     void check(true);
    }
   }else if(saved)accept(initial);
  }catch{if(initial.state==='available')publish(initial,'storage');}
  return ()=>{revision.current++;};
 },[storageKey]);

 useEffect(()=>{
  // A delayed overview may still describe the run before the build was sent.
  const previous=current.current;
  if(initial.state==='available'||rank[initial.state]<rank[previous.sql.state])return;
  if(initial===previous.sql)return;
  revision.current++;
  try{accept(initial);}catch{publish(previous.sql,'unknown');}
 },[initial,accept,publish]);

 useEffect(()=>{
  if(view.phase!=='idle'||!pending(view.sql))return;
  const timer=setTimeout(()=>{
   if(current.current!==view)return;
   checks.current++;void check(false);
  },5000);
  return ()=>clearTimeout(timer);
 },[view]);

 async function prepare(){
  const {sql,phase}=current.current;
  if(disabled||sql.state!=='available'||(phase!=='idle'&&phase!=='retry'))return;
  const rev=++revision.current;
  try{remember('request:'+crypto.randomUUID());}
  catch{publish(sql,'storage');return;}
  checks.current=0;
  publish(sql,'posting');
  try{
   const body=await request(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},
     body:JSON.stringify({package_sha256:run.package_sha256,create_build_app:true})},60000);
   if(rev!==revision.current)return;
   const next=parseSqlState(body);
   if(!next||next.state==='available')throw Error();
   accept(next);
  }catch{if(rev===revision.current)publish(sql,'unknown');}
 }
 const {sql:state,phase}=view;
 const busy=phase==='checking'||phase==='polling'||phase==='posting';
 return <section aria-label="APEX SQL export" className={state.state==='ready'?'fox-sql-ready':'fw-notice'}>
  <strong>{state.state==='ready'?'APEX SQL ready':'APEX App Builder'}</strong>
  {state.state==='ready'?<>
    <p>Application {state.app_id} · Exported from APEX {state.apex_version}</p>
    <div className="fox-sql-files">
     <a className="fw-primary" href={endpoint+'/application.sql'} download>Download APEX SQL</a>
     <a className="fw-secondary" href={endpoint+'/bundle.zip'} download>Download setup ZIP</a>
    </div>
    <p>First install? Unzip the setup ZIP for the application, schema{state.sample?', synthetic sample data':''}, instructions and remaining work.</p>
    <p>Start with an empty test schema. {run.setup_table_count&&<>Run <strong>check-setup.sql</strong> first. Stop on conflicts. </>}Run the schema script{state.sample?' and then the sample data script':''}. In App Builder → Import, choose <strong>f{state.app_id}.sql</strong> and a new application ID.</p>
    {!state.sample&&<p>No sample data was generated for this run.</p>}
    <div className="fw-actions"><a className="fw-secondary" href={endpoint+'/supporting-schema.sql'} download>1. Download schema SQL</a>
    {state.sample&&<a className="fw-secondary" href={endpoint+'/sample-data.sql'} download>2. Download sample data SQL</a>}</div>
    <p className="fw-small">Use only the setup files from this run. Do not replay setup if these objects already exist. Never replace an existing app.</p>
  </>:state.state==='attention'?<p role="alert">SQL preparation needs operator review. No second build will be started. Your APEXlang ZIP is still available.</p>
  :phase==='storage'?<p role="alert">FOX cannot verify the saved request in this tab. Check session storage and reopen Output before proceeding. Nothing was submitted.</p>
  :phase==='posting'?<p role="status">Sending your SQL preparation request…</p>
  :phase==='retry'||(state.state==='available'&&phase==='idle')?<>{phase==='retry'&&<p role="status">No SQL build was recorded for this run. Retry only if you still need the export.</p>}
    <p>Create a new test app in the configured APEX build workspace and export its .sql file. This does not install anything in your customer database.</p>
    <button type="button" disabled={disabled} onClick={()=>void prepare()}>{phase==='retry'?'Retry SQL preparation':'Prepare APEX SQL'}</button></>
  :<>
    {phase==='unknown'?<p role="alert">Status not confirmed. Check this saved request before continuing. No new build will start.</p>
     :phase==='checking'?<p role="status">Checking SQL status…</p>
     :<p role="status">{state.state==='queued'?'SQL preparation queued.':'Building the APEX SQL export.'} You can reopen Output later.</p>}
    {phase==='paused'&&<p>Automatic checks have stopped. The build may still be running.</p>}
    <button type="button" className="fw-secondary" disabled={busy} onClick={()=>void check(true)}>Check SQL status</button>
   </>}
 </section>;
}
