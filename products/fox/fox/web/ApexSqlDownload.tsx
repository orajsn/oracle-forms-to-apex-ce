import React,{useEffect,useRef,useState} from 'react';
import type {MappingRun,SqlState} from './xmlMappingPresentation';
import {parseSqlState} from './xmlMappingPresentation';

type Props={run:MappingRun;zip:string;disabled:boolean};
export default function ApexSqlDownload({run,zip,disabled}:Props){
 const [state,setState]=useState<SqlState|undefined>(run.apex_sql);
 const [sending,setSending]=useState(false), [error,setError]=useState(false);
 const lock=useRef(false);
 const path=zip.slice(0,-'/download'.length);
 const endpoint=path+'/apex-sql';
 const pending=state?.state==='building'||state?.state==='queued';
 useEffect(()=>{if(run.apex_sql)setState(run.apex_sql);},[run.apex_sql]);
 useEffect(()=>{
  if(!pending)return;
  let alive=true,tries=0;
  let task:ReturnType<typeof setTimeout>;
  const poll=async()=>{
   try{
    const r=await fetch(path,{credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(30000)});
    if(!r.ok)throw Error();
    const v=await r.json();
    const next=parseSqlState(v.apex_sql);
    if(!next||v.id!==run.id||v.project_id!==run.project_id||v.package_sha256!==run.package_sha256||!v.current_source)throw Error();
    if(!alive)return;
    setState(next);
    if(next.state==='queued'||next.state==='building'){
     if(++tries>=120)throw Error();
     task=setTimeout(poll,5000);
    }
   }catch{if(alive)setError(true);}
  };
  task=setTimeout(poll,4000);
  return ()=>{alive=false;clearTimeout(task);};
 },[pending,path,run.id,run.project_id,run.package_sha256]);
 async function prepare(){
  if(lock.current||disabled||state?.state!=='available')return;
  lock.current=true;setSending(true);
  try{
   const r=await fetch(endpoint,{method:'POST',credentials:'same-origin',redirect:'error',
    headers:{'Content-Type':'application/json'},signal:AbortSignal.timeout(60000),
    body:JSON.stringify({package_sha256:run.package_sha256,create_build_app:true})});
   if(!r.ok)throw Error();
   const next=parseSqlState(await r.json());
   if(!next||next.state==='available')throw Error();
   setState(next);
  }catch{setError(true);}
  finally{setSending(false);}
 }
 if(!state)return null;
 return <section aria-label="APEX SQL export" className={state.state==='ready'?'fox-sql-ready':'fw-notice'}>
  <strong>{state.state==='ready'?'APEX SQL ready':'APEX App Builder'}</strong>
  {state.state==='ready'?<>
    <p>Application {state.app_id} · Exported from APEX {state.apex_version}</p>
    <div className="fox-sql-files">
     <a className="fw-primary" href={endpoint+'/application.sql'} download>Download APEX SQL</a>
     <a className="fw-secondary" href={endpoint+'/bundle.zip'} download>Download setup ZIP</a>
    </div>
    <p>First install? Unzip the setup ZIP for the application, schema{state.sample?', synthetic sample data':''}, instructions and remaining work.</p>
    <p>Start with an empty test schema. Run the schema script{state.sample?' and then the sample data script':''}. In App Builder → Import, choose <strong>f{state.app_id}.sql</strong> and a new application ID.</p>
    {!state.sample&&<p>No sample data was generated for this run.</p>}
    <div className="fw-actions"><a className="fw-secondary" href={endpoint+'/supporting-schema.sql'} download>1. Download schema SQL</a>
    {state.sample&&<a className="fw-secondary" href={endpoint+'/sample-data.sql'} download>2. Download sample data SQL</a>}</div>
    <p className="fw-small">Use only the setup files from this run. Do not replay setup if these objects already exist. Never replace an existing app.</p>
  </>:state.state==='attention'?<p role="alert">SQL preparation needs operator review. No second build will be started. Your APEXlang ZIP is still available.</p>
  :error?<p role="alert">Status not confirmed. Refresh mapping status to check the saved request. Do not start another build.</p>
  :pending||sending?<p role="status">Preparing APEX SQL. You can reopen Output later.</p>
  :<><p>Create a new test app in the configured APEX build workspace and export its .sql file. This does not install anything in your customer database.</p>
    <button type="button" disabled={disabled} onClick={()=>void prepare()}>Prepare APEX SQL</button></>}
 </section>;
}
