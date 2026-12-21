import React,{useCallback,useEffect,useRef,useState} from 'react';
import type {SourceBinding} from './projectConversion';
import type {WorkbenchActionResult} from './ProjectWorkbench';

type Finding={rule:string;element:number;field:string;ordinal:number;decoded_line:number;xml_line:number;xml_column:number;xml_byte_offset:number};
type Review={finding_count:number;findings:Finding[];findings_truncated:boolean};
type Job={list_placeholder?:{code:string;block:string;item:string;index:number};job_id:string;name:string;status:'QUEUED'|'PROCESSING_UNKNOWN'|'BLOCKED'|'PREPARED_REDACTED_REVIEW_REQUIRED'|'PREPARED_DEVELOPMENT_REVIEW_REQUIRED'|'CREDENTIAL_REVIEW_REQUIRED';preparation_mode?:string;credential_review?:Record<string,Review>;source_set_sha256:string;selected_source_set_id:string|null;model_submission_allowed:false;business_accepted:false};
const digest=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function job(v:unknown):Job{
 const j=v as Job;
 if(!j||typeof j.job_id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(j.job_id)||typeof j.name!=='string'||!['QUEUED','PROCESSING_UNKNOWN','BLOCKED','PREPARED_REDACTED_REVIEW_REQUIRED','PREPARED_DEVELOPMENT_REVIEW_REQUIRED','CREDENTIAL_REVIEW_REQUIRED'].includes(j.status)||!digest(j.source_set_sha256)||!(j.selected_source_set_id===null||typeof j.selected_source_set_id==='string')||j.model_submission_allowed!==false||j.business_accepted!==false)throw Error('Preparation status could not be verified. Ask your operator for help.');
 if(j.preparation_mode==='development_preserve'&&['PREPARED_DEVELOPMENT_REVIEW_REQUIRED','CREDENTIAL_REVIEW_REQUIRED'].includes(j.status)){
  const reviews=j.credential_review, variants=j.status==='CREDENTIAL_REVIEW_REQUIRED'?['overridden','all']:['overridden','all','effective'];
  if(!reviews||variants.some(v=>{const r=reviews[v];return !r||!Number.isSafeInteger(r.finding_count)||r.finding_count<0||!Array.isArray(r.findings)||typeof r.findings_truncated!=='boolean'||r.findings.some(f=>!f||typeof f.rule!=='string'||!/^[_a-z0-9]{1,64}$/.test(f.rule)||!['attribute','text','comment','processing_instruction'].includes(f.field)||![f.element,f.ordinal,f.decoded_line,f.xml_line,f.xml_column].every(n=>Number.isSafeInteger(n)&&n>0)||!Number.isSafeInteger(f.xml_byte_offset)||f.xml_byte_offset<0);}))throw Error('Preparation review could not be verified. Ask your operator for help.');
 }else if(['PREPARED_DEVELOPMENT_REVIEW_REQUIRED','CREDENTIAL_REVIEW_REQUIRED'].includes(j.status))throw Error('Preparation mode could not be verified. Ask your operator for help.');
 if(j.list_placeholder!==undefined){
  const v=j.list_placeholder;
  if(!v||j.status!=='PREPARED_DEVELOPMENT_REVIEW_REQUIRED'||v.code!=='preserved_blank_list_entry_v1'||![v.block,v.item].every(s=>typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_$#]{0,127}$/.test(s))||!Number.isSafeInteger(v.index)||v.index<2)throw Error('The list review notice could not be verified.');
 }
 return j;
}
async function request(path:string,body?:FormData|'adopt'){
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);
 try{const response=await fetch(path,{method:body===undefined?'GET':'POST',body:body instanceof FormData?body:undefined,credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',signal:controller.signal});
  const data=await response.json();if(!response.ok)throw Object.assign(new Error(typeof data?.detail==='string'?data.detail:'Request failed. Check status or contact your operator.'),{status:response.status});return data;
 }finally{clearTimeout(timer);}
}
export default function HostedFormsPreparation({projectId,source,busy,unknownOutcome,execute,onRefresh,onAdopted}:{projectId:string;source:SourceBinding;busy:boolean;unknownOutcome:boolean;execute:(action:()=>Promise<WorkbenchActionResult>,readOnly?:boolean)=>Promise<boolean>;onRefresh?:()=>Promise<WorkbenchActionResult>;onAdopted:(sourceHash:string,sourceSetId:string)=>void}){
 const [modes,setModes]=useState<string[]|null>(null),[mode,setMode]=useState('legacy_masked');
 const [jobs,setJobs]=useState<Job[]>([]),[enabled,setEnabled]=useState<boolean|null>(null),[limit,setLimit]=useState(0),[file,setFile]=useState<File|null>(null),[error,setError]=useState(''),[loading,setLoading]=useState(true),[pendingId,setPendingId]=useState<string|null>(null),[localBusy,setLocalBusy]=useState(false);
 const live=useRef(true),mutation=useRef(false),base=`/api/projects/${encodeURIComponent(projectId)}/native-preparations`,storageKey=`fox-native-preparation-pending:${projectId}`;
 function remember(id:string|null){setPendingId(id);try{if(id)sessionStorage.setItem(storageKey,id);else sessionStorage.removeItem(storageKey);}catch{/* Retain the identifier in this open page. */}}
 const refresh=useCallback(async()=>{try{const result=await request(base);if(typeof result?.enabled!=='boolean'||!Array.isArray(result.jobs)||result.model_processing_started!==false||result.enabled&&(!Array.isArray(result.formats)||!result.formats.includes('.fmb')||!Number.isSafeInteger(result.max_file_bytes)||result.max_file_bytes<1))throw Error('Preparation availability could not be verified.');const next=result.jobs.map(job);if(live.current){const advertised=Array.isArray(result.preparation_modes)?result.preparation_modes.filter((m:unknown)=>m==='legacy_masked'||m==='development_preserve'):null;setModes(advertised);setMode(advertised?.includes('development_preserve')?'development_preserve':'legacy_masked');setEnabled(result.enabled);setLimit(result.max_file_bytes??0);setJobs(next);setError('');}return next;}catch(e){if(live.current){setEnabled(null);setError(e instanceof Error?e.message:'Preparation status unavailable.');}return null;}finally{if(live.current)setLoading(false);}},[base]);
 useEffect(()=>{live.current=true;setLoading(true);setJobs([]);try{setPendingId(sessionStorage.getItem(storageKey));}catch{setPendingId(null);}setFile(null);void refresh();return()=>{live.current=false;};},[refresh,storageKey]);
 const active=jobs.some(j=>j.status==='QUEUED'||j.status==='PROCESSING_UNKNOWN');
 const selectionDisabled=busy||unknownOutcome||localBusy||loading||Boolean(pendingId)||!enabled;
 function selectFiles(files:FileList|null){
  if(selectionDisabled)return;
  if(!files||files.length===0){setFile(null);setError('Drop one .fmb file or choose it from your device.');return;}
  const chosen=files[0];
  if(files.length!==1){setFile(null);setError('Choose one .fmb file at a time.');return;}
  if(!chosen.name.toLowerCase().endsWith('.fmb')){setFile(null);setError('Choose an Oracle Forms .fmb file.');return;}
  if(chosen.size<1){setFile(null);setError('Choose one non-empty .fmb file.');return;}
  if(chosen.size>limit){setFile(null);setError('This file exceeds the displayed size limit. Choose a smaller .fmb file.');return;}
  setFile(chosen);setError('');
 }
 const polls=useRef(0),polling=useRef(false);
 useEffect(()=>{polls.current=0;},[base]);
 useEffect(()=>{if(!active||error||localBusy||loading||polls.current>=12)return;const timer=setTimeout(()=>{if(polling.current)return;polling.current=true;polls.current++;setLoading(true);void refresh().finally(()=>{polling.current=false;});},5000);return()=>clearTimeout(timer);},[active,error,localBusy,loading,jobs,refresh]);
 async function check(){
  if(loading||localBusy||mutation.current)return;
  setLoading(true);
  const list=await refresh();
  if(!pendingId||!list)return;
  try{
   const found=job(await request(`${base}/${encodeURIComponent(pendingId)}`));
   if(found.job_id!==pendingId)throw Error('Different upload');
   if(live.current){
    setJobs(previous=>[found,...previous.filter(j=>j.job_id!==found.job_id)]);
    setFile(null);remember(null);setError('');
   }
  }catch{
   if(live.current)setError(`The upload outcome is still unknown (request ${pendingId}). Do not upload again; ask your operator to reconcile it.`);
  }
 }
 async function upload(){if(!file||busy||unknownOutcome||localBusy||loading||mutation.current||pendingId||!enabled)return;if(!file.name.toLowerCase().endsWith('.fmb')||file.size<1||file.size>limit){setError('Choose one non-empty .fmb file within the displayed size limit.');return;}mutation.current=true;
  polls.current=0;const id=`native-${crypto.randomUUID()}`;remember(id);setLocalBusy(true);setError('');const body=new FormData();body.append('file',file,file.name);if(modes?.includes(mode))body.append('preparation_mode',mode);body.append('request_id',id);body.append('expected_current_source_set_id',source.selected_source_set_id??'null');
  try{const result=job(await request(base,body));if(result.job_id!==id)throw Error('Unconfirmed upload');setJobs(previous=>[result,...previous.filter(j=>j.job_id!==id)]);remember(null);setFile(null);}catch(e){const status=(e as {status?:number}).status;if(status&&status>=400&&status<500&&status!==408&&status!==429){remember(null);setError(e instanceof Error?e.message:'Upload rejected.');}else setError(`Upload outcome unknown (request ${id}). Check preparation status; do not upload again.`);}finally{mutation.current=false;setLocalBusy(false);}
 }
 async function adopt(j:Job){if(busy||unknownOutcome||localBusy||loading||mutation.current||!onRefresh)return;mutation.current=true;setLocalBusy(true);try{await execute(async()=>{try{const result=await request(`${base}/${encodeURIComponent(j.job_id)}/adopt`,'adopt');if(result?.adopted!==true||typeof result.already_adopted!=='boolean'||!digest(result.source_hash)||typeof result.selected_source_set_id!=='string'||result.processing_approved!==false)throw Error('Unconfirmed adoption');const refreshed=await onRefresh();if(refreshed.status!=='confirmed'||refreshed.safe_to_continue===false)throw Error('Project refresh not confirmed');const binding=refreshed.refreshed_binding;if(binding&&(binding.project_id!==projectId||binding.source_hash!==result.source_hash||binding.selected_source_set_id!==result.selected_source_set_id))return {status:'rejected',message:'The refreshed project does not match the prepared form. Refresh and check the project before continuing.'};onAdopted(result.source_hash,result.selected_source_set_id);return {status:'confirmed',message:'Prepared form added. Review the source and approve processing separately.'};}catch(e){const status=(e as {status?:number}).status;if(status&&status>=400&&status<500&&status!==408&&status!==429)return {status:'rejected',message:e instanceof Error?e.message:'Could not add prepared form.'};throw e;}});}finally{mutation.current=false;setLocalBusy(false);}}
 return <div className="fw-hosted-upload"><h3>Upload an Oracle Forms file (.fmb)</h3>
 <p>FOX keeps the original on the private server and prepares it for review. This step does not start AI processing or import an application.</p>
 {loading&&<p role="status">Checking preparation availability…</p>}{enabled===false&&<p className="fw-notice">Hosted Forms preparation is not enabled. Ask your operator, or use the redacted XML option below.</p>}{error&&<p className="fw-alert" role="alert">{error}</p>}
 {pendingId&&<p className="fw-notice">Upload outcome needs confirmation (request {pendingId}). Check preparation status before uploading again.</p>}
 {enabled&&<>
  {!modes?.includes('development_preserve')&&<p className="fw-small">Source-preserving preparation is not advertised by this server. Prepared content may be masked.</p>}
  <div className="fw-fmb-drop" data-fox-fmb-drop
   onDragOver={e=>{e.preventDefault();e.dataTransfer.dropEffect=selectionDisabled?'none':'copy';}}
   onDrop={e=>{e.preventDefault();selectFiles(e.dataTransfer.files);}}>
   <strong>Drop one .fmb file here</strong>
   <p className="fw-small">Up to {limit>=1048576?Number((limit/1048576).toFixed(2))+' MiB':limit+' bytes'}. Your file uploads only when you choose Prepare FMB.</p>
   <label className="fw-fmb-picker">
    <input aria-label="Forms FMB file" type="file" accept=".fmb" disabled={selectionDisabled}
     onChange={e=>{if(e.target.files?.length)selectFiles(e.target.files);e.target.value='';}}/>
    <span>{file?'Replace file':'Choose file'}</span>
   </label>
   {file&&<button type="button" className="fw-secondary" disabled={selectionDisabled} onClick={()=>{setFile(null);setError('');}}>Clear file</button>}
   <div className="fw-fmb-selection" role="status">{file&&<>Selected: <strong>{file.name}</strong></>}</div>
  </div>
  <button type="button" disabled={!file||selectionDisabled||file.size>limit} onClick={()=>void upload()}>Prepare FMB</button>
 </>}
 <button type="button" className="fw-secondary" disabled={loading||localBusy} onClick={()=>void check()}>Check preparation status</button>
 {active&&polls.current>=12&&<p className="fw-small" role="status">Automatic checks have stopped. Use Check preparation status to check again; do not upload the same file again.</p>}
 {jobs.map(j=>{const current=j.source_set_sha256===source.source_hash&&j.selected_source_set_id===source.selected_source_set_id;return <div className="fw-evidence" key={j.job_id}><p><strong>{j.name}</strong> — {j.status==='QUEUED'?'Queued for preparation':j.status==='PROCESSING_UNKNOWN'?'Preparation claimed; outcome not yet confirmed':j.status==='BLOCKED'?'Preparation blocked; ask your operator for help':j.status==='CREDENTIAL_REVIEW_REQUIRED'?'Possible credentials found; correction required':j.status==='PREPARED_DEVELOPMENT_REVIEW_REQUIRED'?'Ready for review':'Prepared with masking; review required'}</p>{j.list_placeholder&&<p className="fw-notice" role="status">Check {j.list_placeholder.block}.{j.list_placeholder.item}: option {j.list_placeholder.index} has no label or value. FOX preserved the blank entry. Confirm what it should do before using this list in APEX.</p>}{!current&&<p className="fw-notice">The project source has changed. Refresh or ask your operator before using this result.</p>}{j.preparation_mode==='development_preserve'&&j.credential_review&&<><p>{j.status==='CREDENTIAL_REVIEW_REQUIRED'?'FOX found possible credentials. Correct the original development source and upload it as a new request.':'No possible credentials were flagged by the preparation check.'}</p><details className="fw-preparation-help"><summary>Source review details</summary><p>Download the retained XML to review source content. Downloads do not submit it for AI processing.</p><ul>{(j.status==='CREDENTIAL_REVIEW_REQUIRED'?['overridden','all']:['overridden','all','effective']).map(v=><li key={v}><a href={`${base}/${encodeURIComponent(j.job_id)}/source/${v}`}>Download {v==='all'?'Oracle ALL':v==='overridden'?'Oracle OVERRIDDEN':'effective'} XML</a></li>)}</ul>{(j.status==='CREDENTIAL_REVIEW_REQUIRED'?['overridden','all']:['overridden','all','effective']).map(variant=>{const r=j.credential_review![variant];return <div key={variant}><p><strong>{variant}:</strong> {r.finding_count} possible credential finding{r.finding_count===1?'':'s'}{r.findings_truncated?' (some locations omitted)':''}.</p>{r.findings.length>0&&<ul>{r.findings.map((f,i)=><li key={i}>{f.rule.replaceAll('_',' ')}: element {f.element}, {f.field.replaceAll('_',' ')} {f.ordinal}, XML line {f.xml_line}, column {f.xml_column}; decoded field line {f.decoded_line}</li>)}</ul>}</div>})}</details></>}{(j.status==='PREPARED_REDACTED_REVIEW_REQUIRED'||j.status==='PREPARED_DEVELOPMENT_REVIEW_REQUIRED')&&<><p>FOX has read your form. Choose Next to review it before generating APEX.</p><button type="button" disabled={!current||busy||unknownOutcome||localBusy||loading||!onRefresh} onClick={()=>void adopt(j)}>Next</button></>}<details className="fw-preparation-help"><summary>Request details</summary><p>Request: {j.job_id}</p></details></div>;})}
 </div>;
}
