import React,{useCallback,useEffect,useRef,useState} from 'react';
import type {SourceBinding} from './projectConversion';
import type {WorkbenchActionResult} from './ProjectWorkbench';

type Finding={rule:string;element:number;field:string;ordinal:number;decoded_line:number;xml_line:number;xml_column:number;xml_byte_offset:number};
type Review={finding_count:number;findings:Finding[];findings_truncated:boolean};
type Job={already_adopted?:boolean;list_placeholder?:{code:string;block:string;item:string;index:number};job_id:string;name:string;status:'QUEUED'|'PROCESSING_UNKNOWN'|'BLOCKED'|'PREPARED_REDACTED_REVIEW_REQUIRED'|'PREPARED_DEVELOPMENT_REVIEW_REQUIRED'|'CREDENTIAL_REVIEW_REQUIRED';preparation_mode?:string;credential_review?:Record<string,Review>;source_set_sha256:string;selected_source_set_id:string|null;model_submission_allowed:false;business_accepted:false};
const digest=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function job(v:unknown):Job{
 const j=v as Job;
 if(!j||typeof j.job_id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(j.job_id)||typeof j.name!=='string'||!['QUEUED','PROCESSING_UNKNOWN','BLOCKED','PREPARED_REDACTED_REVIEW_REQUIRED','PREPARED_DEVELOPMENT_REVIEW_REQUIRED','CREDENTIAL_REVIEW_REQUIRED'].includes(j.status)||!digest(j.source_set_sha256)||!(j.selected_source_set_id===null||typeof j.selected_source_set_id==='string')||j.model_submission_allowed!==false||j.business_accepted!==false)throw Error('Preparation status could not be verified. Ask your operator for help.');
 if(j.already_adopted!==undefined&&typeof j.already_adopted!=='boolean')throw Error('Saved preparation status could not be verified.');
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
 const revision=useRef(0),polls=useRef(0);
 const [focusId,setFocusId]=useState<string|null>(null);
 const [checking,setChecking]=useState(false);
 const [readFailed,setReadFailed]=useState(false);
 const current=(j:Job)=>!j.already_adopted&&j.source_set_sha256===source.source_hash&&j.selected_source_set_id===source.selected_source_set_id;
 const waiting=(j:Job)=>j.status==='QUEUED'||j.status==='PROCESSING_UNKNOWN';
 const currentJobs=jobs.filter(current);
 const primary=currentJobs.find(j=>j.job_id===focusId)??currentJobs[0];
 const earlier=jobs.filter(j=>j!==primary);
 const active=primary&&waiting(primary);
 const disabled=busy||unknownOutcome||localBusy||loading||checking||readFailed||Boolean(pendingId)||!enabled;
 const selectionDisabled=disabled||Boolean(active);

 // A response for a previous request must never clear a newer request's marker.
 const clearPending=useCallback((id:string)=>{
  const saved=sessionStorage.getItem(storageKey);
  if(saved!==null&&saved!==id){
   setPendingId(saved);
   throw Error('A different upload is pending. Check preparation status before continuing.');
  }
  if(saved===id)sessionStorage.removeItem(storageKey);
  setPendingId(null);
 },[storageKey]);

 const refresh=useCallback(async(followId?:string,watch?:Job)=>{
  const rev=++revision.current;
  setChecking(true);setError('');
  try{
   const id=sessionStorage.getItem(storageKey);
   setPendingId(id);
   if(id!==null&&!/^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/.test(id))throw Error('The saved upload reference is invalid. Contact your operator before uploading again.');
   if(watch&&!id){
    // Poll only the displayed request. A history reload would read unrelated
    // files and could hide an older request beyond the bounded list.
    const found=job(await request(`${base}/${encodeURIComponent(watch.job_id)}`));
    if(!live.current||rev!==revision.current)return;
    if(found.job_id!==watch.job_id||found.source_set_sha256!==watch.source_set_sha256||
       found.selected_source_set_id!==watch.selected_source_set_id||found.name!==watch.name)
     throw Error('Preparation status could not be verified. Check the saved status before continuing.');
    setJobs(previous=>previous.map(j=>j.job_id===watch.job_id?found:j));
    setReadFailed(false);return;
   }
   const result=await request(base);
   if(!live.current||rev!==revision.current)return;
   if(typeof result?.enabled!=='boolean'||!Array.isArray(result.jobs)||result.model_processing_started!==false||
      result.enabled&&(!Array.isArray(result.formats)||!result.formats.includes('.fmb')||!Number.isSafeInteger(result.max_file_bytes)||result.max_file_bytes<1))
    throw Error('Preparation availability could not be verified.');
   const next:Job[]=result.jobs.map(job);
   if(new Set(next.map(j=>j.job_id)).size!==next.length)throw Error('Preparation status could not be verified.');
   const advertised=Array.isArray(result.preparation_modes)?result.preparation_modes.filter((m:unknown)=>m==='legacy_masked'||m==='development_preserve'):null;
   setModes(advertised);setMode(advertised?.includes('development_preserve')?'development_preserve':'legacy_masked');
   setEnabled(result.enabled);setLimit(result.max_file_bytes??0);
   const lookup=id??(followId&&!next.some(j=>j.job_id===followId)?followId:null);
   if(lookup){
    setJobs(next);
    // A lost response may refer to an upload outside the bounded history.
    let found:Job;
    try{
     found=job(await request(`${base}/${encodeURIComponent(lookup)}`));
     if(found.job_id!==lookup)throw Error('Different request');
    }catch{
     throw Error('The upload outcome is still unknown. Check preparation status again or give the request ID to your operator. Do not upload again.');
    }
    if(!live.current||rev!==revision.current)return;
    if(id){clearPending(id);setFile(null);setFocusId(id);}
    setJobs([found,...next.filter(j=>j.job_id!==lookup)]);
   }else setJobs(next);
   setReadFailed(false);setError('');
  }catch(e){
   if(live.current&&rev===revision.current){
    setReadFailed(true);
    setError(e instanceof Error&&e.name==='Error'?e.message:'Preparation status unavailable. Check status before continuing.');
   }
  }finally{if(live.current&&rev===revision.current){setLoading(false);setChecking(false);}}
 },[base,storageKey,clearPending]);

 useEffect(()=>{
  live.current=true;polls.current=0;setLoading(true);setJobs([]);setFile(null);setFocusId(null);
  void refresh();return()=>{live.current=false;revision.current++;};
 },[refresh]);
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
 useEffect(()=>{
  if(!active||error||localBusy||checking||loading||pendingId||readFailed||polls.current>=12)return;
  const timer=setTimeout(()=>{polls.current++;void refresh(primary.job_id,primary);},5000);
  return()=>clearTimeout(timer);
 },[active,primary,error,localBusy,checking,loading,pendingId,readFailed,refresh]);
 function check(){
  if(loading||checking||localBusy||mutation.current)return;
  polls.current=0;void refresh(primary?.job_id);
 }
 async function upload(){
  if(!file||selectionDisabled||mutation.current)return;
  if(!file.name.toLowerCase().endsWith('.fmb')||file.size<1||file.size>limit){
   setError('Choose one non-empty .fmb file within the displayed size limit.');return;
  }
  const id=`native-${crypto.randomUUID()}`;
  try{
   if(sessionStorage.getItem(storageKey)!==null){void refresh();return;}
   sessionStorage.setItem(storageKey,id);
  }catch{setError('FOX cannot save this upload request in your browser. Enable session storage before uploading. Nothing was sent.');return;}
  mutation.current=true;polls.current=0;setPendingId(id);setLocalBusy(true);setError('');
  const body=new FormData();body.append('file',file,file.name);
  if(modes?.includes(mode))body.append('preparation_mode',mode);
  body.append('request_id',id);body.append('expected_current_source_set_id',source.selected_source_set_id??'null');
  try{
   const result=job(await request(base,body));
   if(!live.current)return;
   if(result.job_id!==id)throw Error('Unconfirmed upload');
   clearPending(id);setFocusId(id);setFile(null);setShowPicker(false);
   setJobs(previous=>[result,...previous.filter(j=>j.job_id!==id)]);
  }catch(e){
   if(!live.current)return;
   const status=(e as {status?:number}).status;
   if(status&&status>=400&&status<500&&status!==408&&status!==429){
    try{clearPending(id);}catch{setReadFailed(true);}
    setError(e instanceof Error?e.message:'Upload rejected.');
   }else setError('Upload outcome unknown. Check preparation status; do not upload again.');
  }finally{mutation.current=false;if(live.current)setLocalBusy(false);}
 }
 async function adopt(j:Job){if(disabled||mutation.current||!onRefresh||!current(j)||primary?.job_id!==j.job_id)return;mutation.current=true;setLocalBusy(true);try{await execute(async()=>{try{const result=await request(`${base}/${encodeURIComponent(j.job_id)}/adopt`,'adopt');if(result?.adopted!==true||typeof result.already_adopted!=='boolean'||!digest(result.source_hash)||typeof result.selected_source_set_id!=='string'||result.processing_approved!==false)throw Error('Unconfirmed adoption');const refreshed=await onRefresh();if(refreshed.status!=='confirmed'||refreshed.safe_to_continue===false)throw Error('Project refresh not confirmed');const binding=refreshed.refreshed_binding;if(binding&&(binding.project_id!==projectId||binding.source_hash!==result.source_hash||binding.selected_source_set_id!==result.selected_source_set_id))return {status:'rejected',message:'The refreshed project does not match the prepared form. Refresh and check the project before continuing.'};onAdopted(result.source_hash,result.selected_source_set_id);return {status:'confirmed',message:'Prepared form added. Review the source and approve processing separately.'};}catch(e){const status=(e as {status?:number}).status;if(status&&status>=400&&status<500&&status!==408&&status!==429)return {status:'rejected',message:e instanceof Error?e.message:'Could not add prepared form.'};throw e;}});}finally{mutation.current=false;setLocalBusy(false);}}
 function renderPreparation(j:Job,lead:boolean){
  const ready=j.status==='PREPARED_REDACTED_REVIEW_REQUIRED'||j.status==='PREPARED_DEVELOPMENT_REVIEW_REQUIRED';
  const usable=current(j);
  const label=j.already_adopted?'Already added to a saved version':
   j.status==='QUEUED'?'Queued for preparation':
   j.status==='PROCESSING_UNKNOWN'?'Preparation claimed; outcome not yet confirmed':
   j.status==='BLOCKED'?'Preparation blocked':
   j.status==='CREDENTIAL_REVIEW_REQUIRED'?'Possible credentials found; correction required':
   j.status==='PREPARED_DEVELOPMENT_REVIEW_REQUIRED'?'Ready for review':'Prepared with masking; review required';
  return <article className={lead?'fw-prep-current':'fw-prep-prior'} key={j.job_id}>
   <div role="status"><strong>{j.name}</strong> — {label}</div>
   {!usable&&!j.already_adopted&&<p className="fw-small">The project source has changed. This preparation belongs to another version.</p>}
   {lead&&usable&&waiting(j)&&<p>FOX will check for a result. You can leave and reopen this project. Do not upload this file again.</p>}
   {usable&&j.status==='BLOCKED'&&<p>FOX could not prepare this file. Check the original with your Forms owner. Choose a corrected copy or give the request ID below to your operator.</p>}
   {j.list_placeholder&&<p className="fw-notice" role="status">Check {j.list_placeholder.block}.{j.list_placeholder.item}: option {j.list_placeholder.index} has no label or value. FOX preserved the blank entry. Confirm what it should do before using this list in APEX.</p>}{j.preparation_mode==='development_preserve'&&j.credential_review&&<><p>{j.status==='CREDENTIAL_REVIEW_REQUIRED'?'FOX found possible credentials. Correct the original development source and upload it as a new request.':'No possible credentials were flagged by the preparation check.'}</p><details className="fw-preparation-help"><summary>Source review details</summary><p>Download the retained XML to review source content. Downloads do not submit it for AI processing.</p><ul>{(j.status==='CREDENTIAL_REVIEW_REQUIRED'?['overridden','all']:['overridden','all','effective']).map(v=><li key={v}><a href={`${base}/${encodeURIComponent(j.job_id)}/source/${v}`}>Download {v==='all'?'Oracle ALL':v==='overridden'?'Oracle OVERRIDDEN':'effective'} XML</a></li>)}</ul>{(j.status==='CREDENTIAL_REVIEW_REQUIRED'?['overridden','all']:['overridden','all','effective']).map(variant=>{const r=j.credential_review![variant];return <div key={variant}><p><strong>{variant}:</strong> {r.finding_count} possible credential finding{r.finding_count===1?'':'s'}{r.findings_truncated?' (some locations omitted)':''}.</p>{r.findings.length>0&&<ul>{r.findings.map((f,i)=><li key={i}>{f.rule.replaceAll('_',' ')}: element {f.element}, {f.field.replaceAll('_',' ')} {f.ordinal}, XML line {f.xml_line}, column {f.xml_column}; decoded field line {f.decoded_line}</li>)}</ul>}</div>})}</details></>}
   {ready&&lead&&usable&&!file&&<>
    <p>FOX has read your form. Choose Next to review it before generating APEX.</p>
    <button type="button" disabled={disabled||!onRefresh} onClick={()=>void adopt(j)}>Next</button>
   </>}
   {ready&&lead&&!usable&&!j.already_adopted&&<button type="button" disabled>Next</button>}
   {!lead&&usable&&<button type="button" className="fw-secondary" disabled={disabled}
     onClick={()=>{polls.current=0;setFocusId(j.job_id);setFile(null);setError('');}}>View this preparation</button>}
   <details className="fw-preparation-help"><summary>Request details</summary><p>Request: {j.job_id}</p></details>
  </article>;
 }
 const lead=primary??jobs[0];
 const history=lead?earlier.filter(j=>j.job_id!==lead.job_id):[];
 const readyToReview=Boolean(primary&&focusId===primary.job_id&&!pendingId&&!readFailed&&
  (primary.status==='PREPARED_DEVELOPMENT_REVIEW_REQUIRED'||primary.status==='PREPARED_REDACTED_REVIEW_REQUIRED'));
 const [showPicker,setShowPicker]=useState(false);
 return <div className="fw-hosted-upload"><h3>Upload an Oracle Forms file (.fmb)</h3>
 <p>FOX keeps the original on the private server and prepares it for review. This step does not start AI processing or import an application.</p>
 {loading&&<p role="status">Checking preparation availability…</p>}{enabled===false&&<p className="fw-notice">Hosted Forms preparation is not enabled. Ask your operator, or use the redacted XML option below.</p>}{error&&<p className="fw-alert" role="alert">{error}</p>}
 {checking&&!loading&&<p role="status">Checking saved preparation…</p>}
 {pendingId&&!localBusy&&<p className="fw-notice" style={{overflowWrap:'anywhere'}}>Upload outcome needs confirmation (request {pendingId}). Check preparation status before uploading again.</p>}
 {lead&&renderPreparation(lead,true)}
 {active&&polls.current>=12&&<p className="fw-small" role="status">Automatic checks have stopped. Use Check preparation status to check again; do not upload the same file again.</p>}
 {(jobs.length>0||error||pendingId||readFailed)&&<button type="button" className="fw-secondary" disabled={loading||checking||localBusy} onClick={check}>Check preparation status</button>}
 {history.length>0&&<details className="fw-prep-history"><summary>Earlier preparations ({history.length})</summary>
  {history.map(j=>renderPreparation(j,false))}
 </details>}
 {localBusy&&<p role="status">{pendingId?'Uploading your file…':'Opening the prepared form…'}</p>}
 {enabled&&readyToReview&&!showPicker?<button type="button" className="fw-text-button" disabled={disabled} onClick={()=>setShowPicker(true)}>Choose a different FMB</button>:enabled&&<>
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
 </div>;
}
