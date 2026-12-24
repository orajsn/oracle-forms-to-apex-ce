import React,{useEffect,useRef,useState} from 'react';
import type {SourceBinding} from './projectConversion';
import {activeMapping,mappingCount,mappingLabel,safeDownload,parseOverview,parseRun,mappingStorageKey,type MappingOverview,type MappingRun} from './xmlMappingPresentation';
import './xmlMapping.css';
import ApexSqlDownload from './ApexSqlDownload';
import XmlMappingDiscrepancies from './XmlMappingDiscrepancies';
import GeneratedActions, {SavedTextInstructions} from './GeneratedActions';

type Props={projectId:string;source:SourceBinding;busy:boolean;outputOnly?:boolean;onFenceChange?:(fenced:boolean)=>void;onAddSupporting?:()=>void;onAddFmb?:()=>void;addFmbBlocked?:boolean;onSubmitted?:()=>void};
const RUN_POLL_LIMIT=40;
const DEADLINE_MS=8000;
class MappingHttpError extends Error {
 constructor(readonly notAdmitted:boolean){super('Mapping request rejected');}
}
async function requestJson(url:string,init:RequestInit={}):Promise<unknown>{
 const controller=new AbortController();let timeout:ReturnType<typeof setTimeout>;
 try{return await Promise.race([fetch(url,{...init,credentials:'same-origin',redirect:'error',signal:controller.signal}).then(async r=>{if(!r.ok)throw new MappingHttpError(r.headers.get('X-FOX-Admission')==='not-admitted'||[400,401,403,404,405,413,415,422,429].includes(r.status));return r.json();}),new Promise<never>((_,reject)=>{timeout=setTimeout(()=>{controller.abort();reject(new Error('Request timed out'));},init.method==='POST'?90000:DEADLINE_MS);})]);}finally{clearTimeout(timeout!);}
}
function ModuleReview({module:m}:{module:NonNullable<MappingOverview['form_review']>['modules'][number]}){
 const [search,setSearch]=useState(''),[limit,setLimit]=useState(6);
 const [routineSearch,setRoutineSearch]=useState(''),[routineLimit,setRoutineLimit]=useState(6);
 const routineQuery=routineSearch.trim().toLowerCase();
 const calls=m.call_review?.sites.filter(s=>[s.name,s.block,s.item,s.event,s.unit].some(v=>v?.toLowerCase().includes(routineQuery)))||[];
 const guidance={
  forms_builtin:'Forms built-in. Ask the form owner to check the equivalent behavior in APEX.',
  platform_candidate:'Possible platform routine. Ask the technical owner to confirm it before requesting any custom files.',
  package_unknown:'No matching package was found in the supplied files. Ask the application owner to confirm the call. If it uses a database package, request its specification (.pks) and body (.pkb).',
  spec_only:'Package specification found. Ask the database owner for the matching body (.pkb or readable SQL).',
  body_only:'Package body found. Ask the database owner for the matching specification (.pks or readable SQL).',
  member_unconfirmed:'Both package parts were found, but the routine name was not confirmed in both. Ask the database owner to check the name and version.',
  declarations:'The routine name appears in both package parts. Verify its inputs and results with the database owner.',
  local_unit:'A matching program unit is in this module. Review its behavior with the form owner.',
  library_candidate:'A matching declaration is in a readable attached library. Check its behavior with the form owner.'
 };
 const query=search.trim().toLowerCase();
 const kinds={form:'Form',menu:'Menu',library:'Library',database:'Database',report:'Report',relation:'Relationship'};
 const match=m.references.filter(r=>[r.name,kinds[r.kind],r.block,r.item,r.event].some(s=>s?.toLowerCase().includes(query)));
 const gaps=m.references.filter(r=>r.status==='not_supplied'||r.status==='ambiguous').length;
 const shortened=m.references.length<m.reference_count;
 return <article>
  <h4>{m.name||m.file}</h4>
  <p>{({FormModule:'Form',MenuModule:'Menu',ObjectLibrary:'Object library'} as const)[m.kind]} · {m.file}</p>
  <p>{m.blocks} {m.blocks===1?'block':'blocks'} · {m.items} {m.items===1?'item':'items'} · {m.triggers} {m.triggers===1?'trigger':'triggers'}</p>
  {gaps>0&&<p className="xml-review-count">{shortened?'At least ':''}{gaps} {gaps===1?'reference needs':'references need'} a matching file or clarification. You can still review the prototype.</p>}
  <details>
   <summary><span>Related files and where used ({m.reference_count})</span></summary>
   {m.references.length>6&&<label className="xml-review-search">Find a reference
    <input type="search" value={search} placeholder="Name, block, field or event" onChange={e=>{setSearch(e.target.value);setLimit(6);}}/>
   </label>}
   {shortened&&<p>Showing the first {m.references.length} references only. Unmatched files are listed first.</p>}
   {!match.length?<p role="status">{query?'No matching references. Try a different name.':'No related references were reported in this scan.'}</p>:<>
    <ul>{match.slice(0,limit).map((r,i)=><li key={i}>
     <strong>{kinds[r.kind]}: {r.name}</strong>
     <p>{r.status==='not_supplied'?'No matching source was supplied. Add the related file or review this later.':
        r.status==='ambiguous'?'More than one source matches. Check which one the form uses.':
        r.status==='present'?(r.kind==='relation'?'The referenced block is in this module.':'A matching source was supplied. Review its behavior.'):
        r.kind==='database'?'Ask the database owner to confirm this reference before connecting real data.':
        r.kind==='report'?'Check the report definition with its owner. A reference does not include the report.':
        'Check the related block with the form owner.'}</p>
     {r.status==='not_supplied'&&<p className="fw-small">{r.kind==='library'?'Look for a readable .pld library.':r.kind==='menu'?'Look for the menu XML exported from Forms.':'Look for the related form’s XML export.'}</p>}
     <p className="fw-small">Where used: {[r.block&&'Block '+r.block,r.item&&'Field '+r.item,r.event&&'Event '+r.event].filter(Boolean).join(' · ')||'Module level'}</p>
    </li>)}</ul>
    {limit<match.length&&<button type="button" className="fw-secondary" onClick={()=>setLimit(n=>n+12)}>Show more ({match.length-limit} remaining)</button>}
   </>}
  </details>
  {m.call_review&&<details>
   <summary><span>Routine and button impacts ({m.call_review.total})</span></summary>
   <p>FOX found these references in the source. You can continue with the prototype and review the affected behavior later. A name match does not mean the action works in APEX.</p>
   {m.call_review.sites.length>6&&<label className="xml-review-search">Find a routine or caller
    <input type="search" value={routineSearch} placeholder="Routine, block, field, event or unit" onChange={e=>{setRoutineSearch(e.target.value);setRoutineLimit(6);}}/>
   </label>}
   {m.call_review.total>m.call_review.sites.length&&<p>Showing the first {m.call_review.sites.length} calls only.</p>}
   {!calls.length?<p role="status">{routineQuery?'No matching routines. Try a different name.':'No routine impacts were reported in this scan.'}</p>:<>
    <ul>{calls.slice(0,routineLimit).map((s,i)=><li key={i}>
     <p><strong>{s.item?(s.button?'Button ':'Field ')+s.item:s.unit?'Program unit '+s.unit:s.block?'Block '+s.block:'Module'}</strong> references <strong>{s.name}</strong></p>
     {(s.event||s.item&&s.block)&&<p className="fw-small">{[s.item&&s.block&&'Block '+s.block,s.event&&'Event '+s.event].filter(Boolean).join(' · ')}</p>}
     <p>{guidance[s.evidence]}</p>
    </li>)}</ul>
    {routineLimit<calls.length&&<button type="button" className="fw-secondary" onClick={()=>setRoutineLimit(n=>n+12)}>Show more routines ({calls.length-routineLimit} remaining)</button>}
   </>}
  </details>}
 </article>;
}

export default function XmlMappingConversion({projectId,source,busy,outputOnly=false,onFenceChange,onAddSupporting,onAddFmb,addFmbBlocked,onSubmitted}:Props){
 const identity=JSON.stringify([projectId,source.source_hash,source.selected_source_set_id]);
 const mounted=useRef(true),revision=useRef(0),lock=useRef(false),timer=useRef<ReturnType<typeof setTimeout>|null>(null),polls=useRef(0),overviewRead=useRef(false);
 const [overview,setOverview]=useState<MappingOverview|null>(null),[loading,setLoading]=useState(true),[error,setError]=useState(''),[posting,setPosting]=useState(false),[unknown,setUnknown]=useState(false),[termsAccepted,setTermsAccepted]=useState(false);
 const base=`/api/projects/${encodeURIComponent(projectId)}/xml-mapping`,storageKey=mappingStorageKey(source);
 const clearRequest=(requestId:string)=>{if(sessionStorage.getItem(storageKey)===requestId)sessionStorage.removeItem(storageKey);};
 const notifyFence=()=>{try{onFenceChange?.(Boolean(sessionStorage.getItem(storageKey)));}catch{onFenceChange?.(true);}};
 async function refresh(){
  if(overviewRead.current)return;overviewRead.current=true;if(timer.current)clearTimeout(timer.current);
  const rev=++revision.current;if(mounted.current){setLoading(true);setError('');}
  try{const data=parseOverview(await requestJson(base),source);if(!data)throw new Error('Invalid overview');if(rev!==revision.current)return;
   let pending:string|null;try{pending=sessionStorage.getItem(storageKey);}catch{throw new Error('Storage unavailable');}
   if(pending&&data.runs.some(r=>r.request_id===pending&&r.current_source)){
    clearRequest(pending);notifyFence();
    if(mounted.current){const unresolved=Boolean(sessionStorage.getItem(storageKey));setUnknown(unresolved);if(!unresolved)onSubmitted?.();}
   }
   if(mounted.current)setOverview(data);
  }catch{if(mounted.current&&rev===revision.current){setOverview(null);setError('Could not load mapping status for this source version. Refresh status before continuing.');}}finally{overviewRead.current=false;if(mounted.current)setLoading(false);}
 }
 useEffect(()=>{mounted.current=true;try{setUnknown(Boolean(sessionStorage.getItem(storageKey)));}catch{setUnknown(true);}notifyFence();void refresh();return()=>{mounted.current=false;revision.current++;if(timer.current)clearTimeout(timer.current);};},[identity]);
 const active=overview?.runs.find(r=>r.current_source&&activeMapping(r));
 useEffect(()=>{
  if(!active||loading||overviewRead.current||polls.current>=RUN_POLL_LIMIT)return;
  // Long multi-form builds may outlast a minute. Slow down, and only
  // reread the existing run: a status check never resubmits generation.
  const delay=polls.current<20?3000:9000;
  timer.current=setTimeout(async()=>{
   if(overviewRead.current)return;
   polls.current++;
   const rev=++revision.current;
   try{
    const run=parseRun(await requestJson(`${base}/runs/${encodeURIComponent(active.id)}`),source,active.id);
    if(!run)throw new Error('Invalid run');
    if(mounted.current&&rev===revision.current){
     setOverview(old=>old?{...old,runs:old.runs.map(r=>r.id===run.id?run:r)}:old);
     if(!activeMapping(run))void refresh();
    }
   }catch{
    if(mounted.current&&rev===revision.current)setError('Could not refresh the run. Use Refresh mapping status to check again.');
   }
  },delay);
  return()=>{if(timer.current)clearTimeout(timer.current);};
 },[identity,active?.id,active?.state,overview,loading]);
 async function start(){
  if(lock.current||busy||unknown||!overview?.available||!termsAccepted||active)return;
  lock.current=true;++revision.current;setLoading(false);setPosting(true);setError('');const requestId=crypto.randomUUID();
  try{sessionStorage.setItem(storageKey,requestId);notifyFence();}catch{lock.current=false;setPosting(false);setError('This browser cannot retain the request safety record. Enable session storage and refresh before starting.');return;}
  try{const run=parseRun(await requestJson(`${base}/runs`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({source_hash:overview.source_hash,selected_source_set_id:overview.selected_source_set_id,source_binding:overview.source_binding,catalog_sha256:overview.catalog_sha256,request_id:requestId,approved_synthetic_scope:true,approved_local_source_processing:true})}),source,undefined,requestId);
   if(!run||!run.current_source)throw new Error('Invalid run');
   clearRequest(requestId);notifyFence();++revision.current;if(mounted.current){setLoading(false);setUnknown(false);setOverview(old=>old?{...old,runs:[run,...old.runs.filter(r=>r.id!==run.id)]}:old);polls.current=0;if(!sessionStorage.getItem(storageKey))onSubmitted?.();}
  }catch(error){if(error instanceof MappingHttpError&&error.notAdmitted){try{clearRequest(requestId);notifyFence();}catch{}if(mounted.current){setUnknown(false);setError('This request was not admitted. Refresh mapping status and review the current requirements.');void refresh();}}else if(mounted.current){let retained=true;try{retained=sessionStorage.getItem(storageKey)===requestId;}catch{}if(retained){setUnknown(true);setError('The start response was not confirmed. Check the saved run history; FOX will not automatically submit it again.');void refresh();}}}
  finally{lock.current=false;if(mounted.current)setPosting(false);}
 }
 const runs=overview?.runs??[];
 const previousRuns=new Map<string,MappingRun>();
 const byBinding=new Map<string,MappingRun>();
 for(const r of [...runs].sort((a,b)=>a.created-b.created)){
  const binding=r.discrepancies?.source_binding;
  if(r.state!=='GENERATED'||!binding||!r.gaps_available)continue;
  const prior=byBinding.get(binding);
  if(prior&&prior.created<r.created)previousRuns.set(r.id,prior);
  byBinding.set(binding,r);
 }
 return <section className="fw-surface xml-mapping" aria-label={outputOnly?'Reusable mapping output':'Reusable XML mapping'}>
  <div className="fw-detail-heading"><div><p className="fw-eyebrow">{outputOnly?'SAVED RESULTS':'REVIEW PROJECT'}</p><h2>{outputOnly?'Your APEX output':'Generate your APEX package'}</h2><p>{outputOnly?'Download files from the same run. No application is installed in your target database.':'FOX processes these files on this server without sending them to an AI service.'}</p></div><button type="button" className="fw-secondary" disabled={loading} onClick={()=>{polls.current=0;void refresh();}}>Refresh mapping status</button></div>
  <p>{outputOnly?'Generation, runtime testing and business approval are separate. Review the remaining work below.':'Generate the prototype first. Output shows the APEXlang package and, when configured, the option to prepare SQL.'}</p>
  {loading&&<p role="status">Loading mapping status…</p>}{error&&<p className="fw-notice" role="alert">{error}</p>}
  {unknown&&<p className="fw-notice" role="status">The previous request outcome is unknown. Review saved history and contact the operator if it cannot be found. Starting another run is locked.</p>}
  {overview&&!overview.available&&!active&&!outputOnly&&<p className="fw-notice">{overview.reason||'Mapping is not available for this source version. Add the complete supported Forms XML source set and refresh status.'}</p>}
  {overview&&!outputOnly&&(onSubmitted?<details className="fw-preparation-help"><summary>What gets processed?</summary><p>{overview.scope_notice}</p></details>:<p className="fw-small">{overview.scope_notice} Sources: {mappingCount(overview.source_count)} · Code units: {mappingCount(overview.code_unit_count)}</p>)}
  {!outputOnly&&<p className="fw-small">Prototype mode · No DBA access needed. For supported queries, FOX infers test tables and includes sample data. Customer mappings remain unverified.</p>}
  {!outputOnly&&!loading&&overview?.form_review&&<section className="xml-form-review" aria-label="Form review">
   <h3>Review your forms</h3>
   <p>These are the files and references FOX found. You can add related sources now or continue with synthetic data.</p>
   {overview.form_review.modules.map((m,i)=><ModuleReview key={i} module={m}/>)}
   {overview.form_review.total>overview.form_review.modules.length&&<p>Showing {overview.form_review.modules.length} of {overview.form_review.total} modules.</p>}
  </section>}
  {!outputOnly&&(onAddFmb||onAddSupporting)&&<>
   <div className="fw-actions">
    {onAddFmb&&<button type="button" className="fw-secondary" disabled={busy||posting||loading||unknown||addFmbBlocked||Boolean(active)} onClick={onAddFmb}>Add another FMB</button>}
    {onAddSupporting&&overview?.form_review&&<button type="button" className="fw-secondary" disabled={busy||posting||loading||unknown||Boolean(active)} onClick={onAddSupporting}>Add supporting files</button>}
   </div>
   {onAddFmb&&<p className="fw-small">All forms here go into one APEX app. A file with the same name replaces the earlier copy in a new version.</p>}
   {onAddSupporting&&overview?.form_review&&<p className="fw-small">A matching file does not verify its behavior.</p>}
  </>}
  {!outputOnly&&<><fieldset className="fw-confirmations"><legend>Before you generate</legend><label className="fw-check"><input type="checkbox" checked={termsAccepted} disabled={busy||posting||unknown} onChange={e=>setTermsAccepted(e.target.checked)}/>I agree to process these files on the FOX server and generate a partial APEX package using synthetic data.</label></fieldset><button type="button" aria-label="Generate APEX package" aria-busy={posting} disabled={busy||posting||loading||unknown||!overview?.available||!termsAccepted||Boolean(active)} onClick={()=>void start()}>{posting?'Checking source and preparing the package…':'Generate APEX package'}</button></>}
  {runs.length>0&&<h3>Conversion history</h3>}{outputOnly&&overview&&!loading&&runs.length===0&&<p>No output yet. Open Review and generate to start a prototype.</p>}
  {runs.map(run=>{const url=safeDownload(run,projectId,source.source_hash,source.selected_source_set_id);return <article className="xml-mapping-run" key={run.id}><div className="fw-detail-heading"><strong>{mappingLabel(run.state)}</strong><span className="fw-badge fw-neutral">{run.current_source?'Current source':'Earlier source'}</span></div>{run.message!=='APEXlang generated and format validated. Remaining conversion gaps are explained; runtime and business acceptance are pending.'&&<p>{run.message}</p>}
  {url&&run.apex_sql&&<ApexSqlDownload key={run.id} run={run} zip={url} disabled={busy||posting||unknown||loading||Boolean(active)}/>}
  {url&&run.setup_table_count&&<details className="fw-preparation-help">
   <summary>Check for setup conflicts ({run.setup_table_count} {run.setup_table_count===1?'table':'tables'})</summary>
   <p>Run this read-only check as the owner of your empty test schema before creating tables. Confirm the schema name. If it differs, the check fails or a name already exists, stop and ask your database owner.</p>
   <a className="fw-secondary" href={url.replace(/download$/,'check-setup.sql')} download>Download setup check</a>
   <p className="fw-small">FOX does not connect to your target. The check covers names only, not privileges or APEX compatibility.</p>
  </details>}
  {run.project_forms&&<section aria-label="Project forms" className="fw-notice" style={{overflowWrap:'anywhere'}}>
   <strong>{run.project_forms.length} forms in one APEX application</strong>
   <p>Use Project forms on each starting page to switch modules. Save your changes first.</p>
   <ul>{run.project_forms.map(m=><li key={m.page}>{m.label} · Page {m.page}</li>)}</ul>
  </section>}
  {run.query_actions?.map(a=><section key={a.preview} className="fw-notice">
   {a.inferred&&<><strong>Prototype generated · Inferred tables</strong>
    <p>Install supporting-schema.sql and sample-data.sql in a test schema. Open Run query {a.page}, choose a field and try A (two matches), B (one) or Z (none).</p>
    {a.matching_parent&&<div><strong>Try matching parents</strong><p>Uses only the last successful search in this session, not browser report filters.</p><ol><li>Enter A and choose Execute query.</li><li>Open matching parents (page {a.matching_parent.page}).</li><li>Choose Open details on one saved synthetic row (page {a.matching_parent.details}).</li><li>Edit {a.matching_parent.kind} (page {a.matching_parent.editor}) and Save.</li><li>Choose Back to matches{a.matching_parent.kind==='amount'?' and re-check the recalculated total':''}.</li></ol>{a.matching_parent.other_details!==undefined&&<p>From Open details, choose Other details to view {a.matching_parent.other_details} additional read-only {a.matching_parent.other_details===1?'report':'reports'} for the same saved parent without choosing it again.</p>}</div>}
    {a.choices&&<div style={{overflowWrap:'anywhere'}}><p>These drop-downs are synthetic query filters, not legacy events or editing. All means unrestricted for each drop-down.</p><ul>{a.choices.map((c,i)=><li key={i}>{c.label} ({c.options} options): with the other lists set to All, enter A, select {c.first}, then choose Execute query for two rows. Select {c.second} and execute again for no rows. Enter B and select {c.second} for one row.</li>)}</ul></div>}
    {a.reference_lists&&<div style={{overflowWrap:'anywhere'}}><p>These select labels look up codes from a separate synthetic reference table, not customer data or Forms edit events. All clears each criterion.</p><p>For each list below, set the other criteria to All. Enter A and select Example one, then choose Execute query for two rows. Select Example two and execute again for no rows. Enter B with Example two and execute again for one row. Choose Execute query after each change.</p><ul>{a.reference_lists.map((c,i)=><li key={i}>{c.label}</li>)}</ul></div>}
    <details><summary>Connect customer tables later</summary><p>Review column-mapping.csv. Attach the reviewed result of <code style={{overflowWrap:'anywhere'}}>{a.request_file}</code> as {a.filename} and generate a new version. No customer integration has been verified.</p></details></>}
   {a.routing&&<div>
    <strong>Query key: {run.query_previews?.find(p=>p.page===a.preview)?.key}</strong>
    <p>{!a.routing.maximum||a.routing.maximum>4000||a.routing.semantics==='UNSUPPORTED'||a.routing.case==='UNSUPPORTED'?'Check the field format before querying.':<>Limit: {a.routing.maximum} {a.routing.semantics==='BYTE'?'bytes':a.routing.semantics==='CHAR'?'characters':'single-byte characters until the length rule is confirmed'}. {a.routing.case!=='PRESERVE'&&<>Use ASCII input. FOX matches in {a.routing.case.toLowerCase()}case.</>}</>}</p>
    {a.routing.other_handlers>0&&<p>{a.routing.other_handlers} other Execute Query {a.routing.other_handlers===1?'handler is':'handlers are'} separate. {a.key_reject_length!==undefined?<>Only the key field choice rejects exactly {a.key_reject_length} characters before refreshing. Other fields keep their own rules.</>:a.routing.key_other_handler&&'The key field itself runs different code.'}</p>}
   </div>}
   {a.page!==null?<><strong>Run query {a.page} generated</strong>
    <p>Open Run query on the report. It joins two test tables and replaces your private results. Shared updates and keyboard events still need review.</p></>:<>
    <strong>{a.reason==='MISSING_CONTRACT'?'To run the join, add table definitions':a.reason==='OWNER_REVIEW_REQUIRED'?'Columns match. Confirm who needs the results.':a.reason==='SHARED_STAGE_REQUIRED'?'Shared results need a different workflow':'Check the query definitions'}</strong>
    {a.reason==='SHARED_STAGE_REQUIRED'?<p>Other users or reports need these rows. Keep the preview until shared behavior is implemented.</p>:a.reason==='OWNER_REVIEW_REQUIRED'?<p>The owner must review private replacement, pending edits and failure behavior. The snapshot alone does not approve the change.</p>:!a.binding_issues&&<p>Ask the database owner for {a.tables.join(', ')}. No records needed. Confirm whether other users need to see the results.</p>}
    {a.binding_issues&&<div style={{overflowWrap:'anywhere'}}><p>Check the two input tables <code>{a.tables[0]}</code> and <code>{a.tables[1]}</code> with their owner.</p>{a.binding_issues.missing.length>0&&<p>Missing from both input tables: {a.binding_issues.missing.join(', ')}.</p>}{a.binding_issues.ambiguous.length>0&&<p>Found in both input tables; the owner must clarify which to use: {a.binding_issues.ambiguous.join(', ')}.</p>}{a.binding_issues.total>a.binding_issues.missing.length+a.binding_issues.ambiguous.length&&<p>Additional column issues are listed in query-actions.json in the package.</p>}<p>This query stays in preview. Attach corrected definitions and generate a new version. No records needed.</p></div>}
    <details><summary>Setup for preview {a.preview}</summary>
     {a.request_file&&<p>Give the DBA only <code style={{overflowWrap:'anywhere'}}>{a.request_file}</code> from the ZIP. Return its metadata output, not the query or the full package.</p>}
     <p>See query-actions.json in the package. Attach <code>{a.filename}</code> with its header and column definitions, then generate again. Status: {a.reason?.replaceAll('_',' ').toLowerCase()}.</p>
    </details></>}
  </section>)}
  {run.generated_actions&&<GeneratedActions actions={run.generated_actions}/>}
  {run.workspace_examples&&<details className="fw-preparation-help">
   <summary>Try the sample records ({run.workspace_examples.length} {run.workspace_examples.length===1?'workflow':'workflows'})</summary>
   <p>Run sample-data.sql after schema setup. Choose either of the two test parents. No customer records or saved drafts are supplied.</p>
   {run.workspace_examples.map(g=><p key={g.editor_page}>On page {g.parent_page}, open related records and select details page {g.detail_page}. {g.kind==='rate'?<>On page {g.launcher_page}, create a draft for that parent. On page {g.editor_page}, try the {g.catalog_count} lists, save a synthetic row and reopen it.</>:<>Choose <strong>Validate draft records</strong> to open page {g.editor_page}. Check the copied key and draft restrictions before adding a value.</>}</p>)}
  </details>}
  {run.saved_text_edits&&<SavedTextInstructions edits={run.saved_text_edits}/>}
  {run.query_previews?.filter(q=>!run.query_actions?.some(a=>a.preview===q.page&&a.inferred)).map(q=><section key={q.page} className="fw-notice query-preview" aria-label={'Query preview '+q.page}>
   <strong>{q.callers} repeated query actions share one read-only preview</strong>
   <p>On report page {q.entry}, open <b>Query preview {q.page}</b>. Enter {q.key} and select Refresh results. A blank key shows no rows.</p>
   <p>{q.visible} of {q.projected} projected columns have direct report fields. {q.filters===2?'The non-empty and fixed-value filters are included.':''}</p>
   <p>Uses prejoined synthetic rows only. The original {q.clear==='truncate'?'TRUNCATE':'DELETE'}, reload and commits do not run. Verify the source join and who shares the table. These actions remain in the unfinished count.</p>
  </section>)}
  <p>Generated or adapted units: {mappingCount(run.generated_units)} · Not yet converted: {mappingCount(run.unsupported_units)} · Total units: {mappingCount(run.total_units)}</p>{run.context_summary&&(run.context_summary.relations_generated>0||run.context_summary.relations_not_converted>0||run.context_summary.assignments_generated_unwired>0)&&<div className="xml-mapping-context"><p>Read-only relationship views: {run.context_summary.relations_generated} &middot; Read-navigation gaps: {run.context_summary.relations_not_converted}</p><p>Assignment rules encoded, event wiring pending: {run.context_summary.assignments_generated_unwired}. See each source unit for the event that still needs a connection.</p><p className="fw-small">Automatic query, cascading deletion and unsaved-record behavior are not implemented by these read-only views.</p></div>}{run.item_validation_summary&&run.item_validation_summary.wired>0&&<p>Connected field validations: {run.item_validation_summary.wired}. Changed inputs are checked against synthetic records before the draft moves or saves.</p>}{run.synthetic_save_summary&&run.synthetic_save_summary.screens>0&&<p>Save is available on {run.synthetic_save_summary.screens} synthetic draft {run.synthetic_save_summary.screens===1?'screen':'screens'}. Connected before-write events: {run.synthetic_save_summary.before_write_events}. Each save writes the current row in the generated test tables.</p>}{run.lookup_summary&&run.lookup_summary.generated_lookup_handlers>0&&<div className="xml-mapping-lookups"><p>Source lookup handlers generated: {run.lookup_summary.generated_lookup_handlers}.</p><p className="fw-small">Original database reads are disabled until their target interfaces are verified and enabled. These handlers do not save customer records.</p></div>}{run.buffer_summary&&run.buffer_summary.record_validation_flows>0&&<div className="xml-mapping-buffer"><p>Connected draft-record checks: {run.buffer_summary.record_validation_flows}.</p><p className="fw-small">The generated screen checks edited records before keeping a draft or moving to another record. Draft values stay in the session until an available synthetic save is used. Installed APEX runtime verification is still pending.</p></div>}{run.policy_summary&&run.policy_summary.rules_generated_unwired>0&&<div className="xml-mapping-policy"><p>Policy rules encoded, event wiring pending: {run.policy_summary.rules_generated_unwired}.</p><p className="fw-small">Warnings, failure checks, conditional assignments and permission changes are preserved in review code. The unit notes identify which effects are connected and which still need work.</p></div>}{run.rate_field_coverage&&<details><summary>Which fields does this rate save?</summary><p>These details describe the generated rate editor for this saved run. Runtime verification and business acceptance are separate.</p>{run.rate_field_coverage.workspaces.length===0&&<p>No rate field details were reported.</p>}{run.rate_field_coverage.workspaces.map((workspace,i)=><section key={i}><h4>{workspace.block}</h4><p>Saved: {workspace.counts.saved} · Parent-linked only: {workspace.counts.parent_linked} · Pending: {workspace.counts.pending} · Controls: {workspace.counts.control}</p>{(['saved','parent_linked','pending','control'] as const).map(status=>{const items=workspace.items.filter(item=>item.status===status);return items.length>0&&<div key={status}><strong>{({saved:'Saved in the rate',parent_linked:'Linked from the parent only',pending:'Still needs work',control:'Screen controls'} as const)[status]}</strong><ul>{items.map((item,j)=><li key={j}>{item.label} ({item.name}){item.note&&<> — {item.note}</>}</li>)}</ul></div>;})}{workspace.limited&&<p>Totals include fields omitted from this view.</p>}</section>)}{run.rate_field_coverage.limited&&<p>Some rate workspaces are omitted.</p>}</details>}{run.parent_rates&&<details><summary>Parent values on saved rates</summary><p>These details describe the generated rate editor. Other source behavior may still need mapping.</p><ul>{run.parent_rates.items.map((item,i)=><li key={i}><strong>{item.child}</strong> from {item.parent} — {item.linked?'Parent values linked':'Parent values still need mapping'}{item.fields.length>0&&<ul>{item.fields.map((field,j)=><li key={j}>{field.parent} → {field.child}</li>)}</ul>}{item.note&&<p>{item.note}</p>}</li>)}</ul>{run.parent_rates.limited&&<p>Some parent value details are omitted.</p>}</details>}{run.rate_numbers&&<details><summary>Numeric inputs in the rate editor</summary><p>These fields describe the generated rate editor. Original source behavior may still need work.</p><ul>{run.rate_numbers.items.map((item,i)=><li key={i}><strong>{item.label}</strong> ({item.block}.{item.item}) — {item.stored?'Included in saved rate values':'Not included in saved rate values'}{item.note&&<>. {item.note}</>}</li>)}</ul>{run.rate_numbers.limited&&<p>Some numeric input details are omitted.</p>}</details>}{run.supporting_inputs&&<details><summary>Supporting file declarations</summary><p>These files were included with this saved run. This comparison shows declaration availability compared with the Forms XML alone; it does not mean the behavior is implemented. Supporting source was not executed.</p><ul>{run.supporting_inputs.files.map((file,i)=><li key={i}>{file.name} — {file.role}</li>)}</ul>{run.supporting_inputs.declaration_changes.length>0?<ul>{run.supporting_inputs.declaration_changes.map((change,i)=><li key={i}><strong>{change.target}{change.routine?'.'+change.routine:''}</strong> ({change.kind}, {change.source}): {change.before.replaceAll('_',' ')} → {change.after.replaceAll('_',' ')}. Missing parts: {change.previous_missing_parts.join(', ')||'none reported'} → {change.missing_parts.join(', ')||'none reported'}.</li>)}</ul>:<p>No declaration availability changes were reported.</p>}{run.supporting_inputs.limited&&<p>Some declaration details were omitted by the scan limit.</p>}</details>}{run.discrepancies&&<XmlMappingDiscrepancies report={run.discrepancies} checkboxDrafts={run.checkbox_drafts} gaps={run.gaps} previous={previousRuns.get(run.id)}/>}
  {!run.discrepancies&&run.gaps_available&&run.gap_summary&&<div className="xml-mapping-gaps"><p>FOX mapping: {run.gap_summary.engine_mapping} · FOX context: {run.gap_summary.engine_context} · Missing source: {run.gap_summary.missing_source} · Review needed: {run.gap_summary.review_required}</p><details><summary>Why units are not yet converted</summary><ul>{run.gaps?.map(gap=><li key={gap.source_unit_id}><strong>{gap.source_name}</strong> <span>({gap.source_file}, line {gap.source_line})</span><p>{({engine_mapping:'FOX mapping',engine_context:'FOX context',missing_source:'Missing source',review_required:'Review needed'} as const)[gap.category]}: {gap.message}</p><p>Next action: {gap.next_action} · Owner: {({FOX_ENGINE:'FOX team',SOURCE_OWNER:'Source owner',REVIEWER:'Reviewer'} as const)[gap.owner]}</p></li>)}</ul></details></div>}<p className="fw-small">Runtime verification: not reported · Business behavior: not accepted</p>{url&&<div className="fox-extra-downloads"><a className="fw-secondary xml-mapping-download" href={url}>Download native APEXlang package</a>{run.interface_summary?.csv_available&&<a className="fw-secondary" href={url.replace(/download$/,'interfaces.csv')}>Download interface register (CSV)</a>}</div>}{run.interface_summary?.detail_limited&&<p className="fw-small">Some call sites or helper paths exceed the detailed scan limits. The register identifies the affected scope.</p>}{run.interface_summary?.size_limited&&<p className="fw-small">The package size limit applies to the detailed register. The complete source reference index is in the package.</p>}<p className="fw-small">Run <code>{run.id}</code></p></article>;})}
  {active&&polls.current>=RUN_POLL_LIMIT&&<p className="fw-small">Automatic checks have stopped. Refresh mapping status to check the saved run.</p>}
 </section>;
}
