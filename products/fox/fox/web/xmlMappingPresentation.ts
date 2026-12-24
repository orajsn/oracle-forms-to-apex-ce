import type {SourceBinding} from './projectConversion';
export type GapCategory = 'engine_mapping'|'engine_context'|'missing_source'|'review_required';
export type GapRequirements = {owner_path:string;routines:string[];tables:string[];reports:string[];forms_state:string[];unreached_calls:string[];limited:boolean;next_check:string};
export type MappingGap = {source_unit_id:string;source_name:string;source_file:string;source_line:number;category:GapCategory;reason:string;message:string;next_action:string;owner:'FOX_ENGINE'|'SOURCE_OWNER'|'REVIEWER';requirements?:GapRequirements};
export type DiscrepancyUnit = {source_unit_id:string;source_unit_sha256:string;source_name:string;source_file:string;source_line:number;status:'generated'|'encoded_unwired'|'unimplemented';message:string;next_action:string};
export type DiscrepancyDependency = {id:string;kind:'database_object'|'routine_reference'|'forms_api'|'local_routine'|'report'|'source_link'|'forms_library'|'forms_menu';name:string;status:'unverified'|'source_definition_present';message:string;next_action:string;occurrences:{source_object_id:string;source_file:string;source_line:number;source_unit_ids:string[]}[]};
export type Discrepancies = {schema_version:1;scope:'fox-source-discrepancies-v1';source_binding:string;summary:{total_units:number;generated_units:number;encoded_unwired_units:number;unimplemented_units:number;dependency_groups:number;dependency_references:number};units:DiscrepancyUnit[];dependencies:DiscrepancyDependency[];runtime_verified:false;business_behavior_accepted:false};
export type SupportingInputs = {files:{name:string;role:string}[];declaration_changes:{kind:string;target:string;routine:string;source:string;before:string;after:string;previous_missing_parts:string[];missing_parts:string[]}[];limited:boolean;source_execution:false};
export type RateNumbers = {items:{block:string;item:string;label:string;stored:boolean;note:string}[];limited:boolean};
export type ParentRates = {items:{child:string;parent:string;linked:boolean;fields:{parent:string;child:string}[];note:string}[];limited:boolean};
export type RateFieldCoverage = {workspaces:{block:string;counts:Record<'saved'|'parent_linked'|'pending'|'control',number>;items:{name:string;label:string;status:'saved'|'parent_linked'|'pending'|'control';database_item:boolean|null;note:string}[];limited:boolean}[];limited:boolean};
export type CheckboxDrafts = {
 member:string; sha256:string;
 groups:{source_unit_id:string; source_unit_sha256:string; source_block_id:string;
  source_block_name:string; controller:string; dependents:string[]; page_id:number;
  page_file:string; reset_on_manual_off:true}[];
 gaps:{source_unit_id:string; reason:string}[];
 generated_group_count:number; gap_count:number; scope:'synthetic_session_draft_only';
 converted_code_unit_count:0; exact_checked_unchecked_only:true; null_other_values_accepted:false;
 original_access_rights_proven:false; record_entry_initialization_implemented:false;
 durable_synthetic_save:false; customer_table_writes:false; runtime_verified:false; business_accepted:false;
};
export type QueryPreview = {page:number;entry:number;key:string;callers:number;clear:'delete'|'truncate';projected:number;visible:number;filters:number};
export type GeneratedAction = {kind:'parent_detail_total'|'selected_detail_filter';form:string;screen:string;field:string;related_screen:string;related_field:string;page:number;destination:number;edit?:{details:number;editor:number};example_keys?:'ABD'|'abd'};
export type SavedTextEdit = {form:string;parent:string;screen:string;field:string;page:number;details:number;editor:number;max_bytes:number;examples:boolean;selector:number|null};
type QueryRouting = {maximum:number|null;semantics:string;case:string;other_handlers:number;key_in_group:boolean;key_other_handler:boolean};
type QueryAction = {matching_parent?:{kind:'amount'|'text';page:number;details:number;editor:number;other_details?:number};reference_lists?:{label:string}[];choices?:{label:string;options:number;first:string;second:string}[];binding_issues?:{missing:string[];ambiguous:string[];total:number};key_reject_length?:number;inferred?:true;request_file?:string;routing?:QueryRouting;preview:number;page:number|null;filename:string;tables:string[];reason:string|null};
export type SqlState={state:'available'|'queued'|'building'|'attention'}|{state:'ready';app_id:number;apex_version:string;sha256:string;sample:boolean};
export function parseSqlState(v:unknown):SqlState|null{
 if(!record(v)||typeof v.state!=='string')return null;
 if(v.state==='ready')return exactKeys(v,['state','app_id','apex_version','sha256','sample'])&&typeof v.app_id==='number'&&Number.isSafeInteger(v.app_id)&&v.app_id>0&&v.app_id<1e10&&typeof v.apex_version==='string'&&/^[0-9]+(?:\.[0-9]+){1,4}$/.test(v.apex_version)&&hash(v.sha256)&&typeof v.sample==='boolean'?v as SqlState:null;
 return exactKeys(v,['state'])&&['available','queued','building','attention'].includes(v.state)?v as SqlState:null;
}
export type MappingRun = {workspace_examples?:{kind:'rate'|'draft';parent_page:number;detail_page:number;launcher_page:number|null;editor_page:number;catalog_count:number}[];setup_table_count?:number;project_forms?:{label:string;page:number}[];saved_text_edits?:SavedTextEdit[];generated_actions?:GeneratedAction[];apex_sql?:SqlState;query_actions?:QueryAction[];query_previews?:QueryPreview[];checkbox_drafts?:CheckboxDrafts;rate_field_coverage?:RateFieldCoverage;parent_rates?:ParentRates;rate_numbers?:RateNumbers;supporting_inputs?:SupportingInputs;saved_source_binding?:string;id:string;request_id:string|null;project_id:string;source_hash:string;selected_source_set_id:string|null;state:'QUEUED'|'PROCESSING'|'GENERATED'|'ATTENTION';message:string;created:number;updated:number;format_validated:boolean;generated_units:number|null;unsupported_units:number|null;total_units:number|null;download_url:string|null;package_sha256:string|null;current_source:boolean;runtime_verified:false;business_behavior_accepted:false;conversion_profile:'xml-mapping-v1';item_validation_summary?:{wired:number;partial:number;encoded_only:number}|null;interface_summary?:{records:number;csv_available:boolean;json_available:boolean;detail_limited:boolean;size_limited:boolean}|null;synthetic_save_summary?:{screens:number;before_write_events:number}|null;lookup_summary?:{generated_lookup_handlers:number;original_reads_enabled:false}|null;buffer_summary?:{record_validation_flows:number}|null;policy_summary?:{rules_generated_unwired:number}|null;context_summary?:{relations_generated:number;relations_not_converted:number;assignments_generated_unwired:number}|null;gap_summary?:Record<GapCategory,number>|null;gaps_available?:boolean;gaps?:MappingGap[];discrepancies?:Discrepancies|null};
export type CallEvidence='forms_builtin'|'platform_candidate'|'package_unknown'|'spec_only'|'body_only'|'member_unconfirmed'|'declarations'|'local_unit'|'library_candidate';
export type CallSite={name:string;block:string|null;item:string|null;event:string|null;button:boolean;unit:string|null;evidence:CallEvidence};
export type FormReview = {source_binding:string;source_hash:string;total:number;modules:{file:string;name:string|null;kind:'FormModule'|'MenuModule'|'ObjectLibrary';blocks:number;items:number;triggers:number;reference_count:number;references:{kind:'form'|'menu'|'library'|'database'|'report'|'relation';name:string;status:'present'|'not_supplied'|'ambiguous'|'review';block:string|null;item:string|null;event:string|null}[];call_review?:{total:number;sites:CallSite[]}}[]};
export type MappingOverview = {form_review?:FormReview;project_id:string;source_hash:string;selected_source_set_id:string|null;source_binding:string|null;catalog_sha256:string;available:boolean;reason:string|null;source_count:number|null;code_unit_count:number|null;scope_notice:string;runs:MappingRun[]};
const record=(v:unknown):v is Record<string,unknown>=>typeof v==='object'&&v!==null&&!Array.isArray(v);
const hash=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const sid=(v:unknown):v is string|null=>v===null||(typeof v==='string'&&/^ss-[a-f0-9]{32}$/.test(v));
const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const text=(v:unknown):v is string=>typeof v==='string'&&v.length<=4000;
const count=(v:unknown):v is number|null=>v===null||(typeof v==='number'&&Number.isSafeInteger(v)&&v>=0);
const stamp=(v:unknown):v is number=>typeof v==='number'&&Number.isFinite(v)&&v>=0;
const exactKeys=(v:Record<string,unknown>,keys:string[])=>Object.keys(v).length===keys.length&&keys.every(k=>Object.prototype.hasOwnProperty.call(v,k));
const nonempty=(v:unknown):v is string=>text(v)&&v.trim().length>0;
function validRequirements(v:unknown):v is GapRequirements {
 if(!record(v)||!exactKeys(v,['owner_path','routines','tables','reports','forms_state','unreached_calls','limited','next_check'])
    ||typeof v.owner_path!=='string'||v.owner_path.length>1000||typeof v.limited!=='boolean'||typeof v.next_check!=='string'||v.next_check.length>500)return false;
 return [v.routines,v.tables,v.reports,v.forms_state,v.unreached_calls].every(a=>Array.isArray(a)&&a.length<=24&&a.every(n=>nonempty(n)&&n.length<=256));
}
const integer=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>=0&&v<=10000;
const line=(v:unknown):v is number=>typeof v==='number'&&Number.isSafeInteger(v)&&v>0;
function parseDiscrepancies(v:unknown,run:Record<string,unknown>):v is Discrepancies {
 if(!record(v)||!exactKeys(v,['schema_version','scope','source_binding','summary','units','dependencies','runtime_verified','business_behavior_accepted'])||v.schema_version!==1||v.scope!=='fox-source-discrepancies-v1'||!hash(v.source_binding)||v.runtime_verified!==false||v.business_behavior_accepted!==false||run.state!=='GENERATED'||!record(v.summary)||!exactKeys(v.summary,['total_units','generated_units','encoded_unwired_units','unimplemented_units','dependency_groups','dependency_references'])||!Object.values(v.summary).every(integer)||!Array.isArray(v.units)||v.units.length>10000||!Array.isArray(v.dependencies)||v.dependencies.length>10000)return false;
 const summary=v.summary,ids=new Set<string>(),locations=new Map<string,{file:string;line:number}>(),totals={generated:0,encoded_unwired:0,unimplemented:0};
 for(const u of v.units){
  if(!record(u)||!exactKeys(u,['source_unit_id','source_unit_sha256','source_name','source_file','source_line','status','message','next_action'])||!['source_unit_id','source_name','source_file','message','next_action'].every(k=>nonempty(u[k]))||!hash(u.source_unit_sha256)||!line(u.source_line)||!['generated','encoded_unwired','unimplemented'].includes(u.status as string)||ids.has(u.source_unit_id as string))return false;
  ids.add(u.source_unit_id as string);locations.set(u.source_unit_id as string,{file:u.source_file as string,line:u.source_line as number});totals[u.status as keyof typeof totals]++;
 }
 if(summary.total_units!==v.units.length||summary.generated_units!==totals.generated||summary.encoded_unwired_units!==totals.encoded_unwired||summary.unimplemented_units!==totals.unimplemented||summary.total_units!==run.total_units||summary.generated_units!==run.generated_units||totals.encoded_unwired+totals.unimplemented!==run.unsupported_units||summary.dependency_groups!==v.dependencies.length)return false;
 let references=0;const depIds=new Set<string>();
 for(const d of v.dependencies){
  if(!record(d)||!exactKeys(d,['id','kind','name','status','message','next_action','occurrences'])||!['id','name','message','next_action'].every(k=>nonempty(d[k]))||!['database_object','routine_reference','forms_api','local_routine','report','source_link','forms_library','forms_menu'].includes(d.kind as string)||!['unverified','source_definition_present'].includes(d.status as string)||d.status==='source_definition_present'&&d.kind!=='local_routine'||depIds.has(d.id as string)||!Array.isArray(d.occurrences)||d.occurrences.length===0||d.occurrences.length>10000)return false;
  depIds.add(d.id as string);
  for(const o of d.occurrences){
   if(!record(o)||!exactKeys(o,['source_object_id','source_file','source_line','source_unit_ids'])||!nonempty(o.source_object_id)||!nonempty(o.source_file)||!line(o.source_line)||!Array.isArray(o.source_unit_ids)||o.source_unit_ids.length>10000||!o.source_unit_ids.every((id:unknown)=>nonempty(id)&&ids.has(id))||new Set(o.source_unit_ids).size!==o.source_unit_ids.length)return false;
   if(!o.source_unit_ids.every((id:string)=>locations.get(id)?.file===o.source_file&&locations.get(id)?.line===o.source_line))return false;if(++references>10000)return false;
  }
 }
 return references===summary.dependency_references;
}
export const mappingStorageKey=(source:SourceBinding)=>`fox.xml-mapping.uncertain:${JSON.stringify([source.project_id,source.source_hash,source.selected_source_set_id])}`;
export function hasMappingFence(projectId:string):boolean {try{for(let i=0;i<sessionStorage.length;i++){const k=sessionStorage.key(i);if(!k?.startsWith('fox.xml-mapping.uncertain:'))continue;try{const v=JSON.parse(k.slice('fox.xml-mapping.uncertain:'.length));if(Array.isArray(v)&&v[0]===projectId&&sessionStorage.getItem(k))return true;}catch{return true;}}return false;}catch{return true;}}
export function parseRun(value:unknown,source:SourceBinding,expectedId?:string,expectedRequest?:string):MappingRun|null {
 if(!record(value)||typeof value.id!=='string'||!/^fox-[a-f0-9]{20}$/.test(value.id)||value.project_id!==source.project_id||!hash(value.source_hash)||!sid(value.selected_source_set_id)||!['QUEUED','PROCESSING','GENERATED','ATTENTION'].includes(value.state as string)||!text(value.message)||!stamp(value.created)||!stamp(value.updated)||value.updated<value.created||value.conversion_profile!=='xml-mapping-v1'||value.runtime_verified!==false||value.business_behavior_accepted!==false||typeof value.current_source!=='boolean'||typeof value.format_validated!=='boolean'||!count(value.generated_units)||!count(value.unsupported_units)||!count(value.total_units)||!(value.request_id===null||uuid(value.request_id))||!(value.package_sha256===null||hash(value.package_sha256))||!(value.download_url===null||typeof value.download_url==='string'))return null;
 if(value.setup_table_count!==undefined&&(value.state!=='GENERATED'||!integer(value.setup_table_count)||value.setup_table_count<1||value.setup_table_count>256))return null;
 if(value.project_forms!==undefined){
  const forms=value.project_forms;
  if(value.state!=='GENERATED'||!Array.isArray(forms)||forms.length<2||forms.length>64||
    !forms.every((m:unknown)=>record(m)&&exactKeys(m,['page','label'])&&nonempty(m.label)&&(m.label as string).length<=160&&
     typeof m.page==='number'&&Number.isSafeInteger(m.page)&&m.page>0&&m.page<9999)||
    new Set(forms.map(m=>m.page)).size!==forms.length||new Set(forms.map(m=>m.label.toLowerCase())).size!==forms.length)return null;
 }
 if(value.workspace_examples!==undefined){
  const examples=value.workspace_examples;
  const page=(p:unknown)=>integer(p)&&p>0&&p<9999;
  if(value.state!=='GENERATED'||!Array.isArray(examples)||examples.length<1||examples.length>64||
     !examples.every((g:unknown)=>record(g)&&exactKeys(g,['kind','parent_page','detail_page','launcher_page','editor_page','catalog_count'])&&
      page(g.parent_page)&&page(g.detail_page)&&page(g.editor_page)&&integer(g.catalog_count)&&
      new Set([g.parent_page,g.detail_page,g.editor_page,g.launcher_page]).size===4&&
      ((g.kind==='draft'&&g.launcher_page===null&&g.catalog_count===0)||
       (g.kind==='rate'&&page(g.launcher_page)&&g.catalog_count>=2&&g.catalog_count<=9))))return null;
 }
 if(value.saved_text_edits!==undefined){
  const edits=value.saved_text_edits;
  const page=(v:unknown)=>typeof v==='number'&&Number.isSafeInteger(v)&&v>0&&v<=99999;
  if(value.state!=='GENERATED'||!Array.isArray(edits)||edits.length<1||edits.length>50||!edits.every((e:unknown)=>{
   if(!record(e)||!exactKeys(e,['form','parent','screen','field','page','details','editor','max_bytes','examples','selector'])||!['form','parent','screen','field'].every(k=>nonempty(e[k])&&(e[k] as string).length<=128)||!page(e.page)||!page(e.details)||!page(e.editor)||!(e.selector===null||page(e.selector))||typeof e.max_bytes!=='number'||!Number.isSafeInteger(e.max_bytes)||e.max_bytes<1||e.max_bytes>4000||typeof e.examples!=='boolean')return false;
   const pages=[e.page,e.details,e.editor,...(e.selector===null?[]:[e.selector])];return new Set(pages).size===pages.length;
  }))return null;
 }
 if(value.generated_actions!==undefined){
  const actions=value.generated_actions;
  const page=(v:unknown)=>typeof v==='number'&&Number.isSafeInteger(v)&&v>0&&v<=99999;
  const edit=(a:Record<string,unknown>)=>a.edit===undefined||(a.kind==='parent_detail_total'&&record(a.edit)&&exactKeys(a.edit,['details','editor'])&&page(a.edit.details)&&page(a.edit.editor)&&a.edit.details!==a.edit.editor&&a.page!==a.edit.editor&&a.page!==a.edit.details);
  if(value.state!=='GENERATED'||!Array.isArray(actions)||actions.length<1||actions.length>100||typeof value.generated_units!=='number'||actions.length>value.generated_units||!actions.every((a:unknown)=>record(a)&&edit(a)&&exactKeys(a,['kind','form','screen','field','related_screen','related_field','page','destination',...(a.edit===undefined?[]:['edit']),...(a.example_keys===undefined?[]:['example_keys'])])&&(a.example_keys===undefined||a.example_keys==='ABD'||a.example_keys==='abd')&&['parent_detail_total','selected_detail_filter'].includes(a.kind as string)&&['form','screen','field','related_screen','related_field'].every(k=>nonempty(a[k])&&(a[k] as string).length<=128)&&page(a.page)&&page(a.destination)&&(a.kind!=='parent_detail_total'||a.page===a.destination)))return null;
 }
 if(value.checkbox_drafts!==undefined){
  const c=value.checkbox_drafts;
  const bounded=(v:unknown)=>typeof v==='string'&&v.length>0&&v.length<=1000;
  const keys=['member','sha256','groups','gaps','generated_group_count','gap_count','scope',
   'converted_code_unit_count','exact_checked_unchecked_only','null_other_values_accepted',
   'original_access_rights_proven','record_entry_initialization_implemented','durable_synthetic_save',
   'customer_table_writes','runtime_verified','business_accepted'];
  if(value.state!=='GENERATED'||!record(c)||!exactKeys(c,keys)
   ||c.member!=='fox-package/checkbox-drafts.json'||!hash(c.sha256)
   ||c.scope!=='synthetic_session_draft_only'||c.converted_code_unit_count!==0
   ||c.exact_checked_unchecked_only!==true||c.null_other_values_accepted!==false
   ||c.original_access_rights_proven!==false||c.record_entry_initialization_implemented!==false
   ||c.durable_synthetic_save!==false||c.customer_table_writes!==false
   ||c.runtime_verified!==false||c.business_accepted!==false
   ||!Array.isArray(c.groups)||c.groups.length>16||!Array.isArray(c.gaps)||c.gaps.length>10000
   ||c.generated_group_count!==c.groups.length||c.gap_count!==c.gaps.length)return null;
  const groupKeys=['source_unit_id','source_unit_sha256','source_block_id','source_block_name',
   'controller','dependents','page_id','page_file','reset_on_manual_off'];
  const validGroup=(g:unknown)=>record(g)&&exactKeys(g,groupKeys)
   &&['source_unit_id','source_block_id','source_block_name','controller','page_file'].every(k=>bounded(g[k]))
   &&hash(g.source_unit_sha256)&&integer(g.page_id)&&g.page_id>0&&g.reset_on_manual_off===true
   &&Array.isArray(g.dependents)&&g.dependents.length>0&&g.dependents.length<=100
   &&g.dependents.every(bounded);
  const validGap=(g:unknown)=>record(g)&&exactKeys(g,['source_unit_id','reason'])
   &&bounded(g.source_unit_id)&&bounded(g.reason);
  if(!c.groups.every(validGroup)||!c.gaps.every(validGap))return null;
 }
 if(value.supporting_inputs!==undefined){
  const s=value.supporting_inputs;
  const short=(v:unknown)=>typeof v==='string'&&v.length<=1000;
  const parts=(v:unknown)=>Array.isArray(v)&&v.length<=2&&v.every(short);
  if(value.state!=='GENERATED'||!record(s)||!exactKeys(s,['files','declaration_changes','limited','source_execution'])||typeof s.limited!=='boolean'||s.source_execution!==false||!Array.isArray(s.files)||s.files.length>50||!s.files.every((f:unknown)=>record(f)&&exactKeys(f,['name','role'])&&nonempty(f.name)&&short(f.name)&&nonempty(f.role)&&short(f.role))||!Array.isArray(s.declaration_changes)||s.declaration_changes.length>100||!s.declaration_changes.every((d:unknown)=>record(d)&&exactKeys(d,['kind','target','routine','source','before','after','previous_missing_parts','missing_parts'])&&['kind','target','source','before','after'].every(k=>nonempty(d[k])&&short(d[k]))&&short(d.routine)&&['source_missing','routine_unconfirmed','declaration_found'].includes(d.before as string)&&['source_missing','routine_unconfirmed','declaration_found'].includes(d.after as string)&&parts(d.previous_missing_parts)&&parts(d.missing_parts)))return null;
 }
 if(value.query_previews!==undefined){
  const groups=value.query_previews;
  if(value.state!=='GENERATED'||!Array.isArray(groups)||!groups.length||groups.length>20)return null;
  const pages=new Set<number>();let total=0;
  for(const g of groups){
   if(!record(g)||!exactKeys(g,['page','entry','key','callers','clear','projected','visible','filters'])||
      !integer(g.page)||g.page<9100||g.page>=9200||pages.has(g.page)||!integer(g.entry)||g.entry<1||
      !nonempty(g.key)||g.key.length>128||!integer(g.callers)||g.callers<2||
      !['delete','truncate'].includes(String(g.clear))||!integer(g.visible)||!integer(g.projected)||
      g.visible<1||g.visible>g.projected||g.projected>255||!(g.filters===0||g.filters===2))return null;
   total+=g.callers;pages.add(g.page);
  }
  if(!integer(value.unsupported_units)||total>value.unsupported_units)return null;
 }
 if(value.query_actions!==undefined){
  const actions=value.query_actions, previews=value.query_previews;
  if(!Array.isArray(actions)||!Array.isArray(previews)||actions.length!==previews.length)return null;
  const used=new Set<number>();
  for(const [i,a] of actions.entries()){
   if(!record(a)||!exactKeys(a,['preview','page','filename','tables','reason',...(a.matching_parent===undefined?[]:['matching_parent']),...(a.reference_lists===undefined?[]:['reference_lists']),...(a.choices===undefined?[]:['choices']),...(a.binding_issues===undefined?[]:['binding_issues']),...(a.routing===undefined?[]:['routing']),...(a.request_file===undefined?[]:['request_file']),...(a.inferred===undefined?[]:['inferred']),...(a.key_reject_length===undefined?[]:['key_reject_length'])])||
      a.preview!==previews[i].page||typeof a.filename!=='string'||!/^fox-query-[a-f0-9]{20}\.sql$/.test(a.filename)||
      !Array.isArray(a.tables)||a.tables.length!==3||
      !a.tables.every((t:unknown)=>typeof t==='string'&&/^[A-Z][A-Z0-9_$#]{0,127}(?:\.[A-Z][A-Z0-9_$#]{0,127})?$/.test(t)))return null;
   if(a.binding_issues!==undefined){
    const b=a.binding_issues;
    if(a.page!==null||a.reason!=='COLUMN_MISSING_OR_AMBIGUOUS'||!record(b)||!exactKeys(b,['missing','ambiguous','total'])||!Array.isArray(b.missing)||!Array.isArray(b.ambiguous)||!integer(b.total)||b.total<1||b.total>1000)return null;
    const names=[...b.missing,...b.ambiguous];
    if(names.length!==Math.min(b.total,12)||names.some(n=>typeof n!=='string'||!/^[A-Z][A-Z0-9_$#]{0,127}$/.test(n))||new Set(names).size!==names.length||[b.missing,b.ambiguous].some(group=>group.some((n,i)=>i>0&&group[i-1]>=n)))return null;
   }
   if(a.inferred!==undefined&&(a.inferred!==true||a.page===null||!a.request_file))return null;
   if(a.matching_parent!==undefined){
    const m=a.matching_parent;
    if(value.state!=='GENERATED'||a.inferred!==true||a.page===null||!record(m)||!exactKeys(m,['kind','page','details','editor',...(m.other_details===undefined?[]:['other_details'])])||!['amount','text'].includes(m.kind as string)||!integer(m.page)||m.page<9300||m.page>9399||!integer(m.details)||m.details<1||m.details>8999||!integer(m.editor)||(m.kind==='amount'?(m.editor<8700||m.editor>8799):(m.editor<8800||m.editor>8849))||(m.other_details!==undefined&&(!integer(m.other_details)||m.other_details<1||m.other_details>50)))return null;
   }
   if(a.reference_lists!==undefined&&(value.state!=='GENERATED'||a.inferred!==true||a.page===null||!Array.isArray(a.reference_lists)||a.reference_lists.length<1||a.reference_lists.length>6||!a.reference_lists.every((c:unknown)=>record(c)&&exactKeys(c,['label'])&&nonempty(c.label)&&c.label.length<=160)))return null;
   if(a.choices!==undefined&&(a.inferred!==true||a.page===null||!Array.isArray(a.choices)||a.choices.length<1||a.choices.length>6||!a.choices.every((c:unknown)=>record(c)&&exactKeys(c,['label','options','first','second'])&&nonempty(c.label)&&c.label.length<=160&&integer(c.options)&&c.options>=2&&c.options<=40&&nonempty(c.first)&&c.first.length<=80&&nonempty(c.second)&&c.second.length<=80&&c.first!==c.second)))return null;
   if(a.request_file!==undefined&&a.request_file!=='fox-package/metadata-request-'+a.filename.slice(10))return null;
   if(a.routing!==undefined){
    const r=a.routing;
    if(!record(r)||!exactKeys(r,['maximum','semantics','case','other_handlers','key_in_group','key_other_handler'])||
       !(r.maximum===null||(integer(r.maximum)&&r.maximum>0&&r.maximum<=9999))||
       typeof r.semantics!=='string'||!['BYTE','CHAR','UNRESOLVED','UNSUPPORTED'].includes(r.semantics)||
       typeof r.case!=='string'||!['PRESERVE','UPPER','LOWER','UNSUPPORTED'].includes(r.case)||
       !integer(r.other_handlers)||r.other_handlers<0||typeof r.key_in_group!=='boolean'||
       typeof r.key_other_handler!=='boolean'||(r.key_other_handler&&(r.key_in_group||!r.other_handlers)))return null;
   }
   if(a.key_reject_length!==undefined&&(!integer(a.key_reject_length)||a.key_reject_length<1||a.key_reject_length>4000||
       a.page===null||!record(a.routing)||a.routing.key_other_handler!==true||a.routing.key_in_group!==false))return null;
   if(a.page===null){
    if(typeof a.reason!=='string'||!/^[A-Z_]{1,64}$/.test(a.reason))return null;
   }else{
    if(a.reason!==null||!integer(a.page)||a.page<9200||a.page>=9300||used.has(a.page))return null;
    used.add(a.page);
   }
  }
 }
 if(value.rate_field_coverage!==undefined){
  const r=value.rate_field_coverage;
  const readable=(v:unknown,max:number)=>typeof v==='string'&&v.length<=max*2&&Array.from(v).length<=max&&!/[\u0000-\u001f\u007f-\u009f]/.test(v);
  const name=(v:unknown)=>readable(v,160)&&(v as string).trim().length>0;
  const statuses=['saved','parent_linked','pending','control'] as const;
  if(value.state!=='GENERATED'||!record(r)||!exactKeys(r,['workspaces','limited'])||typeof r.limited!=='boolean'||!Array.isArray(r.workspaces)||r.workspaces.length>20)return null;
  for(const w of r.workspaces){
   if(!record(w)||!exactKeys(w,['block','counts','items','limited'])||!name(w.block)||typeof w.limited!=='boolean'||!record(w.counts)||!exactKeys(w.counts,[...statuses])||!statuses.every(k=>typeof (w.counts as Record<string,unknown>)[k]==='number'&&Number.isSafeInteger((w.counts as Record<string,unknown>)[k])&&((w.counts as Record<string,unknown>)[k] as number)>=0)||!Array.isArray(w.items)||w.items.length>100)return null;
   const displayed:Record<string,number>={saved:0,parent_linked:0,pending:0,control:0};
   for(const i of w.items){
    if(!record(i)||!exactKeys(i,['name','label','status','database_item','note'])||!name(i.name)||!name(i.label)||!statuses.includes(i.status as typeof statuses[number])||!(i.database_item===null||typeof i.database_item==='boolean')||!readable(i.note,600)||(i.status==='pending'&&!(i.note as string).trim()))return null;
    displayed[i.status as string]++;
   }
   if(statuses.some(k=>(w.counts as Record<string,number>)[k]<displayed[k]||!w.limited&&(w.counts as Record<string,number>)[k]!==displayed[k]))return null;
  }
 }
 if(value.rate_numbers!==undefined){
  const r=value.rate_numbers;
  const readable=(v:unknown,max:number)=>typeof v==='string'&&v.length<=max&&!/[\u0000-\u001f\u007f-\u009f]/.test(v);
  if(value.state!=='GENERATED'||!record(r)||!exactKeys(r,['items','limited'])||typeof r.limited!=='boolean'||!Array.isArray(r.items)||r.items.length<1||r.items.length>100||!r.items.every((i:unknown)=>record(i)&&exactKeys(i,['block','item','label','stored','note'])&&['block','item','label'].every(k=>readable(i[k],160)&&(i[k] as string).trim().length>0)&&typeof i.stored==='boolean'&&readable(i.note,600)))return null;
 }
 if(value.parent_rates!==undefined){
  const r=value.parent_rates;
  const readable=(v:unknown,max:number)=>typeof v==='string'&&v.length<=max&&!/[\u0000-\u001f\u007f-\u009f]/.test(v);
  const name=(v:unknown)=>readable(v,160)&&(v as string).trim().length>0;
  if(value.state!=='GENERATED'||!record(r)||!exactKeys(r,['items','limited'])||typeof r.limited!=='boolean'||!Array.isArray(r.items)||r.items.length<1||r.items.length>100||!r.items.every((i:unknown)=>record(i)&&exactKeys(i,['child','parent','linked','fields','note'])&&name(i.child)&&name(i.parent)&&typeof i.linked==='boolean'&&readable(i.note,600)&&Array.isArray(i.fields)&&i.fields.length<=4&&(!i.linked||i.fields.length>0)&&i.fields.every((f:unknown)=>record(f)&&exactKeys(f,['parent','child'])&&name(f.parent)&&name(f.child))))return null;
 }
 if(value.context_summary!==undefined&&value.context_summary!==null){
  const c=value.context_summary;
  if(value.state!=='GENERATED'||!record(c)||Object.keys(c).length!==3||!['relations_generated','relations_not_converted','assignments_generated_unwired'].every(k=>Number.isSafeInteger(c[k])&&(c[k] as number)>=0)||(c.assignments_generated_unwired as number)>(value.unsupported_units as number))return null;
 }
 if(value.policy_summary!==undefined&&value.policy_summary!==null){
  const p=value.policy_summary;
  if(value.state!=='GENERATED'||!record(p)||Object.keys(p).length!==1||!Number.isSafeInteger(p.rules_generated_unwired)||(p.rules_generated_unwired as number)<0||(p.rules_generated_unwired as number)+(record(value.context_summary)?value.context_summary.assignments_generated_unwired as number:0)>(value.unsupported_units as number))return null;
 }
 if(value.item_validation_summary!==undefined&&value.item_validation_summary!==null){
  const s=value.item_validation_summary;
  if(value.state!=='GENERATED'||!record(s)||!exactKeys(s,['wired','partial','encoded_only'])||
   !integer(s.wired)||!integer(s.partial)||!integer(s.encoded_only)||s.wired>(value.generated_units as number)||
   s.partial+s.encoded_only>(value.unsupported_units as number))return null;
 }
 if(value.interface_summary!==undefined&&value.interface_summary!==null){
  const summary=value.interface_summary;
  if(value.state!=='GENERATED'||!record(summary)||!exactKeys(summary,['records','csv_available','json_available','detail_limited','size_limited'])
     ||typeof summary.records!=='number'||!Number.isSafeInteger(summary.records)||summary.records<0
     ||typeof summary.detail_limited!=='boolean'||typeof summary.csv_available!=='boolean'||typeof summary.json_available!=='boolean'||typeof summary.size_limited!=='boolean'
     ||summary.size_limited===(summary.csv_available&&summary.json_available))return null;
 }
 if(value.synthetic_save_summary!==undefined&&value.synthetic_save_summary!==null){
  const save=value.synthetic_save_summary;
  if(value.state!=='GENERATED'||!record(save)||!exactKeys(save,['screens','before_write_events'])||
   !integer(save.screens)||!integer(save.before_write_events)||save.screens>save.before_write_events||
   (save.screens===0)!==(save.before_write_events===0)||save.before_write_events>(value.generated_units as number))return null;
 }
 if(value.buffer_summary!==undefined&&value.buffer_summary!==null){
  const b=value.buffer_summary;
  if(value.state!=='GENERATED'||!record(b)||Object.keys(b).length!==1||!Number.isSafeInteger(b.record_validation_flows)||(b.record_validation_flows as number)<0||(b.record_validation_flows as number)>(value.generated_units as number))return null;
 }
 if(value.lookup_summary!==undefined&&value.lookup_summary!==null){
  const l=value.lookup_summary;
  if(value.state!=='GENERATED'||!record(l)||Object.keys(l).length!==2||!Number.isSafeInteger(l.generated_lookup_handlers)||(l.generated_lookup_handlers as number)<0||(l.generated_lookup_handlers as number)>(value.generated_units as number)||l.original_reads_enabled!==false)return null;
 }
 const fields=['gap_summary','gaps_available','gaps'];
 const present=fields.filter(k=>Object.prototype.hasOwnProperty.call(value,k)).length;
 if(present!==0&&present!==3)return null;
 if(present===3){
  if(typeof value.gaps_available!=='boolean'||!Array.isArray(value.gaps)||value.gaps.length>10000)return null;
  if(!value.gaps_available){if(value.gap_summary!==null||value.gaps.length!==0)return null;}
  else {
   if(value.state!=='GENERATED'||!record(value.gap_summary))return null;
   const summary=value.gap_summary;
   const categories:GapCategory[]=['engine_mapping','engine_context','missing_source','review_required'];
   if(Object.keys(value.gap_summary).length!==4||categories.some(k=>!Number.isSafeInteger(summary[k])||(summary[k] as number)<0))return null;
   if(new Set(value.gaps.map(g=>record(g)?g.source_unit_id:null)).size!==value.gaps.length)return null;
   const owners:Record<GapCategory,string>={engine_mapping:'FOX_ENGINE',engine_context:'FOX_ENGINE',missing_source:'SOURCE_OWNER',review_required:'REVIEWER'};
   const totals:Record<GapCategory,number>={engine_mapping:0,engine_context:0,missing_source:0,review_required:0};
   for(const gap of value.gaps){
    if(!record(gap)||!categories.includes(gap.category as GapCategory)||!['source_unit_id','source_name','source_file','reason','message','next_action'].every(k=>text(gap[k])&&(gap[k] as string).length>0)||!Number.isSafeInteger(gap.source_line)||(gap.source_line as number)<1||gap.owner!==owners[gap.category as GapCategory])return null;
    if(gap.requirements!==undefined&&!validRequirements(gap.requirements))return null;
    totals[gap.category as GapCategory]++;
   }
   if(categories.some(k=>totals[k]!==summary[k])||value.gaps.length!==value.unsupported_units)return null;
  }
 }
 if(value.saved_source_binding!==undefined&&(value.state!=='GENERATED'||!hash(value.saved_source_binding)))return null;
 if(value.discrepancies!==undefined&&value.discrepancies!==null&&(!parseDiscrepancies(value.discrepancies,value)||value.saved_source_binding!==undefined&&value.discrepancies.source_binding!==value.saved_source_binding))return null;
 if(expectedId&&value.id!==expectedId||expectedRequest&&value.request_id!==expectedRequest)return null;
 if(value.request_id===null&&(value.state!=='ATTENTION'||value.selected_source_set_id!==null||value.current_source))return null;
 if(value.request_id!==null&&value.selected_source_set_id===null)return null;
 if(value.current_source!==(value.request_id!==null&&value.source_hash===source.source_hash&&value.selected_source_set_id===source.selected_source_set_id))return null;
 const exact=`/api/projects/${encodeURIComponent(source.project_id)}/xml-mapping/runs/${encodeURIComponent(value.id)}/download`;
 if(value.state==='GENERATED') {if(!value.format_validated||!hash(value.package_sha256)||value.download_url!==exact||value.generated_units===null||value.unsupported_units===null||value.total_units===null||value.generated_units+value.unsupported_units>value.total_units)return null;}
 else if(value.format_validated||value.download_url!==null||value.package_sha256!==null||value.generated_units!==null||value.unsupported_units!==null||value.total_units!==null)return null;
 if(value.apex_sql!==undefined&&(value.state!=='GENERATED'||!parseSqlState(value.apex_sql)))return null;
 return value as MappingRun;
}
export function parseOverview(value:unknown,source:SourceBinding):MappingOverview|null {
 if(!record(value)||value.project_id!==source.project_id||value.source_hash!==source.source_hash||value.selected_source_set_id!==source.selected_source_set_id||!hash(value.source_hash)||!sid(value.selected_source_set_id)||!hash(value.catalog_sha256)||!(value.source_binding===null||hash(value.source_binding))||typeof value.available!=='boolean'||!(value.reason===null||text(value.reason))||!text(value.scope_notice)||!count(value.source_count)||!count(value.code_unit_count)||!Array.isArray(value.runs)||value.available&&(value.source_binding===null||value.selected_source_set_id===null))return null;
 if(value.form_review!==undefined&&!validFormReview(value.form_review,value))return null;
 // A saved report belongs to its verified run, not to today's interpretation
 // of the same XML. Older servers lack that field: retain their original check.
 const runs=value.runs.map(v=>parseRun(v,source));if(runs.some(v=>!v||!('saved_source_binding' in v)&&v.current_source&&v.discrepancies&&v.discrepancies.source_binding!==value.source_binding)||new Set(runs.map(v=>v!.id)).size!==runs.length)return null;
 return {...value,runs} as MappingOverview;
}
function validFormReview(v:unknown,overview:Record<string,unknown>):v is FormReview {
 const identifier=(x:unknown):x is string=>typeof x==='string'&&/^[A-Za-z][A-Za-z0-9_$# .-]{0,255}$/.test(x);
 const nullableIdentifier=(x:unknown)=>x===null||identifier(x);
 const natural=(x:unknown):x is number=>typeof x==='number'&&Number.isSafeInteger(x)&&x>=0;
 function validCalls(x:unknown){
  if(!record(x)||!exactKeys(x,['total','sites'])||!natural(x.total)||
     !Array.isArray(x.sites)||x.sites.length!==Math.min(x.total,200))return false;
  return x.sites.every((s:unknown)=>{
   if(!record(s)||!exactKeys(s,['name','block','item','event','button','unit','evidence'])||
      !identifier(s.name)||typeof s.name!=='string'||!/^[A-Z][A-Z0-9_$#]*(?:\.[A-Z][A-Z0-9_$#]*){0,2}$/.test(s.name)||
      !nullableIdentifier(s.block)||!nullableIdentifier(s.item)||!nullableIdentifier(s.event)||
      !nullableIdentifier(s.unit)||typeof s.button!=='boolean'||s.button&&s.item===null)return false;
   switch(s.evidence){
    case 'forms_builtin':case 'platform_candidate':return s.button;
    case 'package_unknown':case 'spec_only':case 'body_only':
    case 'member_unconfirmed':case 'declarations':return s.name.includes('.');
    case 'local_unit':case 'library_candidate':return true;
    default:return false;
   }
  });
 }
 if(!record(v)||!exactKeys(v,['source_binding','source_hash','total','modules'])||!hash(v.source_binding)||v.source_binding!==overview.source_binding||v.source_hash!==overview.source_hash||!natural(v.total)||!Array.isArray(v.modules)||v.modules.length<1||v.modules.length>16||v.modules.length!==Math.min(v.total,16))return false;
 return v.modules.every(m=>record(m)&&exactKeys(m,m.call_review===undefined?['file','name','kind','blocks','items','triggers','reference_count','references']:['file','name','kind','blocks','items','triggers','reference_count','references','call_review'])&&(m.call_review===undefined||validCalls(m.call_review))&&typeof m.file==='string'&&Array.from(m.file).length<=180&&!m.file.includes('..')&&!/[\\/:\x00-\x1f\x7f]/.test(m.file)&&/\.xml$/i.test(m.file)&&nullableIdentifier(m.name)&&['FormModule','MenuModule','ObjectLibrary'].includes(m.kind as string)&&natural(m.blocks)&&natural(m.items)&&natural(m.triggers)&&natural(m.reference_count)&&Array.isArray(m.references)&&m.references.length===Math.min(m.reference_count,200)&&m.references.every((r:unknown)=>record(r)&&exactKeys(r,['kind','name','status','block','item','event'])&&['form','menu','library','database','report','relation'].includes(r.kind as string)&&identifier(r.name)&&['present','not_supplied','ambiguous','review'].includes(r.status as string)&&(!['database','report'].includes(r.kind as string)||r.status==='review')&&(r.kind!=='relation'||r.status==='review'||r.status==='present')&&nullableIdentifier(r.block)&&nullableIdentifier(r.item)&&nullableIdentifier(r.event)));
}
export const mappingCount=(value:unknown)=>typeof value==='number'&&Number.isSafeInteger(value)&&value>=0?String(value):'Not reported';
export const activeMapping=(run:MappingRun)=>run.state==='QUEUED'||run.state==='PROCESSING';
export const mappingLabel=(state:string)=>({QUEUED:'Waiting to start',PROCESSING:'Processing',GENERATED:'APEXlang generated and format validated',ATTENTION:'Needs attention'} as Record<string,string>)[state]??'Status unavailable';
export function safeDownload(run:MappingRun,projectId:string,sourceHash:string,sourceSet:string|null){const exact=`/api/projects/${encodeURIComponent(projectId)}/xml-mapping/runs/${encodeURIComponent(run.id)}/download`;return run.project_id===projectId&&run.source_hash===sourceHash&&run.selected_source_set_id===sourceSet&&run.current_source&&run.state==='GENERATED'&&run.format_validated&&run.download_url===exact?exact:null;}
