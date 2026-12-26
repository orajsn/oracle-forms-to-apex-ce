/** Browser steps for exact, separately authorized, clean synthetic installations.
 * No credentials, arbitrary navigation, SQL execution, retries or QA acceptance.
 * The caller owns authentication, network confinement and durable operation intent.
 */
import {SCOPE, check, isHash, sha256, parseUniqueJson} from '../../lib/contracts.mjs';
import {parseProjectPagination} from '../../lib/project-browser.mjs';

const pageId = n => Number.isSafeInteger(n) && n > 0 && n < 9999;
const natural = s => typeof s === 'string' && /^[1-9][0-9]{0,37}(?![^])/.test(s);
const unique = values => new Set(values).size === values.length;
const keys = (value, wanted) => value && typeof value === 'object' &&
  Object.keys(value).length===wanted.split(' ').length &&
  wanted.split(' ').every(key=>Object.hasOwn(value,key));

export function checkProfile(bytes, binding) {
  check(Buffer.isBuffer(bytes) && bytes.length <= 65536 && sha256(bytes) === binding.profile_sha256,
    'Mismatched private profile');
  const plan = parseUniqueJson(bytes);
  check(keys(plan, 'schema_version scope package_sha256 native_sha256 routes') &&
    plan.schema_version === 1 && plan.scope === 'fox-matching-journey-v1' &&
    ['package_sha256','native_sha256'].every(k=>isHash(plan[k]) && plan[k] === binding[k]) &&
    Array.isArray(plan.routes) && plan.routes.length === 2, 'Unbound package or native input');
  const pages = [];
  for (const r of plan.routes) {
    check(keys(r, 'kind home label query matches details editor origin filters menu reports key_cells max_bytes') &&
      typeof r.label === 'string' && r.label.length > 0 && r.label.length <= 128 &&
      typeof r.origin === 'string' && /^[A-F0-9]{24}(?![^])/.test(r.origin) &&
      r.query >= 9200 && r.query < 9300 && r.matches >= 9300 && r.matches < 9400 &&
      (r.kind === 'amount' ? r.editor >= 8700 && r.editor < 8800 && r.max_bytes === null :
        r.kind === 'text' && r.editor >= 8800 && r.editor < 8850 &&
        Number.isInteger(r.max_bytes) && r.max_bytes >= 7 && r.max_bytes <= 4000),
    'Unrecognized editor path');
    check(Array.isArray(r.reports) && r.reports.length <= 50 &&
      Array.isArray(r.key_cells) && r.key_cells.length===r.reports.length &&
      r.key_cells.every(c=>Array.isArray(c)&&c.length===2&&Number.isInteger(c[0])&&Number.isInteger(c[1])&&
        c[0]>=0&&c[0]<c[1]&&c[1]<=1000) &&
      (r.reports.length ? r.menu >= 9400 && r.menu < 9500 : r.menu === null) &&
      Array.isArray(r.filters) && r.filters.length <= 12 && unique(r.filters) &&
      r.filters.every(f=>typeof f === 'string' &&
        new RegExp('^P'+r.query+'_(CHOICE|REF)_[1-6](?![^])').test(f)), 'Unsafe query controls');
    pages.push(r.home, r.query, r.matches, r.details, r.editor, ...r.reports);
    if (r.menu !== null) pages.push(r.menu);
  }
  check(pages.every(pageId) && unique(pages) && unique(plan.routes.map(r=>r.kind)) &&
    unique(plan.routes.map(r=>r.label.toLowerCase())), 'Ambiguous module or page');
  return plan;
}

function baseUrl(b) {
  check(['compartment_id','database_id','region','db_name'].every(k=>b[k] === SCOPE[k]) &&
    b.clean_install === true && b.synthetic_qa_approved === true && isHash(b.import_receipt_sha256) &&
    Number.isSafeInteger(b.application_id) && b.application_id > 0 && natural(b.workspace_id) &&
    typeof b.workspace === 'string' && /^FOX_QA_[0-9]{6}_[A-F0-9]{8}(?![^])/.test(b.workspace) &&
    b.parsing_schema === b.workspace && typeof b.alias === 'string' &&
    /^F2A_[A-Z0-9_]{1,48}(?![^])/.test(b.alias), 'Unapproved installation');
  return SCOPE.origin+'/ords/r/'+b.workspace.toLowerCase()+'/'+b.alias.toLowerCase()+'/';
}

async function pageIdentity(s, expected) {
  const {page, base, app, session} = s;
  const url = new URL(page.url());
  check(url.origin === SCOPE.origin && !url.username && !url.password &&
    url.pathname.toLowerCase().startsWith(new URL(base).pathname) &&
    !/%(?:2f|5c)/i.test(url.pathname), 'Unexpected page destination');
  const hidden = name => page.locator('input[type=hidden][name="'+name+'"]').inputValue();
  const step = await hidden('p_flow_step_id');
  check(await hidden('p_flow_id') === String(app) && natural(step) &&
    (!expected || step === String(expected)), 'Unexpected rendered application or step');
  const current = await hidden('p_instance');
  check(natural(current) && (!session || current === session), 'Unexpected browser session');
  s.session = current;
  s.step = Number(step);
  check(await s.verifyAccount() === true, 'Signed-in user not confirmed');
  return s.step;
}

const button = (s, label) => s.page.getByRole('button',{name:label,exact:true});
const item = (s, name) => s.page.locator('#'+name);
const alert = s => s.page.locator('.t-Alert--danger:visible, .t-Form-error:visible, #APEX_ERROR_MESSAGE:visible');
async function go(s, locator, dest, rejection=null) {
  await pageIdentity(s, s.step);
  check(await locator.count() === 1 && await locator.isVisible(), 'Missing or ambiguous action');
  await Promise.all([s.page.waitForNavigation({waitUntil:'load',timeout:20000}), locator.click()]);
  await pageIdentity(s, dest);
  if (rejection) {
    check((await alert(s).allTextContents()).some(text=>text.includes(rejection)),
      'Expected rejection not observed');
  } else check(!await alert(s).count(), 'Unexpected application error');
}

async function records(s, expected) {
  const root = s.page.locator('.a-IRR-container:visible');
  check(await root.count() === 1, 'Missing or ambiguous report');
  const rows = root.locator('table.a-IRR-table:visible tr:has(td)');
  const count=await rows.count();
  const noData=await root.locator('.a-IRR-noDataMsg:visible').count();
  const nextControls=await root.locator('.a-IRR-paginationWrap [title="Next"]:visible, .a-IRR-paginationWrap [aria-label="Next"]:visible')
    .evaluateAll(nodes=>nodes.map(el=>!el.disabled && el.getAttribute('aria-disabled')!=='true' && !el.classList.contains('is-disabled')));
  const {total,nextEnabled}=parseProjectPagination({
    labels:await root.locator('.a-IRR-pagination-label:visible').allTextContents(),nextControls,noData:noData===1
  },{length:count});
  check(count===expected && noData===(expected?0:1) && total===expected && !nextEnabled,
    'Unexpected result count or report window');
  return rows;
}

async function runKey(s, r, key, count) {
  await pageIdentity(s,r.query);
  await item(s,'P'+r.query+'_ORIGIN').selectOption({value:r.origin});
  await item(s,'P'+r.query+'_KEY').fill(key);
  await go(s,button(s,'Execute query'),r.query,key ? null : 'Enter a search key');
  await records(s,count);
}

async function search(s,r,full) {
  if (s.step !== r.home) await go(s,button(s,'Open '+r.label),r.home);
  await go(s,button(s,'Run query '+r.query),r.query);
  for (const filter of r.filters) await item(s,filter).selectOption({index:0});
  if (full) {
    for (const [key,n] of [['A',2],['',2],['B',1],['Z',0]]) await runKey(s,r,key,n);
    await go(s,button(s,'Open matching parents'),r.matches);
    await records(s,0);
    await go(s,button(s,'Back to search'),r.query);
    for (const filter of r.filters) {
      const select = item(s,filter);
      await select.selectOption({index:1});
      await runKey(s,r,'A',2);
      await select.selectOption({index:2});
      await runKey(s,r,'A',0);
      await runKey(s,r,'B',1);
      await select.selectOption({index:0});
    }
  }
  await runKey(s,r,'A',2);
  await go(s,button(s,'Open matching parents'),r.matches);
}

async function matched(s,r,total,identity) {
  const rows = await records(s,2);
  const cells = await rows.evaluateAll(nodes=>nodes.map(row=>
    Array.from(row.querySelectorAll('td'),td=>td.textContent.trim())));
  const ids = cells.map(row=>row[1]);
  check(unique(ids) && ids.every(natural) && cells.every(row=>row[2]?.toUpperCase()==='A' &&
    (r.kind!=='amount'||row[3]===String(total))), 'Wrong parent, key or calculated total');
  const selected = identity ?? ids[0];
  const index = ids.indexOf(selected);
  check(index !== -1, 'Saved parent missing');
  await go(s,rows.nth(index).getByRole('link',{name:'Open details',exact:true}),r.details);
  await parent(s,r.details,selected);
  return selected;
}

async function parent(s,page,id,count=2) {
  check(await item(s,'P'+page+'_PARENT_ID').inputValue()===id, 'Lost selected parent');
  return records(s,count);
}

async function visitReports(s,r,id,key='A',count=2) {
  if (!r.menu) return;
  await go(s,button(s,'Other details'),r.menu);
  for (const [i,dest] of r.reports.entries()) {
    check(await item(s,'P'+r.menu+'_PARENT_ID').inputValue()===id, 'Wrong menu parent');
    const link=s.page.getByRole('button',{name:new RegExp('^View .*(?:page '+dest+'\\)|report '+dest+')$')});
    await go(s,link,dest);
    const rows=await parent(s,dest,id,count);
    const observed=await rows.evaluateAll(nodes=>nodes.map(row=>
      Array.from(row.querySelectorAll('td'),td=>td.textContent.trim().toUpperCase())));
    const [index,width]=r.key_cells[i];
    check(observed.every(values=>values.length===width && values[index]===key), 'Wrong relationship key in report');
    await go(s,button(s,'Other details'),r.menu);
  }
  await go(s,button(s,'Return to details'),r.details);
  await parent(s,r.details,id,count);
}

async function edit(s,r,id,value,expectedRow) {
  await parent(s,r.details,id);
  const rows = await records(s,2);
  const exact = rows.filter({has:s.page.getByRole('cell',{name:value,exact:true})});
  check(await exact.count()===1,'Test row not uniquely visible');
  await go(s,exact.getByRole('link',{name:'Edit '+r.kind,exact:true}),r.editor);
  const field = name=>item(s,'P'+r.editor+'_'+name).inputValue();
  const row = await field('ROW_ID');
  check(natural(row) && (!expectedRow || row===expectedRow) && await field('PARENT_ID')===id &&
    await field('VALUE')===value && /^[A-F0-9]{32}$/.test(await field('NONCE')),
  'Editor identity, value or edit token not confirmed');
  return row;
}

async function save(s,r,id,row,value,step,rejection) {
  await pageIdentity(s,r.editor);
  const field = name=>item(s,'P'+r.editor+'_'+name);
  check(await field('ROW_ID').inputValue()===row && await field('PARENT_ID').inputValue()===id,
    'Edit target changed');
  await field('VALUE').fill(value);
  check(await field('VALUE').inputValue()===value,'Editor truncated the proposed test');
  check(await s.reserve(step)===true,'Save reservation refused');
  await go(s,button(s,'Save '+r.kind),rejection?r.editor:r.details,rejection);
  if (!rejection) await parent(s,r.details,id);
}

async function exercise(r,open) {
  const amount = r.kind==='amount';
  const initial = amount?'6':'Demo A1', changed = amount?'7':'Edited';
  const first=await open('primary'), stale=await open('stale');
  await search(first,r,true);
  const id=await matched(first,r,10);
  await visitReports(first,r,id);
  const row=await edit(first,r,id,initial);
  const rejects=amount?['bad number']:['','é'.repeat(Math.floor(r.max_bytes/2)+1)];
  for (const [i,value] of rejects.entries()) {
    await save(first,r,id,row,value,'invalid-'+i,amount?'Enter an amount within':'Enter one nonblank line');
    await go(first,button(first,'Reopen saved value'),r.editor);
    check(await item(first,'P'+r.editor+'_VALUE').inputValue()===initial, 'Invalid value persisted');
  }
  await search(stale,r,false);
  await matched(stale,r,10,id);
  await edit(stale,r,id,initial,row);
  await save(first,r,id,row,changed,'save');
  await save(stale,r,id,row,amount?'8':'Stale','stale','Nothing saved.');
  await go(first,button(first,'Back to matches'),r.matches);
  await matched(first,r,11,id);
  await edit(first,r,id,changed,row);
  await first.close();
  await stale.close();
  const fresh=await open('reopen');
  await search(fresh,r,false);
  await matched(fresh,r,11,id);
  await edit(fresh,r,id,changed,row);
  await go(fresh,button(fresh,'Cancel'),r.details);
  await go(fresh,button(fresh,'Back to matches'),r.matches);
  await go(fresh,button(fresh,'Back to search'),r.query);
  await runKey(fresh,r,'B',1);
  await go(fresh,button(fresh,'Open matching parents'),r.matches);
  const other = await records(fresh,1);
  const cells = await other.locator('td').allTextContents();
  check(natural(cells[1]?.trim()) && cells[1].trim()!==id && cells[2]?.trim().toUpperCase()==='B' &&
    (!amount || cells[3]?.trim()==='25'),'Unrelated parent changed');
  await go(fresh,other.getByRole('link',{name:'Open details',exact:true}),r.details);
  const untouched=await parent(fresh,r.details,cells[1].trim(),1);
  check(await untouched.getByRole('cell',{name:amount?'25':'Demo B1',exact:true}).count()===1,
    'Unrelated detail changed');
  await visitReports(fresh,r,cells[1].trim(),'B',1);
  await go(fresh,button(fresh,'Back to matches'),r.matches);
  await go(fresh,button(fresh,'Back to search'),r.query);
  await runKey(fresh,r,'D',1);
  await go(fresh,button(fresh,'Open matching parents'),r.matches);
  const empty=await records(fresh,1);
  const d=await empty.locator('td').allTextContents();
  check(natural(d[1]?.trim()) && d[1].trim()!==id && d[1].trim()!==cells[1].trim() &&
    d[2]?.trim().toUpperCase()==='D' && (!amount||d[3]?.trim()==='0'), 'Missing empty parent');
  await go(fresh,empty.getByRole('link',{name:'Open details',exact:true}),r.details);
  await parent(fresh,r.details,d[1].trim(),0);
  await visitReports(fresh,r,d[1].trim(),'D',0);
  await fresh.close();
  return {kind:r.kind,filters:r.filters.length,reports:r.reports.length,rejections:rejects.length,
    stale_submission_not_applied:true,reopened:true,other_parent_unchanged:true};
}

/** Operator adapter only. Never accept bindings, sessions or callbacks from
 * uploaded sources. Do not reuse a reservation after any uncertain result. */
export async function runMatchingJourney({profileBytes,binding,openSession,reserve}) {
  const b=Object.freeze({...binding}), base=baseUrl(b);
  const plan=checkProfile(profileBytes,b);
  check(typeof reserve==='function' && typeof openSession==='function','Missing operator adapter');
  const sessions=new Set(),contexts=new Set(),live=new Set(),seen=new Set(),observations=[];
  let progress='before-session';
  try {
    for (const r of plan.routes) {
      const open=async role=>{
        progress=r.kind+'-'+role;
        const opened=await openSession({role,kind:r.kind,base});
        const {page,verifyAccount,close}=opened;
        check(typeof close==='function' && typeof verifyAccount==='function','Unverified session');
        live.add(opened);
        const context=page.context();
        check(!contexts.has(context),'Reused browser context');
        contexts.add(context);
        const s={base,app:b.application_id,page,verifyAccount,
          close:async()=>{live.delete(opened);await close();},
          reserve:async step=>{
            progress=r.kind+'-'+step;
            check(!seen.has(progress),'Repeated save attempt');
            seen.add(progress);
            return reserve({application_id:b.application_id,import_receipt_sha256:b.import_receipt_sha256,
              profile_sha256:b.profile_sha256,attempt:progress});
          }};
        const home=await pageIdentity(s);
        check(plan.routes.some(x=>x.home===home) && !sessions.has(s.session),'Session did not start on a fresh module home');
        sessions.add(s.session);
        return s;
      };
      observations.push(await exercise(r,open));
    }
    return {scope:'fox-matching-browser-observations-v1',profile_sha256:b.profile_sha256,
      import_receipt_sha256:b.import_receipt_sha256,application_id:b.application_id,
      observations,business_accepted:false};
  } catch {
    // Browser exception strings can contain labels, URLs, values or session IDs.
    throw new Error('Matching journey stopped at '+progress+'; reconcile before retrying.');
  } finally {
    await Promise.allSettled([...live].map(async s=>s.close()));
  }
}
