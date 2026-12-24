"""A typed two-input join. No supplied statement or physical identifier runs."""
import re

from forms2apex.native_buffer import _expand_groups
from .forms_manifest_filter import _canonical, _sha
from .forms_query_contract import ContractError, require, requirement, resolve
from .forms_query_metadata import request
from . import forms_query_prototype as prototype
from . import forms_query_choices
from . import forms_query_references
from .forms_query_origin import key_expression, key_checks, selector

MEMBER = 'fox-package/query-actions.json'


def _inputs(proof, suffix):
    sources, ddl, refs = [], [], {}
    used = set(proof['owners'])
    for side in ('left','right'):
        table = proof[side]
        alias = side[0].upper()
        physical = 'FOX_Q' + alias + '_' + suffix
        columns, lines = {}, []
        for col, decl in proof['tables'][table].items():
            if col not in used:
                continue
            new = 'C%03d' % (len(columns)+1)
            columns[col] = new
            refs[col] = alias + '.' + new
            lines.append('  ' + new + ' ' + decl['type'] + (' NOT NULL' if decl['required'] else ''))
        ddl.append('CREATE TABLE ' + physical + ' (\n' + ',\n'.join(lines) + '\n);')
        sources.append(dict(source=table,table=physical,columns=columns))
    return sources, refs, ('\n'.join(ddl)+'\n').encode()


def _select(q, sources, refs, item, policy):
    key, optional = refs[q['key']], refs[q['optional_join']['right']]
    terms = [key + ' = ' + key_expression(policy,item)]
    for f in q['filters']:
        col = refs[f['source']]
        if f['op']=='not_null':
            terms.append(col + ' IS NOT NULL')
        else:
            require(f['op']=='equals' and re.fullmatch('[A-Za-z0-9_]{1,32}',f['value']), 'FILTER')
            terms.append(col + " = '" + f['value'] + "'")
    return ('SELECT ' + ', '.join(refs[p['source']] + f' AS V{i}' for i,p in enumerate(q['projection'],1))
            + '\nFROM ' + sources[0]['table'] + ' L LEFT JOIN ' + sources[1]['table']
            + ' R ON ' + key + ' = ' + optional + '\nWHERE ' + '\nAND '.join(terms))


def _report_sql(fields, slots, collection):
    columns, values = [], []
    for field in fields:
        name = slots[field['source_column']]
        dtype = field['data_type']
        target = {'VARCHAR2':'VARCHAR2(4000)', 'DATE':'TIMESTAMP', 'NUMBER':'NUMBER'}[dtype]
        columns.append(f"{name} {target} PATH '$.{name}' ERROR ON ERROR")
        expr = f'CAST(j.{name} AS DATE)' if dtype=='DATE' else f'j.{name}'
        values.append(expr + ' AS ' + field['column'])
    return ('SELECT ' + ', '.join(values) + "\nFROM apex_collections c, JSON_TABLE(c.clob001, '$' COLUMNS ("
            + ', '.join(columns) + ")) j\nWHERE c.collection_name = '" + collection + "'")

def _process(select, report, collection, item, key_type, policy, origin_guard, guard_table, rejection, *, catalog=False):
    form_guard = ' AND '.join(key_checks(policy,item))
    value = key_expression(policy,item)
    maximum, semantics = re.fullmatch(r'VARCHAR2\(([0-9]+) (CHAR|BYTE)\)',key_type).groups()
    length = 'lengthb' if semantics=='BYTE' else 'length'
    return f"""declare
  l_slot number;{' l_ref_count number;' if catalog else ''}
  e_busy exception;
  pragma exception_init(e_busy,-54);
  l_count integer := 0;
  l_size number := 0;
  l_nls integer;
  l_name constant varchar2(80) := '{collection}';
begin
  if :APP_USER is null or upper(:APP_USER) in ('NOBODY','APEX_PUBLIC_USER')
     or :APP_SESSION is null or :APP_ID is null then
    raise_application_error(-20061,'Sign in before refreshing.');
  end if;
  if :{item} is null then
    raise_application_error(-20061,'Enter a search key and try again. Prior results retained.');
  end if;
  if not ({form_guard}) then
    raise_application_error(-20061,'Check the key length and character rules shown above. Prior results retained.');
  end if;
  if {length}({value}) > {maximum} or lengthb({value}) > 4000 then
    raise_application_error(-20061,'The test table accepts at most {maximum} {"bytes" if semantics=="BYTE" else "characters (4000 bytes maximum)"}. Prior results retained.');
  end if;
  select count(*) into l_nls from nls_session_parameters
    where (parameter='NLS_COMP' and value='BINARY') or (parameter='NLS_SORT' and value='BINARY');
  if l_nls<>2 then raise_application_error(-20061,'Binary comparison settings required.'); end if;
  if {origin_guard} then
    raise_application_error(-20061,'Choose a source field and try again. Prior results retained.');
  end if;
  {rejection}
  savepoint fox_join_refresh;
  begin
    begin
      select guard_slot into l_slot from {guard_table}
      where guard_slot=ora_hash(:APP_ID||':'||:APP_SESSION||':'||l_name,4095)
      for update nowait;
    exception
      when e_busy then
        raise_application_error(-20061,'Refresh busy. Retry after it finishes.');
      when no_data_found or too_many_rows then
        raise_application_error(-20061,'Query guard setup is incomplete. Prior results retained.');
    end;
    if apex_collection.collection_exists(p_collection_name=>l_name) then
      for old_row in (select seq_id from apex_collections where collection_name=l_name) loop
        apex_collection.delete_member(p_collection_name=>l_name,p_seq=>old_row.seq_id);
      end loop;
    else
      apex_collection.create_collection(p_collection_name=>l_name);
    end if;
    for rec in (select json_object(q.* returning clob) payload from (
{select}
    ) q) loop
      l_count := l_count + 1;
      l_size := l_size + dbms_lob.getlength(rec.payload);
      if l_count>5000 or dbms_lob.getlength(rec.payload)>1048576 or l_size>16777216 then
        raise_application_error(-20061,'Result exceeds private capacity. Prior results retained.');
      end if;
      apex_collection.add_member(p_collection_name=>l_name,p_clob001=>rec.payload);
    end loop;
    for checked_row in ({report}) loop
      null;
    end loop;
    apex_application.g_print_success_message := case
      when l_count=0 then 'No matching records. Try another search key.'
      when l_count=1 then '1 record loaded.'
      else to_char(l_count,'FM9990') || ' records loaded.'
    end;
  exception when others then
    rollback to fox_join_refresh;
    raise;
  end;
end;"""


def _controls(code):
    return _expand_groups(f'''    process run-joined-query (
        name: Replace private query results
        type: executeCode
        source {{ plsqlCode:
                ```plsql
{chr(10).join('                ' + line for line in code.splitlines())}
                ```
        }}
        execution {{ sequence: 10
            point: processing }}
        serverSideCondition {{ type: requestIsContainedInValue
            value: FOX_RUN_JOIN }}
    )
''')


def build(group, supporting, occupied, files, render, append, mapping, target, routing, guard=None,
          *, linked=(), lists=None, references=None, editors=None):
    op, q = group['operation_id'], group['pattern']
    fields = group['visible_columns']
    ticket = dict(routing=routing,operation_id=op,callers=group['callers'],requirements=requirement(op,q),
                  whole_trigger_converted=False,original_reads=False,original_writes=False,
                  original_commits=False,automatic_keyboard_dispatch=False)
    try:
        ask = request(ticket['requirements'])
        member = f'fox-package/metadata-request-{op[:20]}.sql'
        files[member] = ask
        ticket['requirements'].update(metadata_query=member,metadata_query_sha256=_sha(ask))
        reserved = [row['name'].lower() for row,_ in supporting
                    if row['name'].lower().startswith('fox-query-')]
        inferred = not reserved
        if inferred:
            proof = prototype.infer(group,routing,files)
        else:
            proof = resolve(op,q,supporting,fields)
        if proof['snapshot'] is not None:
            snapshot = proof['snapshot']
            ticket.update(snapshot=snapshot,schema_sha256=proof['schema_sha256'],
                          projected_owners=proof['owners'])
            require(snapshot['decision']!='SHARED_REQUIRED','SHARED_STAGE_REQUIRED')
            require(snapshot['decision']=='PRIVATE_TEST_CONFIRMED','OWNER_REVIEW_REQUIRED')
            require(not any(c['table']==q['staging_table'] and c['review']=='virtual'
                            and c['column'] in ticket['requirements']['target_columns']
                            for c in snapshot['review_columns']),'VIRTUAL_TARGET')
        page = next((p for p in range(9200,9300) if p not in occupied),None)
        require(page is not None,'PAGE_CAPACITY')
        # The operation identifies source semantics; the native report table
        # also binds the project. Never reuse scratch tables across projects.
        suffix = _sha(_canonical([group['synthetic_table'], op, proof['schema_sha256']]))[:20].upper()
        collection = 'FOX_JOIN_' + suffix
        inputs, refs, ddl = _inputs(proof,suffix)
        guard_table = 'FOX_QG_' + suffix
        ddl += (f'CREATE TABLE {guard_table} (GUARD_SLOT PRIMARY KEY) AS\n'
                'SELECT LEVEL-1 GUARD_SLOT FROM DUAL CONNECT BY LEVEL<=4096;\n').encode('ascii')
        item = f'P{page}_KEY'
        policy = routing['key_policy']
        require(key_checks(policy,item)!=['1=0'],'KEY_POLICY')
        rejection = ''
        if guard:
            try:
                origin_guard,control=selector(dict(routing,origins=routing['origins']+[guard]),page,suffix)
            except ContractError:
                guard=None
        if not guard:
            origin_guard,control=selector(routing,page,suffix)
        else:
            rejection = f"""if :P{page}_ORIGIN = '{guard['token']}' and length({key_expression(policy,item)}) = {guard['reject_characters']} then
    raise_application_error(-20061,'This field rejects keys of exactly {guard['reject_characters']} characters. Prior results retained.');
  end if;"""
        base_select = _select(q,inputs,refs,item,policy)
        choices = forms_query_choices.bind(group,mapping,target,lists or {},refs,proof,page) if inferred else []
        ref_suffix = _sha(_canonical([suffix, group['synthetic_table']]))[:20].upper()
        lookups = forms_query_references.bind(group, mapping, target, references or {}, refs, proof,
                                             page, ref_suffix) if inferred else []
        slots = {p['destination']:f'V{i}' for i,p in enumerate(q['projection'],1)}
        report = _report_sql(fields, slots, collection)
        # A near-capacity query must not lose its established search capability.
        while True:
            extra, predicates, checks = forms_query_choices.render(choices)
            lookup_items, lookup_sql, lookup_checks = forms_query_references.render(lookups)
            select = base_select + predicates + lookup_sql
            validation = '\n  '.join(part for part in (rejection, checks, lookup_checks) if part)
            code = _process(select, report, collection, item, proof['key_type'], policy, origin_guard,
                            guard_table, validation, catalog=bool(lookups))
            if not (choices or lookups) or len(code.encode()) < 30000:
                break
            (lookups or choices).pop()
        require(len(code.encode())<30000 and len(report.encode())<30000,'PROCESS_CAPACITY')
        if inferred:
            ddl += forms_query_references.ddl(lookups)
            seed, covered = prototype.sample(group,proof,inputs,base_select,key_expression(policy,item),files,
                                             linked,choices,lookups)
        output, button, _ = render(page,q,None,mapping,fields,target,len(group['callers']),
                                    action=(report,control+extra+lookup_items+_controls(code),guard and guard['reject_characters'],
                                            bool(choices),bool(lookups)),policy=policy,inferred=inferred)
        entry = group['entry']
        amended = append(files[entry].decode(),button)
    except ContractError as error:
        ticket.update(status='preview_only',reason=str(error))
        if str(error)=='COLUMN_MISSING_OR_AMBIGUOUS' and error.binding_issues is not None:
            ticket['binding_issues'] = error.binding_issues
        return ticket
    file = f'pages/p{page:05d}-fox_join_{page}.apx'
    files[file], files[entry] = output, amended
    files['fox-package/supporting-schema.sql'] += b'\n' + ddl
    occupied.add(page)
    ticket.update(status='session_action_generated',page_id=page,page_file=file,
                  guard_table=guard_table,guard_slots=4096,setup_sha256=_sha(ddl),schema_sha256=proof['schema_sha256'],
                  entry=entry,inputs=inputs,key_item=item,collection=collection,
                  projection_slots=slots,select_sql=select,report_sql=report,
                  scope='synthetic_inputs_private_replacement',runtime_verified=False)
    if guard:
        ticket['key_guard']=guard
    if inferred:
        prototype.attach(files,ticket,group,proof,seed)
        if choices:
            ticket['choices'] = choices
        if lookups:
            ticket['reference_lists'] = lookups
        unit_ids = [op['source_unit_id'] for op in covered if op['kind'] != 'saved_detail_text']
        text_ids = [op['relation_id'] for op in covered if op['kind'] == 'saved_detail_text']
        if unit_ids:
            ticket['prototype']['linked_units'] = unit_ids
        if text_ids:
            ticket['prototype']['text_examples'] = text_ids
        if covered:
            from .forms_search_parents import attach
            attach(group, ticket, covered, editors or {}, occupied, files)
    return ticket
