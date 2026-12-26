"""Shared selected-row update renderer and source-bound SUM adapter."""
from collections import Counter
import hashlib
import re

from forms2apex import native_buffer, native_relations
from forms2apex.native_display_projection import _show_column
from .forms_behavior_plan import _source_objects
from .forms_numeric_correction_page import _item
from .forms_saved_amount_rules import amount_rules, numeric_plsql
from .forms_saved_amount_policy import edit_guard, protected_items
from .forms_synthetic_save import _table_proof

MEMBER = 'fox-package/saved-amounts.json'
SAVE = 'FOX_AMOUNT_SAVE'


def _text_limit(op):
    limit = op.get('max_bytes')
    if limit is not None and (type(limit) is not int or not 1 <= limit <= 4000):
        raise ValueError('saved_text_byte_limit')
    return limit


def _need(condition, reason):
    if not condition:
        raise ValueError('saved_amount_' + reason)


def _row_hash(expressions):
    """Hash typed values separately. Keep each SQL concatenation below 4000 bytes."""
    parts = [f"nvl(rawtohex(standard_hash({e},'SHA256')),'-')" for e in expressions]
    while len(parts) > 1:
        parts = ["rawtohex(standard_hash(" + "||':'||".join(parts[i:i+32]) + ",'SHA256'))"
                 for i in range(0, len(parts), 32)]
    return parts[0]


def _retired_edits(collection):
    # Page-local collection; never remove a different tab's active token just
    # because a new edit opened. Cap outstanding edits, including abandoned tabs.
    return f"""select token from (
  select c001 token, d001 expires_at,
         row_number() over (order by case when d001 is null then 1 else 0 end, d001 desc, seq_id desc) position_no
  from apex_collections where collection_name='{collection}'
) where expires_at is null or expires_at<=sysdate or position_no>32"""


def _code(op, columns):
    page, col = op['page_id'], op['column']
    parent, child = op['parent_table'], op['detail_table']
    pkey, ckey = op['parent_column'], op['child_column']
    prefix = f'P{page}_'
    limit = _text_limit(op)
    collection = ('FOX_TEXT_' if limit else 'FOX_AMOUNT_') + str(page)
    request = 'FOX_TEXT_SAVE' if limit else SAVE
    value_type = 'varchar2(4000)' if limit else 'number'
    initial = "l_old" if limit else "to_char(l_old,'TM9','NLS_NUMERIC_CHARACTERS=''.,''')"
    if limit:
        validator = f"""function parse_text(p_text varchar2) return varchar2 is
begin
  if p_text is null or lengthb(p_text)>{limit} or
     regexp_like(p_text,'[[:cntrl:]]') or not regexp_like(p_text,'[^[:space:]]') then
    raise_application_error(-20052,'Invalid text.');
  end if;
  return p_text;
end parse_text;"""
        parse = 'parse_text'
        error = f'Enter one nonblank line of up to {limit} bytes. Nothing was saved.'
    else:
        validator = numeric_plsql(op['rules'])
        parse = 'parse_amount'
        error = 'Enter an amount within the displayed limits. Nothing was saved.'
    guard = op['entry_guard']
    parent_fields = [f'p.{pkey}']
    predicate = ''
    peer_lock = ''
    if guard:
        state = guard['column']
        parent_fields.append(f'p.{state}')
        peer_lock = f"""for r in (select p.FOX_ROW_ID from {parent} p
where p.{pkey}=(select m.{pkey} from {parent} m where m.FOX_ROW_ID=l_parent)
order by p.FOX_ROW_ID for update nowait) loop null; end loop;"""
        # Do not enter the branch which invokes a legacy routine. Missing or
        # conflicting statuses sharing the same synthetic key also stay locked.
        predicate = (f" and length(p.{state})=1 and p.{state}<>chr({guard['excluded_code']})"
                     f" and not exists (select 1 from {parent} peer where peer.{pkey}=p.{pkey}"
                     f" and (peer.{state} is null or peer.{state}<>p.{state}))")
    fingerprint = _row_hash(parent_fields + [f'c.{field}' for field in columns])
    current = f"""select c.{col}, {fingerprint}
into l_old, l_now
from {child} c join {parent} p on p.{pkey}=c.{ckey}
where c.FOX_ROW_ID=l_row and p.FOX_ROW_ID=l_parent{predicate};"""
    declarations = f"""l_row number := :{prefix}ROW_ID;
l_parent number := :{prefix}PARENT_ID;
l_old {value_type};
l_now varchar2(64);"""
    opening = f"""declare
{declarations}
begin
if :REQUEST is not null then return; end if;
:{prefix}NONCE:=null;
:{prefix}VALUE:=null;
{current}
if not apex_collection.collection_exists(p_collection_name=>'{collection}') then
  apex_collection.create_collection(p_collection_name=>'{collection}');
end if;
:{prefix}NONCE:=rawtohex(sys_guid());
apex_collection.add_member(p_collection_name=>'{collection}',p_c001=>:{prefix}NONCE,
  p_c002=>l_now,p_n001=>l_row,p_n002=>l_parent,p_d001=>sysdate+30/1440);
for retired in ({_retired_edits(collection)}) loop
  apex_collection.delete_members(p_collection_name=>'{collection}',
    p_attr_number=>1,p_attr_value=>retired.token);
end loop;
:{prefix}VALUE:={initial};
exception when no_data_found then
  :{prefix}NONCE:=null;
  apex_error.add_error(p_message=>'Unavailable or locked by parent status. Check the parent and select the detail again.',
      p_display_location=>apex_error.c_inline_in_notification);
end;"""
    sql = f"""update {child} set {col}=l_value
where FOX_ROW_ID=l_row
and ({col}=l_old or ({col} is null and l_old is null))
and exists (select 1 from {parent} p where p.FOX_ROW_ID=l_parent and p.{pkey}={child}.{ckey}{predicate});"""
    saving = f"""declare
{declarations}
l_value {value_type}; l_lock number; l_base varchar2(64); l_error number;
{validator}
begin
savepoint fox_amount_save;
if :REQUEST is null or :REQUEST<>'{request}' then
  raise_application_error(-20051,'Invalid request.'); end if;
if :{prefix}NONCE is null then
  raise_application_error(-20053,'Edit is no longer active.'); end if;
begin
  l_value:={parse}(:{prefix}VALUE);
exception when others then
  raise_application_error(-20052,'Invalid input.');
end;
begin
  select FOX_ROW_ID into l_lock from {parent} where FOX_ROW_ID=l_parent for update nowait;
  {peer_lock}
  select FOX_ROW_ID into l_lock from {child} where FOX_ROW_ID=l_row for update nowait;
exception when no_data_found then
  raise_application_error(-20055,'Selection unavailable.');
end;
begin
  select c002 into l_base from apex_collections
  where collection_name='{collection}' and c001=:{prefix}NONCE
  and n001=l_row and n002=l_parent and d001>sysdate;
exception when no_data_found then
  raise_application_error(-20053,'Edit is no longer active.');
end;
begin
{current}
exception when no_data_found then
  raise_application_error(-20055,'Selection unavailable.');
end;
if l_base is null or l_now is null or l_now<>l_base then
  raise_application_error(-20054,'The saved record changed.'); end if;
{sql}
if sql%rowcount<>1 then raise_application_error(-20055,'Row not saved.'); end if;
apex_collection.delete_members(p_collection_name=>'{collection}',
  p_attr_number=>1,p_attr_value=>:{prefix}NONCE);
exception when others then
  l_error:=sqlcode;
  rollback to fox_amount_save;
  if l_error not in (-20052,-54) then :{prefix}NONCE:=null; end if;
  apex_error.add_error(p_message=>case
    when l_error=-20052 then '{error}'
    when l_error=-54 then 'Nothing saved. This record is busy. Try Save again after the other edit finishes.'
    when l_error=-20053 then 'This attempt made no changes. The edit expired or is no longer active. Copy your input, then choose Reopen saved value to check for an earlier save.'
    when l_error=-20054 then 'Nothing saved. The saved record changed. Copy your input, then choose Reopen saved value and compare before editing.'
    when l_error=-20055 then 'Nothing saved. The row or parent is unavailable. Choose Cancel and select the detail again.'
    else 'Nothing saved. Copy your input and choose Reopen saved value to check the record before trying again.' end,
    p_display_location=>apex_error.c_inline_in_notification);
end;"""
    _need(max(len(s.encode()) for s in (opening, saving)) <= 32767, 'process_capacity')
    return opening, saving, sql


def _hint(op):
    limit = _text_limit(op)
    if limit:
        return f'Enter one nonblank line, up to {limit} bytes. Some characters use more than one byte.'
    rules = op['rules']
    hint = ('Use a whole number.' if not rules['scale'] else
            f"Use a decimal point and at most {rules['scale']} decimal places.")
    hint += f" Up to {rules['integer_digits']} digits before the decimal point."
    hint += f" Maximum input length: {rules['max_length']}."
    if op['entry_guard']:
        hint += ' A missing, locked or conflicting parent status prevents changes.'
    if rules['min_value'] is not None:
        hint += ' Minimum: ' + rules['min_value'] + '.'
    if rules['max_value'] is not None:
        hint += ' Maximum: ' + rules['max_value'] + '.'
    hint += ' Required.' if rules['required'] else ' Blank clears this amount.'
    return hint + ' No thousands separators.'


def _editor(op, opening, saving):
    page, entry = op['page_id'], op['entry_page_id']
    field = 'text' if _text_limit(op) else 'amount'
    request = 'FOX_TEXT_SAVE' if field == 'text' else SAVE
    after = 'Reopen the row to check the new text.' if field == 'text' else 'Return to the parent report and refresh its total.'
    target = f'''page: {entry}
                clearCache: {entry}
                items: {{ P{entry}_PARENT_ID: "&P{page}_PARENT_ID." }}'''
    items = ''.join(_item(page, name, hidden=True) for name in ('ROW_ID', 'PARENT_ID', 'NONCE'))
    open_process = native_buffer._process('open-saved-' + field, opening, point='beforeHeader')
    process = native_buffer._process('save-synthetic-' + field, saving, point='processing')
    _need(process.endswith('    )\n'), 'process_shape')
    process = process[:-6] + f'''        serverSideCondition {{ type: requestIsContainedInValue
            value: {request} }}
    )
'''
    text = f'''page {page} (
    name: Edit saved {field} {page}
    alias: FOX_{field.upper()}_{page}
    title: Edit saved {field}
    appearance {{ pageTemplate: @/standard
        templateOptions: #DEFAULT# }}
    advanced {{ reloadOnSubmit: always }}
    security {{ authentication: required
        pageAccessProtection: argumentsMustHaveChecksum }}
    region editor (
        name: Edit {field}
        type: staticContent
        source {{ htmlCode: "<p>Synthetic data only. {_hint(op)}</p><p>Save updates this test row only. Reopen discards unsaved input. Open a row from the report in each tab. The latest 32 edits in this editor stay active for up to 30 minutes. {after} Original Forms events are not run.</p>" }}
        layout {{ sequence: 5
            slot: body }}
        appearance {{ template: @/standard }}
    )
{items}    pageItem P{page}_VALUE (
        type: textField
        settings {{ trimSpaces: none }}
        label {{ label: {field.capitalize()} }}
        layout {{ sequence: 20
            region: @editor
            slot: regionBody }}
        appearance {{ template: @/optional-floating }}
        sessionState {{ storage: request
            dataType: varchar2 }}
        security {{ sessionStateProtection: unrestricted }}
    )
    button save-{field} (
        buttonName: {request}
        label: Save {field}
        layout {{ sequence: 10
            region: @editor
            slot: change }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: submitPage
            executeValidations: true }}
        serverSideCondition {{ type: expression
            language: plsql
            plsqlExpression: ":P{page}_NONCE is not null" }}
    )
    button cancel-{field} (
        buttonName: FOX_{field.upper()}_CANCEL
        label: Cancel
        layout {{ sequence: 20
            region: @editor
            slot: change }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: redirectThisApp
            target: {{ {target} }} }}
    )
    button reopen-{field} (
        buttonName: FOX_{field.upper()}_REOPEN
        label: Reopen saved value
        layout {{ sequence: 30
            region: @editor
            slot: change }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: redirectThisApp
            target: {{ page: {page}
                clearCache: {page}
                items: {{ P{page}_PARENT_ID: "&P{page}_PARENT_ID."
                    P{page}_ROW_ID: "&P{page}_ROW_ID." }} }} }}
    )
{open_process}{process}    branch return-to-details (
        name: Return to matching details
        execution {{ sequence: 10
            point: afterProcessing }}
        behavior {{ type: pageOrUrl
            target: {{ {target} }} }}
        serverSideCondition {{ type: requestIsContainedInValue
            value: {request} }}
    )
)
'''
    return native_buffer._expand_groups(text).encode()


def _entry(raw, op):
    page, entry = op['page_id'], op['entry_page_id']
    text = raw.decode()
    _need(text.startswith(f'page {entry} (\n') and '        authentication: required\n' in text
          and '        pageAccessProtection: argumentsMustHaveChecksum\n' in text
          and f'    pageItem P{entry}_PARENT_ID (' in text, 'related_page_required')
    # Keep selection tab-local, including AJAX refresh. Do not replace links
    # to other related reports or existing draft editors.
    if f'pageItemsToSubmit: P{entry}_PARENT_ID\n' not in text:
        _need(text.count('            storage: session\n') == 1, 'unexpected_context')
        text, count = re.subn(r'(            sqlQuery:\n                ```sql\n.*?\n                ```\n)        }',
                              lambda m: m[1] + f'            pageItemsToSubmit: P{entry}_PARENT_ID\n        }}',
                              text, flags=re.S)
        _need(count == 1, 'query_context_changed')
        text = text.replace('            storage: session\n', '            storage: request\n', 1)
    _need('            storage: request\n' in text, 'request_context')
    if _text_limit(op):
        # Region link and the existing column link to grandchildren can coexist.
        anchor = '        searchBar {\n'
        _need(text.count(anchor) == 1 and 'linkColumn:' not in text
              and text.count('        column FOX_ROW_ID (\n') == 1, 'text_link_collision')
        link = f'''        link {{
            linkColumn: customTarget
            target: {{
                page: {page}
                clearCache: {page}
                items: {{
                    P{page}_PARENT_ID: "&P{entry}_PARENT_ID."
                    P{page}_ROW_ID: "#FOX_ROW_ID#"
                }}
            }}
            linkIcon: Edit text
        }}
'''
        text = text.replace(anchor, link + anchor, 1)
        notice = 'Use Edit text to change one saved synthetic detail. Reopen the row to check it.'
    else:
        text = native_relations._link(text, page, 'Edit amount')
        original = f'P{page}_PARENT_ID: "#FOX_ROW_ID#"'
        _need(text.count(original) == 1, 'unexpected_row_link')
        text = text.replace(original, f'P{page}_PARENT_ID: "&P{entry}_PARENT_ID."\n'
                                      f'                        P{page}_ROW_ID: "#FOX_ROW_ID#"')
        notice = ('Use Edit amount to update one saved synthetic detail. Select the row again to check the saved value. '
                  'Refresh the parent report to see the total.')
    text = _show_column(text, op['column'])
    text, count = re.subn(r'<p>Read-only related records\..*?</p>',
        '<p>' + notice + ' Original Forms save and delete events are not run.</p>', text)
    _need(count == 1, 'related_scope_changed')
    return text.encode()


def attach_amount_editors(documents, packet, chunks, trace, totals, relations, relation_plan, selected, files):
    if not totals or not relations:
        return None
    objects, props = _source_objects(documents, packet)
    blocks = {b['source_block_id']: b for b in trace['blocks']}
    _need(trace['source_binding'] == packet['source_binding'] == relations['source_binding'], 'binding_changed')
    entries = {e['relation_id']: e for e in relations['generated_operations']}
    uses = Counter(t['relation_id'] for t in totals)
    keys = protected_items(objects, props, relation_plan, selected)
    units = [u for s in packet['sources'] for u in s['facts']['code_units']]
    texts = {c['code_unit_id']: c for c in chunks}
    triggered = {obj['parent_id'] for obj in objects.values() if obj['kind'] == 'Trigger'}
    occupied = {int(m[1]) for path in files if (m := re.fullmatch(r'pages/p(\d+)-[^/]+\.apx', path))}
    operations, gaps = [], []
    for total in totals:
        uid = total['source_unit_id']
        try:
            rid = total['relation_id']
            _need(rid in entries and uses[rid] == 1 and len(total['join_pairs']) == 1, 'one_amount_per_relation')
            entry, pair = entries[rid], total['join_pairs'][0]
            parent, child = blocks[entry['parent_block_id']], blocks[entry['child_block_id']]
            item_id, column = total['detail_item_id'], total['detail_column']
            _need(parent['source_block_id'] == total['source_block_id']
                  and child['table_name'] == total['detail_table']
                  and child['source_block_id'] == objects[item_id]['block_id'], 'relation_mismatch')
            _need(item_id not in keys and item_id not in triggered, 'nonkey_without_item_triggers_required')
            _need(len([f for f in child['items'] if f['source_item_id'] == item_id
                       and f['column'] == column and f['database_bound'] and f['data_type'] == 'NUMBER']) == 1,
                  'direct_amount_required')
            rules = amount_rules(props[item_id], props[child['source_block_id']])
            guard = edit_guard(objects[item_id], parent, objects, props, units, texts)
            table = _table_proof(files, child, {column, pair['child_column']})
            head = _table_proof(files, parent, {pair['parent_column']} | ({guard['column']} if guard else set()))
            page = next((p for p in range(8700, 8800) if p not in occupied), None)
            _need(page is not None, 'page_capacity')
            path = f'pages/p{page:05d}-fox_amount_{page}.apx'
            op = dict(source_unit_id=uid, source_unit_sha256=total['source_unit_sha256'],
                      source_item_id=item_id, relation_id=rid, page_id=page, page_file=path,
                      entry_file=entry['page_file'], entry_page_id=entry['page_id'],
                      parent_table=head, detail_table=table, column=column, rules=rules,
                      parent_column=pair['parent_column'], child_column=pair['child_column'],
                      runtime_verified=False, business_accepted=False, customer_table_writes=False,
                      synthetic_update_only=True, original_event_wired=False, entry_guard=guard)
            opening, saving, sql = _code(op, [f['column'] for f in child['items']])
            editor = _editor(op, opening, saving)
            amended = _entry(files[op['entry_file']], op)
        except ValueError as exc:
            gaps.append({'source_unit_id': uid, 'reason': str(exc)})
            continue
        op['update_sql'] = sql
        op['editor_sha256'] = hashlib.sha256(editor).hexdigest()
        op['entry_sha256'] = hashlib.sha256(amended).hexdigest()
        files[op['entry_file']], files[path] = amended, editor
        occupied.add(page)
        operations.append(op)
    return dict(schema_version=1, scope='fox-synthetic-amount-update-v1',
                source_binding=trace['source_binding'], generated_operations=operations, gaps=gaps,
                runtime_verified=False, business_accepted=False)
