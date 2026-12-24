"""Update a single required text value in a declared synthetic detail relation."""
import hashlib
import json
import re

from .forms_behavior_plan import _source_objects
from .forms_saved_amount import _code, _editor, _entry
from .forms_saved_amount_policy import edit_guard, protected_items
from .forms_saved_amount_rules import _policy, _properties
from .forms_synthetic_save import _table_proof

MEMBER = 'fox-package/saved-text.json'
SCOPE = 'fox-synthetic-detail-text-v1'


def _need(test, reason):
    if not test:
        raise ValueError('saved_text_' + reason)


def _field(block, props, objects, keys, triggers, references):
    bp = _properties(props[block['source_block_id']])
    _policy(bp)
    _need(bp.get('QueryDataSourceType', '').upper() == 'TABLE' and not bp.get('WhereClause'),
          'unfiltered_table_required')
    eligible = []
    for field in block['items']:
        key = field['source_item_id']
        p = _properties(props[key])
        if (key in keys or key in triggers or not field['database_bound']
                or field['data_type'] != 'VARCHAR2' or p.get('DatabaseItem', '').lower() != 'true'
                or p.get('DataType', '').upper() not in ('CHAR', 'VARCHAR2')
                or p.get('ItemType', '').upper() != 'TEXT ITEM'
                or p.get('Required', '').lower() != 'true'
                or p.get('DataLengthSemantics', '').upper() != 'BYTE'
                or not re.fullmatch('[1-9][0-9]{0,3}', p.get('MaximumLength', ''))
                or int(p['MaximumLength']) > 4000
                or p.get('CaseRestriction', '').upper() not in ('', 'MIXED', 'NONE')
                or p.get('ConcealData', '').lower() not in ('', 'false')
                or p.get('MultiLine', '').lower() not in ('', 'false')
                or any(p.get(n) for n in ('FormatMask', 'LowestAllowedValue', 'HighestAllowedValue',
                                          'InitialValue', 'ListElements', 'ValidateFromListName'))):
            continue
        try:
            _policy(p)
        except ValueError:
            continue
        name = (p.get('ColumnName') or p['Name']).upper()
        # A sibling's trigger may read/write this field or treat its storage
        # column as a foreign key. Without its workflow, do not offer edits.
        if name in references or p['Name'].upper() in references:
            continue
        if not re.fullmatch(r'[A-Z][A-Z0-9_$#]{0,127}', name):
            continue
        _need(sum(1 for item in objects.values() if item['kind'] == 'Item'
                  and item['block_id'] == block['source_block_id'] and
                  (props[item['id']].get('ColumnName', '').strip() or item['name'] or '').upper() == name) == 1,
              'duplicate_source_column')
        eligible.append((field, int(p['MaximumLength'])))
    _need(len(eligible) == 1, 'one_required_text_field_needed')
    return eligible[0]


def _caption(value):
    _need(value and value.isprintable() and value.strip() and len(value.encode('utf-16-le')) <= 256,
          'invalid_label')
    return value


def attach(documents, packet, chunks, trace, relation_plan, relations, selected, totals, files):
    if not relations:
        return []
    _need(packet['source_binding'] == trace['source_binding'] == relations['source_binding'], 'source_binding')
    objects, props = _source_objects(documents, packet)
    blocks = {b['source_block_id']: b for b in trace['blocks']}
    entries = {r['relation_id']: r for r in relations['generated_operations']}
    keys = protected_items(objects, props, relation_plan, selected)
    triggers = {o['parent_id'] for o in objects.values() if o['kind'] == 'Trigger'}
    units = [u for s in packet['sources'] for u in s['facts']['code_units']]
    texts = {c['code_unit_id']: c for c in chunks}
    references = {}
    for unit in units:
        owner = objects[unit['owner_id']]
        # Conservatively include identifiers in literals/comments as well:
        # no conversion credit, and no dynamic reference is executed.
        references.setdefault(owner['module_id'], set()).update(
            re.findall(r'[A-Z0-9_$#]+', texts[unit['id']]['text'].upper()))
    occupied = {int(m[1]) for name in files if (m := re.fullmatch(r'pages/p(\d+)-[^/]+\.apx', name))}
    reserved = {t['relation_id'] for t in totals}
    operations = []
    for relation in relation_plan['operations']:
        rid = relation['relation_id']
        if rid in reserved or rid not in entries or len(relation['join_pairs']) != 1:
            continue
        entry = entries[rid]
        parent = blocks[entry['parent_block_id']]
        child = blocks[entry['child_block_id']]
        pair, = relation['join_pairs']
        try:
            _need(pair['data_type'] == 'VARCHAR2', 'text_key_required')
            _need(not any(t['kind'] == 'Trigger' and t['parent_id'] in
                          (entry['child_block_id'], entry['source_module_id'])
                          and (t['name'] or '').upper() in {
                              'PRE-UPDATE', 'ON-UPDATE', 'POST-UPDATE', 'WHEN-VALIDATE-RECORD',
                              'WHEN-VALIDATE-ITEM', 'ON-COMMIT', 'PRE-COMMIT', 'KEY-COMMIT'}
                          for t in objects.values()), 'unmapped_write_event')
            field, limit = _field(child, props, objects, keys, triggers,
                                  references.get(entry['source_module_id'], set()))
            item = objects[field['source_item_id']]
            _need(item['block_id'] == entry['child_block_id'] and item['module_id'] == entry['source_module_id'],
                  'field_identity')
            _need(edit_guard(item, parent, objects, props, units, texts, static_only=True) is None,
                  'static_only')
            head = _table_proof(files, parent, {pair['parent_column']})
            table = _table_proof(files, child, {field['column'], pair['child_column']})
            ddl = files['fox-package/supporting-schema.sql'].decode().split('CREATE TABLE ' + table + ' (')[1].split(';')[0]
            _need(f"  {field['column']} VARCHAR2({limit})" in ddl, 'length_mismatch')
            page = next((p for p in range(8800, 8850) if p not in occupied), None)
            _need(page is not None, 'capacity')
            path = f'pages/p{page:05d}-fox_text_{page}.apx'
            guide = dict(form=_caption(objects[item['module_id']]['name']), parent=_caption(parent['name']),
                         screen=_caption(child['name']), field=_caption(field['source_name']),
                         page=parent['report_page_id'], details=entry['page_id'], editor=page,
                         max_bytes=limit, selector=entry.get('selector_page_id'), examples=False)
            op = dict(kind='saved_detail_text', source_item_id=item['id'], relation_id=rid,
                      parent_block_id=entry['parent_block_id'], child_block_id=entry['child_block_id'],
                      page_id=page, page_file=path, entry_file=entry['page_file'], entry_page_id=entry['page_id'],
                      parent_table=head, detail_table=table, column=field['column'], max_bytes=limit,
                      parent_column=pair['parent_column'], child_column=pair['child_column'],
                      join_pairs=[pair], entry_guard=None, guide=guide, synthetic_update_only=True,
                      original_event_wired=False, customer_table_writes=False, runtime_verified=False,
                      business_accepted=False)
            opening, saving, update = _code(op, [f['column'] for f in child['items']])
            editor = _editor(op, opening, saving)
            amended = _entry(files[entry['page_file']], op)
        except ValueError:
            continue
        op.update(update_sql=update, editor_sha256=hashlib.sha256(editor).hexdigest(),
                  entry_sha256=hashlib.sha256(amended).hexdigest())
        files[path], files[op['entry_file']] = editor, amended
        occupied.add(page)
        operations.append(op)
    return operations


def save_receipt(operations, files, source_binding):
    if not operations:
        return
    tickets = json.loads(files.get('fox-package/query-actions.json', b'{"groups":[]}'))['groups']
    seeded = {rid for t in tickets for rid in t.get('prototype', {}).get('text_examples', [])}
    for op in operations:
        op['guide']['examples'] = op['relation_id'] in seeded
    files[MEMBER] = json.dumps(dict(schema_version=1, scope=SCOPE, source_binding=source_binding,
                                    generated_operations=operations, runtime_verified=False,
                                    business_accepted=False), sort_keys=True, separators=(',', ':')).encode()


def verified(files, source_binding):
    if MEMBER not in files:
        return []
    receipt = json.loads(files[MEMBER])
    _need(receipt['scope'] == SCOPE and receipt['source_binding'] == source_binding
          and receipt['business_accepted'] is False and receipt['runtime_verified'] is False
          and 1 <= len(receipt['generated_operations']) <= 50, 'receipt')
    guides = []
    for op in receipt['generated_operations']:
        guide = op['guide']
        _need(op['synthetic_update_only'] is True and op['customer_table_writes'] is False
              and op['runtime_verified'] is False and op['business_accepted'] is False
              and guide['details'] == op['entry_page_id'] and guide['editor'] == op['page_id']
              and guide['max_bytes'] == op['max_bytes']
              and (not guide['examples'] or 'fox-package/sample-data.sql' in files)
              and hashlib.sha256(files[op['entry_file']]).hexdigest() == op['entry_sha256']
              and hashlib.sha256(files[op['page_file']]).hexdigest() == op['editor_sha256'], 'page_binding')
        guides.append(guide)
    return guides


def instructions(guides):
    if not guides:
        return []
    lines = ['', 'Edit a saved test record (synthetic only, not runtime verified or business accepted)']
    for g in guides:
        route = (f"Choose related records, then select {g['screen']} on page {g['selector']}"
                 if g['selector'] else 'View related records')
        lines.append(f"- {g['form']}: open {g['parent']} on page {g['page']}. {route}. "
                     f"On page {g['details']}, choose Edit text. On page {g['editor']}, change "
                     f"{g['screen']}.{g['field']} (required, one line, at most {g['max_bytes']} bytes). "
                     "Select Save text and reopen the same row to check the stored value.")
        if g['examples']:
            lines.append('  After sample-data.sql, try key A (two details) and B (one).')
    return lines + ['']
