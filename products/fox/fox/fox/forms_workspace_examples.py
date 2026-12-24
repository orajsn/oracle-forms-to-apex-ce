"""Disposable examples for proved parent-linked screens; no legacy SQL or rights."""
from collections import Counter
import hashlib
import json
import re

from .forms_choice_examples import catalog_rows
from .forms_synthetic_save import _table_proof

MEMBER = 'fox-package/workspace-examples.json'
SEED = 'fox-package/sample-data.sql'
SCOPE = 'fox-linked-workspace-examples-v1'
_TABLE = re.compile(r'FOX_(?:NATIVE_[A-F0-9]{19}|W[CL]_[A-F0-9]{18})')
_COLUMN = re.compile(r'[A-Z][A-Z0-9_$#]{0,127}', re.ASCII)


def _need(condition):
    if not condition:
        raise ValueError('Unproven synthetic workspace example.')


def _value(value):
    if type(value) is int and value in (1, 2):
        return str(value)
    _need(type(value) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _-]{0,79}', value))
    return "'" + value + "'"


def _inserts(table, columns, rows):
    _need(_TABLE.fullmatch(table) and len(rows) == 2 and 0 < len(columns) <= 20
          and len({k.upper() for k in columns}) == len(columns)
          and all(k.isascii() and _COLUMN.fullmatch(k.upper()) for k in columns))
    result = []
    for row in rows:
        _need(len(row) == len(columns))
        result.append(f"  insert into {table} ({', '.join(columns)}) values ({', '.join(map(_value, row))});")
    _need(result[0] != result[1])
    return result


def _parents(files, parent, fields):
    columns = [col for col, _ in fields]
    _need(len(set(columns)) == len(fields) and fields and len(fields) <= 12)
    table = _table_proof(files, parent, set(columns), insert=True)
    ddl = files['fox-package/supporting-schema.sql'].decode()
    declaration = ddl.split('CREATE TABLE ' + table + ' (', 1)[1].split(';', 1)[0]
    widths = dict(re.findall(r'(F_[A-F0-9]{24}) VARCHAR2\(([1-9][0-9]*)\)', declaration))
    limits = []
    for col, bound in fields:
        _need(type(bound) is int and 1 <= bound <= 4000 and col in widths)
        _need(any(f['column'] == col and f['database_bound'] and f['data_type'] == 'VARCHAR2'
                  for f in parent['items']))
        limits.append(min(int(widths[col]), bound))
    rows = [[(key + str(slot))[:limit] for slot, limit in enumerate(limits, 1)] for key in ('A', 'B')]
    return table, columns, rows


def _rate(op, blocks, files):
    target = op['native_target']
    launcher = target['parent_launcher']
    binding = op['parent_copy']['binding']
    parent = blocks[binding['parent_block_id']]
    _need(binding['parent']['table'] == parent['table_name']
          and launcher['relation_id'] == binding['relation_id']
          and launcher['editor_page_id'] == op['page_id']
          and target['parent_copy_fields'] == binding['join_pairs']
          and launcher['entry_page_file'] in files and launcher['page_file'] in files
          and op['page_file'] in files and op['original_reads_enabled'] is False
          and op['customer_table_writes'] is False)
    fields = [(p['parent_column'], min(p['parent_max_length'], p['max_length']))
              for p in binding['join_pairs'] if p['data_type'] == 'VARCHAR2']
    _need(len(fields) == len(binding['join_pairs']))
    catalogs = catalog_rows(op, files['fox-package/supporting-schema.sql'].decode())
    _need(len(catalogs) == 1 + len(target['companion_choices'])
          and [t[0] for t in catalogs] == [target['catalog_table']] +
              [c['catalog_table'] for c in target['companion_choices']])
    return dict(kind='rate', parent_page=parent['report_page_id'], detail_page=launcher['entry_page_id'],
                launcher_page=launcher['page_id'], editor_page=op['page_id'],
                catalog_count=len(catalogs)), [_parents(files, parent, fields), *catalogs]


def _draft(contract, buffer, events, blocks, files):
    rel = buffer['relation']
    parent = blocks[rel['parent_block_id']]
    _need(len(events) == 2 and {e['source_event'] for e in events} == {'PRE-INSERT', 'PRE-UPDATE'}
          and {e['assignment_operation_id'] for e in events} == set(contract['assignment_operation_ids'])
          and len({e['page_id'] for e in events}) == 1
          and all(e['page_file'] in files and e['source_block_id'] == rel['parent_block_id']
                  and e['target_block_id'] == rel['child_block_id'] and e['native_event_wired']
                  and e['synthetic_table_writes'] and not e['customer_table_writes'] for e in events)
          and rel['page_file'] in files and contract['parent_table'] == parent['table_name']
          and contract['child_table'] == blocks[rel['child_block_id']]['table_name'])
    fields = [(f['parent_copy']['parent_column'], f['max_length'])
              for f in contract['fields'] if f.get('parent_copy')]
    _need(fields and {f[0] for f in fields} == {p['parent_column'] for p in rel['join_pairs']})
    fields.append((contract['parent_route']['column'],
                   min(contract['parent_route']['max_length'], contract['route']['max_length'])))
    # Never fill an approval or permission input to make a draft editable.
    _need(not set(re.findall(r'F_[A-F0-9]{24}', contract['policy_expression_sql'])) & {c for c, _ in fields})
    return dict(kind='draft', parent_page=parent['report_page_id'], detail_page=rel['page_id'],
                launcher_page=None, editor_page=events[0]['page_id'], catalog_count=0), [_parents(files, parent, fields)]


def attach(files, trace, lookups, buffer_plan, saves):
    blocks = {b['source_block_id']: b for b in trace['blocks']}
    buffers = {b['operation_id']: b for b in buffer_plan['operations']}
    planned = []
    for op in lookups:
        if (op['kind'] != 'source_optional_row_lookup' or not op.get('durable_synthetic_save')
                or not op['native_target'].get('parent_launcher')):
            continue
        try:
            planned.append(_rate(op, blocks, files))
        except ValueError:
            continue
    for contract in saves['write_contracts']:
        bid = contract['buffer_operation_id']
        events = [e for e in saves['generated_operations'] if e['buffer_operation_id'] == bid]
        try:
            planned.append(_draft(contract, buffers[bid], events, blocks, files))
        except ValueError:
            continue
    if not planned:
        return
    prior = files.get(SEED, b'')
    used = Counter(table for _, targets in planned for table, _, _ in targets)
    used.update(re.findall(r'\bINSERT\s+INTO\s+(FOX_[A-Z0-9_]+)', prior.decode().upper()))
    checks, inserts, groups = [], [], []
    for group, targets in planned:
        names = [t for t, _, _ in targets]
        if any(used[t] != 1 for t in names):
            continue  # Never double-populate a table owned by another flow.
        try:
            lines = [s for target in targets for s in _inserts(*target)]
        except ValueError:
            continue
        for table in names:
            checks.extend([f'  select count(*) into n from {table};',
                           "  if n<>0 then raise_application_error(-20066,'Workspace examples already present.'); end if;"])
        inserts.extend(lines)
        groups.append(dict(group, tables=names))
    if not groups:
        return
    sql = ['-- Synthetic example parents and reference choices only. No saved edits or user drafts.',
           'declare', '  n number;', 'begin', '  savepoint fox_workspace_examples;',
           *checks, *inserts, 'exception when others then', '  rollback to fox_workspace_examples;',
           '  raise;', 'end;', '/', '']
    _need(MEMBER not in files and len(groups) <= 64)
    files[SEED] = prior + '\n'.join(sql).encode('ascii')
    receipt = dict(schema_version=1, scope=SCOPE, source_binding=trace['source_binding'],
                   groups=groups, sample_sha256=hashlib.sha256(files[SEED]).hexdigest(),
                   runtime_verified=False, business_accepted=False, customer_table_writes=False)
    files[MEMBER] = json.dumps(receipt, sort_keys=True, separators=(',', ':')).encode()


def verified(files, binding):
    if MEMBER not in files:
        return []
    data = json.loads(files[MEMBER])
    _need(data['source_binding'] == binding and data['scope'] == SCOPE and data['schema_version'] == 1
          and data['sample_sha256'] == hashlib.sha256(files[SEED]).hexdigest()
          and all(data[k] is False for k in ('runtime_verified', 'business_accepted', 'customer_table_writes')))
    guides = []
    for group in data['groups']:
        pages = [group[k] for k in ('parent_page', 'detail_page', 'editor_page')]
        count = group['catalog_count']
        _need(type(count) is int and len(group['tables']) == 1 + count
              and all(_TABLE.fullmatch(t) for t in group['tables']))
        if group['kind'] == 'rate':
            pages.append(group['launcher_page'])
            _need(2 <= count <= 9)
        else:
            _need(group['kind'] == 'draft' and group['launcher_page'] is None and count == 0)
        _need(len(set(pages)) == len(pages) and all(type(p) is int and 0 < p < 9999 and
              any(n.startswith(f'pages/p{p:05d}-') for n in files) for p in pages))
        guides.append({k: group[k] for k in ('kind','parent_page','detail_page','launcher_page','editor_page','catalog_count')})
    return guides


def instructions(groups):
    if not groups:
        return []
    lines = ['', 'Try a parent-linked workflow with test data',
             'After sample-data.sql, choose one of the two test parents. No saved drafts are supplied.']
    for g in groups:
        start = f"Page {g['parent_page']}: open related records and choose details page {g['detail_page']}."
        if g['kind'] == 'rate':
            lines.append(f"{start} Open the rate action, then create a draft on page {g['launcher_page']}. "
                         f"On page {g['editor_page']}, try the {g['catalog_count']} lists, save a synthetic row and reopen it.")
        else:
            lines.append(f"{start} Choose Validate draft records to open page {g['editor_page']}. "
                         "Check the copied key and draft restrictions before entering a new synthetic value.")
    return lines + ['These examples do not verify business behavior or enable original source tables.', '']
