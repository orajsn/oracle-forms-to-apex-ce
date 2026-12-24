"""Invented XML -> actual linked seed/report SQL; no Oracle or acceptance proof."""
from contextlib import closing
from copy import deepcopy
import json
import re
import sqlite3
from xml.etree import ElementTree as ET

import pytest

from fox.forms_query_action import MEMBER as ACTIONS
from test_forms_selected_details import sql
from test_query_preview import body, module, render


MARKER = '-- Linked synthetic details'
SEED = 'fox-package/sample-data.sql'


def source(*, renamed=False, extra=True, mode='', mutate=None, name='LINKED_DEMO'):
    """Use the real query fixture, not a hand-authored query-plan dictionary."""
    filename, raw = module(name, [body(extra=extra)] * 3, renamed)
    root = ET.fromstring(raw)
    parent = root.find('Block')
    parent_name = parent.get('Name')
    key = parent.find('Item').get('Name')
    parent.find('Item').set('CaseRestriction', mode)
    direct_name, total_name = ('PARCEL_ROWS', 'CHARGES') if renamed else ('LINES', 'AMOUNTS')
    direct = ET.SubElement(root, 'Block', Name=direct_name, DatabaseBlock='true',
                           QueryDataSourceType='Table', QueryDataSourceName='PRIVATE_LINES',
                           WhereClause=f'CHILD_DB_KEY = :{parent_name}.{key}')
    ET.SubElement(direct, 'Item', Name='PARENT_REF', ColumnName='CHILD_DB_KEY',
                  DatabaseItem='true', ItemType='Text Item', DataType='Char', MaximumLength='20')
    ET.SubElement(direct, 'Item', Name='DESCRIPTION', DatabaseItem='true',
                  ItemType='Text Item', DataType='Char', MaximumLength='40')
    ET.SubElement(parent, 'Item', Name='TOTAL', ItemType='Display Item', DataType='Number',
                  DatabaseItem='false', CalculateMode='Formula', Formula='NVL(:SUBTOTAL,0)')
    ET.SubElement(parent, 'Relation', Name='DETAIL_LINK', RelationType='Join',
                  DetailBlock=total_name, JoinCondition=f'{total_name}.PARENT_REF = {parent_name}.{key}',
                  AutoQuery='false', Deferred='false', DeleteRecord='Cascading',
                  PreventMasterlessOperations='false')
    total = ET.SubElement(root, 'Block', Name=total_name, DatabaseBlock='true',
                          QueryDataSourceType='Table', QueryDataSourceName='PRIVATE_AMOUNTS')
    ET.SubElement(total, 'Item', Name='PARENT_REF', DatabaseItem='true',
                  ItemType='Text Item', DataType='Char', MaximumLength='20')
    ET.SubElement(total, 'Item', Name='VALUE_N', DatabaseItem='true',
                  ItemType='Text Item', DataType='Number')
    ET.SubElement(total, 'Item', Name='SUBTOTAL', ItemType='Display Item', DataType='Number',
                  DatabaseItem='false', CalculateMode='Summary', SummaryFunction='Sum',
                  SummaryItemName='VALUE_N', SummaryBlockName=total_name)
    # An ordinary synthetic child must not acquire invented linkage or rows.
    unrelated = ET.SubElement(root, 'Block', Name='UNRELATED', DatabaseBlock='true',
                              QueryDataSourceType='Table', QueryDataSourceName='PRIVATE_OTHER')
    ET.SubElement(unrelated, 'Item', Name='PARENT_REF', DatabaseItem='true',
                  ItemType='Text Item', DataType='Char')
    if mutate:
        mutate(root, parent, direct, total)
    return [(filename, ET.tostring(root))], (parent_name, direct_name, total_name)


def linked_statements(files):
    text = files.get(SEED, b'').decode()
    assert MARKER in text, 'Supported linked examples were not emitted'
    sections = re.findall(re.escape(MARKER) + r'(.*?)(?=\bexception\b)', text, re.S | re.I)
    assert sections, 'Linked inserts must remain inside a guarded PL/SQL block'
    # Extract and execute the emitted statements themselves. The PL/SQL guards
    # remain a separate structural assertion; SQLite cannot prove those guards.
    statements = [statement for section in sections for statement in re.findall(
        r'\binsert\s+into\s+\w+\s*\([^;]+?\)\s*select\b[^;]+;', section, re.I)]
    assert statements
    return text, statements


def trace_blocks(files):
    return json.loads(files['fox-package/source-to-page.json'])['blocks']


def target(statement):
    return re.match(r'\s*insert\s+into\s+(\w+)', statement, re.I)[1]


@pytest.mark.parametrize('renamed,extra,mode', [
    (False, True, ''), (True, False, 'Upper'), (True, True, 'Lower'),
])
def test_emitted_linked_rows_feed_selected_details_and_saved_parent_total(renamed, extra, mode):
    docs, names = source(renamed=renamed, extra=extra, mode=mode)
    before = deepcopy(docs)
    files, report = render(docs)
    assert docs == before and files['fox-package/sources/' + docs[0][0]] == docs[0][1]
    action, = json.loads(files[ACTIONS])['groups']
    assert action['prototype']['mode'] == 'inferred'
    assert not action['prototype']['integrated'] and not action['prototype']['schema_verified']
    assert not action['runtime_verified'] and not action['whole_trigger_converted']
    blocks = trace_blocks(files)
    parent, direct, total = [next(b for b in blocks if b['name'] == n) for n in names]
    assert parent['table_name'] in files[SEED].decode()
    rows = report['mapping_ledger']['code_units']
    selected, = [r['target'] for r in rows if r['reason'] == 'selected_detail_filter_generated']
    aggregate, = [r['target'] for r in rows if r['reason'] == 'parent_detail_total_generated']
    assert not selected['runtime_verified'] and not selected['business_accepted']
    assert not aggregate['runtime_verified'] and not aggregate['business_accepted']
    example_keys = 'abd' if mode == 'Lower' else 'ABD'
    for op in [aggregate, selected]:
        assert op['try_action']['example_keys'] == example_keys
    notes = files['fox-package/README.md'].decode()
    assert 'totals 10, 25 and 0' in notes and '2, 1 and 0 matching rows' in notes
    assert ', '.join(example_keys[:2]) + ' and ' + example_keys[2] in notes
    seed, statements = linked_statements(files)
    assert {target(s) for s in statements} == {direct['table_name'], total['table_name']}
    assert not re.search(r'\b(?:delete|truncate|drop|update|merge|commit)\b', seed, re.I)
    assert not re.search(r'\b(?:insert\s+into|from)\s+(?:PRIVATE_\w+|WORKSET|TEMP_SET|ORDERS|WAYBILLS|LOCATIONS)\b', seed, re.I)
    assert 'savepoint' in seed.lower() and 'rollback to' in seed.lower()
    # Non-overwrite/replay checks must precede linked writes, with rollback on
    # failure. This is text-level proof, not execution of Oracle exceptions.
    for block in (direct, total):
        count = re.search(r'select\s+count\(\*\)\s+into\s+\w+\s+from\s+' + block['table_name'], seed, re.I)
        first_insert = re.search(r'insert\s+into\s+' + block['table_name'], seed, re.I)
        assert count and first_insert and count.start() < first_insert.start()
        assert re.search(r'raise_application_error\s*\(', seed[count.end():first_insert.start()], re.I)
    with closing(sqlite3.connect(':memory:')) as db:
        db.create_function('nvl', 2, lambda value, default: default if value is None else value)
        for block in blocks:
            cols = ', '.join(i['column'] for i in block['items'])
            db.execute(f"create table {block['table_name']} (FOX_ROW_ID integer primary key, {cols})")
        key_column = selected['join_pairs'][0]['parent_column']
        keys = ('a', 'b', 'd') if mode == 'Lower' else ('A', 'B', 'D')
        # The inferred join can produce duplicate A parents. Do not multiply
        # child seeds or totals simply because the parent report repeats a key.
        db.executemany(f"insert into {parent['table_name']} ({key_column}) values (?)",
                       [(keys[0],), (keys[0],), (keys[1],), (keys[2],)])
        original = db.execute(f"select * from {parent['table_name']}").fetchall()
        for statement in statements:
            db.execute(statement)
        detail_sql = sql(files[selected['page_file']].decode())
        bind = f"P{selected['page_id']}_PARENT_ID"
        assert [len(db.execute(detail_sql, {bind: row}).fetchall()) for row in (1, 3, 4)] == [2, 1, 0]
        assert len(db.execute(detail_sql, {bind: 2}).fetchall()) == 2
        assert db.execute(detail_sql, {bind: None}).fetchall() == []
        assert db.execute(detail_sql, {bind: 999}).fetchall() == []
        db.row_factory = sqlite3.Row
        report_sql = sql(files[parent['report_file']].decode())
        actual = list(db.execute(report_sql + ' order by FOX_ROW_ID'))
        assert [r[aggregate['target_column']] for r in actual] == [10, 10, 25, 0]
        db.row_factory = None
        assert db.execute(f"select * from {parent['table_name']}").fetchall() == original
        unrelated = next(b for b in blocks if b['name'] == 'UNRELATED')
        assert db.execute(f"select count(*) from {unrelated['table_name']}").fetchone()[0] == 0


@pytest.mark.parametrize('mutation', ['compound', 'wrong-parent-key', 'unsupported-total', 'compound-relation'])
def test_unsupported_link_is_omitted_without_suppressing_independent_supported_link(mutation):
    def mutate(root, parent, direct, total):
        if mutation == 'compound':
            direct.set('WhereClause', direct.get('WhereClause') + ' AND DESCRIPTION IS NOT NULL')
        elif mutation == 'wrong-parent-key':
            direct.set('WhereClause', f"CHILD_DB_KEY = :{parent.get('Name')}.LOCATION")
        elif mutation == 'unsupported-total':
            total.find("Item[@Name='SUBTOTAL']").set('SummaryFunction', 'Max')
        else:
            relation = parent.find('Relation')
            relation.set('JoinCondition', relation.get('JoinCondition') +
                         f" AND {total.get('Name')}.VALUE_N = {parent.get('Name')}.TOTAL")
    docs, names = source(mutate=mutate)
    files, _ = render(docs)
    _, statements = linked_statements(files)
    blocks = {b['name']: b for b in trace_blocks(files)}
    omitted = names[2] if mutation in ('unsupported-total', 'compound-relation') else names[1]
    supported = names[1] if mutation in ('unsupported-total', 'compound-relation') else names[2]
    assert blocks[omitted]['table_name'] not in {target(s) for s in statements}
    assert {target(s) for s in statements} == {blocks[supported]['table_name']}


@pytest.mark.parametrize('mutation', ['no-query-group', 'invisible-key', 'different-parent'])
def test_no_linked_seed_without_same_parent_visible_inferred_query_group(mutation):
    def mutate(root, parent, direct, total):
        if mutation == 'no-query-group':
            for trigger in parent.iter('Trigger'):
                trigger.set('TriggerText', 'begin execute_query; end;')
        elif mutation == 'invisible-key':
            parent.find('Item').set('DatabaseItem', 'false')
        else:
            # Retain a valid query group, but put all detail relationships on
            # a different native parent whose key has the same spelling.
            other = ET.SubElement(root, 'Block', Name='OTHER_PARENT', DatabaseBlock='true')
            other.append(deepcopy(parent.find('Item')))
            for trigger in list(other.find('Item')):
                other.find('Item').remove(trigger)
            for item in list(parent):
                if item.tag == 'Relation' or item.get('Name') == 'TOTAL':
                    parent.remove(item)
                    if item.tag == 'Relation':
                        item.set('JoinCondition', item.get('JoinCondition').replace(parent.get('Name') + '.', 'OTHER_PARENT.'))
                    other.append(item)
            direct.set('WhereClause', direct.get('WhereClause').replace(':' + parent.get('Name') + '.', ':OTHER_PARENT.'))
    files, _ = render(source(mutate=mutate)[0])
    assert MARKER not in files.get(SEED, b'').decode()


def test_same_named_blocks_in_separate_modules_do_not_cross_seed_or_share_synthetic_targets():
    docs_a, _ = source(name='FIRST')
    docs_b, _ = source(name='SECOND')
    files, _ = render(docs_a + docs_b)
    _, combined = linked_statements(files)
    # The source-set hash in physical names changes when modules are combined.
    # Compare both ends of each insert against this combined package's trace.
    blocks = trace_blocks(files)
    owners = {b['table_name']: b['source_module_id'] for b in blocks}
    parents = {b['source_module_id']: b['table_name'] for b in blocks if b['name'] == 'SHIP'}
    assert len(parents) == 2 and len(owners) == 8
    assert {target(s) for s in combined} == {
        b['table_name'] for b in blocks if b['name'] in ('LINES', 'AMOUNTS')}
    for statement in combined:
        parent, = re.findall(r'\bfrom\s+(\w+)', statement, re.I)
        assert parent == parents[owners[target(statement)]]


def test_declared_query_model_does_not_activate_inferred_demo_seed():
    docs, _ = source()
    initial, _ = render(docs)
    action, = json.loads(initial[ACTIONS])['groups']
    need = action['requirements']
    left, right, home = need['tables']
    declaration = f"""{need['header']}
CREATE TABLE {left} (IDENTIFIER varchar2(20 BYTE), STATE varchar2(20 BYTE));
CREATE TABLE {right} (OPTIONAL_KEY varchar2(20 BYTE), ORIGIN varchar2(20 BYTE));
CREATE TABLE {home} (CODE varchar2(20 BYTE), LOCATION varchar2(20 BYTE), FLAG varchar2(20 BYTE));
"""
    files, _ = render(docs + [(need['filename'], declaration.encode())])
    declared, = json.loads(files[ACTIONS])['groups']
    assert declared['status'] == 'session_action_generated', declared.get('reason')
    assert 'prototype' not in declared
    assert SEED not in files
