"""Fresh XML -> emitted selected-detail SQL; no Oracle/APEX acceptance claim."""
from copy import deepcopy
import json
import re
import sqlite3
from textwrap import dedent
from xml.etree import ElementTree as ET

import pytest

from fox.forms_native_plan import POLICY_ID
from fox.prototype_export_only import _members
from fox.xml_mapping import _check_candidate, _zip, generate_xml_package


REASON = 'selected_detail_filter_generated'


def source(*, renamed=False, reverse=False, kind='Char', clause=None, mutate=None):
    parent, child, item = ('JOBS', 'PARCELS', 'JOB_LABEL') if renamed else ('BATCH', 'LINES', 'DISPLAY_KEY')
    left, right = 'CHILD_DB_KEY', f':{parent}.{item}'
    predicate = f'{right} = {left}' if reverse else f'{left} = {right}'
    root = ET.Element('FormModule', Name='MATCHING_ROWS')
    head = ET.SubElement(root, 'Block', Name=parent, DatabaseBlock='true',
                         QueryDataSourceType='Table', QueryDataSourceName='SOURCE_HEADER')
    ET.SubElement(head, 'Item', Name=item, ColumnName='PARENT_DB_KEY', ItemType='Text Item',
                  DataType=kind, DatabaseItem='true')
    tail = ET.SubElement(root, 'Block', Name=child, DatabaseBlock='true',
                         QueryDataSourceType='Table', QueryDataSourceName='SOURCE_LINES',
                         WhereClause=predicate if clause is None else clause)
    ET.SubElement(tail, 'Item', Name='LINK_ITEM', ColumnName='CHILD_DB_KEY', ItemType='Text Item',
                  DataType=kind, DatabaseItem='true')
    ET.SubElement(tail, 'Item', Name='DESCRIPTION', ItemType='Text Item', DataType='Char', DatabaseItem='true')
    if mutate:
        mutate(root, head, tail)
    return [('matching.xml', ET.tostring(root))], (parent, child, item)


def generate(documents, project='selected-detail-test'):
    return generate_xml_package(documents, project, 'Selected detail test', POLICY_ID)


def generated(report):
    return [row for row in report['mapping_ledger']['code_units'] if row['reason'] == REASON]


def sql(page):
    matches = re.findall(r'```sql\n(.*?)\n\s*```', page, re.S)
    assert len(matches) == 1
    return dedent(matches[0])


@pytest.mark.parametrize('renamed,reverse,kind', [
    (False, False, 'Char'), (True, True, 'Char'),
    (False, True, 'Number'), (True, False, 'Number'),
])
def test_full_generator_wires_picker_and_executes_exact_selected_parent_sql(renamed, reverse, kind):
    documents, names = source(renamed=renamed, reverse=reverse, kind=kind)
    before = deepcopy(documents)
    raw, report = generate(documents)
    assert documents == before
    files = _members(raw)
    assert before[0][1] in files.values()  # Preserve the supplied source bytes.
    unit, = generated(report)
    assert unit['status'] == 'generated_wired_adapted'
    op = unit['target']
    assert op['runtime_verified'] is op['business_accepted'] is False
    blocks = json.loads(files['fox-package/source-to-page.json'])['blocks']
    parent, child = [next(b for b in blocks if b['name'] == n) for n in names[:2]]
    assert op['parent_block_id'] == parent['source_block_id']
    assert op['child_block_id'] == child['source_block_id']
    assert op['report_file'] == child['report_file']
    pair, = op['join_pairs']
    parent_column = next(i['column'] for i in parent['items'] if i['source_name'] == names[2])
    child_column = next(i['column'] for i in child['items'] if i['source_name'] == 'LINK_ITEM')
    assert pair['parent_column'] == parent_column
    assert pair['child_column'] == child_column
    detail = files[op['page_file']].decode()
    picker = files[op['picker_file']].decode()
    launch = files[op['report_file']].decode()
    assert detail.startswith(f"page {op['page_id']} (\n")
    assert picker.startswith(f"page {op['picker_id']} (\n")
    assert f"alias: FOX_MATCH_{op['page_id']}" in detail
    assert f"alias: FOX_PICK_{op['picker_id']}" in picker
    assert 'Show matching details' in picker and 'Choose parent' in launch
    assert re.search(r'^    button ', launch, re.M)
    assert f"page: {op['picker_id']}" in launch
    assert f"page: {op['page_id']}" in picker
    bind = f"P{op['page_id']}_PARENT_ID"
    assert f'{bind}: "#FOX_ROW_ID#"' in picker
    assert f"pageItemsToSubmit: {bind}" in detail
    assert 'storage: request' in detail and 'storage: session' not in detail
    assert 'checksumRequiredSessionLevel' in detail
    assert not re.search(r'^    (?:process|button)\b', detail, re.M)
    query = sql(detail)
    assert f'fox_parent.{parent_column} = fox_child.{child_column}' in query
    with sqlite3.connect(':memory:') as db:
        for block in (parent, child):
            cols = ', '.join(i['column'] for i in block['items'])
            db.execute(f"create table {block['table_name']} (FOX_ROW_ID integer, {cols})")
        a, b = ('A', 'B') if kind == 'Char' else (101, 202)
        db.executemany(f"insert into {parent['table_name']} (FOX_ROW_ID,{parent_column}) values (?,?)",
                       [(1, a), (2, b), (3, None), (4, 'NO_MATCH' if kind == 'Char' else 999)])
        db.executemany(f"insert into {child['table_name']} (FOX_ROW_ID,{child_column}) values (?,?)",
                       [(11, a), (12, a), (21, b), (31, None)])

        def selected(value):
            return sorted(row[0] for row in db.execute(query, {bind: value}))

        assert [selected(value) for value in (1, 2, 1)] == [[11, 12], [21], [11, 12]]
        for value in (None, '', 0, 999, 3, 4):
            assert selected(value) == []
        db.execute(f"update {parent['table_name']} set {parent_column}=? where FOX_ROW_ID=1", (b,))
        assert selected(1) == [21]  # Re-read stored parent, not stale copied item values.
        db.execute(f"delete from {parent['table_name']} where FOX_ROW_ID=1")
        assert selected(1) == []
        db.execute(f"delete from {child['table_name']}")
        assert selected(2) == []
    # Validation must reconstruct source-backed output, not trust the ledger.
    assert 'where exists (' in detail
    files[op['page_file']] = detail.replace('where exists (', 'where not exists (', 1).encode()
    with pytest.raises(ValueError):
        _check_candidate(_zip(files))


@pytest.mark.parametrize('clause', [
    '', 'CHILD_DB_KEY = :BATCH.MISSING', 'MISSING_COLUMN = :BATCH.DISPLAY_KEY',
    'LINK_ITEM = :BATCH.DISPLAY_KEY',  # The child side names its DB column, not its UI item.
    'CHILD_DB_KEY = :BATCH.PARENT_DB_KEY',  # Bind names its item, not its DB column.
    'CHILD_DB_KEY = :MISSING.DISPLAY_KEY',
    'CHILD_DB_KEY = :BATCH.DISPLAY_KEY AND 1=1',
    'CHILD_DB_KEY = :BATCH.DISPLAY_KEY OR 1=1',
    'CHILD_DB_KEY = :BATCH.DISPLAY_KEY trailing',
    'CHILD_DB_KEY = :BATCH.DISPLAY_KEY;',
    'CHILD_DB_KEY = :BATCH.DISPLAY_KEY -- ignored',
    'CHILD_DB_KEY = :BATCH.DISPLAY_KEY /* ignored */',
    'UPPER(CHILD_DB_KEY) = :BATCH.DISPLAY_KEY',
    'CHILD_DB_KEY <> :BATCH.DISPLAY_KEY',
    'CHILD_DB_KEY = :BATCH.DISPLAY_KEY = 7',
])
def test_incomplete_or_broader_predicate_cannot_claim_a_selected_detail(clause):
    documents, _ = source(clause=clause)
    raw, report = generate(documents)
    assert not generated(report)
    assert not any(b'alias: FOX_MATCH_' in value for value in _members(raw).values())


@pytest.mark.parametrize('change', [
    lambda root, parent, child: parent.find('Item').set('DataType', 'Number'),
    lambda root, parent, child: child.find('Item').set('DatabaseItem', 'false'),
    lambda root, parent, child: parent.find('Item').set('DatabaseItem', 'false'),
    lambda root, parent, child: parent.set('DatabaseBlock', 'false'),
    lambda root, parent, child: child.set('DatabaseBlock', 'false'),
    lambda root, parent, child: child.set('QueryDataSourceType', 'Procedure'),
    lambda root, parent, child: child.find('Item').set('CalculateMode', 'Formula'),
])
def test_non_direct_or_type_mismatched_fields_are_not_adapted(change):
    documents, _ = source(mutate=change)
    _, report = generate(documents)
    assert not generated(report)


def test_existing_incoming_relation_is_not_reinterpreted_as_a_selected_filter():
    def incoming(root, parent, child):
        ET.SubElement(parent, 'Relation', Name='EXISTING_LINK', RelationType='Join', DetailBlock='LINES',
                      JoinCondition='BATCH.DISPLAY_KEY=LINES.LINK_ITEM', AutoQuery='false', Deferred='false',
                      DeleteRecord='Cascading', PreventMasterlessOperations='false')
    documents, _ = source(mutate=incoming)
    _, report = generate(documents)
    assert not generated(report)


@pytest.mark.parametrize('duplicate', ['parent-item', 'child-item', 'parent-block'])
def test_ambiguous_names_fail_closed(duplicate):
    def duplicate_name(root, parent, child):
        if duplicate == 'parent-block':
            root.append(deepcopy(parent))
        else:
            block = parent if duplicate == 'parent-item' else child
            block.append(deepcopy(block.find('Item')))
    documents, _ = source(mutate=duplicate_name)
    try:
        _, report = generate(documents)
    except ValueError:
        return  # A deterministic package rejection also closes ambiguous input.
    assert not generated(report)


def test_same_source_in_two_projects_keeps_separate_synthetic_tables_and_originals():
    documents, _ = source()
    outputs = [generate(documents, project) for project in ('isolated-one', 'isolated-two')]
    tables = []
    for raw, report in outputs:
        unit, = generated(report)
        assert unit['target']['runtime_verified'] is unit['target']['business_accepted'] is False
        files = _members(raw)
        assert documents[0][1] in files.values()
        trace = json.loads(files['fox-package/source-to-page.json'])
        tables.append({b['table_name'] for b in trace['blocks'] if b['classification'] == 'database'})
        query = sql(files[unit['target']['page_file']].decode())
        assert all(table in query for table in tables[-1])
    assert tables[0].isdisjoint(tables[1])
