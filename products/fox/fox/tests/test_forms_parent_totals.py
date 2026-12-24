"""Execute the emitted saved-row aggregate, not an imitation of its arithmetic."""
import json
import re
import sqlite3
from textwrap import dedent

import pytest

from fox.forms_native_plan import POLICY_ID
from fox.prototype_export_only import _members
from fox.xml_mapping import generate_xml_package, _check_candidate, _zip


def build(parent='BATCH', child='LINES', change=None):
    keys = ''.join(f'<Item Name="{key}" ItemType="Text Item" DatabaseItem="true" DataType="Number"/>'
                   for key in ['SITE_ID', 'BATCH_ID'])
    xml = f'''<FormModule Name="MOVEMENT">
      <Block Name="{parent}" DatabaseBlock="true">{keys}
        <Item Name="TOTAL" ItemType="Display Item" DataType="Number" DatabaseItem="false"
              CalculateMode="Formula" Formula="NVL(:SUBTOTAL,0)"/>
        <Relation Name="LINK" RelationType="Join" DetailBlock="{child}"
          JoinCondition="{child}.SITE_ID = {parent}.SITE_ID AND {parent}.BATCH_ID = {child}.BATCH_ID"
          AutoQuery="false" Deferred="false" DeleteRecord="Cascading" PreventMasterlessOperations="false"/>
      </Block>
      <Block Name="{child}" DatabaseBlock="true">{keys}
        <Item Name="AMOUNT" ItemType="Text Item" DataType="Number" DatabaseItem="true"/>
        <Item Name="SUBTOTAL" ItemType="Display Item" DataType="Number" DatabaseItem="false"
              CalculateMode="Summary" SummaryFunction="Sum" SummaryItemName="AMOUNT" SummaryBlockName="{child}"/>
      </Block>
    </FormModule>'''
    if change:
        assert change[0] in xml
        xml = xml.replace(*change)
    return generate_xml_package([('movement.xml', xml.encode())], 'balance-test', 'Balance test', POLICY_ID)


@pytest.mark.parametrize('names', [('BATCH', 'LINES'), ('ORDERS', 'PARTS')])
def test_parent_scope_and_refresh(names):
    raw, report = build(*names)
    files = _members(raw)
    blocks = json.loads(files['fox-package/source-to-page.json'])['blocks']
    parent, child = [next(b for b in blocks if b['name'] == name) for name in names]
    unit, = [r for r in report['mapping_ledger']['code_units'] if r['reason'] == 'parent_detail_total_generated']
    op = unit['target']
    assert op['try_action']['form'] == 'MOVEMENT'
    assert op['try_action']['screen'] == names[0]
    assert op['try_action']['related_screen'] == names[1]
    assert f'{names[0]}.TOTAL totals matching {names[1]}.AMOUNT' in files['fox-package/README.md'].decode()
    assert unit['status'] == 'generated_wired_adapted'
    assert op['target']['report_file'] == parent['report_file']
    assert not op['runtime_verified'] and not op['business_accepted']
    page = files[parent['report_file']].decode()
    assert 'displayColumn ' + op['target_column'] + ' (' in page
    query = dedent(re.search(r'```sql\n(.*?)\n +```', page, re.S)[1])
    db = sqlite3.connect(':memory:')
    db.create_function('nvl', 2, lambda x, default: default if x is None else x)

    def seed(block, names, rows):
        cols = {f['source_name']: f['column'] for f in block['items']}
        table = block['table_name']
        db.execute(f"create table {table} ({block['synthetic_key']['column']}, {', '.join(cols.values())})")
        targets = ', '.join(cols[n] for n in names)
        db.executemany(f"insert into {table} ({targets}) values ({','.join('?' for _ in names)})", rows)

    seed(parent, ['SITE_ID', 'BATCH_ID'], [(1, 7), (2, 7), (1, 8), (9, 9), (None, 7)])
    seed(child, ['SITE_ID', 'BATCH_ID', 'AMOUNT'],
         [(1, 7, 12), (1, 7, -2), (1, 7, None), (2, 7, 90), (1, 8, None), (None, 7, 55)])
    db.row_factory = sqlite3.Row
    assert [r[op['target_column']] for r in db.execute(query + ' order by rowid')] == [10, 90, 0, 0, 0]
    db.execute("delete from " + child['table_name'])
    assert all(r[op['target_column']] == 0 for r in db.execute(query))
    db.close()
    files[parent['report_file']] = page.replace('sum(fox_line.', 'max(fox_line.').encode()
    with pytest.raises(ValueError):
        _check_candidate(_zip(files))


@pytest.mark.parametrize('change', [
    ('NVL(:SUBTOTAL,0)', 'NVL(:SUBTOTAL,1)'),
    ('NVL(:SUBTOTAL,0)', 'NVL(:SUBTOTAL,0) + 1'),
    ('SummaryFunction="Sum"', 'SummaryFunction="Max"'),
    ('SummaryBlockName="LINES"', 'SummaryBlockName="BATCH"'),
    ('SummaryItemName="AMOUNT"', 'SummaryItemName="UNKNOWN"'),
    ('<Item Name="AMOUNT"', '<Item Name="AMOUNT" CalculateMode="Formula" Formula="1"'),
    ('Name="LINES" DatabaseBlock', 'Name="LINES" WhereClause="SITE_ID = 3" DatabaseBlock'),
    ('Name="TOTAL" ItemType="Display Item"', 'Name="TOTAL" ItemType="Text Item"'),
    ('<Relation ', '<Item Name="SUBTOTAL" ItemType="Text Item" DataType="Number" DatabaseItem="true"/><Relation '),
])
def test_near_miss_cannot_claim_a_total(change):
    raw, report = build(change=change)
    assert all(row['reason'] != 'parent_detail_total_generated' for row in report['mapping_ledger']['code_units'])
    assert not any(b'sum(fox_line.' in data for name, data in _members(raw).items() if name.startswith('pages/'))


def test_picker_and_matching_page_keep_parent_totals():
    # Both the selected header and its matching line have their own independent
    # relation-based total. Neither clone may expose the stored placeholder.
    from test_forms_selected_details import source, sql

    def add_totals(root, parent, child):
        from xml.etree import ElementTree as ET
        for index, block in enumerate((parent, child)):
            key = block.find('Item').get('Name')
            detail = f'PARTS_{index}'
            ET.SubElement(block, 'Item', Name='TOTAL', ItemType='Display Item', DataType='Number',
                          DatabaseItem='false', CalculateMode='Formula', Formula=f'NVL(:SUM_{index},0)')
            ET.SubElement(block, 'Relation', Name=f'REL_{index}', RelationType='Join', DetailBlock=detail,
                          JoinCondition=f"{detail}.PKEY = {block.get('Name')}.{key}", AutoQuery='false',
                          Deferred='false', DeleteRecord='Cascading', PreventMasterlessOperations='false')
            lines = ET.SubElement(root, 'Block', Name=detail, DatabaseBlock='true')
            ET.SubElement(lines, 'Item', Name='PKEY', DatabaseItem='true', ItemType='Text Item', DataType='Char')
            ET.SubElement(lines, 'Item', Name='VALUE_N', DatabaseItem='true', ItemType='Text Item', DataType='Number')
            ET.SubElement(lines, 'Item', Name=f'SUM_{index}', ItemType='Display Item', DataType='Number',
                          DatabaseItem='false', CalculateMode='Summary', SummaryFunction='Sum',
                          SummaryItemName='VALUE_N', SummaryBlockName=detail)

    docs, _ = source(mutate=add_totals)
    package, report = generate_xml_package(docs, 'mixed-test', 'Mixed actions', POLICY_ID)
    files = _members(package)
    rows = report['mapping_ledger']['code_units']
    match, = [r['target'] for r in rows if r['reason'] == 'selected_detail_filter_generated']
    totals = {r['target']['source_block_id']: r['target'] for r in rows if r['reason'] == 'parent_detail_total_generated'}
    blocks = json.loads(files['fox-package/source-to-page.json'])['blocks']
    db = sqlite3.connect(':memory:')
    db.create_function('nvl', 2, lambda a, b: b if a is None else a)
    db.row_factory = sqlite3.Row
    for b in blocks:
        cols = [item['column'] for item in b['items']]
        db.execute(f"create table {b['table_name']} (FOX_ROW_ID, {', '.join(cols)})")
        values = [1] + [('A' if item['data_type'] == 'VARCHAR2' else
                         7 if item['source_name'] == 'VALUE_N' else -99) for item in b['items']]
        db.execute(f"insert into {b['table_name']} values ({','.join('?' for _ in values)})", values)
    for role, copy in [('parent', 'picker_file'), ('child', 'page_file')]:
        total = totals[match[role + '_block_id']]
        for path in (total['target']['report_file'], match[copy]):
            query = sql(files[path].decode())
            binds = {f"P{match['page_id']}_PARENT_ID": 1}
            assert db.execute(query, binds).fetchone()[total['target_column']] == 7
    db.close()
