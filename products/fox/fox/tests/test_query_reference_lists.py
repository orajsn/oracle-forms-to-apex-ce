"""Synthetic reference filters: emitted SQL in SQLite, not installed APEX proof."""
from contextlib import closing
from copy import deepcopy
import hashlib
import json
import re
import sqlite3
from xml.etree import ElementTree as ET

import pytest

from fox.forms_query_action import MEMBER
from fox.prototype_export_only import _zip
from fox.xml_mapping import validate_xml_package
from test_query_preview import body, module, render
from test_query_choices import seeded_inputs


def reference_doc(name='REFERENCES', field='LOCATION'):
    filename, raw = module(name, [body(extra=False)] * 3)
    root = ET.fromstring(raw)
    item = root.find(f"./Block/Item[@Name='{field}']")
    item.set('Visible', 'true')
    item.set('ValidateFromList', 'true')
    item.set('LovName', 'DIRECTORY_CHOICES')
    item.set('DataLengthSemantics', 'BYTE')
    lov = ET.SubElement(root, 'LOV', Name='DIRECTORY_CHOICES', RecordGroupName='DIRECTORY_ROWS')
    ET.SubElement(lov, 'LOVColumnMapping', Name='CODE', ReturnItem='SHIP.' + field)
    group = ET.SubElement(root, 'RecordGroup', Name='DIRECTORY_ROWS', RecordGroupType='Query',
                          RecordGroupQuery='SELECT CODE, TITLE FROM SOME_DIRECTORY ORDER BY CODE')
    for column in ('CODE', 'TITLE'):
        ET.SubElement(group, 'RecordGroupColumn', Name=column,
                      ColumnDataType='Character', MaximumLength='20')
    return filename, ET.tostring(root)


def generated(docs):
    files, report = render(docs)
    ticket, = json.loads(files[MEMBER])['groups']
    assert ticket['status'] == 'session_action_generated'
    assert ticket['prototype']['mode'] == 'inferred'
    return ticket, files, report


def seed_catalogs(db, ticket, files):
    """Execute only emitted literal INSERTs, not translated PL/SQL control flow."""
    sql = files['fox-package/sample-data.sql'].decode()
    for table in {ref['table'] for ref in ticket['reference_lists']}:
        assert re.fullmatch(r'FOX_REF_[A-F0-9]{20}', table)
        db.execute(f'create table {table} (SLOT_ID integer, RETURN_CODE text, DISPLAY_LABEL text)')
        statements = re.findall(
            rf'insert into {table}\s*\(SLOT_ID,\s*RETURN_CODE,\s*DISPLAY_LABEL\)'
            r'\s*values\s*\([^;]+\);', sql, re.I)
        assert statements, table
        for statement in statements:
            db.execute(statement)


def read(db, ticket, key, value=None):
    binds = {ticket['key_item']: key,
             **{ref['item']: value for ref in ticket['reference_lists']}}
    return db.execute(ticket['select_sql'], binds).fetchall()


@pytest.mark.parametrize('field,source,index', [('LOCATION', 'ORIGIN', 1), ('FLAG', 'STATE', 2)])
def test_emitted_catalog_seed_and_actual_bound_search(field, source, index):
    docs = [reference_doc(field=field)]
    before = deepcopy(docs)
    ticket, files, report = generated(docs)
    ref, = ticket['reference_lists']
    assert ref['item'] == f"P{ticket['page_id']}_REF_1"
    assert ref['label'] and type(ref['slot']) is int and ref['slot'] > 0
    assert all(ref[k] for k in ('source_item_id', 'source_lov_id', 'source_unit_id'))
    assert ref['source_column'] == source
    assert ref['column'] == 'L.' + ticket['inputs'][0]['columns'][source]
    assert ':' + ref['item'] in ticket['select_sql']
    assert ref['table'] in ticket['select_sql']
    assert docs == before and files == render(docs)[0]
    assert files['fox-package/sources/' + docs[0][0]] == docs[0][1]
    assert not ticket['whole_trigger_converted'] and not ticket['runtime_verified']
    assert not ticket['prototype']['integrated'] and not ticket['prototype']['schema_verified']
    units = report['mapping_ledger']['code_units']
    trigger_units = [unit for unit in units if unit['source_unit_id'] != ref['source_unit_id']]
    assert len(trigger_units) == 3
    assert not any(unit['status'] == 'generated_wired_adapted' for unit in trigger_units)
    assert sum(g['reason'] == 'session_refresh_adapted'
               for g in report['gap_report']['gaps']) == 3
    seed = files['fox-package/sample-data.sql'].decode()
    assert 'rollback to fox_sample' in seed
    assert re.search(r':P\d+_', seed) is None
    assert not re.search(r'\b(DELETE FROM|TRUNCATE)\b', seed, re.I)
    assert 'SOME_DIRECTORY' not in seed
    assert all(column in files['fox-package/supporting-schema.sql'].decode()
               for column in ('SLOT_ID', 'RETURN_CODE', 'DISPLAY_LABEL', ref['table']))
    with closing(sqlite3.connect(':memory:')) as db:
        seeded_inputs(db, ticket, files)
        seed_catalogs(db, ticket, files)
        assert db.execute(ref['lov_sql']).fetchall() == [
            ('Example one', '1'), ('Example two', '2')]
        snapshot = {s['table']: db.execute(f"select * from {s['table']}").fetchall()
                    for s in ticket['inputs']}
        db.execute('pragma query_only=ON')
        a, b = read(db, ticket, 'A'), read(db, ticket, 'B')
        assert len(a) == 2 and len(b) == 1
        assert [r[index] for r in a] == ['1', '1'] and b[0][index] == '2'
        assert read(db, ticket, 'Z') == []
        assert read(db, ticket, 'A', '1') == a
        assert read(db, ticket, 'A', '2') == []
        assert read(db, ticket, 'B', '2') == b
        assert read(db, ticket, 'B', '1') == []
        assert read(db, ticket, 'A', '1') == a
        for bad in ('missing', '01', "1' OR 1=1 --"):
            assert read(db, ticket, 'A', bad) == []
        assert read(db, ticket, None) == read(db, ticket, 'missing') == []
        assert snapshot == {s['table']: db.execute(f"select * from {s['table']}").fetchall()
                            for s in ticket['inputs']}


def test_current_catalog_membership_and_server_guard_before_collection_changes():
    ticket, files, _ = generated([reference_doc()])
    ref, = ticket['reference_lists']
    page = files[ticket['page_file']].decode()
    assert ticket['select_sql'] in page.replace(' ' * 16, '')
    assert ref['lov_sql'] in page.replace(' ' * 16, '')
    assert 'type: selectList' in page and 'nullDisplayValue: All' in page
    assert 'displayExtraValues: false' in page
    guard = re.search(r'(select\s+count\(\*\)\s+into\s+l_ref_count\s+from\s+'
                      + ref['table'] + r'\s+where\s+[^;]+);', page, re.I)
    assert guard and guard.start() < page.index('savepoint fox_join_refresh')
    assert ':' + ref['item'] in guard.group(1)
    following = page[guard.end():page.index('savepoint fox_join_refresh')]
    assert re.search(r'if\s+l_ref_count\s*<>\s*1\s+then', following, re.I)
    assert 'raise_application_error' in following and 'Prior results retained.' in following
    membership = re.sub(r'\s+into\s+l_ref_count', '', guard.group(1), flags=re.I)
    assert not re.search(r'\b(SOME_DIRECTORY|WORKSET|ORDERS|LOCATIONS|COMMIT|DELETE|INSERT)\b',
                         ticket['select_sql'], re.I)
    with closing(sqlite3.connect(':memory:')) as db:
        seeded_inputs(db, ticket, files)
        seed_catalogs(db, ticket, files)
        assert db.execute(membership, {ref['item']: '1'}).fetchone() == (1,)
        assert read(db, ticket, 'A', '1')
        db.execute(f"delete from {ref['table']} where SLOT_ID=? and RETURN_CODE='1'", (ref['slot'],))
        db.execute(f"insert into {ref['table']} values (?, '1', 'Wrong scope')", (ref['slot'] + 100,))
        assert read(db, ticket, 'A', '1') == []
        assert db.execute(membership, {ref['item']: '1'}).fetchone() == (0,)
        assert db.execute(ref['lov_sql']).fetchall() == [('Example two', '2')]
        assert len(read(db, ticket, 'A')) == 2  # All is not an edit or a catalog join.
        assert len(read(db, ticket, 'B', '2')) == 1
        for bad in ('missing', "1' OR 1=1 --"):
            assert db.execute(membership, {ref['item']: bad}).fetchone() == (0,)


@pytest.mark.parametrize('mutation', [
    'wrong_return', 'duplicate_return', 'duplicate_lov', 'filtered_query',
    'bound_query', 'wrong_type', 'missing_validation', 'hidden', 'optional_side',
])
def test_unproven_reference_mapping_keeps_query_without_filter(mutation):
    filename, raw = reference_doc()
    root = ET.fromstring(raw)
    item = root.find("./Block/Item[@Name='LOCATION']")
    lov = root.find('LOV')
    group = root.find('RecordGroup')
    if mutation == 'wrong_return':
        lov.find('LOVColumnMapping').set('ReturnItem', 'SHIP.FLAG')
    elif mutation == 'duplicate_return':
        ET.SubElement(lov, 'LOVColumnMapping', Name='TITLE', ReturnItem='SHIP.LOCATION')
    elif mutation == 'duplicate_lov':
        root.append(deepcopy(lov))
    elif mutation in ('filtered_query', 'bound_query'):
        group.set('RecordGroupQuery', 'SELECT CODE, TITLE FROM SOME_DIRECTORY WHERE CODE = '
                  + ("'1'" if mutation == 'filtered_query' else ':SHIP.CODE') + ' ORDER BY CODE')
    elif mutation == 'wrong_type':
        group.find('RecordGroupColumn').set('ColumnDataType', 'Number')
    elif mutation == 'missing_validation':
        item.set('ValidateFromList', 'false')
    elif mutation == 'hidden':
        item.set('Visible', 'false')
    else:
        raw = ET.tostring(root).replace(b'ORIGIN', b'OPTIONAL_ORIGIN')
        root = ET.fromstring(raw)
    ticket, _, _ = generated([(filename, ET.tostring(root))])
    assert not ticket.get('reference_lists')
    assert '_REF_' not in ticket['select_sql']


def test_unrelated_source_lov_does_not_supply_query_filter():
    filename, raw = reference_doc('UNRELATED')
    root = ET.fromstring(raw)
    for item in root.findall('./Block/Item'):
        for trigger in item.findall('Trigger'):
            item.remove(trigger)
    ticket, _, _ = generated([module('MAIN', [body(extra=False)] * 3),
                              (filename, ET.tostring(root))])
    assert not ticket.get('reference_lists')


def test_modules_have_disjoint_catalogs_items_and_source_identity():
    files, _ = render([reference_doc('FIRST'), reference_doc('SECOND')])
    tickets = json.loads(files[MEMBER])['groups']
    assert len(tickets) == 2
    refs = [t['reference_lists'][0] for t in tickets]
    for key in ('item', 'table', 'source_item_id', 'source_lov_id', 'source_unit_id'):
        assert len({ref[key] for ref in refs}) == 2
    for ticket, ref in zip(tickets, refs):
        other = next(r for r in refs if r != ref)
        assert other['item'] not in files[ticket['page_file']].decode()
        with closing(sqlite3.connect(':memory:')) as db:
            seeded_inputs(db, ticket, files)
            seed_catalogs(db, ticket, files)
            assert len(read(db, ticket, 'A', '1')) == 2
            db.execute(f"delete from {ref['table']}")
            assert read(db, ticket, 'A', '1') == []


@pytest.mark.parametrize('mutation', ['binding', 'catalog', 'sql', 'page', 'seed'])
def test_resealed_reference_tampering_rejected_before_compiler(tmp_path, mutation):
    ticket, files, _ = generated([reference_doc()])
    ref, = ticket['reference_lists']
    if mutation in ('binding', 'catalog', 'sql'):
        receipt = json.loads(files[MEMBER])
        changed = receipt['groups'][0]
        if mutation == 'binding':
            changed['reference_lists'][0]['source_item_id'] = changed['routing']['key_item_id']
        elif mutation == 'catalog':
            changed['reference_lists'][0]['slot'] += 1
        else:
            changed['select_sql'] += ' OR 1=1'
        files[MEMBER] = json.dumps(receipt, sort_keys=True).encode()
        metadata = json.loads(files['fox-package/metadata.json'])
        metadata['query_actions_sha256'] = hashlib.sha256(files[MEMBER]).hexdigest()
        files['fox-package/metadata.json'] = json.dumps(metadata, sort_keys=True).encode()
    elif mutation == 'page':
        old = files[ticket['page_file']]
        files[ticket['page_file']] = old.replace(ref['table'].encode(), b'FOX_REF_WRONG_CATALOG')
        assert files[ticket['page_file']] != old
    else:
        files['fox-package/sample-data.sql'] += b'\n-- changed reference catalog\n'
    seen = []
    with pytest.raises(ValueError):
        validate_xml_package(_zip(files), tmp_path, validator=lambda *args: seen.append(args))
    assert seen == []
