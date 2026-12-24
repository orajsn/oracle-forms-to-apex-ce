"""Synthetic static-list filters: actual emitted SELECTs, not an APEX runtime proof."""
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


OPTIONS = [{'label': 'Open', 'value': 'O'}, {'label': 'Closed', 'value': 'C'}]


def choice_doc(name='CHOICES', fields=('LOCATION', 'FLAG'), *, extra=False):
    script = body(extra=extra)
    filename, raw = module(name, [script] * 3)
    root = ET.fromstring(raw)
    for item in root.find('Block').findall('Item'):
        if item.get('Name') not in fields:
            continue
        item.set('ItemType', 'List Item')
        for index, option in enumerate(OPTIONS, 1):
            ET.SubElement(item, 'ListItemElement', Index=str(index),
                          Name=option['label'], Value=option['value'])
    return filename, ET.tostring(root)


def ticket_for(docs):
    files, report = render(docs)
    ticket, = json.loads(files[MEMBER])['groups']
    assert ticket['status'] == 'session_action_generated'
    assert ticket['prototype']['mode'] == 'inferred'
    return ticket, files, report


def seeded_inputs(db, ticket, files):
    """Execute only emitted input INSERTs; never translate Oracle control flow."""
    seed = files['fox-package/sample-data.sql'].decode()
    for source in ticket['inputs']:
        columns = ', '.join(column + ' text' for column in source['columns'].values())
        db.execute(f"create table {source['table']} ({columns})")
        statements = re.findall(
            rf"insert into {source['table']}\s*\([^;]+?\)\s*values\s*\([^;]+?\);",
            seed, flags=re.IGNORECASE)
        assert statements, source
        for statement in statements:
            db.execute(statement)


@pytest.mark.parametrize('fields', [('LOCATION',), ('FLAG',), ('LOCATION', 'FLAG')])
def test_emitted_seed_and_exact_select_all_found_missing_and_repeated_keys(fields):
    docs = [choice_doc(fields=fields)]
    before = deepcopy(docs)
    ticket, files, report = ticket_for(docs)
    choices = ticket['choices']
    assert len(choices) == len(fields)
    assert [c['item'] for c in choices] == [
        f"P{ticket['page_id']}_CHOICE_{i}" for i in range(1, len(fields) + 1)]
    assert {c['source_column'] for c in choices} == {
        {'LOCATION': 'ORIGIN', 'FLAG': 'STATE'}[field] for field in fields}
    assert len({c['source_item_id'] for c in choices}) == len(fields)
    assert all(c['options'] == OPTIONS and c['label'] for c in choices)
    for choice in choices:
        assert any(choice['column'] == alias + '.' + source['columns'][choice['source_column']]
                   for alias, source in zip(('L', 'R'), ticket['inputs'])
                   if choice['source_column'] in source['columns'])
        assert ':' + choice['item'] in ticket['select_sql']
    assert files['fox-package/sources/' + docs[0][0]] == docs[0][1]
    assert docs == before and files == render(docs)[0]
    assert not ticket['whole_trigger_converted'] and not ticket['runtime_verified']
    assert not ticket['prototype']['integrated'] and not ticket['prototype']['schema_verified']
    assert len(report['mapping_ledger']['code_units']) == 3
    assert not any(u['status'] == 'generated_wired_adapted'
                   for u in report['mapping_ledger']['code_units'])
    assert sum(g['reason'] == 'session_refresh_adapted'
               for g in report['gap_report']['gaps']) == 3
    seed = files['fox-package/sample-data.sql'].decode()
    assert re.search(r':P\d+_', seed) is None
    assert 'rollback to fox_sample' in seed
    assert 'DELETE FROM' not in seed.upper() and 'TRUNCATE' not in seed.upper()
    with closing(sqlite3.connect(':memory:')) as db:
        seeded_inputs(db, ticket, files)
        snapshots = {s['table']: db.execute(f"select * from {s['table']}").fetchall()
                     for s in ticket['inputs']}
        db.execute('pragma query_only=ON')

        def query(key, values=None):
            binds = {ticket['key_item']: key, **{c['item']: None for c in choices}}
            binds.update(values or {})
            return db.execute(ticket['select_sql'], binds).fetchall()

        all_a, all_b = query('A'), query('B')
        assert len(all_a) == 2 and len(all_b) == 1
        for choice in choices:
            slot = 1 if choice['source_column'] == 'ORIGIN' else 2
            assert [row[slot] for row in all_a] == ['O', 'O']
            assert [row[slot] for row in all_b] == ['C']
            assert query('A', {choice['item']: 'O'}) == all_a
            assert query('A', {choice['item']: 'C'}) == []
            assert query('B', {choice['item']: 'C'}) == all_b
            assert query('B', {choice['item']: 'O'}) == []
            assert query('A', {choice['item']: "O' OR 1=1 --"}) == []
        first = {c['item']: 'O' for c in choices}
        second = {c['item']: 'C' for c in choices}
        assert query('A', first) == all_a
        assert query('B', second) == all_b
        assert query('A', first) == all_a
        assert query(None, first) == query('missing', second) == []
        assert query("' OR 1=1 --", first) == []
        assert query('A') == all_a and query('B') == all_b
        assert snapshots == {s['table']: db.execute(f"select * from {s['table']}").fetchall()
                             for s in ticket['inputs']}


def test_controls_offer_only_source_values_and_guards_precede_savepoint():
    ticket, files, _ = ticket_for([choice_doc()])
    page = files[ticket['page_file']].decode()
    assert ticket['select_sql'] in page.replace(' ' * 16, '')
    with closing(sqlite3.connect(':memory:')) as db:
        for choice in ticket['choices']:
            item = choice['item']
            assert item in page and 'STATIC:Open;O,Closed;C' in page
            guard = re.search(
                rf'if (:{item} is not null and :{item} not in \([^\n]+\)) then', page,
                flags=re.IGNORECASE)
            assert guard, item
            assert guard.start() < page.index('savepoint fox_join_refresh')
            following = page[guard.end():page.index('end if;', guard.end())]
            assert 'raise_application_error' in following
            assert 'Prior results retained.' in following
            for value, rejected in [(None, False), ('O', False), ('C', False),
                                    ('X', True), ('o', True), ("O' OR 1=1 --", True)]:
                actual = db.execute('select ' + guard.group(1), {item: value}).fetchone()[0]
                assert bool(actual) == rejected


@pytest.mark.parametrize('mutation', [
    'duplicate_value', 'duplicate_label', 'duplicate_index', 'missing_index',
    'bad_index', 'zero_index', 'missing_name', 'missing_value', 'injected_value',
    'empty_first', 'dynamic',
])
def test_unsafe_or_dynamic_list_is_not_offered_as_a_filter(mutation):
    filename, raw = choice_doc(fields=('FLAG',))
    root = ET.fromstring(raw)
    item = root.find("./Block/Item[@Name='FLAG']")
    first, second = item.findall('ListItemElement')
    if mutation.startswith('duplicate_'):
        attribute = {'value': 'Value', 'label': 'Name', 'index': 'Index'}[mutation[10:]]
        second.set(attribute, first.get(attribute))
    elif mutation.startswith('missing_'):
        first.attrib.pop({'index': 'Index', 'name': 'Name', 'value': 'Value'}[mutation[8:]])
    elif mutation == 'bad_index':
        first.set('Index', 'one')
    elif mutation == 'zero_index':
        first.set('Index', '0')
    elif mutation == 'injected_value':
        first.set('Value', "O'); delete from PRIVATE_TABLE; --")
    elif mutation == 'empty_first':
        first.set('Name', '')
        first.set('Value', '')
    else:
        ET.SubElement(root, 'Trigger', Name='WHEN-NEW-FORM-INSTANCE',
                      TriggerText="begin add_list_element('SHIP.FLAG',1,'Other','X'); end;")
    ticket, files, _ = ticket_for([(filename, ET.tostring(root))])
    assert not ticket.get('choices')
    assert '_CHOICE_' not in ticket['select_sql']
    assert 'STATIC:Open;O,Closed;C' not in files[ticket['page_file']].decode()


def test_last_empty_placeholder_is_not_an_offered_value():
    filename, raw = choice_doc(fields=('FLAG',))
    root = ET.fromstring(raw)
    ET.SubElement(root.find("./Block/Item[@Name='FLAG']"), 'ListItemElement',
                  Index='3', Name='', Value='')
    ticket, files, _ = ticket_for([(filename, ET.tostring(root))])
    choice, = ticket['choices']
    assert choice['options'] == OPTIONS
    assert 'STATIC:Open;O,Closed;C' in files[ticket['page_file']].decode()


def test_fixed_source_equality_is_not_replaced_by_a_choice():
    ticket, _, _ = ticket_for([choice_doc(extra=True)])
    choices = ticket.get('choices', [])
    assert not any(c['source_column'] == 'STATE' for c in choices)
    assert " = 'a'" in ticket['select_sql']
    assert {c['source_column'] for c in choices} == {'ORIGIN'}


def test_optional_join_side_is_not_exposed_as_a_choice():
    filename, raw = choice_doc(fields=('LOCATION',))
    # The optional-prefix inference places this projection on the right side.
    raw = raw.replace(b'ORIGIN', b'OPTIONAL_ORIGIN')
    ticket, _, _ = ticket_for([(filename, raw)])
    assert 'OPTIONAL_ORIGIN' in ticket['inputs'][1]['columns']
    assert not ticket.get('choices')


def test_unrelated_module_lists_do_not_leak_into_action():
    unrelated_name, unrelated_raw = choice_doc('UNRELATED')
    unrelated = ET.fromstring(unrelated_raw)
    for item in unrelated.find('Block').findall('Item'):
        for trigger in item.findall('Trigger'):
            item.remove(trigger)
    main = module('MAIN', [body(extra=False)] * 3)
    ticket, files, _ = ticket_for([main, (unrelated_name, ET.tostring(unrelated))])
    assert not ticket.get('choices')
    assert '_CHOICE_' not in ticket['select_sql']
    assert 'STATIC:Open;O,Closed;C' not in files[ticket['page_file']].decode()


def test_two_eligible_modules_have_disjoint_choice_identity_and_values():
    second_name, second_raw = choice_doc('SECOND', fields=('FLAG',))
    second = ET.fromstring(second_raw)
    entries = second.findall('.//ListItemElement')
    for entry, label, value in zip(entries, ('Ready', 'Held'), ('R', 'H')):
        entry.set('Name', label)
        entry.set('Value', value)
    files, _ = render([choice_doc('FIRST', fields=('FLAG',)),
                       (second_name, ET.tostring(second))])
    tickets = json.loads(files[MEMBER])['groups']
    assert len(tickets) == 2
    choices = [t['choices'][0] for t in tickets]
    for field in ('item', 'source_item_id'):
        assert len({c[field] for c in choices}) == 2
    assert {tuple(o['value'] for o in c['options']) for c in choices} == {('O', 'C'), ('R', 'H')}
    for ticket in tickets:
        choice, = ticket['choices']
        page = files[ticket['page_file']].decode()
        other, = [c for c in choices if c != choice]
        assert ':' + choice['item'] in ticket['select_sql']
        assert other['item'] not in page


@pytest.mark.parametrize('mutation', ['options', 'binding', 'sql', 'page', 'seed'])
def test_resealed_choice_tampering_is_rejected_before_compiler(tmp_path, mutation):
    ticket, files, _ = ticket_for([choice_doc()])
    if mutation in ('options', 'binding', 'sql'):
        receipt = json.loads(files[MEMBER])
        changed = receipt['groups'][0]
        if mutation == 'options':
            changed['choices'][0]['options'][0]['value'] = 'X'
        elif mutation == 'binding':
            changed['choices'][0]['source_item_id'] = changed['routing']['key_item_id']
        else:
            changed['select_sql'] += ' OR 1=1'
        files[MEMBER] = json.dumps(receipt, sort_keys=True).encode()
        metadata = json.loads(files['fox-package/metadata.json'])
        metadata['query_actions_sha256'] = hashlib.sha256(files[MEMBER]).hexdigest()
        files['fox-package/metadata.json'] = json.dumps(metadata, sort_keys=True).encode()
    elif mutation == 'page':
        old = files[ticket['page_file']]
        files[ticket['page_file']] = old.replace(b'STATIC:Open;O,Closed;C', b'STATIC:Open;X,Closed;C')
        assert old != files[ticket['page_file']]
    else:
        files['fox-package/sample-data.sql'] += b'\n-- changed seed\n'
    seen = []
    with pytest.raises(ValueError):
        validate_xml_package(_zip(files), tmp_path, validator=lambda *args: seen.append(args))
    assert seen == []
