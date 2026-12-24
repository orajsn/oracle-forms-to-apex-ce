"""Synthetic XML generation and emitted SQLite SQL, not imported APEX acceptance."""
from collections import Counter
from contextlib import closing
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
from test_forms_linked_samples import linked_statements, trace_blocks
from test_forms_saved_amount import operation as amount_operation, plsql, source as amount_source
from test_forms_saved_text import operation as text_operation, source as text_source
from test_query_preview import render


MEMBER = 'fox-package/project-switcher.json'
FLAGS = ('runtime_verified', 'business_accepted', 'original_events_executed')


def sources(renamed=False):
    text, _ = text_source(name='NOTE_FORM', renamed=renamed)
    amount, _ = amount_source(name='AMOUNT_FORM', renamed=renamed)
    return text + amount


@pytest.fixture(scope='module')
def mixed():
    docs = sources()
    files, report = render(docs)
    return docs, files, report


def page_ids(files):
    ids = []
    for path, raw in files.items():
        if path.startswith('pages/') and path.endswith('.apx'):
            match = re.match(rb'page (\d+) \(', raw)
            assert match, path
            ids.append(int(match[1]))
    assert len(ids) == len(set(ids)), 'Static and generated action pages must never overwrite each other'
    return set(ids)


def assert_switcher(files, report, count=2):
    receipt = json.loads(files[MEMBER])
    assert receipt['scope'] == 'fox-project-form-switcher-v1'
    assert receipt['source_binding'] == report['source_binding']
    assert all(receipt[flag] is False for flag in FLAGS)
    homes = receipt['modules']
    assert len(homes) == count
    assert len({row['module_id'] for row in homes}) == count
    assert len({row['page'] for row in homes}) == count
    assert len({row['page_file'] for row in homes}) == count
    blocks = trace_blocks(files)
    for home in homes:
        first = min((b for b in blocks if b['source_module_id'] == home['module_id']),
                    key=lambda b: b['sequence'])
        assert (home['page'], home['page_file']) == (first['page_id'], first['page_file'])
        page = files[home['page_file']].decode()
        assert page.startswith(f"page {home['page']} (\n")
        assert 'name: Project forms' in page
        # Inspect actual native buttons, not an incidental numeric reference.
        buttons = re.findall(r'button [^\n]+ \((.*?)\n\s{4}\)', page, re.S)
        for other in homes:
            if other['module_id'] != home['module_id']:
                assert any('action: redirectThisApp' in button and
                           re.search(r'\bpage: ' + str(other['page']) + r'\b', button)
                           for button in buttons), (home, other)
    assert sum(path == 'application.apx' for path in files) == 1
    assert report['metadata']['application_count'] == 1
    assert report['runtime_verified'] is False
    assert report['business_behavior_accepted'] is False
    page_ids(files)
    return homes


@pytest.mark.parametrize('renamed', [False, True])
def test_two_modules_keep_originals_identity_editors_and_truthful_accounting(renamed):
    docs = sources(renamed)
    before = deepcopy(docs)
    files, report = render(docs)
    assert docs == before
    homes = assert_switcher(files, report)
    assert {row['label'] for row in homes} == {'NOTE_FORM', 'AMOUNT_FORM'}
    for name, raw in docs:
        assert files['fox-package/sources/' + name] == raw
    blocks = trace_blocks(files)
    # The fixtures deliberately reuse SHIP/PARCEL in different source modules.
    parents = [b for b in blocks if b['name'] == ('PARCEL' if renamed else 'SHIP')]
    assert len(parents) == 2
    assert len({b['source_module_id'] for b in parents}) == 2
    assert len({b['source_block_id'] for b in blocks}) == len(blocks)
    assert len({b['table_name'] for b in blocks}) == len(blocks)
    text, amount = text_operation(files), amount_operation(files)
    assert text['page_id'] != amount['page_id']
    assert text['detail_table'] != amount['detail_table']
    assert 'Save text' in files[text['page_file']].decode()
    assert 'Save amount' in files[amount['page_file']].decode()
    owners = {b['table_name']: b['source_module_id'] for b in blocks}
    for op in (text, amount):
        assert owners[op['parent_table']] == owners[op['detail_table']]
        foreign = [b['table_name'] for b in blocks
                   if b['source_module_id'] != owners[op['detail_table']]]
        assert all(table not in files[op['page_file']].decode() for table in foreign)
    # Project-level navigation is not a translated Forms trigger or source event.
    single_units = []
    for doc in docs:
        _, single = render([doc])
        single_units.extend(single['mapping_ledger']['code_units'])
    signature = lambda rows: Counter((u['source_unit_id'], u['source_unit_sha256'],
                                      u['status'], u['reason']) for u in rows)
    assert signature(report['mapping_ledger']['code_units']) == signature(single_units)
    assert len(report['mapping_ledger']['code_units']) == len(single_units)


def test_mixed_emitted_updates_reopen_and_keep_modules_isolated(mixed, tmp_path):
    _, files, _ = mixed
    text, amount = text_operation(files), amount_operation(files)
    blocks = trace_blocks(files)
    _, statements = linked_statements(files)
    path = tmp_path / 'mixed.db'
    with closing(sqlite3.connect(path)) as db:
        for block in blocks:
            cols = ','.join(item['column'] for item in block['items'])
            db.execute(f"create table {block['table_name']} (FOX_ROW_ID integer primary key,{cols})")
        for op in (text, amount):
            db.executemany(f"insert into {op['parent_table']} ({op['parent_column']}) values (?)",
                           [('A',), ('B',), ('D',)])
        for statement in statements:
            db.execute(statement)
        def rows(op):
            return db.execute(f"select * from {op['detail_table']} order by FOX_ROW_ID").fetchall()
        initial_text, initial_amount = rows(text), rows(amount)
        for op, old, value, other in ((text, 'Demo A1', 'Edited safely', amount),
                                      (amount, 6, 7, text)):
            other_before = rows(other)
            assert op['update_sql'] in dedent(plsql(files[op['page_file']].decode()))
            update = re.sub(r'\b(l_value|l_old|l_row|l_parent)\b', r':\1', op['update_sql'], flags=re.I)
            args = dict(l_value=value, l_old=old, l_row=1, l_parent=1)
            for wrong in ({'l_parent': None}, {'l_parent': 2}, {'l_row': None},
                          {'l_row': 999}, {'l_old': 'stale'}):
                assert db.execute(update, dict(args, **wrong)).rowcount == 0
            assert db.execute(update, args).rowcount == 1
            assert db.execute(update, args).rowcount == 0  # Unknown-outcome replay is stale.
            assert rows(other) == other_before
            page = files[op['page_file']].decode().lower()
            for guard in ('rollback to ', 'savepoint ', 'sql%rowcount', 'l_error=-54'):
                assert guard in page
        assert rows(text)[1:] == initial_text[1:]
        assert rows(amount)[1:] == initial_amount[1:]
        db.commit()
    with closing(sqlite3.connect(path)) as reopened:
        for op, expected in ((text, 'Edited safely'), (amount, 7)):
            assert reopened.execute(f"select {op['column']} from {op['detail_table']} "
                                    'where FOX_ROW_ID=1').fetchone() == (expected,)


def test_same_modules_in_separate_projects_do_not_share_synthetic_tables(mixed):
    docs, first_files, first_report = mixed
    raw, second_report = generate_xml_package(docs, 'other-project', 'Other project', POLICY_ID)
    second_files = _members(raw)
    assert_switcher(second_files, second_report)
    first = {b['table_name'] for b in trace_blocks(first_files)}
    second = {b['table_name'] for b in trace_blocks(second_files)}
    assert first.isdisjoint(second)
    assert first_report['metadata']['project_id'] != second_report['metadata']['project_id']
    for name, source_raw in docs:
        assert first_files['fox-package/sources/' + name] == second_files['fox-package/sources/' + name] == source_raw


def test_single_module_has_no_project_switcher_and_adapter_leaves_bytes_unchanged():
    from fox.forms_project_switcher import attach_project_switcher
    from test_forms_module_navigation import baseline

    docs = sources()[:1]
    files, _ = render(docs)
    assert MEMBER not in files
    assert all(b'name: Project forms' not in raw for raw in files.values())
    _, packet, _, trace, raw_files = baseline(docs)
    before = deepcopy(raw_files)
    assert attach_project_switcher(packet, trace, raw_files) is None
    assert raw_files == before


@pytest.mark.parametrize('tamper', ['target', 'module', 'acceptance', 'missing-receipt',
                                  'missing-home', 'native-button', 'original'])
def test_deterministic_reconstruction_rejects_switcher_or_source_tampering(mixed, tamper):
    docs, original, _ = mixed
    files = deepcopy(original)
    receipt = json.loads(files[MEMBER])
    first, second = receipt['modules']
    if tamper == 'target':
        first['page'] = second['page']
    elif tamper == 'module':
        first['module_id'] = second['module_id']
    elif tamper == 'acceptance':
        receipt['business_accepted'] = True
    elif tamper == 'missing-receipt':
        del files[MEMBER]
    elif tamper == 'missing-home':
        del files[first['page_file']]
    elif tamper == 'native-button':
        raw = files[first['page_file']]
        assert b'action: redirectThisApp' in raw
        files[first['page_file']] = raw.replace(b'action: redirectThisApp', b'action: submitPage')
    else:
        del files['fox-package/sources/' + docs[0][0]]
    if tamper in ('target', 'module', 'acceptance'):
        files[MEMBER] = json.dumps(receipt).encode()
    with pytest.raises(ValueError):
        _check_candidate(_zip(files))


def test_fifty_three_lightweight_blocks_across_two_modules_remain_distinct():
    docs = []
    for name, count in (('FIRST_FORM', 27), ('SECOND_FORM', 26)):
        root = ET.Element('FormModule', Name=name)
        for index in range(count):
            block = ET.SubElement(root, 'Block', Name=f'ROWS_{index}', DatabaseBlock='false')
            ET.SubElement(block, 'Item', Name='CODE', ItemType='Text Item',
                          DatabaseItem='false', DataType='Char', MaximumLength='20')
        docs.append((name + '.xml', ET.tostring(root)))
    files, report = render(docs)
    assert_switcher(files, report)
    blocks = trace_blocks(files)
    assert len(blocks) == 53
    assert sorted(Counter(b['source_module_id'] for b in blocks).values()) == [26, 27]
    assert len({b['page_file'] for b in blocks}) == 53
    assert len(page_ids(files)) >= 53
    assert not report['mapping_ledger']['code_units']
    for name, raw in docs:
        assert files['fox-package/sources/' + name] == raw


def adapter_inputs():
    from test_forms_module_navigation import baseline, documents
    _, packet, _, trace, files = baseline(documents(second=True))
    return packet, trace, files


def test_adapter_changes_only_first_sequence_home_and_preserves_existing_native_actions():
    from fox.forms_project_switcher import attach_project_switcher

    packet, trace, files = adapter_inputs()
    original_packet, original_trace, original_files = deepcopy((packet, trace, files))
    # Deliberately reverse trace order: homes depend on sequence, not list order.
    trace['blocks'].reverse()
    expected_trace = deepcopy(trace)
    receipt = attach_project_switcher(packet, trace, files)
    assert packet == original_packet and trace == expected_trace
    changed = {path for path in files if files[path] != original_files[path]}
    assert changed == {home['page_file'] for home in receipt['modules']}
    assert set(files) == set(original_files)
    assert all(receipt[flag] is False for flag in FLAGS)
    for home in receipt['modules']:
        old, new = original_files[home['page_file']], files[home['page_file']]
        assert new.startswith(old[:-2])
        assert b'Original Forms startup and return events are not executed.' in new
        assert b'Unsaved input is not transferred.' in new
        buttons = re.findall(rb'    button fox-project-form-\d+ \((.*?)\n    \)', new, re.S)
        assert len(buttons) == 1
        assert b'action: redirectThisApp' in buttons[0]
        assert not any(marker in buttons[0] for marker in
                       (b'action: submitPage', b'clearCache:', b'itemNames:', b'itemValues:', b'request:'))
    # A fresh identical attachment is deterministic; reapplying to decorated bytes fails closed.
    replay_files = deepcopy(original_files)
    assert attach_project_switcher(original_packet, original_trace, replay_files) == receipt
    assert replay_files == files
    before_reapply = deepcopy(files)
    with pytest.raises(ValueError, match='PROJECT_SWITCHER_COMPONENT_COLLISION'):
        attach_project_switcher(packet, trace, files)
    assert files == before_reapply


@pytest.mark.parametrize('labels', [('DUPLICATE', 'duplicate'), ('&APP_USER.', '${unsafe}')])
def test_adapter_unsafe_or_duplicate_module_labels_have_safe_distinct_visible_fallbacks(labels):
    from fox.forms_project_switcher import attach_project_switcher

    packet, trace, files = adapter_inputs()
    modules = [obj for entry in packet['sources'] for obj in entry['facts']['objects']
               if obj['kind'] == 'FormModule']
    assert len(modules) == 2
    for obj, label in zip(modules, labels):
        obj['name'] = label
    receipt = attach_project_switcher(packet, trace, files)
    homes = receipt['modules']
    assert len({home['label'].casefold() for home in homes}) == 2
    if labels[0] == 'DUPLICATE':
        assert all('(Form ' in home['label'] for home in homes)
    else:
        assert {home['label'] for home in homes} == {'Form 1', 'Form 2'}
    for home in homes:
        page = files[home['page_file']].decode()
        assert '&APP_USER.' not in page and '${unsafe}' not in page
        other, = [row for row in homes if row['module_id'] != home['module_id']]
        assert 'Open ' + other['label'] in page


@pytest.mark.parametrize('case', ['binding', 'module-identity', 'block-owner', 'sequence',
                                'page', 'missing-page', 'protection', 'page-alias', 'late-collision'])
def test_adapter_invalid_identity_or_target_fails_atomically(case):
    from fox.forms_project_switcher import attach_project_switcher

    packet, trace, files = adapter_inputs()
    first = trace['blocks'][0]
    other = next(b for b in trace['blocks'] if b['source_module_id'] != first['source_module_id'])
    if case == 'binding':
        trace['source_binding'] = '0' * 64
    elif case == 'module-identity':
        module = next(obj for entry in packet['sources'] for obj in entry['facts']['objects']
                      if obj['id'] == other['source_module_id'])
        module['module_id'] = first['source_module_id']
    elif case == 'block-owner':
        other['source_module_id'] = first['source_module_id']
    elif case == 'sequence':
        other['sequence'] = first['sequence']
    elif case == 'page':
        other['page_id'] = first['page_id']
        other['page_file'] = first['page_file']
    elif case == 'missing-page':
        del files[other['page_file']]
    elif case == 'protection':
        files[other['page_file']] = files[other['page_file']].replace(
            b'authentication: required', b'authentication: public')
    elif case == 'page-alias':
        files[f"pages/p{other['page_id']:05d}-conflict.apx"] = files[other['page_file']]
    else:
        raw = files[other['page_file']]
        files[other['page_file']] = raw[:-2] + b'    region fox-project-forms (\n    )\n)\n'
    before = deepcopy((packet, trace, files))
    with pytest.raises(ValueError, match='PROJECT_SWITCHER_'):
        attach_project_switcher(packet, trace, files)
    assert (packet, trace, files) == before
