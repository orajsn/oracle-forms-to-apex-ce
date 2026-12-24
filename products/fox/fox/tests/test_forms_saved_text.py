"""Invented XML and emitted SQL only: not original DML or APEX acceptance."""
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
from test_forms_saved_amount import plsql
from test_forms_selected_details import sql
from test_query_preview import body, module, render


MEMBER = 'fox-package/saved-text.json'


def source(*, renamed=False, name='SAVED_TEXT_DEMO', mutate=None):
    filename, raw = module(name, [body()] * 3, renamed)
    root = ET.fromstring(raw)
    parent = root.find('Block')
    parent_name, key = parent.get('Name'), parent.find('Item').get('Name')
    child_name, leaf_name = ('MEMOS', 'HISTORY') if renamed else ('NOTES', 'AUDIT')
    ET.SubElement(parent, 'Relation', Name='SAVED_NOTES', RelationType='Join',
                  DetailBlock=child_name,
                  JoinCondition=f'{child_name}.PARENT_REF={parent_name}.{key}',
                  AutoQuery='false', Deferred='false', DeleteRecord='Cascading',
                  PreventMasterlessOperations='false')
    child = ET.SubElement(root, 'Block', Name=child_name, DatabaseBlock='true',
                          QueryDataSourceType='Table', QueryDataSourceName='PRIVATE_NOTES')
    ET.SubElement(child, 'Item', Name='PARENT_REF', DatabaseItem='true',
                  ItemType='Text Item', DataType='Char', MaximumLength='20',
                  PrimaryKey='true', CopyValueFromItem=f'{parent_name}.{key}')
    text = ET.SubElement(child, 'Item', Name='NOTE_TEXT', DatabaseItem='true',
                         ItemType='Text Item', DataType='Char', Required='true',
                         PrimaryKey='false', MaximumLength='30', DataLengthSemantics='BYTE')
    # Existing outgoing navigation uses a different key, not the editable text.
    ET.SubElement(child, 'Relation', Name='NOTE_HISTORY', RelationType='Join',
                  DetailBlock=leaf_name,
                  JoinCondition=f'{leaf_name}.OTHER_REF={child_name}.PARENT_REF',
                  AutoQuery='false', Deferred='false', DeleteRecord='Cascading',
                  PreventMasterlessOperations='false')
    leaf = ET.SubElement(root, 'Block', Name=leaf_name, DatabaseBlock='true',
                         QueryDataSourceType='Table', QueryDataSourceName='PRIVATE_AUDIT')
    ET.SubElement(leaf, 'Item', Name='OTHER_REF', DatabaseItem='true',
                  ItemType='Text Item', DataType='Char', MaximumLength='20', PrimaryKey='true')
    if mutate:
        mutate(root, parent, child, text)
    return [(filename, ET.tostring(root))], (parent_name, child_name, leaf_name)


def operations(files):
    return json.loads(files[MEMBER])['generated_operations'] if MEMBER in files else []


def operation(files):
    op, = operations(files)
    assert all(op[flag] is False for flag in
               ('runtime_verified', 'business_accepted', 'customer_table_writes'))
    assert op['max_bytes'] == 30
    return op


def assert_no_editor(files):
    assert operations(files) == []
    assert not any(b'linkIcon: Edit text' in value for value in files.values())


@pytest.mark.parametrize('renamed', [False, True])
def test_declared_relation_editor_preserves_source_accounting_and_related_navigation(renamed):
    docs, names = source(renamed=renamed)
    before = deepcopy(docs)
    files, report = render(docs)
    assert docs == before
    assert files['fox-package/sources/' + docs[0][0]] == docs[0][1]
    op = operation(files)
    blocks = {b['name']: b for b in trace_blocks(files)}
    parent, child = [blocks[n] for n in names[:2]]
    assert op['parent_table'] == parent['table_name']
    assert op['detail_table'] == child['table_name']
    for field, block, item in (('column', child, 'NOTE_TEXT'),
                               ('child_column', child, 'PARENT_REF'),
                               ('parent_column', parent, 'BILL_REF' if renamed else 'CODE')):
        assert op[field] == next(i['column'] for i in block['items'] if i['source_name'] == item)
    page, entry = files[op['page_file']].decode(), files[op['entry_file']].decode()
    assert page.startswith(f"page {op['page_id']} (\n")
    assert entry.startswith(f"page {op['entry_page_id']} (\n")
    assert 'linkIcon: Edit text' in entry and 'linkText: View related records' in entry
    assert '#FOX_ROW_ID#' in entry
    prefix = f"P{op['page_id']}_"
    assert all(prefix + key in page for key in ('ROW_ID', 'PARENT_ID', 'NONCE', 'VALUE'))
    assert prefix + 'ROW_ID' in entry and prefix + 'PARENT_ID' in entry
    assert 'checksumRequiredSessionLevel' in page
    assert 'Save text' in page and 'Reopen saved value' in page and 'Cancel' in page
    # The three query triggers remain accounted for, not newly claimed converted.
    _, baseline = render([module('SAVED_TEXT_DEMO', [body()] * 3, renamed)])
    assert len(report['mapping_ledger']['code_units']) == len(baseline['mapping_ledger']['code_units'])
    assert [u['reason'] for u in report['mapping_ledger']['code_units']] == [
        u['reason'] for u in baseline['mapping_ledger']['code_units']]


def test_actual_seed_and_update_sql_keep_rows_parents_and_reopened_values_isolated(tmp_path):
    files, _ = render(source()[0])
    op = operation(files)
    blocks = trace_blocks(files)
    seed, statements = linked_statements(files)
    child_statements = [s for s in statements if re.search(
        r'\binsert\s+into\s+' + re.escape(op['detail_table']) + r'\b', s, re.I)]
    assert len(child_statements) == 3
    code = plsql(files[op['page_file']].decode())
    assert op['update_sql'] in dedent(code)
    update = re.sub(r'\b(l_value|l_old|l_row|l_parent)\b', r':\1', op['update_sql'], flags=re.I)
    query = sql(files[op['entry_file']].decode())
    bind = f"P{op['entry_page_id']}_PARENT_ID"
    path = tmp_path / 'saved.db'
    with closing(sqlite3.connect(path)) as db:
        for block in blocks:
            columns = ', '.join(i['column'] for i in block['items'])
            db.execute(f"create table {block['table_name']} (FOX_ROW_ID integer primary key,{columns})")
        db.executemany(f"insert into {op['parent_table']} ({op['parent_column']}) values (?)",
                       [('A',), ('B',), ('D',)])
        for statement in child_statements:
            db.execute(statement)
        rows = db.execute(f"select FOX_ROW_ID,{op['child_column']},{op['column']} "
                          f"from {op['detail_table']} order by FOX_ROW_ID").fetchall()
        assert [(r[1], r[2]) for r in rows] == [('A', 'Demo A1'), ('A', 'Demo A2'), ('B', 'Demo B1')]
        assert [len(db.execute(query, {bind: parent}).fetchall()) for parent in (1, 2, 3)] == [2, 1, 0]
        for parent in (None, 999):
            assert db.execute(query, {bind: parent}).fetchall() == []
        args = dict(l_value="Edited ' safely", l_old='Demo A1', l_row=rows[0][0], l_parent=1)
        for wrong in ({'l_parent': None}, {'l_parent': 2}, {'l_parent': 999},
                      {'l_row': None}, {'l_row': 999}, {'l_old': 'stale'}):
            assert db.execute(update, dict(args, **wrong)).rowcount == 0
        assert db.execute(update, args).rowcount == 1
        assert db.execute(update, args).rowcount == 0  # Unknown-outcome replay is stale, not another save.
        after = db.execute(f"select FOX_ROW_ID,{op['child_column']},{op['column']} "
                           f"from {op['detail_table']} order by FOX_ROW_ID").fetchall()
        assert after == [(rows[0][0], 'A', args['l_value']), rows[1], rows[2]]
        db.commit()
    with closing(sqlite3.connect(path)) as reopened:
        reopened.row_factory = sqlite3.Row
        result = reopened.execute(query, {bind: 1}).fetchall()
        assert {r[op['column']] for r in result} == {args['l_value'], 'Demo A2'}
        assert len(reopened.execute(query, {bind: 2}).fetchall()) == 1
        assert reopened.execute(query, {bind: 3}).fetchall() == []
    assert 'savepoint' in seed.lower() and 'rollback to' in seed.lower()
    count = re.search(r'select\s+count\(\*\).*?from\s+' + op['detail_table'], seed, re.I | re.S)
    assert count and count.start() < seed.index(child_statements[0].strip())
    assert not re.search(r'\b(?:update|delete|truncate|drop|merge|commit)\b', seed, re.I)


def test_save_guards_required_bytes_expiry_failed_and_unknown_outcome_without_source_dml():
    files, _ = render(source()[0])
    op = operation(files)
    page = files[op['page_file']].decode()
    code = plsql(page).lower()
    assert re.search(r'for\s+update\s+nowait', code)
    for marker in ('lengthb(', 'savepoint ', 'rollback to ', 'sql%rowcount',
                   'raise_application_error', 'nonce', 'l_now<>l_base', 'd001>sysdate', 'l_error=-54'):
        assert marker in code
    assert 'reopen' in page.lower() and 'nothing saved' in page.lower()
    assert re.search(r'\bwhere\b[^;]*fox_row_id\s*=\s*l_row\b', code, re.S)
    assert not re.search(r'\b(?:insert\s+into|delete\s+from|merge\s+into|truncate\s+table)\b', code)
    assert not re.search(r'\b(?:update|from|into)\s+(?:private_\w+|orders|workset|locations)\b', code)
    assert op['parent_table'].lower() in code and op['detail_table'].lower() in code


@pytest.mark.parametrize('case', [
    'item-update', 'block-update', 'disabled', 'key', 'not-database', 'display',
    'nullable', 'required-unknown', 'copied', 'derived', 'length-absent', 'length-unknown',
    'length-zero', 'length-negative', 'semantics-unknown', 'semantics-char',
    'item-trigger', 'block-trigger', 'ambiguous', 'relation-key',
])
def test_restricted_or_unproved_text_never_gets_an_editor(case):
    def mutate(root, parent, child, text):
        attrs = {
            'item-update': ('UpdateAllowed', 'false'), 'disabled': ('Enabled', 'false'),
            'key': ('PrimaryKey', 'true'), 'not-database': ('DatabaseItem', 'false'),
            'display': ('ItemType', 'Display Item'), 'nullable': ('Required', 'false'),
            'required-unknown': ('Required', 'perhaps'), 'copied': ('CopyValueFromItem', 'SHIP.LOCATION'),
            'derived': ('CalculateMode', 'Formula'), 'length-unknown': ('MaximumLength', 'many'),
            'length-zero': ('MaximumLength', '0'), 'length-negative': ('MaximumLength', '-1'),
            'semantics-unknown': ('DataLengthSemantics', 'unknown'),
            'semantics-char': ('DataLengthSemantics', 'CHAR'),
        }
        if case in attrs:
            text.set(*attrs[case])
        elif case == 'block-update':
            child.set('UpdateAllowed', 'false')
        elif case == 'length-absent':
            text.attrib.pop('MaximumLength')
        elif case in ('item-trigger', 'block-trigger'):
            ET.SubElement(text if case == 'item-trigger' else child, 'Trigger',
                          Name='WHEN-VALIDATE-ITEM' if case == 'item-trigger' else 'PRE-UPDATE',
                          TriggerText='begin null; end;')
        elif case == 'ambiguous':
            extra = deepcopy(text)
            extra.set('Name', 'SECOND_TEXT')
            child.append(extra)
        else:
            child.find('Relation').set('JoinCondition', 'AUDIT.OTHER_REF=NOTES.NOTE_TEXT')
    files, _ = render(source(mutate=mutate)[0])
    assert_no_editor(files)


@pytest.mark.parametrize('call', [
    "set_item_property('NOTES.NOTE_TEXT',UPDATE_ALLOWED,PROPERTY_FALSE)",
    "set_item_instance_property('NOTE_TEXT',current_record,UPDATE_ALLOWED,PROPERTY_FALSE)",
    "set_block_property('NOTES',UPDATE_ALLOWED,PROPERTY_FALSE)",
    "set_item_property(some_handle,ENABLED,PROPERTY_FALSE)",
])
def test_dynamic_denial_is_never_an_edit_grant(call):
    def mutate(root, parent, child, text):
        ET.SubElement(root, 'Trigger', Name='WHEN-NEW-FORM-INSTANCE', TriggerText=f'begin {call}; end;')
    assert_no_editor(render(source(mutate=mutate)[0])[0])


def test_opaque_message_entity_does_not_mask_policy_or_relax_general_decoder():
    from fox.forms_behavior_plan import decode_control_entities
    body = "begin message('a&#10;b'); -- comment&#10;"
    with pytest.raises(ValueError):
        decode_control_entities(body + 'end;')
    def document(suffix):
        def mutate(root, parent, child, text):
            ET.SubElement(root, 'Trigger', Name='WHEN-NEW-FORM-INSTANCE', TriggerText=body + suffix + 'end;')
        return render(source(mutate=mutate)[0])[0]
    operation(document(''))
    assert_no_editor(document("set_block_property('NOTES',UPDATE_ALLOWED,PROPERTY_FALSE);"))


def test_required_field_used_by_sibling_cannot_be_overwritten():
    def mutate(root, parent, child, text):
        extra = deepcopy(text)
        extra.set('Name', 'DEPENDENCY')
        child.append(extra)
        ET.SubElement(child.find('Item'), 'Trigger', Name='POST-CHANGE',
                      TriggerText='begin use_value(:NOTES.DEPENDENCY); end;')
    files, _ = render(source(mutate=mutate)[0])
    assert operation(files)['guide']['field'] == 'NOTE_TEXT'


def test_unrendered_outgoing_join_cannot_turn_a_relation_key_into_editable_text():
    def mutate(root, parent, child, text):
        link = child.find('Relation')
        link.set('JoinCondition', 'AUDIT.OTHER_REF=NOTES.NOTE_TEXT')
        link.set('DeleteRecord', 'Unsupported')
    files, report = render(source(mutate=mutate)[0])
    assert len(report['relation_plan']['operations']) == 1
    assert_no_editor(files)


def test_no_candidates_have_no_generated_editors_and_do_not_disable_another_module():
    assert_no_editor(render([module('NO_TEXT', [body()] * 3)])[0])
    good, _ = source(name='ELIGIBLE')
    bad, _ = source(name='DENIED', mutate=lambda root, parent, child, text: text.set('UpdateAllowed', 'false'))
    files, _ = render(good + bad)
    op = operation(files)
    owners = {b['table_name']: b['source_module_id'] for b in trace_blocks(files)}
    assert owners[op['detail_table']] == owners[op['parent_table']]
    page = files[op['page_file']].decode()
    assert all(table not in page for table, owner in owners.items() if owner != owners[op['detail_table']])


def test_same_source_in_two_projects_keeps_separate_synthetic_tables():
    docs, _ = source()
    targets = []
    for project in ('text-one', 'text-two'):
        raw, _ = generate_xml_package(docs, project, 'Saved text', POLICY_ID)
        files = _members(raw)
        op = operation(files)
        assert files['fox-package/sources/' + docs[0][0]] == docs[0][1]
        targets.append({op['parent_table'], op['detail_table']})
    assert targets[0].isdisjoint(targets[1])


@pytest.mark.parametrize('tamper', ['sql', 'source', 'receipt', 'missing-page'])
def test_deterministic_validation_rejects_tampered_source_or_editor(tamper):
    docs, _ = source()
    files, _ = render(docs)
    op = operation(files)
    if tamper == 'sql':
        assert b'FOX_ROW_ID=l_row' in files[op['page_file']]
        files[op['page_file']] = files[op['page_file']].replace(b'FOX_ROW_ID=l_row', b'FOX_ROW_ID=FOX_ROW_ID')
    elif tamper == 'source':
        path = 'fox-package/sources/' + docs[0][0]
        assert b'Required="true"' in files[path]
        files[path] = files[path].replace(b'Required="true"', b'Required="false"')
    elif tamper == 'receipt':
        receipt = json.loads(files[MEMBER])
        receipt['generated_operations'][0]['business_accepted'] = True
        files[MEMBER] = json.dumps(receipt).encode()
    else:
        del files[op['page_file']]
    with pytest.raises(ValueError):
        _check_candidate(_zip(files))
