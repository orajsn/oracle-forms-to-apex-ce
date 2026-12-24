"""Sanitized XML -> saved synthetic amount editor, not Oracle/runtime proof."""
from contextlib import closing
from copy import deepcopy
import json
import re
import sqlite3
from xml.etree import ElementTree as ET

import pytest

from fox.forms_rate_numbers import validate_numeric_value
from test_forms_linked_samples import linked_statements, source as linked_source, trace_blocks
from test_forms_selected_details import sql
from test_query_preview import body, module, render


MEMBER = 'fox-package/saved-amounts.json'


def source(*, renamed=False, name='SAVED_AMOUNT_DEMO', mutate=None):
    def configure(root, parent, direct, total):
        value = total.find("Item[@Name='VALUE_N']")
        value.attrib.update(MaximumLength='6', FormatMask='99,990', PrimaryKey='false',
                            LowestAllowedValue=' 1 ', HighestAllowedValue=' 5,000 ')
        if mutate:
            mutate(root, parent, direct, total, value)
    return linked_source(renamed=renamed, name=name, mutate=configure)


def operation(files):
    receipt = json.loads(files[MEMBER])
    op, = receipt['generated_operations']
    for flag in ('runtime_verified', 'business_accepted', 'customer_table_writes'):
        assert op[flag] is False
    return op


def plsql(page):
    return '\n'.join(re.findall(r'```plsql\n(.*?)\n\s*```', page, re.S))


@pytest.mark.parametrize('renamed', [False, True])
def test_source_bound_editor_has_signed_row_navigation_validation_save_and_reopen(renamed):
    docs, names = source(renamed=renamed)
    before = deepcopy(docs)
    files, report = render(docs)
    assert docs == before
    assert files['fox-package/sources/' + docs[0][0]] == docs[0][1]
    op = operation(files)
    blocks = {b['name']: b for b in trace_blocks(files)}
    assert op['parent_table'] == blocks[names[0]]['table_name']
    assert op['detail_table'] == blocks[names[2]]['table_name']
    assert op['column'] == next(i['column'] for i in blocks[names[2]]['items']
                                if i['source_name'] == 'VALUE_N')
    assert op['rules']['min_value'] == '1' and op['rules']['max_value'] == '5000'
    assert op['rules']['max_length'] == 6 and op['rules']['scale'] == 0
    assert op['rules']['rounding_or_truncation'] is False
    for value in ('1', '6', '25', '5000'):
        assert validate_numeric_value(value, op['rules']) is not None
    for value in ('0', '-1', '5001', '1,000', '1e2', '1.1', ' 6', '６'):
        with pytest.raises(ValueError):
            validate_numeric_value(value, op['rules'])
    page = files[op['page_file']].decode()
    entry = files[op['entry_file']].decode()
    assert page.startswith(f"page {op['page_id']} (\n")
    prefix = f"P{op['page_id']}_"
    assert 'linkText: Edit amount' in entry
    assert prefix + 'ROW_ID' in entry and '#FOX_ROW_ID#' in entry
    assert prefix + 'PARENT_ID' in entry
    assert 'checksumRequiredSessionLevel' in page
    for field in ('ROW_ID', 'PARENT_ID', 'NONCE', 'VALUE'):
        assert prefix + field in page
    assert 'buttonName: FOX_AMOUNT_SAVE' in page and 'label: Save amount' in page
    assert 'Cancel' in page and 'Reopen saved value' in page
    assert 'redirectThisApp' in page
    # Adding an explicit synthetic action must not turn source trigger units
    # into converted units, or change the source-derived accounting denominator.
    _, baseline = render(linked_source(renamed=renamed, name='SAVED_AMOUNT_DEMO')[0])
    assert len(report['mapping_ledger']['code_units']) == len(baseline['mapping_ledger']['code_units'])
    assert [r['reason'] for r in report['mapping_ledger']['code_units']] == [
        r['reason'] for r in baseline['mapping_ledger']['code_units']]


def test_emitted_examples_and_report_sql_reopen_the_saved_synthetic_amount():
    files, report = render(source()[0])
    op = operation(files)
    blocks = trace_blocks(files)
    parent = next(b for b in blocks if b['table_name'] == op['parent_table'])
    child = next(b for b in blocks if b['table_name'] == op['detail_table'])
    aggregate, = [r['target'] for r in report['mapping_ledger']['code_units']
                  if r['reason'] == 'parent_detail_total_generated']
    _, statements = linked_statements(files)
    pair, = aggregate['join_pairs']
    with closing(sqlite3.connect(':memory:')) as db:
        db.create_function('nvl', 2, lambda value, fallback: fallback if value is None else value)
        for block in blocks:
            columns = ', '.join(i['column'] for i in block['items'])
            db.execute(f"create table {block['table_name']} (FOX_ROW_ID integer primary key, {columns})")
        db.executemany(f"insert into {parent['table_name']} ({pair['parent_column']}) values (?)",
                       [('A',), ('B',), ('D',)])
        for statement in statements:
            db.execute(statement)
        rows = db.execute(f"select FOX_ROW_ID,{op['column']} from {child['table_name']} order by FOX_ROW_ID").fetchall()
        assert [row[1] for row in rows] == [6, 4, 25]
        query = sql(files[parent['report_file']].decode())
        db.row_factory = sqlite3.Row
        assert [r[aggregate['target_column']] for r in db.execute(query + ' order by FOX_ROW_ID')] == [10, 25, 0]
        db.row_factory = None
        # Execute the generated UPDATE itself, not a manually invented save.
        code = plsql(files[op['page_file']].decode())
        update = op['update_sql']
        from textwrap import dedent
        assert update in dedent(code)
        adapted = re.sub(r'\b(l_value|l_row|l_old|l_parent)\b', r':\1', update, flags=re.I)
        parameters = dict(l_value=7, l_row=rows[0][0], l_old=6, l_parent=1)
        # Missing/wrong parent, unknown row, and stale value cannot update rows.
        for overrides in ({'l_parent': None}, {'l_parent': 2}, {'l_row': 999}, {'l_old': 99}):
            assert db.execute(adapted, dict(parameters, **overrides)).rowcount == 0
        assert db.execute(adapted, parameters).rowcount == 1
        assert db.execute(f"select {op['column']} from {child['table_name']} where FOX_ROW_ID=?", (rows[0][0],)).fetchone() == (7,)
        assert db.execute(adapted, parameters).rowcount == 0  # stale replay
        db.row_factory = sqlite3.Row
        assert [r[aggregate['target_column']] for r in db.execute(query + ' order by FOX_ROW_ID')] == [11, 25, 0]


def test_save_process_guards_membership_stale_rows_locking_and_failure_without_customer_dml():
    files, _ = render(source()[0])
    op = operation(files)
    code = plsql(files[op['page_file']].decode())
    lower = code.lower()
    assert re.search(r'for\s+update\s+nowait', lower)
    assert 'savepoint ' in lower and 'rollback to ' in lower
    assert 'sql%rowcount' in lower and 'raise_application_error' in lower
    assert 'nonce' in lower and 'l_now<>l_base' in lower
    assert 'd001>sysdate' in lower and 'l_error=-54' in lower
    assert op['parent_table'].lower() in lower and op['detail_table'].lower() in lower
    assert 'parent_id' in lower and 'row_id' in lower
    assert re.search(r'\bwhere\b[^;]*fox_row_id\s*=\s*l_row\b', lower, re.S)
    assert not re.search(r'\b(?:insert\s+into|delete\s+from|merge\s+into|truncate\s+table)\b', lower)
    assert not re.search(r'\b(?:update|from|into)\s+(?:private_\w+|orders|workset|locations)\b', lower)


@pytest.mark.parametrize('case', ['item-update', 'block-update', 'disabled', 'key',
                                  'item-trigger', 'bad-lower', 'bad-upper', 'reverse-bounds',
                                  'bad-picture', 'bad-length'])
def test_unproved_edit_policy_or_numeric_limits_never_offer_an_editor(case):
    def mutate(root, parent, direct, total, value):
        if case == 'item-update':
            value.set('UpdateAllowed', 'false')
        elif case == 'block-update':
            total.set('UpdateAllowed', 'false')
        elif case == 'disabled':
            value.set('Enabled', 'false')
        elif case == 'key':
            value.set('PrimaryKey', 'true')
        elif case == 'item-trigger':
            ET.SubElement(value, 'Trigger', Name='WHEN-VALIDATE-ITEM', TriggerText='begin null; end;')
        else:
            key, text = {'bad-lower': ('LowestAllowedValue', '1,00'),
                         'bad-upper': ('HighestAllowedValue', '5,000x'),
                         'reverse-bounds': ('LowestAllowedValue', '5001'),
                         'bad-picture': ('FormatMask', '99G990'),
                         'bad-length': ('MaximumLength', 'many')}[case]
            value.set(key, text)
    files, _ = render(source(mutate=mutate)[0])
    if MEMBER in files:
        receipt = json.loads(files[MEMBER])
        assert receipt['generated_operations'] == [] and receipt['gaps']
    assert not any(b'linkText: Edit amount' in content for content in files.values())


def test_examples_do_not_violate_declared_limits_or_offer_false_totals():
    docs, _ = source(mutate=lambda root, parent, direct, total, value: value.set('LowestAllowedValue', '5'))
    files, report = render(docs)
    editor = operation(files)
    _, statements = linked_statements(files)
    assert all(editor['detail_table'] not in s for s in statements)
    action, = [row['target']['try_action'] for row in report['mapping_ledger']['code_units']
               if row['reason'] == 'parent_detail_total_generated']
    assert 'example_keys' not in action and action['edit']['editor'] == editor['page_id']
    assert b'expect totals 10' not in files['fox-package/README.md']


def guarded(root, parent, direct, total, value):
    parent.find("Item[@Name='FLAG']").set('MaximumLength', '1')
    ET.SubElement(total, 'Trigger', Name='WHEN-NEW-RECORD-INSTANCE', TriggerText="""
        IF :FLAG = 'X' THEN FREEZE_ROWS;
        ELSE SET_BLOCK_PROPERTY('AMOUNTS', INSERT_ALLOWED, PROPERTY_TRUE);
             SET_BLOCK_PROPERTY('AMOUNTS', UPDATE_ALLOWED, PROPERTY_TRUE);
             SET_BLOCK_PROPERTY('AMOUNTS', DELETE_ALLOWED, PROPERTY_TRUE);
        END IF;""")
    ET.SubElement(root, 'ProgramUnit', Name='FREEZE_ROWS', ProgramUnitType='Procedure',
                  ProgramUnitText="""PROCEDURE FREEZE_ROWS IS BEGIN
                  SET_BLOCK_PROPERTY('AMOUNTS', UPDATE_ALLOWED, PROPERTY_FALSE); END;""")


def test_parent_status_guard_applies_to_open_and_update_and_rejects_conflicting_parents():
    files, _ = render(source(mutate=guarded)[0])
    op = operation(files)
    guard = op['entry_guard']
    assert guard['excluded_code'] == ord('X') and not guard['original_routine_executed']
    code = plsql(files[op['page_file']].decode())
    assert code.count('chr(88)') >= 3 and 'FREEZE_ROWS' not in code
    update = re.sub(r'\b(l_value|l_row|l_old|l_parent)\b', r':\1', op['update_sql'])
    args = dict(l_value=7, l_row=1, l_old=6, l_parent=1)
    with closing(sqlite3.connect(':memory:')) as db:
        db.create_function('chr', 1, chr)
        parent, child = op['parent_table'], op['detail_table']
        db.execute(f"create table {parent} (FOX_ROW_ID, {op['parent_column']}, {guard['column']})")
        db.execute(f"create table {child} (FOX_ROW_ID, {op['child_column']}, {op['column']})")
        db.execute(f"insert into {child} values (1,'A',6)")
        for flags in [('X',), (None,), ('Y','X'), ('Y',None), ('YY',)]:
            db.execute(f"delete from {parent}")
            db.executemany(f"insert into {parent} values (?, 'A', ?)", enumerate(flags, 1))
            assert db.execute(update, args).rowcount == 0
        db.execute(f"update {parent} set {guard['column']}='Y'")
        assert db.execute(update, args).rowcount == 1


@pytest.mark.parametrize('call', [
    "set_item_property('AMOUNTS.VALUE_N',UPDATE_ALLOWED,PROPERTY_FALSE)",
    "set_item_instance_property('VALUE_N',current_record,UPDATE_ALLOWED,PROPERTY_FALSE)",
    "set_block_property('AMOUNTS',UPDATE_ALLOWED,PROPERTY_FALSE)",
    "set_item_property(some_handle,ENABLED,PROPERTY_FALSE)",
])
def test_dynamic_restriction_is_not_an_edit_grant(call):
    def mutate(root, parent, direct, total, value):
        ET.SubElement(root, 'Trigger', Name='WHEN-NEW-FORM-INSTANCE', TriggerText=f'begin {call}; end;')
    files, _ = render(source(mutate=mutate)[0])
    assert not json.loads(files[MEMBER])['generated_operations']


def test_key_of_other_relation_is_not_editable():
    def mutate(root, parent, direct, total, value):
        ET.SubElement(total, 'Relation', Name='OTHER', RelationType='Join', DetailBlock='AUDIT',
                      JoinCondition='AUDIT.ID_N = AMOUNTS.VALUE_N', AutoQuery='false', Deferred='false',
                      DeleteRecord='Cascading', PreventMasterlessOperations='false')
        audit = ET.SubElement(root, 'Block', Name='AUDIT', DatabaseBlock='true')
        ET.SubElement(audit, 'Item', Name='ID_N', ItemType='Text Item', DatabaseItem='true', DataType='Number')
    files, _ = render(source(mutate=mutate)[0])
    assert not json.loads(files[MEMBER])['generated_operations']
    assert not any(b'linkText: Edit amount' in data for data in files.values())


def test_package_without_an_amount_relation_has_no_saved_amount_receipt():
    files, _ = render([module('NO_AMOUNT', [body()] * 3)])
    assert MEMBER not in files


def test_ineligible_module_does_not_disable_or_acquire_another_modules_editor():
    good, _ = source(name='ELIGIBLE')
    bad, _ = source(name='INELIGIBLE', mutate=lambda root, parent, direct, total, value:
                    value.set('UpdateAllowed', 'false'))
    files, _ = render(good + bad)
    op = operation(files)
    blocks = trace_blocks(files)
    owners = {b['table_name']: b['source_module_id'] for b in blocks}
    assert owners[op['parent_table']] == owners[op['detail_table']]
    eligible = next(b['source_module_id'] for b in blocks if b['table_name'] == op['detail_table'])
    page = files[op['page_file']].decode()
    assert all(b['table_name'] not in page for b in blocks if b['source_module_id'] != eligible)
