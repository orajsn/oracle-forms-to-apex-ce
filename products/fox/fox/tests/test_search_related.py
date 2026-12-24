"""Synthetic source -> related-detail routing; no installed APEX acceptance proof."""
from copy import deepcopy
import json
import re
import sqlite3
from xml.etree import ElementTree as ET

import pytest

from fox.forms_query_action import MEMBER
from fox.xml_mapping import _check_candidate, _zip
from test_forms_linked_samples import trace_blocks
from test_forms_saved_amount import source
from test_forms_selected_details import sql
from test_query_preview import render


def route(files):
    ticket, = json.loads(files[MEMBER])['groups']
    match, = ticket['matching_parents']
    return match


def units(report, reason):
    return [u for u in report['mapping_ledger']['code_units'] if u['reason'] == reason]


def assert_signed(page, number):
    assert page.startswith(f'page {number} (\n')
    assert 'authentication: required' in page
    assert 'pageAccessProtection: argumentsMustHaveChecksum' in page
    assert 'checksumRequiredSessionLevel' in page
    assert 'storage: session' not in page


def assert_forward(page, origin, destination):
    assert re.search(r'\bpage:\s*' + str(destination) + r'\b', page)
    assert f'P{destination}_PARENT_ID:' in page
    assert f'&P{origin}_PARENT_ID.' in page


def assert_menu(files, match, expected):
    menu = match['other_details']
    assert {r['source_unit_id'] for r in menu['reports']} == {u['source_unit_id'] for u in expected}
    assert len(menu['reports']) == len(expected)
    assert menu['page_id'] not in (match['entry_page_id'], match['editor_page_id'], match['page_id'])
    entry = files[match['entry_file']].decode()
    page = files[menu['page_file']].decode()
    assert 'Other details' in entry
    assert_signed(page, menu['page_id'])
    assert_forward(entry, match['entry_page_id'], menu['page_id'])
    assert not re.search(r'^    process\b', page, re.M)
    for report in menu['reports']:
        unit, = [u for u in expected if u['source_unit_id'] == report['source_unit_id']]
        op = unit['target']
        assert report['page_id'] == op['page_id']
        assert report['page_file'] == op['page_file']
        assert report['page_id'] != menu['page_id']
        assert_forward(page, menu['page_id'], report['page_id'])
        detail = files[report['page_file']].decode()
        assert_signed(detail, report['page_id'])
        assert f'pageItemsToSubmit: P{report["page_id"]}_PARENT_ID' in detail
        assert 'where exists (' in sql(detail).lower()
        assert op['runtime_verified'] is op['business_accepted'] is False
    assert match['runtime_verified'] is match['business_accepted'] is False
    return menu


@pytest.mark.parametrize('renamed', [False, True])
def test_other_details_forward_one_selected_parent_and_keep_manual_picker(renamed):
    docs, _ = source(renamed=renamed)
    before = deepcopy(docs)
    files, report = render(docs)
    selected = units(report, 'selected_detail_filter_generated')
    assert len(selected) == 1
    menu = assert_menu(files, route(files), selected)
    assert docs == before
    for name, raw in before:
        assert files['fox-package/sources/' + name] == raw
    op = selected[0]['target']
    assert menu['reports'][0]['page_id'] != op['picker_id']
    picker = files[op['picker_file']].decode()
    launch = files[op['report_file']].decode()
    assert 'Choose parent' in launch
    assert re.search(r'\bpage:\s*' + str(op['picker_id']) + r'\b', launch)
    assert 'Show matching details' in picker
    assert f'P{op["page_id"]}_PARENT_ID: "#FOX_ROW_ID#"' in picker


@pytest.mark.parametrize('renamed', [False, True])
def test_related_report_executes_issued_sql_and_rereads_selected_saved_parent(renamed):
    files, report = render(source(renamed=renamed)[0])
    selected, = units(report, 'selected_detail_filter_generated')
    menu = assert_menu(files, route(files), [selected])
    op = selected['target']
    blocks = {b['source_block_id']: b for b in trace_blocks(files)}
    parent, child = (blocks[op[k]] for k in ('parent_block_id', 'child_block_id'))
    pair, = op['join_pairs']
    statement = sql(files[menu['reports'][0]['page_file']].decode())
    bind = f'P{op["page_id"]}_PARENT_ID'
    with sqlite3.connect(':memory:') as db:
        for block in (parent, child):
            cols = ','.join(i['column'] for i in block['items'])
            db.execute(f'create table {block["table_name"]} (FOX_ROW_ID integer primary key,{cols})')
        db.executemany(f'insert into {parent["table_name"]} (FOX_ROW_ID,{pair["parent_column"]}) values (?,?)',
                       [(1, 'A'), (2, 'B'), (3, None), (4, 'EMPTY'), (5, 'A')])
        db.executemany(f'insert into {child["table_name"]} (FOX_ROW_ID,{pair["child_column"]}) values (?,?)',
                       [(11, 'A'), (12, 'A'), (21, 'B'), (31, None)])

        def rows(value):
            return sorted(r[0] for r in db.execute(statement, {bind: value}))

        assert [rows(v) for v in (1, 2, 5, 1)] == [[11, 12], [21], [11, 12], [11, 12]]
        assert all(rows(v) == [] for v in (None, '', 0, 999, 3, 4))
        db.execute(f'update {parent["table_name"]} set {pair["parent_column"]}=? where FOX_ROW_ID=1', ('B',))
        assert rows(1) == [21]
        db.execute(f'delete from {parent["table_name"]} where FOX_ROW_ID=1')
        assert rows(1) == []


@pytest.mark.parametrize('tamper', ['menu', 'receipt', 'detail', 'missing-menu'])
def test_related_menu_is_reconstructed_not_trusted_by_candidate_validator(tamper):
    files, _ = render(source()[0])
    match = route(files)
    menu = match['other_details']
    if tamper == 'receipt':
        receipt = json.loads(files[MEMBER])
        receipt['groups'][0]['matching_parents'][0]['other_details']['reports'][0]['page_id'] += 1
        files[MEMBER] = json.dumps(receipt).encode()
    elif tamper == 'missing-menu':
        del files[menu['page_file']]
    elif tamper == 'menu':
        path = menu['page_file']
        old = f'&P{menu["page_id"]}_PARENT_ID.'.encode()
        assert old in files[path]
        files[path] = files[path].replace(old, b'999', 1)
    else:
        report, = menu['reports']
        path = report['page_file']
        assert b'where exists (' in files[path]
        files[path] = files[path].replace(b'where exists (', b'where not exists (', 1)
    with pytest.raises(ValueError, match='differs from fresh deterministic'):
        _check_candidate(_zip(files))


@pytest.mark.parametrize('suffix', [' AND 1=1', ' OR 1=1', ' -- comment'])
def test_unsupported_predicate_never_advertises_unfiltered_other_details(suffix):
    def mutate(root, parent, direct, total, value):
        direct.set('WhereClause', direct.get('WhereClause') + suffix)
    files, report = render(source(mutate=mutate)[0])
    assert not units(report, 'selected_detail_filter_generated')
    match = route(files)
    assert 'other_details' not in match
    assert 'Other details' not in files[match['entry_file']].decode()


def test_related_menus_do_not_cross_modules_with_identical_block_names():
    first, _ = source(name='FIRST_MODULE')
    second, _ = source(name='SECOND_MODULE')
    files, report = render(first + second)
    selected = units(report, 'selected_detail_filter_generated')
    assert len(selected) == 2
    owners = {b['table_name']: b['source_module_id'] for b in trace_blocks(files)}
    menus = []
    for ticket in json.loads(files[MEMBER])['groups']:
        match, = ticket['matching_parents']
        owner = owners[match['parent_table']]
        expected = [u for u in selected if u['target']['source_module_id'] == owner]
        menu = assert_menu(files, match, expected)
        menus.append(menu['page_id'])
        text = '\n'.join(files[r['page_file']].decode() for r in menu['reports'])
        assert all(table not in text for table, module in owners.items() if module != owner)
    assert len(menus) == len(set(menus)) == 2


@pytest.mark.parametrize('renamed', [False, True])
@pytest.mark.parametrize('same_pair', [False, True])
def test_existing_native_relation_filter_requires_exact_single_join_pair(renamed, same_pair):
    def mutate(root, parent, direct, total, value):
        key = parent.find('Item').get('Name') if same_pair else 'LOCATION'
        ET.SubElement(parent, 'Relation', Name='OTHER_DETAILS_LINK', RelationType='Join',
                      DetailBlock=direct.get('Name'),
                      JoinCondition=f'{direct.get("Name")}.PARENT_REF = {parent.get("Name")}.{key}',
                      AutoQuery='false', Deferred='false', DeleteRecord='Cascading',
                      PreventMasterlessOperations='false')
    files, report = render(source(renamed=renamed, mutate=mutate)[0])
    assert not units(report, 'selected_detail_filter_generated')
    matched = units(report, 'matched_relation_filter_generated')
    match = route(files)
    if same_pair:
        assert len(matched) == 1
        assert_menu(files, match, matched)
        assert matched[0]['target']['block_wide_filter_applied'] is False
    else:
        assert not matched
        assert 'other_details' not in match
        assert 'Other details' not in files[match['entry_file']].decode()
