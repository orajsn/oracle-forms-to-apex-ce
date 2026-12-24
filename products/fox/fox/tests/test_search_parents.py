"""Synthetic XML -> source-bound search navigation, not Oracle/APEX acceptance.

SQL execution checks cover collection matching separately. These regressions
cover admission, routing, provenance and deterministic package validation.
"""
from copy import deepcopy
import json
import re

import pytest

from fox.forms_native_plan import POLICY_ID
from fox.forms_query_action import MEMBER
from fox.forms_query_refresh import MEMBER as REFRESH
from fox.prototype_export_only import _members
from fox.xml_mapping import _check_candidate, _zip, generate_xml_package
from test_forms_linked_samples import trace_blocks
from test_forms_saved_amount import source as amount_source
from test_forms_saved_text import source as text_source
from test_forms_selected_details import sql
from test_query_preview import body, module, render


def groups(files):
    return json.loads(files[MEMBER])['groups']


def editors(files):
    return [(kind, op) for kind, member in (
        ('amount', 'fox-package/saved-amounts.json'),
        ('text', 'fox-package/saved-text.json'))
        for op in json.loads(files.get(member, b'{"generated_operations":[]}'))['generated_operations']]


def assert_routes(files):
    operations = editors(files)
    seen = []
    owners = {b['table_name']: b['source_module_id'] for b in trace_blocks(files)}
    previews = {g['operation_id']: g for g in json.loads(files[REFRESH])['groups']}
    for ticket in groups(files):
        matches = ticket.get('matching_parents', [])
        expected = [(kind, op) for kind, op in operations
                    if op['parent_table'] == previews[ticket['operation_id']]['synthetic_table']]
        assert len(matches) == len(expected)
        for match in matches:
            kind, op = next((kind, op) for kind, op in expected
                            if op['page_id'] == match['editor_page_id'])
            assert match['kind'] == kind
            assert match['runtime_verified'] is False
            assert match['business_accepted'] is False
            assert match['parent_table'] == op['parent_table']
            assert match['parent_column'] == op['parent_column']
            assert match['entry_page_id'] == op['entry_page_id']
            assert match['collection'] == ticket['collection']
            assert match['page_id'] not in (ticket['page_id'], op['page_id'], op['entry_page_id'])
            page = files[match['page_file']].decode()
            assert page.startswith(f"page {match['page_id']} (\n")
            assert 'authentication: required' in page
            assert 'pageAccessProtection: argumentsMustHaveChecksum' in page
            assert sql(page).strip() == match['report_sql'].strip()
            assert ticket['collection'] in match['report_sql']
            assert 'apex_collections' in match['report_sql'].lower()
            assert 'Open details' in page
            assert re.search(r'\bpage:\s*' + str(op['entry_page_id']) + r'\b', page)
            assert re.search(r'P' + str(op['entry_page_id']) + r'_PARENT_ID:\s*"#FOX_ROW_ID#"', page)
            assert 'pageAccessProtection: argumentsMustHaveChecksum' in files[op['entry_file']].decode()
            assert 'checksumRequiredSessionLevel' in files[op['entry_file']].decode()
            launch = files[ticket['page_file']].decode()
            assert 'Open matching parents' in launch
            assert re.search(r'\bpage:\s*' + str(match['page_id']) + r'\b', launch)
            # No other module's synthetic table may leak into this route.
            owner = owners[op['parent_table']]
            assert owners[op['detail_table']] == owner
            assert all(table not in page for table, other in owners.items() if other != owner)
            assert not re.search(r'\b(?:insert\s+into|update|delete\s+from|merge\s+into|commit)\b',
                                 match['report_sql'], re.I)
            seen.append(match['page_id'])
        assert ticket['runtime_verified'] is False
        assert ticket['whole_trigger_converted'] is False
    assert len(seen) == len(set(seen))
    return seen


@pytest.mark.parametrize('kind', ['amount', 'text'])
@pytest.mark.parametrize('renamed', [False, True])
def test_saved_editor_gets_separate_signed_search_parent_route(kind, renamed):
    factory = amount_source if kind == 'amount' else text_source
    docs, _ = factory(renamed=renamed)
    before = deepcopy(docs)
    files, report = render(docs)
    assert len(editors(files)) == 1
    assert len(assert_routes(files)) == 1
    assert docs == before
    for name, raw in before:
        assert files['fox-package/sources/' + name] == raw
    callers = {c['unit'] for ticket in groups(files) for c in ticket['callers']}
    units = [u for u in report['mapping_ledger']['code_units'] if u['source_unit_id'] in callers]
    assert len(units) == len(callers) == 3
    assert all(u['status'] != 'generated_wired_adapted' for u in units)
    assert all(op['runtime_verified'] is False and op['business_accepted'] is False
               and op['customer_table_writes'] is False for _, op in editors(files))


def test_combined_renamed_modules_keep_editor_routes_and_plain_query_separate():
    amount, _ = amount_source(name='AMOUNT_SEARCH')
    text, _ = text_source(name='TEXT_SEARCH', renamed=True)
    plain = [module('UNRELATED_SEARCH', [body()] * 3)]
    docs = amount + text + plain
    files, _ = render(docs)
    assert len(groups(files)) == 3
    assert len(editors(files)) == 2
    assert len(assert_routes(files)) == 2
    unlinked, = [t for t in groups(files) if not t.get('matching_parents')]
    assert 'Open matching parents' not in files[unlinked['page_file']].decode()
    for name, raw in docs:
        assert files['fox-package/sources/' + name] == raw


def test_plain_query_without_linked_saved_editor_has_no_parent_route():
    files, _ = render([module('PLAIN_SEARCH', [body()] * 3)])
    assert editors(files) == []
    assert assert_routes(files) == []
    assert all(b'Open matching parents' not in value for value in files.values())


@pytest.mark.parametrize('kind', ['amount', 'text'])
def test_rejected_editor_does_not_advertise_a_parent_route(kind):
    if kind == 'amount':
        docs, _ = amount_source(mutate=lambda root, parent, direct, total, value:
                                value.set('UpdateAllowed', 'false'))
    else:
        docs, _ = text_source(mutate=lambda root, parent, child, text:
                              text.set('Required', 'false'))
    files, _ = render(docs)
    assert editors(files) == []
    assert assert_routes(files) == []
    assert all(b'Open matching parents' not in value for value in files.values())


def test_same_source_in_separate_projects_keeps_search_collection_and_parent_tables_isolated():
    docs, _ = text_source()
    targets = []
    for project in ('search-parent-one', 'search-parent-two'):
        raw, _ = generate_xml_package(docs, project, 'Search parents', POLICY_ID)
        files = _members(raw)
        assert len(assert_routes(files)) == 1
        ticket, = groups(files)
        match, = ticket['matching_parents']
        targets.append({ticket['collection'], match['parent_table']})
    assert targets[0].isdisjoint(targets[1])


@pytest.mark.parametrize('tamper', ['report-sql', 'receipt', 'missing-page'])
def test_deterministic_candidate_check_rejects_modified_parent_route(tamper):
    docs, _ = amount_source()
    files, _ = render(docs)
    ticket, = groups(files)
    match, = ticket['matching_parents']
    if tamper == 'report-sql':
        page = files[match['page_file']]
        assert match['collection'].encode() in page
        files[match['page_file']] = page.replace(match['collection'].encode(), b'UNRELATED_COLLECTION')
    elif tamper == 'receipt':
        receipt = json.loads(files[MEMBER])
        receipt['groups'][0]['matching_parents'][0]['editor_page_id'] += 1
        files[MEMBER] = json.dumps(receipt).encode()
    else:
        del files[match['page_file']]
    with pytest.raises(ValueError, match='differs from fresh deterministic'):
        _check_candidate(_zip(files))
