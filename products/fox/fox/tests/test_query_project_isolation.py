"""Synthetic shared-store SELECT/seed checks, not installed APEX or acceptance proof."""
from contextlib import closing
from copy import deepcopy
import json
import sqlite3

import pytest

from fox.forms_native_plan import POLICY_ID
from fox.forms_query_action import MEMBER
from fox.prototype_export_only import _members
from fox.xml_mapping import generate_xml_package
from test_query_action import example
from test_query_choices import choice_doc, seeded_inputs
from test_query_reference_lists import reference_doc, seed_catalogs


PROJECTS = ('synthetic-project-one', 'synthetic-project-two')


def documents(kind):
    if kind == 'list':
        return [choice_doc()]
    if kind == 'reference':
        return [reference_doc()]
    docs, filename, ddl = example(extra=False)
    return docs + [(filename, ddl)]


def generated(docs, project):
    package, _ = generate_xml_package(docs, project, 'Synthetic isolation', POLICY_ID)
    files = _members(package)
    ticket, = json.loads(files[MEMBER])['groups']
    assert ticket['status'] == 'session_action_generated', ticket.get('reason')
    assert not ticket['runtime_verified'] and not ticket['whole_trigger_converted']
    return ticket, files


def tables(ticket):
    return ({source['table'] for source in ticket['inputs']}
            | {ticket['guard_table']}
            | {ref['table'] for ref in ticket.get('reference_lists', [])})


def read(db, ticket, key='A', selected=False):
    binds = {ticket['key_item']: key}
    binds.update({choice['item']: 'O' if selected else None
                  for choice in ticket.get('choices', [])})
    binds.update({ref['item']: '1' if selected else None
                  for ref in ticket.get('reference_lists', [])})
    return db.execute(ticket['select_sql'], binds).fetchall()


def snapshot(db, ticket):
    return {table: db.execute(f'select * from {table} order by rowid').fetchall()
            for table in sorted(tables(ticket))}


@pytest.mark.parametrize('kind', ['list', 'reference', 'explicit'])
def test_project_namespace_changes_without_changing_source_operation(kind):
    docs = documents(kind)
    original = deepcopy(docs)
    first, first_files = generated(docs, PROJECTS[0])
    second, second_files = generated(docs, PROJECTS[1])
    assert generated(docs, PROJECTS[0]) == (first, first_files)
    assert generated(docs, PROJECTS[1]) == (second, second_files)
    assert docs == original
    assert first['operation_id'] == second['operation_id']
    assert first['requirements'] == second['requirements']
    request = first['requirements']['metadata_query']
    assert first_files[request] == second_files[request]
    assert first['callers'] == second['callers']
    assert first['schema_sha256'] == second['schema_sha256']
    assert not tables(first) & tables(second)
    assert first['collection'] != second['collection']
    tokens = [{origin['token'] for origin in t['routing']['origins']}
              for t in (first, second)]
    assert all(tokens) and not tokens[0] & tokens[1]
    for ticket, files, other in ((first, first_files, second),
                                 (second, second_files, first)):
        assert ticket['inputs'][0]['table'].startswith('FOX_QL_')
        assert ticket['inputs'][1]['table'].startswith('FOX_QR_')
        assert ticket['guard_table'].startswith('FOX_QG_')
        page = files[ticket['page_file']].decode()
        schema = files['fox-package/supporting-schema.sql'].decode()
        seed = files.get('fox-package/sample-data.sql', b'').decode()
        for table in tables(ticket):
            assert table in schema and table in page
        assert ticket['collection'] in page and ticket['collection'] in ticket['report_sql']
        for foreign in tables(other) | {other['collection']}:
            assert foreign not in page and foreign not in schema and foreign not in seed
        for origin in other['routing']['origins']:
            assert origin['token'] not in page
        for name, raw in docs:
            if name.endswith('.xml'):
                assert files['fox-package/sources/' + name] == raw
        if kind == 'explicit':
            assert 'prototype' not in ticket
            assert 'fox-package/sample-data.sql' not in files
        else:
            assert ticket['prototype']['mode'] == 'inferred'
            assert not ticket['prototype']['integrated']
            assert not ticket['prototype']['schema_verified']
            assert bool(ticket.get('choices')) == (kind == 'list')
            assert bool(ticket.get('reference_lists')) == (kind == 'reference')


def seed_explicit_inputs(db, ticket):
    """Explicit DDL has no emitted examples; these are isolated invented rows."""
    values = {'IDENTIFIER': 'A', 'STATE': 'open',
              'OPTIONAL_KEY': 'A', 'ORIGIN': 'East'}
    for source in ticket['inputs']:
        columns = ', '.join(column + ' text' for column in source['columns'].values())
        db.execute(f"create table {source['table']} ({columns})")
        names = ', '.join(source['columns'].values())
        marks = ', '.join('?' for _ in source['columns'])
        db.execute(f"insert into {source['table']} ({names}) values ({marks})",
                   [values[column] for column in source['columns']])


@pytest.mark.parametrize('kind', ['list', 'reference', 'explicit'])
def test_same_sources_coexist_and_example_changes_stay_in_their_project(kind):
    docs = documents(kind)
    pairs = [generated(docs, project) for project in PROJECTS]
    first, second = [ticket for ticket, _ in pairs]
    with closing(sqlite3.connect(':memory:')) as db:
        for ticket, files in pairs:
            if kind == 'explicit':
                seed_explicit_inputs(db, ticket)
            else:
                # Literal INSERTs copied from the emitted seed, not PL/SQL emulation.
                seeded_inputs(db, ticket, files)
                if kind == 'reference':
                    seed_catalogs(db, ticket, files)
                else:
                    assert not ticket.get('reference_lists')
            # SQLite cannot run Oracle CONNECT BY; guard runtime is not tested here.
            db.execute(f"create table {ticket['guard_table']} (GUARD_SLOT integer primary key)")
        before = [snapshot(db, ticket) for ticket, _ in pairs]
        baseline = [read(db, ticket, selected=True) for ticket, _ in pairs]
        assert baseline[0] == baseline[1] and baseline[0]
        assert len(baseline[0]) == (1 if kind == 'explicit' else 2)
        for ticket, _ in pairs:
            assert read(db, ticket, None) == read(db, ticket, 'missing') == []
            assert read(db, ticket, "' OR 1=1 --") == []
            assert read(db, ticket, selected=True) == baseline[0]
        assert [snapshot(db, ticket) for ticket, _ in pairs] == before

        left = first['inputs'][0]
        key_column = left['columns']['IDENTIFIER']
        db.execute(f"update {left['table']} set {key_column}=? where {key_column}=?",
                   ('ONLY_FIRST', 'A'))
        assert read(db, first, selected=True) == []
        changed = read(db, first, 'ONLY_FIRST', selected=True)
        assert changed and all(row[0] == 'ONLY_FIRST' for row in changed)
        assert read(db, second, 'ONLY_FIRST', selected=True) == []
        assert read(db, second, selected=True) == baseline[1]
        assert snapshot(db, second) == before[1]
        if kind == 'reference':
            ref = first['reference_lists'][0]
            other_ref = second['reference_lists'][0]
            other_lov = db.execute(other_ref['lov_sql']).fetchall()
            db.execute(f"delete from {ref['table']} where RETURN_CODE=?", ('1',))
            assert read(db, first, 'ONLY_FIRST', selected=True) == []
            assert read(db, first, 'ONLY_FIRST') == changed
            assert db.execute(ref['lov_sql']).fetchall() == [('Example two', '2')]
            assert db.execute(other_ref['lov_sql']).fetchall() == other_lov
            assert read(db, second, selected=True) == baseline[1]
            assert snapshot(db, second) == before[1]
