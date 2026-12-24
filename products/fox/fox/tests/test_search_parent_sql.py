"""Run emitted query, search-parent, detail and update SQL on synthetic rows.

SQLite substitutes the APEX collection and SQL/JSON reader with a connection-
local projection of the emitted SELECT. This does not run Oracle PL/SQL,
simulate APEX session guards, or establish acceptance on an installed app.
"""
from contextlib import closing
import json
import re
import sqlite3

import pytest

from test_search_parents import groups, editors, amount_source, text_source, render, trace_blocks, sql


def _connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.create_function('nvl', 2, lambda value, fallback: fallback if value is None else value)
    db.create_function('chr', 1, chr)
    return db


def _setup(db, files, ticket, op):
    tables = {op['parent_table'], op['detail_table']}
    for block in trace_blocks(files):
        if block['table_name'] in tables:
            columns = ','.join(i['column'] for i in block['items'])
            db.execute(f"create table {block['table_name']} (FOX_ROW_ID integer primary key,{columns})")
    for item in ticket['inputs']:
        table = item['table']
        tables.add(table)
        db.execute(f"create table {table} ({','.join(item['columns'].values())})")
    for table in {item['table'] for item in ticket.get('reference_lists', [])}:
        db.execute(f'create table {table} (SLOT_ID, RETURN_CODE, DISPLAY_LABEL)')
        tables.add(table)
    seed = files['fox-package/sample-data.sql'].decode()
    for statement, table in re.findall(r'(insert into (FOX_\w+) \([^;]+;)', seed, re.I):
        if table in tables:
            db.execute(statement.replace("DATE '", "'"))
    db.commit()


def _search(db, ticket, route, key, filters=None):
    original = ticket['report_sql']
    assert route['report_sql'].count(original) == 1
    projection = original.split('\nFROM apex_collections')[0]
    projection = re.sub(r'CAST\((j\.V\d+) AS DATE\)', r'\1', projection)
    # Keep the issued projection and optional filters. Only substitute the
    # APEX JSON_TABLE reader, with the same alias and private slot values.
    binds = {n: None for n in re.findall(r':(\w+)', ticket['select_sql'])}
    binds[ticket['key_item']] = key
    binds.update(filters or {})
    query = projection + '\nFROM (\n' + ticket['select_sql'] + '\n) j'
    statement = route['report_sql'].replace(original, query)
    return list(db.execute(statement + ' order by p.FOX_ROW_ID', binds))


def exercise(files, ticket, path):
    route, = ticket['matching_parents']
    op, = [e for _, e in editors(files) if e['page_id'] == route['editor_page_id']]
    amount = route['kind'] == 'amount'
    parent, key = op['parent_table'], op['parent_column']
    old, new = (6, 7) if amount else ('Demo A1', 'Changed')
    native = sql(files[route['page_file']].decode())
    assert native == route['report_sql']
    entry = sql(files[op['entry_file']].decode())
    parent_item = f"P{op['entry_page_id']}_PARENT_ID"
    update = re.sub(r'\b(l_value|l_old|l_row|l_parent)\b', r':\1', op['update_sql'])
    with closing(_connect(path)) as db:
        _setup(db, files, ticket, op)
        find = lambda value: _search(db, ticket, route, value)
        assert [len(find(k)) for k in ('A', 'B', 'Z', None, 'A')] == [2, 1, 0, 0, 2]
        for f in ticket.get('choices', []):
            assert not _search(db, ticket, route, 'A', {f['item']: f['options'][1]['value']})
        for f in ticket.get('reference_lists', []):
            options = list(db.execute(f['lov_sql']))
            assert not _search(db, ticket, route, 'A', {f['item']: options[1][1]})
            assert len(_search(db, ticket, route, 'B', {f['item']: options[1][1]})) == 1
        a, other = find('A')
        b, = find('B')
        assert len({a[0], other[0], b[0]}) == 3
        if amount:
            assert [a['FOX_TOTAL'], b['FOX_TOTAL'], find('D')[0]['FOX_TOTAL']] == [10, 25, 0]
        # A different saved field on a row with the same key must disqualify
        # that one row, but leave the other A visible. Roll back the fixture.
        col = next(n for n in re.findall(r' AS (F_[A-F0-9]+)', ticket['report_sql'])
                   if n != key and (op['entry_guard'] or {}).get('column') != n)
        db.execute(f"update {parent} set {col}='unmatched' where FOX_ROW_ID=?", (a[0],))
        assert [r[0] for r in find('A')] == [other[0]]
        db.rollback()
        rows = list(db.execute(entry, {parent_item: a[0]}))
        assert len(rows) == 2 and len(list(db.execute(entry, {parent_item: b[0]}))) == 1
        row, = [r for r in rows if r[op['column']] == old]
        params = dict(l_parent=a[0], l_row=row['FOX_ROW_ID'], l_old=old, l_value=new)
        assert db.execute(update, dict(params, l_parent=b[0])).rowcount == 0
        assert db.execute(update, params).rowcount == 1
        assert db.execute(update, params).rowcount == 0
        db.commit()
    with closing(_connect(path)) as reopened:
        match = _search(reopened, ticket, route, 'A')
        assert [r[0] for r in match] == [a[0], other[0]]
        assert [r[op['column']] for r in reopened.execute(entry, {parent_item: a[0]})
                if r['FOX_ROW_ID'] == params['l_row']] == [new]
        if amount:
            assert [r['FOX_TOTAL'] for r in match] == [11, 11]
            assert _search(reopened, ticket, route, 'B')[0]['FOX_TOTAL'] == 25


@pytest.mark.parametrize('source', [amount_source, text_source])
@pytest.mark.parametrize('renamed', [False, True])
def test_match_select_edit_and_reopen(source, renamed, tmp_path):
    files, _ = render(source(renamed=renamed)[0])
    ticket, = groups(files)
    exercise(files, ticket, tmp_path / 'synthetic.db')
