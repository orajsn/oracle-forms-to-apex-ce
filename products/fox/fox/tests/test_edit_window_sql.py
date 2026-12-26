"""Execute the emitted selection SQL, not PL/SQL or APEX session APIs."""
from contextlib import closing
from textwrap import dedent
import re
import sqlite3

import pytest

from test_forms_saved_amount import plsql, source as amounts, operation as amount_op
from test_forms_saved_text import source as notes, operation as note_op
from test_query_preview import render


def verify_window(page, number):
    """Substitute a clock and session collection table; keep actual predicates."""
    code = dedent(plsql(page))
    retired, = re.findall(r'for retired in \((select token from .*?)\) loop', code, re.S)
    lookup, = re.findall(r'(select c002 into l_base from apex_collections.*?d001>sysdate);', code, re.S)
    name, = re.findall(r"collection_name='([A-Z0-9_]+)'", lookup)
    assert name.endswith('_' + str(number))
    clock = 1000
    lookup = (lookup.replace(' into l_base', '').replace('sysdate', ':now')
              .replace('=l_row', '=:row').replace('=l_parent', '=:parent'))
    with closing(sqlite3.connect(':memory:')) as db:
        db.execute('create table apex_collections(collection_name,seq_id,c001,c002,n001,n002,d001)')
        def add(seq, row, parent, until, collection=name):
            db.execute('insert into apex_collections values (?,?,?,?,?,?,?)',
                       (collection, seq, f't{seq}', f'original{seq}', row, parent, until))

        def read(seq, row, parent, now=clock):
            values = dict(now=now, row=row, parent=parent)
            values[f'P{number}_NONCE'] = f't{seq}'
            return db.execute(lookup, values).fetchall()

        def prune():
            return {r[0] for r in db.execute(retired.replace('sysdate', ':now'), dict(now=clock))}

        add(1, 10, 1, 1100)
        add(2, 11, 1, 1100)
        add(3, 10, 1, 1100)
        add(4, 10, 1, 1000)
        add(5, 10, 1, 999)
        add(6, 10, 1, None)
        add(7, 10, 1, 999, 'OTHER_PAGE')
        assert prune() == {'t4', 't5', 't6'}
        assert read(1, 10, 1) == [('original1',)]
        assert read(1, 11, 1) == read(1, 10, 2) == read(3, 10, 1, 1100) == []
        assert read(7, 10, 1, 900) == []
        # Model a successful token-specific deletion, not a call to APEX.
        db.execute('delete from apex_collections where collection_name=? and c001=?', (name, 't1'))
        assert read(1, 10, 1) == []
        assert read(2, 11, 1) == [('original2',)]
        assert read(3, 10, 1) == [('original3',)]
        # Equal-second opens are ordered by sequence. Keep the newest 32.
        for seq in range(8, 38):
            add(seq, 20, 2, 1100)
        assert prune() == {'t4', 't5', 't6'}
        add(38, 21, 2, 1100)
        assert prune() == {'t2', 't4', 't5', 't6'}


@pytest.mark.parametrize('factory, operation', [(amounts, amount_op), (notes, note_op)])
@pytest.mark.parametrize('renamed', [False, True])
def test_two_tabs_replay_and_bound_retention(factory, operation, renamed):
    files, _ = render(factory(renamed=renamed)[0])
    op = operation(files)
    verify_window(files[op['page_file']].decode(), op['page_id'])
