from xml.etree import ElementTree as ET
import json
import sqlite3
from contextlib import closing

import pytest

from fox.forms_query_action import MEMBER
from test_query_preview import module,body,render


def sample(change=None, rename=False, duplicate=False, upper=False):
    base=body()
    guard=("begin if length(:SHIP.CODE) = 4 then message('one'); message('two'); "
           "raise form_trigger_failure; end if; "+base[len('begin '):])
    if change:
        guard=guard.replace(*change)
    name,raw=module('BOX',[guard,base,base],rename)
    root=ET.fromstring(raw)
    key=root.find('Block').find('Item')
    if duplicate:
        ET.SubElement(key,'Trigger',Name='KEY-EXEQRY',TriggerText=guard)
    if upper:
        key.set('CaseRestriction','Upper')
    return [(name,ET.tostring(root))]


@pytest.mark.parametrize('rename,upper',[(False,False),(True,True)])
def test_guard_is_distinct_and_runs_before_any_change(rename,upper):
    files,report=render(sample(rename=rename,upper=upper))
    a,=json.loads(files[MEMBER])['groups']
    rule=a['key_guard']
    assert rule['name']==('BILL_REF' if rename else 'CODE')
    assert len(a['callers'])==2 and not a['routing']['key_in_group']
    assert rule['reject_characters']==4 and not rule['original_messages_preserved']
    assert rule['unit'] not in {r['unit'] for r in a['callers']}
    page=files[a['page_file']].decode()
    assert page.count(rule['token'])==3 and "message('one')" not in page.lower()
    start=page.index("if :P9200_ORIGIN = '")
    assert page.index('not in (')<start<page.index('savepoint fox_join_refresh')
    predicate=page[start+3:page.index(' then',start)]
    with closing(sqlite3.connect(':memory:')) as db:
        for origin in a['routing']['origins']+[rule]:
            for value in ('ABC','AbCd','abcde','éééé','éé'):
                result=db.execute('select '+predicate,dict(P9200_ORIGIN=origin['token'],P9200_KEY=value)).fetchone()[0]
                assert bool(result)==(origin==rule and len(value)==4)
    gaps=report['gap_report']['gaps']
    assert sum(row['reason']=='guarded_key_partial' for row in gaps)==1
    assert sum(row['reason']=='session_refresh_adapted' for row in gaps)==2
    assert not a['whole_trigger_converted']


@pytest.mark.parametrize('change',[
    ('length(', 'lengthb('), ('= 4', '>= 4'), ('= 4', '= 0'), ('= 4', '= 2+2'),
    ('= 4', '= 4 or 1=1'), ('SHIP.CODE','SHIP.FLAG'),('SHIP.CODE','OTHER.CODE'),
    ("'one'","'one'||:SECRET"),("message('one');",'null;'), ("'one'","'&#10;'"),
    ('raise form_trigger_failure;', 'null;'),('end if;', 'else null; end if;'),
    ('end if;', 'end if; commit;'),("STATE = 'a'","STATE = 'b'"),
    ('execute_query;', 'execute_query; commit;')])
def test_unknown_guard_never_disables_or_joins_shared_callers(change):
    files,_=render(sample(change))
    a,=json.loads(files[MEMBER])['groups']
    assert 'key_guard' not in a and a['status']=='session_action_generated'
    assert len(a['routing']['origins'])==2


def test_duplicate_key_does_not_get_routed():
    files,_=render(sample(duplicate=True))
    a,=json.loads(files[MEMBER])['groups']
    assert 'key_guard' not in a
