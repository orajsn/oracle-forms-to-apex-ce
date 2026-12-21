"""Whitespace is not a reason to lose a supported field. Raw provenance stays per unit."""
import json

import pytest

from fox.forms_query_action import MEMBER
from fox.forms_query_refresh import MEMBER as PREVIEW
from fox.forms_query_equivalence import signature, with_capacity
from test_query_preview import body, module, render


def variant(change=None,rename=False):
    base=body().replace('begin ', 'begin -- ordinary comment\n')
    different=base.replace('select ', 'select    ').replace('from ORDERS','from   ORDERS')
    if change:
        different=different.replace(*change)
    return module('SAMPLE',[different,base,base],rename)


@pytest.mark.parametrize('rename',[True,False])
def test_late_primary_group_is_stable(rename):
    docs=[variant(rename=rename)]
    files,report=render(docs)
    t,=json.loads(files[MEMBER])['groups']
    p,=json.loads(files[PREVIEW])['groups']
    assert len(t['callers'])==3
    assert t['routing']['key_in_group']
    assert t['routing']['origins'][-1]['name']==('BILL_REF' if rename else 'CODE')
    assert len(p['variant_unit_sha256'])==1
    uid=t['callers'][-1]['unit']
    assert p['variant_unit_sha256'][uid]!=p['source_unit_sha256']
    entries=report['mapping_ledger']['code_units']
    assert len(entries)==3
    for u in entries:
        assert u['status']!='generated_wired_adapted'
        assert u['source_unit_sha256']==u['target']['source_unit_sha256']
        assert u['target']['operation_id']==p['operation_id']
    assert files==render(docs)[0]
    assert len({r['token'] for r in t['routing']['origins']})==3
    assert files['fox-package/sources/SAMPLE.xml']==docs[0][1]


@pytest.mark.parametrize('change',[
    ("'a'","'A'"),('ORDERS','ARCHIVE'),('select','SELECT'),
    ('ordinary comment','ordinary  comment'),('ordinary comment','+ index'),
    ('execute_query;', 'execute_query; commit;'),('end;', 'end; null;'),
    ('OPTIONAL_KEY(+)','OPTIONAL_KEY'),('SHIP.CODE','SHIP.FLAG'),
    ('IDENTIFIER','OTHER_ID'),('ORIGIN','OTHER_ORIGIN'),
    ('ordinary comment\n','ordinary comment ')])
def test_changed_code_is_not_a_variant(change):
    files,_=render([variant(change)])
    t,=json.loads(files[MEMBER])['groups']
    assert len(t['callers'])==2 and not t['routing']['key_in_group']
    assert 'variant_unit_sha256' not in json.loads(files[PREVIEW])['groups'][0]


def test_context_boundaries_and_capacity():
    assert signature(body())==signature(body().replace('begin ','begin\t\n'))
    files,_=render([module('SINGLE',[body()]),module('DOUBLE',[body(),body()])])
    t,=json.loads(files[MEMBER])['groups']
    assert len(t['callers'])==2
    callers=[dict(item='a'),dict(item='b')]
    extra=[dict(item='c')]
    objects={i:dict(name=i.upper()) for i in 'abc'}
    assert with_capacity(callers,extra,None,objects)==callers+extra
    assert with_capacity(callers,extra,dict(name='c'),objects)==callers
    assert with_capacity(callers,extra*100,None,objects)==callers
