"""Provisional mapping is usable without DDL but never proves integration."""
import csv
import io
import json
from xml.etree import ElementTree as ET

import pytest
from fox.forms_query_action import MEMBER
from test_query_preview import module,body,render
from test_query_action import wide_case


@pytest.mark.parametrize('mode,extra,rename',[('Upper',False,True),('Lower',True,False),('',True,True)])
def test_fmb_only_mode(mode,extra,rename):
    src=body(extra=extra)
    name,raw=module('PARCEL',[src]*3,rename)
    root=ET.fromstring(raw)
    root.find('Block').find('Item').set('CaseRestriction',mode)
    files,_=render([(name,ET.tostring(root))])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['status']=='session_action_generated'
    assert ticket['prototype']['typed']==ticket['prototype']['projected']==3
    assert not ticket['whole_trigger_converted'] and not ticket['runtime_verified']
    assert not ticket['prototype']['integrated'] and not ticket['prototype']['schema_verified']
    page=files[ticket['page_file']].decode()
    assert 'Prototype: inferred tables' in page
    seed=files['fox-package/sample-data.sql'].decode()
    assert 'P9200' not in seed and 'rollback to fox_sample' in seed
    assert (" IN ('a','b','d')" if mode=='Lower' else " IN ('A','B','D')") in seed
    assert seed.count('insert into FOX_QL_')==(5 if extra else 3)
    assert seed.count('insert into FOX_QR_')==(6 if extra else 4)
    assert 'DELETE FROM' not in seed.upper() and 'TRUNCATE' not in seed.upper()
    assert not any(t in seed for t in ticket['requirements']['tables'])
    if extra:
        assert ' IS NOT NULL' in seed and " = 'a'" in seed


@pytest.mark.parametrize('width,callers,filters',[(106,35,True),(103,42,False)])
def test_hidden_columns_are_mapped_not_dropped(width,callers,filters):
    docs=wide_case(width,callers,filters)
    files,_=render(docs[:1])
    action,=json.loads(files[MEMBER])['groups']
    assert action['prototype']['projected']==width and action['prototype']['typed']==callers
    rows=list(csv.DictReader(io.StringIO(files['fox-package/column-mapping.csv'].decode())))
    assert len(rows)==width+1 and rows[-1]['position']=='join'
    assert [row['source'] for row in rows[:-1]]==['S'+str(i) for i in range(width)]
    assert sum(r['type_basis']=='Text placeholder' for r in rows)==width-callers
    assert all(r['mapping_status']=='PROVISIONAL' for r in rows)
    corrected,_=render(docs)
    supplied,=json.loads(corrected[MEMBER])['groups']
    assert 'prototype' not in supplied and 'fox-package/sample-data.sql' not in corrected
    assert supplied['operation_id']==action['operation_id']
    assert supplied['guard_table']!=action['guard_table']
