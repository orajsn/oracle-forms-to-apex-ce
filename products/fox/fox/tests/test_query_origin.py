"""Manual action selection must not promote a different key-field handler."""
from copy import deepcopy
import json
from xml.etree import ElementTree as ET

import pytest

from fox.forms_query_action import MEMBER
from fox.forms_query_origin import selector
from fox.forms_query_contract import ContractError
from test_query_preview import body, module, render


def case(semantics='BYTE', case='Upper', maximum='16', width=20):
    script = body()
    title,raw = module('ROUTING',[script.replace('execute_query;', 'execute_query; commit;'),script,script])
    root = ET.fromstring(raw)
    block = root.find('Block')
    key = block.find('Item')
    key.attrib.update(MaximumLength=maximum,DataLengthSemantics=semantics,CaseRestriction=case)
    ET.SubElement(key,'Trigger',Name='POST-CHANGE',TriggerText='begin null; end;')
    ET.SubElement(block,'Trigger',Name='POST-QUERY',TriggerText='begin null; end;')
    ET.SubElement(root,'Trigger',Name='ON-ERROR',TriggerText='begin null; end;')
    docs=[(title,ET.tostring(root))]
    first,_=render(docs)
    need=json.loads(first[MEMBER])['groups'][0]['requirements']
    dtype=f'VARCHAR2({width} BYTE)'
    ddl=f"""{need['header']}
CREATE TABLE ORDERS (IDENTIFIER {dtype}, STATE {dtype});
CREATE TABLE LOCATIONS (OPTIONAL_KEY {dtype}, ORIGIN {dtype});
CREATE TABLE WORKSET (CODE {dtype}, LOCATION {dtype}, FLAG {dtype});
"""
    docs.append((need['filename'],ddl.encode()))
    return docs


def package(*args,**kwargs):
    files,report=render(case(*args,**kwargs))
    action,=json.loads(files[MEMBER])['groups']
    return action,files,report


def test_exact_origin_and_events():
    a,files,report=package()
    route=a['routing']
    assert not route['key_in_group']
    assert {(x['event'],x['on_key']) for x in route['other_events']}=={
        ('KEY-EXEQRY',True),('POST-CHANGE',True),('POST-QUERY',False),('ON-ERROR',False)}
    assert [o['name'] for o in route['origins']]==['LOCATION','FLAG']
    assert {o['unit'] for o in route['origins']}=={o['unit'] for o in a['callers']}
    assert not any(u['status']=='generated_wired_adapted' for u in report['mapping_ledger']['code_units'])
    page=files[a['page_file']].decode()
    assert 'CODE;' not in page and 'P9200_ORIGIN' in page
    assert page.index('not in (')<page.index('for update nowait')<page.index('delete_member')
    for o in route['origins']:
        assert o['name']+';'+o['token'] in page
        assert "'"+o['token']+"'" in page and page.count(o['token'])==2
    for old in (package(width=19)[0],package('CHAR')[0]):
        assert old['guard_table']!=a['guard_table']
        assert not {o['token'] for o in route['origins']} & {o['token'] for o in old['routing']['origins']}
    for bad in ('location','UNSAFE;OTHER','X,Y','X"Y'):
        changed=deepcopy(route)
        changed['origins'][1]['name']=bad
        with pytest.raises(ContractError):
            selector(changed,9200,'TEST')


@pytest.mark.parametrize('units,mode,check,expected',[
    ('BYTE','Upper','LENGTHB(UPPER(:P9200_KEY)) <= 16','UPPER(:P9200_KEY)'),
    ('CHAR','Lower','LENGTH(LOWER(:P9200_KEY)) <= 16','LOWER(:P9200_KEY)'),
    ('Null','','LENGTHB(:P9200_KEY) = LENGTH(:P9200_KEY)',':P9200_KEY')])
def test_source_and_schema_guards(units,mode,check,expected):
    a,files,_=package(units,mode,width=12)
    page=files[a['page_file']].decode()
    assert check in page and f'lengthb({expected}) > 12' in page
    assert 'The test table accepts at most 12 bytes.' in page
    assert ' = '+expected in a['select_sql']
    preview=files['pages/p09100-fox_refresh_9100.apx'].decode()
    assert check.replace('9200','9100') in preview
    assert ('ASCIISTR(:P9200_KEY)' in page)==bool(mode)
    assert page.index(check)<page.index('delete_member')


@pytest.mark.parametrize('args',[('CHAR','Fancy'),('UNKNOWN','Upper'),('BYTE','','0')])
def test_unknown_key_rules_not_executable(args):
    a,files,_=package(*args)
    assert a['status']=='preview_only' and a['reason']=='KEY_POLICY'
    assert not any('fox_join_' in k for k in files)
