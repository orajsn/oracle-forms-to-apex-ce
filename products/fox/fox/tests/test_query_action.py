"""Actual generated two-input SELECTs on invented data. No database installation."""
import json
import sqlite3
from xml.etree import ElementTree as ET
from contextlib import closing

import pytest

from fox.forms_query_action import MEMBER
from fox.forms_query_contract import declarations, ContractError
from test_query_preview import body, module, render


def example(extra=True, rename=False):
    src = body('truncate' if extra else 'delete',schema='LAB.' if rename else '',extra=extra)
    docs = [module('SAMPLE',[src,src,src],rename)]
    files, _ = render(docs)
    ticket = json.loads(files[MEMBER])['groups'][0]
    need = ticket['requirements']
    assert ticket['status']=='session_action_generated'
    assert ticket['prototype']['mode']=='inferred' and not ticket['prototype']['integrated']
    a,b,c = need['tables']
    key = 'BILL_ID' if rename else 'IDENTIFIER'
    target = 'BILL_REF' if rename else 'CODE'
    ddl = f"""{need['header']}
CREATE TABLE {b} (OPTIONAL_KEY varchar2(20 BYTE), ORIGIN varchar2(20 BYTE));
CREATE TABLE {a} ({key} varchar2(20 BYTE), STATE varchar2(20 BYTE));
CREATE TABLE {c} ({target} varchar2(20 BYTE), LOCATION varchar2(20 BYTE), FLAG varchar2(20 BYTE));
"""
    return docs, need['filename'], ddl.encode()


@pytest.mark.parametrize('extra,rename',[(True,False),(False,True),(False,False),(True,True)])
def test_real_select_and_rollback_contract(extra,rename):
    docs,filename,ddl = example(extra,rename)
    files,report = render(docs+[(filename,ddl)])
    ticket = json.loads(files[MEMBER])['groups'][0]
    assert ticket['status']=='session_action_generated', ticket.get('reason')
    assert 'binding_issues' not in ticket
    assert not ticket['whole_trigger_converted'] and not ticket['runtime_verified']
    assert len(ticket['callers'])==3
    assert all(u['target']['action_page']==9200 for u in report['mapping_ledger']['code_units'])
    page=files[ticket['page_file']].decode()
    assert 'FOX_JOIN_9200' in page and 'FOX_RUN_JOIN' in page
    assert b'Run query 9200' in files[ticket['entry']]
    assert 'dbms_lock' not in page.lower() and 'rollback to fox_join_refresh' in page
    guard=ticket['guard_table']
    assert guard.startswith('FOX_QG_') and ticket['guard_slots']==4096
    assert guard not in {t['table'] for t in ticket['inputs']}
    ddl=files['fox-package/supporting-schema.sql'].decode()
    assert f'CREATE TABLE {guard} (GUARD_SLOT PRIMARY KEY) AS' in ddl
    assert 'SELECT LEVEL-1 GUARD_SLOT FROM DUAL CONNECT BY LEVEL<=4096;' in ddl
    assert f'select guard_slot into l_slot from {guard}' in page
    assert "ora_hash(:APP_ID||':'||:APP_SESSION||':'||l_name,4095)" in page
    assert 'pragma exception_init(e_busy,-54)' in page and 'when e_busy then' in page
    assert 'when no_data_found or too_many_rows then' in page
    assert page.index('savepoint fox_join_refresh') < page.index('for update nowait') < page.index('delete_member')
    assert page.index('delete_member') < page.index('rollback to fox_join_refresh')
    assert 'commit;' not in page.lower() and 'delete from' not in page.lower()
    assert 'LAB.' not in page and 'WORKSET' not in page
    assert 'apex_collection.add_member' in page and 'apex_collection.delete_member' in page
    assert 'CREATE TABLE LAB.' not in files['fox-package/supporting-schema.sql'].decode()
    assert 'LEFT JOIN' in ticket['select_sql']
    with closing(sqlite3.connect(':memory:')) as db:
        left,right = [s['table'] for s in ticket['inputs']]
        for t in (left,right):
            db.execute(f'create table {t}(C001 text,C002 text)')
        db.executemany(f'insert into {left} values (?,?)',[('A','a'),('B','b'),('C','a'),("Q'1",'a')])
        db.executemany(f'insert into {right} values (?,?)',[('A','East'),('A','East'),('A',None),
                       ('B','West'),('D','orphan'),("Q'1",'Quote')])
        def query(key):
            return db.execute(ticket['select_sql'],{ticket['key_item']:key}).fetchall()
        assert query('A')==[('A','East','a')]*2 if extra else sorted(query('A'),key=str)==sorted(
            [('A','East','a')]*2+[('A',None,'a')],key=str)
        assert query('B')==([] if extra else [('B','West','b')])
        assert query('C')==([] if extra else [('C',None,'a')])
        assert query("Q'1")==[("Q'1",'Quote','a')]
        assert query('D')==query(None)==query("' or 1=1 --")==[]


@pytest.mark.parametrize('old,new,reason',[
    (b'SESSION_PRIVATE',b'SHARED','BINDING_OR_POLICY'),
    (b'ORDERS',b'STALE','TABLE_SET'),
    (b'OPTIONAL_KEY',b'MISSING','COLUMN_MISSING_OR_AMBIGUOUS'),
    (b'OPTIONAL_KEY',b'STATE DATE, OPTIONAL_KEY','COLUMN_MISSING_OR_AMBIGUOUS'),
    (b'FLAG varchar2(20 BYTE)',b'FLAG DATE','INCOMPATIBLE_COLUMN'),
    (b'FLAG varchar2(20 BYTE)',b'FLAG varchar2(20 BYTE) NOT NULL','NULLABLE_TARGET'),
    (b'OPTIONAL_KEY varchar2(20 BYTE)',b'OPTIONAL_KEY NUMBER','JOIN_TYPES'),
    (b'ORIGIN',b'"ORIGIN"','COLUMN_DECLARATION'),
    (b'ORDERS',b'ORDERS; DROP TABLE X;','TABLE_DECLARATION'),
    (b'FLAG',b'X DATE NOT NULL, FLAG','REQUIRED_TARGET'),
])
def test_bad_contract_keeps_preview(old,new,reason):
    docs,filename,ddl=example()
    files,_=render(docs+[(filename,ddl.replace(old,new))])
    ticket=json.loads(files[MEMBER])['groups'][0]
    assert ticket['status']=='preview_only' and ticket['reason']==reason
    if reason!='COLUMN_MISSING_OR_AMBIGUOUS':
        assert 'binding_issues' not in ticket
    assert not any('fox_join_' in name for name in files)
    assert b'FOX_QL_' not in files['fox-package/supporting-schema.sql']


@pytest.mark.parametrize('rename',[False,True])
def test_exhaustive_missing_and_ambiguous_source_columns(rename):
    docs,filename,ddl=example(rename=rename)
    # Missing from both inputs, duplicated in both,
    # plus an unrelated input name which must not appear in the evidence.
    ddl=ddl.replace(b'ORIGIN varchar2',b'UNRELATED varchar2')
    ddl=ddl.replace(b'OPTIONAL_KEY varchar2',b'STATE DATE, OPTIONAL_KEY varchar2')
    files,_=render(docs+[(filename,ddl)])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['status']=='preview_only'
    assert ticket['reason']=='COLUMN_MISSING_OR_AMBIGUOUS'
    assert ticket['binding_issues']=={'missing':['ORIGIN'],'ambiguous':['STATE']}
    assert not any('fox_join_' in name for name in files)
    assert b'FOX_QL_' not in files['fox-package/supporting-schema.sql']


def test_renamed_source_key_is_reported_not_its_target():
    docs,filename,ddl=example(rename=True)
    files,_=render(docs+[(filename,ddl.replace(b'BILL_ID varchar2',b'UNRELATED varchar2'))])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['reason']=='COLUMN_MISSING_OR_AMBIGUOUS'
    assert ticket['binding_issues']=={'missing':['BILL_ID'],'ambiguous':[]}


@pytest.mark.parametrize('old,new,expected',[
    (b'OPTIONAL_KEY',b'MISSING',{'missing':['OPTIONAL_KEY'],'ambiguous':[]}),
    (b'OPTIONAL_KEY',b'STATE DATE, OPTIONAL_KEY',{'missing':[],'ambiguous':['STATE']}),
])
def test_single_binding_issue_categories(old,new,expected):
    docs,filename,ddl=example()
    files,_=render(docs+[(filename,ddl.replace(old,new))])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['binding_issues']==expected


def test_stale_or_unconsumed_declaration():
    docs, filename, ddl = example()
    with pytest.raises(ContractError):
        declarations(ddl, '0'*64, 'WORKSET')
    old=ddl.split()[2].decode()
    for suffix in [b'begin null; end;',b'--extra',b'\x00',b'CREATE TABLE FOURTH (A DATE);']:
        with pytest.raises(ContractError):
            declarations(ddl+suffix,old,'WORKSET')
    files,_=render([module('DIFFERENT',[body()]*3),(filename,ddl)])
    assert json.loads(files[MEMBER])['groups'][0]['reason']=='MISSING_CONTRACT'


def wide_case(width, callers, extra):
    root = ET.Element('FormModule',Name=f'WIDE{width}')
    block = ET.SubElement(root,'Block',Name='PACK', DatabaseBlock='true',
                          QueryDataSourceType='Table',QueryDataSourceName='SUMMARY')
    src = [f'S{i}' for i in range(width)]
    dst = [f'D{i}' for i in range(width)]
    clear = "forms_ddl('truncate table SUMMARY')" if extra else 'delete from SUMMARY'
    where = " and S1 is not null and S2='Y'" if extra else ''
    text = (f"begin {clear}; commit; insert into SUMMARY ({','.join(dst)}) "
            f"select {','.join(src)} from DETAILS, HEADERS where S0 = :PACK.D0 "
            f"and S0 = MATCH_ID(+){where}; commit; execute_query; end;")
    for i in range(callers):
        item=ET.SubElement(block,'Item',Name=dst[i],ColumnName=dst[i],ItemType='Text Item',
                           DatabaseItem='true',DataType='Char',MaximumLength='20')
        ET.SubElement(item,'Trigger',Name='KEY-EXEQRY',TriggerText=text)
    docs = [('WIDE.xml',ET.tostring(root))]
    ticket,=json.loads(render(docs)[0][MEMBER])['groups']
    need=ticket['requirements']
    def decl(name,cols):
        return 'CREATE TABLE '+name+' ('+', '.join(c+' VARCHAR2(20 BYTE)' for c in cols)+');'
    ddl='\n'.join([need['header'],decl('HEADERS',src[::2]),
                  decl('DETAILS',['MATCH_ID']+src[1::2]),decl('SUMMARY',dst)])
    return docs+[(need['filename'],ddl.encode())]


@pytest.mark.parametrize('width,callers,extra',[(106,35,True),(103,42,False)])
def test_wide_interleaved_ownership_and_hidden_columns(width,callers,extra):
    files,report=render(wide_case(width,callers,extra))
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['status']=='session_action_generated'
    assert len(ticket['callers'])==callers
    assert len(ticket['projection_slots'])==width
    assert all(t['reason']=='session_refresh_adapted' for t in report['gap_report']['gaps']
               if t.get('source_unit_id') in {c['unit'] for c in ticket['callers']})
    values=['key','match','Y']+[str(i) for i in range(3,width)]
    with closing(sqlite3.connect(':memory:')) as db:
        for entry in ticket['inputs']:
            vals=[values[int(n[1:])] if n!='MATCH_ID' else 'key' for n in entry['columns']]
            # JSON sorts dictionary keys: use the assigned physical positions.
            cols=','.join(entry['columns'].values())
            marks=','.join('?' for _ in vals)
            db.execute(f"create table {entry['table']}({cols})")
            db.execute(f"insert into {entry['table']} ({cols}) values ({marks})",vals)
        rows=db.execute(ticket['select_sql'],{ticket['key_item']:'key'}).fetchall()
        assert rows==[tuple(values)]


def test_package_binding_issues_are_not_api_truncated():
    docs=wide_case(30,3,False)
    filename,ddl=docs[-1]
    # Every projected source is now absent; MATCH_ID remains uniquely resolved.
    for i in reversed(range(30)):
        ddl=ddl.replace(f'S{i} VARCHAR2'.encode(),f'OTHER{i} VARCHAR2'.encode())
    files,_=render(docs[:-1]+[(filename,ddl)])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['binding_issues']=={'missing':sorted(f'S{i}' for i in range(30)),'ambiguous':[]}
    assert ticket['reason']=='COLUMN_MISSING_OR_AMBIGUOUS'
