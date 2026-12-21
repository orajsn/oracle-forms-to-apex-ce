"""Invented modules: exercise actual compiler and read-only SQL, not an APEX import."""
import json
import sqlite3
from contextlib import closing
from xml.etree import ElementTree as ET

import pytest
from fox.forms_query_refresh import parse_refresh, MEMBER
from fox.forms_native_plan import POLICY_ID
from fox.prototype_export_only import _members
from fox.xml_mapping import generate_xml_package


def body(reset='delete', schema='', extra=True):
    target = schema + 'WORKSET'
    clear = ('delete from ' + target if reset == 'delete' else
             "forms_ddl('truncate table " + target + "')")
    filters = " and ORIGIN is not null and STATE = 'a'" if extra else ''
    return (f"begin {clear}; commit; insert into {target} (CODE,LOCATION,FLAG) "
            f"select IDENTIFIER,ORIGIN,STATE from {schema}ORDERS, {schema}LOCATIONS "
            f"where IDENTIFIER = :SHIP.CODE and IDENTIFIER = OPTIONAL_KEY(+){filters}; "
            "commit; execute_query; end;")


def module(name, scripts, rename=False):
    root = ET.Element('FormModule', Name=name)
    block = ET.SubElement(root,'Block',Name='SHIP', DatabaseBlock='true',
                          QueryDataSourceType='Table',QueryDataSourceName='WORKSET')
    for index, column in enumerate(('CODE','LOCATION','FLAG')):
        item = ET.SubElement(block,'Item',Name=column,ColumnName=column,ItemType='Text Item',
                             DatabaseItem='true',DataType='Char',MaximumLength='20')
        if index < len(scripts):
            ET.SubElement(item,'Trigger',Name='KEY-EXEQRY',TriggerText=scripts[index])
    raw = ET.tostring(root)
    if rename:
        for old,new in [(b'SHIP',b'PARCEL'),(b'CODE',b'BILL_REF'),(b'WORKSET',b'TEMP_SET'),
                        (b'IDENTIFIER',b'BILL_ID'),(b'ORDERS',b'WAYBILLS')]:
            raw = raw.replace(old,new)
    return (name+'.xml',raw)


def render(docs):
    package, report = generate_xml_package(docs,'preview','Review',POLICY_ID)
    return _members(package), report


@pytest.mark.parametrize('mutation',[
    ('delete from WORKSET','delete from WORKSET where CODE=:CODE'),
    ('delete from WORKSET','delete from OTHER'),
    ('execute_query;', 'execute_query; commit;'),
    ('ORIGIN,STATE','ORIGIN,USER'), ('IDENTIFIER,ORIGIN','IDENTIFIER+1,ORIGIN'),
    ('OPTIONAL_KEY(+)','OPTIONAL_KEY'),('and STATE', 'or STATE'),
    ('begin', 'begin update OTHER set X=1;'), ('commit;', ''),
    ('ORIGIN,STATE','STATE,STATE'), ('and STATE', 'and MISSING'),
    ('end;', 'end; -- ok\n execute immediate something;'),
    ('from ORDERS','from WORKSET'), ('CODE,LOCATION','CODE,CODE'),
])
def test_unsafe_or_incomplete_grammar(mutation):
    with pytest.raises(ValueError):
        parse_refresh(body().replace(*mutation))


@pytest.mark.parametrize('reset,schema,extra,rename',[
    ('delete','LAB.',False,True),('truncate','',True,False),
    ('truncate','LAB.',True,True),('delete','',True,False)])
def test_exact_callers_safe_refresh_and_interleaved_keys(reset,schema,extra,rename,tmp_path):
    src = body(reset,schema,extra)
    docs = [module('DELIVERY',[src,src,src.replace('execute_query;', 'execute_query; commit;')], rename)]
    files,report = render(docs)
    groups = json.loads(files[MEMBER])['groups']
    assert len(groups)==1
    group = groups[0]
    assert len({c['unit'] for c in group['callers']})==2
    assert group['pattern']['clear']==reset and not group['whole_trigger_converted']
    assert group['pattern']['schema_resolution_pending']==bool(schema)
    assert group['key_item']==('BILL_REF' if rename else 'CODE')
    assert files['fox-package/sources/'+docs[0][0]]==docs[0][1]
    assert len(report['mapping_ledger']['code_units'])==3
    assert not any(u['status']=='generated_wired_adapted' for u in report['mapping_ledger']['code_units'])
    assert sum(g['reason']=='synthetic_refresh_partial' for g in report['gap_report']['gaps'])==2
    q=group['report_sql']
    assert q in files[group['page_file']].decode().replace(' '*16,'')
    assert b'Query preview' in files[group['entry']]
    assert all(word not in q.upper() for word in ['DELETE','INSERT','TRUNCATE','COMMIT','WORKSET','EXECUTE_QUERY','ORDERS'])
    db=tmp_path/'catalog.db'
    with closing(sqlite3.connect(db)) as a, closing(sqlite3.connect(db)) as b:
        table=group['synthetic_table']
        names=','.join(f['column']+' text' for f in group['visible_columns'])
        a.execute(f'create table {table}({names})')
        rows=[('A','East','a'),('A','East','a'),('A','West','A'),
              ('A',None,'a'),('B','Other','a'),("X'Y",'Quote','a')]
        a.executemany(f'insert into {table} values(?,?,?)',rows);a.commit()
        for c in [a,b]:
            c.create_function('LENGTHB',1,lambda s:len(s.encode()) if s is not None else None)
            c.execute('pragma query_only=ON')
        def read(c,key):
            return c.execute(q,{'P9100_KEY':key}).fetchall()
        expected=rows[:2] if extra else rows[:4]
        assert read(a,'A')==expected and read(b,'B')==[rows[4]]
        assert read(a,None)==[] and read(a,'missing')==[]
        assert read(b,"X'Y")==[rows[5]] and read(a,'A')==expected
        assert a.execute(f'select * from {table}').fetchall()==rows


def test_ownership_and_distinct_groups():
    standard=body()
    for bad in (standard.replace(':SHIP.CODE',':OTHER.CODE'),standard.replace(':SHIP.CODE',':SHIP.FLAG')):
        assert MEMBER not in render([module('DEMO',[bad,bad])])[0]
    assert MEMBER not in render([module('FIRST',[standard]),module('SECOND',[standard])])[0]
    files,_=render([module('FIRST',[standard]*2),module('SECOND',[standard]*2)])
    groups=json.loads(files[MEMBER])['groups']
    for key in ('page_id','operation_id','synthetic_table','source_module_id'):
        assert len({g[key] for g in groups})==2
