"""Synthetic Oracle dictionary evidence. No private names, rows, or live connection."""
import json

import pytest

from fox.forms_query_action import MEMBER
from fox.forms_query_metadata import _decode,read_snapshot,ContractError
from test_query_action import example
from test_query_preview import render


def fixture(decision='REVIEW_REQUIRED',rename=False):
    docs,filename,_=example(rename=rename)
    files,_=render(docs)
    need=json.loads(files[MEMBER])['groups'][0]['requirements']
    op=need['operation_id']
    context=f'{op} LAB 20261221120000'
    rows=['-- FOX-META-1 '+context+' '+decision]
    cols=[['BILL_ID' if rename else 'IDENTIFIER','STATE'],['OPTIONAL_KEY','ORIGIN'],
          ['BILL_REF' if rename else 'CODE','LOCATION','FLAG']]
    for slot,(name,columns) in enumerate(zip(need['tables'],cols,strict=True),1):
        physical=name if '.' in name else 'LAB.'+name
        for i,column in enumerate(columns,1):
            rows.append(f'-- FIELD {context} {slot} {i}/{len(columns)} {physical} {column} B20 Y P')
    rows.append('-- END '+op)
    return docs,filename,need,rows


def raw(lines):
    return ('\r\n'.join(lines)+'\r\n').encode()


@pytest.mark.parametrize('renamed',[False,True])
@pytest.mark.parametrize('decision,reason',[
    ('REVIEW_REQUIRED','OWNER_REVIEW_REQUIRED'),('SHARED_REQUIRED','SHARED_STAGE_REQUIRED'),
    ('PRIVATE_TEST_CONFIRMED',None)])
def test_roundtrip_and_private_decision(renamed,decision,reason):
    docs,name,need,lines=fixture(decision,renamed)
    files,_=render(docs+[(name,raw(lines))])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket.get('reason')==reason
    assert ticket['snapshot']['owner_verified_by_fox'] is False
    assert len(ticket['projected_owners'])==4
    assert ('page_id' in ticket)==(reason is None)
    assert 'binding_issues' not in ticket
    sql=files[need['metadata_query']].decode()
    assert sql.count(';')==1 and sql.endswith('order by slot_no, pos;\n')
    assert sql.count('join all_tab_cols')==1 and sql.count('select evidence from lines')==1
    assert need['operation_id'] in sql and ':fox_operation' not in sql
    assert (':fox_owner_1' in sql) != renamed
    assert not any(x in sql.upper() for x in ('EXECUTE IMMEDIATE','DATA_DEFAULT','TRIGGER_BODY','CONNECT ','DROP ','COMMIT;'))
    assert not any(x in files['fox-package/supporting-schema.sql'] for x in [b'LAB.',b'-- FIELD'])
    if reason:
        assert not any('fox_join_' in k for k in files)


@pytest.mark.parametrize('renamed',[False,True])
def test_returned_metadata_binding_issues(renamed):
    docs,name,need,rows=fixture('PRIVATE_TEST_CONFIRMED',renamed)
    evidence=raw(rows).replace(b'ORIGIN B20',b'UNRELATED B20')
    evidence=evidence.replace(b'OPTIONAL_KEY B20',b'STATE B20')
    files,_=render(docs+[(name,evidence)])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['reason']=='COLUMN_MISSING_OR_AMBIGUOUS'
    assert ticket['status']=='preview_only'
    assert ticket['binding_issues']=={'missing':['OPTIONAL_KEY','ORIGIN'],'ambiguous':['STATE']}
    assert not any('fox_join_' in k for k in files)
    assert b'FOX_QL_' not in files['fox-package/supporting-schema.sql']


def test_invalid_returned_metadata_has_no_binding_evidence():
    docs,name,need,rows=fixture('PRIVATE_TEST_CONFIRMED')
    files,_=render(docs+[(name,raw(rows[:-1]))])
    ticket,=json.loads(files[MEMBER])['groups']
    assert ticket['status']=='preview_only'
    assert ticket['reason']!='COLUMN_MISSING_OR_AMBIGUOUS'
    assert 'binding_issues' not in ticket


def test_broken_input():
    _,_,need,rows=fixture('PRIVATE_TEST_CONFIRMED',True)
    for broken in [rows[:-1],rows[:1]+rows[2:],rows[:3]+rows[4:],rows[:5]+rows[6:],
                   rows[:1]+[rows[1]]+rows[1:],rows+['select 1 from dual;'],rows[::-1]]:
        with pytest.raises(ContractError):
            read_snapshot(raw(broken),need)
    for before,after in [('202612','202606'),(' LAB ',' OTHER '),('LAB.WAYBILLS','OTHER.WAYBILLS'),
                         ('1/2','1/1'),('B20','B4001'),('B20','UNSUPPORTED'),('B20','N3:-1'),
                         ('BILL_ID','"Quoted"'),('BILL_ID','STATE'),('BILL_ID','A;DROP'),
                         (need['operation_id'],'0'*64),('PRIVATE_TEST_CONFIRMED','APPROVED')]:
        changed=raw(rows).replace(before.encode(),after.encode(),1)
        assert changed!=raw(rows)
        with pytest.raises(ContractError):
            read_snapshot(changed,need)


def test_type_bounds_and_virtual_projection():
    assert [_decode(s) for s in ('B10','C10','D','N','N10:2','N2:0')]==[
        'VARCHAR2(10 BYTE)','VARCHAR2(10 CHAR)','DATE','NUMBER','NUMBER(10,2)','NUMBER(2,0)']
    for bad in ('B0','C0002','N39:0','N5:6','N4:-1','TIMESTAMP','N*:3'):
        with pytest.raises(ContractError):
            _decode(bad)
    docs,name,need,rows=fixture('PRIVATE_TEST_CONFIRMED')
    files,_=render(docs+[(name,raw(rows).replace(b'FLAG B20 Y P',b'FLAG B20 Y V'))])
    assert json.loads(files[MEMBER])['groups'][0]['reason']=='VIRTUAL_TARGET'
