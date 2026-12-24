"""Synthetic dictionary probes, not live APEX or Oracle acceptance."""
from contextlib import closing
from copy import deepcopy
import hashlib
import json
import re
import sqlite3
from io import BytesIO
from zipfile import ZipFile

import pytest

from fox import apex_sql, forms_setup_check as check
from fox.prototype_export_only import _members, _zip
from fox.xml_mapping import _check_candidate
from test_xml_mapping import generate
from test_xml_mapping_web import client, installed_compiler, finish, connection
from test_source_history_api import settings, no_external_actions
from test_apex_sql import ready_bundle


def report(names):
    files = {check.SCHEMA: ''.join(f'CREATE TABLE {name} (N NUMBER);\n' for name in names).encode(),
             'fox-package/README.md': b'original'}
    metadata = {}
    check.attach(files, metadata)
    assert check.verified(files, metadata) == len(names)
    return files[check.CHECK].decode()


def test_multiple_conflicts_and_wrong_owner():
    names = ['FOX_NATIVE_' + f'{i:019X}' for i in range(54)]
    sql = report(names)
    assert sql.count(';') == 1
    assert not re.search(r'\b(INSERT|CREATE|ALTER|DROP|UPDATE|DELETE|MERGE|COMMIT|EXECUTE)\b', sql, re.I)
    assert set(re.findall(r"'(FOX_\w+)'", sql)) == set(names)
    with closing(sqlite3.connect(':memory:')) as db:
        context = {'SESSION_USER':'LAB', 'CURRENT_SCHEMA':'LAB'}
        db.create_function('SYS_CONTEXT', 2, lambda _, name: context[name])
        db.execute("attach ':memory:' as SYS")
        db.execute('create table SYS.DUAL (dummy text)')
        db.execute("insert into SYS.DUAL values ('X')")
        db.execute('create table SYS.USER_OBJECTS (object_name text)')
        db.execute("insert into SYS.USER_OBJECTS values ('OTHER')")
        assert db.execute(sql).fetchone() == ('NO NAME CONFLICTS','LAB','LAB',54,0,None)
        context['CURRENT_SCHEMA']='DIFFERENT'
        assert db.execute(sql).fetchone()[0].startswith('STOP:')
        context['CURRENT_SCHEMA']='LAB'
        db.executemany('insert into SYS.USER_OBJECTS values (?)', [(names[1],),(names[5],),(names[1],)])
        db.execute('pragma query_only=on')
        result = db.execute(sql).fetchone()
        assert result[0].startswith('STOP:') and result[4:] == (2,names[1])


@pytest.mark.parametrize('unrecognized', [b'', b'-- no tables\n', b'CREATE TABLE PRIVATE_NAME (N NUMBER);',
    b'CREATE TABLE FOX_NATIVE_AAAAAAAAAAAAAAAAAAA (N NUMBER);\nCREATE VIEW OTHER AS SELECT 1 FROM DUAL;',
    b'CREATE TABLE FOX_NATIVE_AAAAAAAAAAAAAAAAAAA (N NUMBER);\nDROP TABLE OTHER;'])
def test_no_incomplete_or_untrusted_inventory(unrecognized):
    files = {check.SCHEMA: unrecognized}
    meta = {}
    check.attach(files, meta)
    assert check.CHECK not in files and check.verified(files, meta) is None


def test_every_generated_table_type_supported():
    widths = {'NATIVE':19,'QL':20,'QR':20,'QG':20,'REF':20,'RD':18,'RC':18,'CD':18,
              'WD':18,'WS':18,'WC':18,'WL':18}
    names = ['FOX_' + tag + '_' + 'A'*width for tag,width in widths.items()]
    assert all(name in report(names) for name in names)


def test_check_tied_to_exact_schema_and_candidate():
    package, _ = generate()
    files = _members(package)
    meta = json.loads(files['fox-package/metadata.json'])
    assert check.verified(files, meta) == 1
    for member in [check.SCHEMA,check.CHECK]:
        damaged = dict(files)
        damaged[member] += b'\n'
        with pytest.raises(ValueError):
            check.verified(damaged, meta)
        with pytest.raises(ValueError):
            _check_candidate(_zip(damaged))
    changed = deepcopy(meta)
    changed['setup_check']['tables']=True
    with pytest.raises(ValueError):
        check.verified(files, changed)


def test_authenticated_preflight_never_queues_a_build(client, monkeypatch):
    monkeypatch.delenv('FOX_SQL_ENABLED', raising=False)
    c, root, pid, _, run = finish(client)
    assert run['setup_table_count'] == 1 and 'apex_sql' not in run
    endpoint = run['download_url'].removesuffix('download')+'check-setup.sql'
    with connection(root)() as db:
        before = list(db.iterdump())
    response = c.get(endpoint)
    assert response.status_code == 200
    assert response.headers['x-fox-sha256'] == hashlib.sha256(response.content).hexdigest()
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['cache-control'] == 'no-store'
    assert response.content == _members(c.get(run['download_url']).content)[check.CHECK]
    with connection(root)() as db:
        assert before == list(db.iterdump())
    assert c.get(endpoint.replace(pid,'other')).status_code == 404
    path = apex_sql.jobs.job_path(root,run['id'])/'xml-mapping/apexlang.zip'
    path.write_bytes(path.read_bytes()+b'changed')
    assert c.get(endpoint).status_code == 409
    c.cookies.clear()
    assert c.get(endpoint).status_code == 401


def test_previous_output_never_acquires_new_setup_files(client, monkeypatch):
    # Save an old-layout run, then restore the current implementation before
    # reopening it through the real retained reader.
    with monkeypatch.context() as scoped:
        scoped.setattr(check, 'attach', lambda files, metadata: None)
        c, _, _, run, url = ready_bundle(client, scoped)
        original = c.get(url+'/bundle.zip').content
    assert 'setup_table_count' not in run
    assert c.get(run['download_url'].removesuffix('download')+'check-setup.sql').status_code == 404
    assert c.get(url+'/bundle.zip').content == original
    with ZipFile(BytesIO(original)) as archive:
        assert 'check-setup.sql' not in archive.namelist()
        assert b'check-setup.sql' not in archive.read('README.txt')
