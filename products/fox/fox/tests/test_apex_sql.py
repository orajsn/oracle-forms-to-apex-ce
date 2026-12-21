"""No live credentials, cloud, Oracle writes or customer source."""
import json
import sqlite3
from io import BytesIO
from zipfile import ZipFile

import pytest

from fox import apex_sql as sql
from test_xml_mapping_web import client, installed_compiler, connection, finish
from test_source_history_api import settings, no_external_actions


def prepared(client,monkeypatch):
    monkeypatch.setenv('FOX_SQL_ENABLED','1')
    c,root,pid,_,run=finish(client)
    assert run['apex_sql']=={'state':'available'}
    endpoint=run['download_url'].removesuffix('/download')+'/apex-sql'
    return c,root,pid,run,endpoint,dict(package_sha256=run['package_sha256'],create_build_app=True)


def built(path):
    native=(path/'native.zip').read_bytes()
    with ZipFile(BytesIO(native)) as z:
        assert 'application.apx' in z.namelist()
        assert not any(n.startswith('fox-package/') for n in z.namelist())
    raw=b"wwv_flow_imp.import_begin (p_default_application_id=>123); wwv_flow_imp_page.create_page(); wwv_flow_imp.import_end();"
    sql.write_once(path/'application.sql',raw)
    sql.write_once(path/'build.json',sql.jobs.encoded(dict(app_id=123,apex_version='26.1.6',
        sql_sha256=sql.jobs.sha(raw),native_sha256=sql.jobs.sha(native))))


def test_one_request_and_immutable_files(client,monkeypatch):
    c,root,pid,run,url,body=prepared(client,monkeypatch)
    app=url+'/application.sql'
    assert c.get(app).status_code==409
    assert c.post(url,json={**body,'create_build_app':False}).status_code==409
    assert c.post(url,json={**body,'package_sha256':'a'*64}).status_code==409
    assert c.post(url,json=body).json()==c.post(url,json=body).json()=={'state':'queued'}
    db=connection(root)
    assert sql.process(db,root,built)
    assert not sql.process(db,root,built)
    status=c.post(url,json=body).json()
    assert status['state']=='ready' and status['app_id']==123
    assert c.get(url.removesuffix('/apex-sql')).json()['apex_sql']==status
    r=c.get(app)
    assert r.status_code==200 and r.headers['content-disposition'].endswith('"f123.sql"')
    assert r.headers['x-fox-sha256']==sql.jobs.sha(r.content)==status['sha256']
    assert r.content==c.get(app).content
    with ZipFile(BytesIO(c.get(run['download_url']).content)) as z:
        assert c.get(url+'/supporting-schema.sql').content==z.read(sql.SCHEMA)
    assert c.get(url+'/sample-data.sql').status_code==409
    assert c.get(app.replace(pid,'wrongproject')).status_code==404
    assert c.get(url+'/receipt.json').status_code==404
    (sql.location(root,run)/'application.sql').write_bytes(b'wrong')
    assert c.get(app).status_code==409
    assert c.post(url,json=body).json()['state']=='attention'
    assert c.get(run['download_url']).status_code==200
    c.cookies.clear()
    assert c.get(app).status_code==c.post(url,json=body).status_code==401


def test_failed_build_stays_closed(client,monkeypatch):
    c,root,pid,run,url,body=prepared(client,monkeypatch)
    assert c.post(url,json=body).status_code==202
    def stop(path):
        raise RuntimeError('possible import')
    assert sql.process(connection(root),root,stop)
    assert c.post(url,json=body).json()['state']=='attention'
    assert not sql.process(connection(root),root,built)
    assert c.get(url+'/application.sql').status_code==409


def test_interrupted_claim_is_not_retried(client,monkeypatch):
    c,root,pid,run,url,body=prepared(client,monkeypatch)
    assert c.post(url,json=body).status_code==202
    db=connection(root)
    def crash(path):
        raise SystemExit()
    with pytest.raises(SystemExit):
        sql.process(db,root,crash)
    sql.interrupted(db)
    assert c.post(url,json=body).json()['state']=='attention'
    assert not sql.process(db,root,built)


def test_disabled_by_default(client,monkeypatch):
    monkeypatch.delenv('FOX_SQL_ENABLED',raising=False)
    c,root,pid,_,run=finish(client)
    assert 'apex_sql' not in run
    assert c.post(run['download_url'].replace('/download','/apex-sql'),
                  json=dict(package_sha256=run['package_sha256'],create_build_app=True)).status_code==409
