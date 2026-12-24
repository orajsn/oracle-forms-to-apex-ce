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


def test_selected_details_in_authenticated_result_and_both_handoffs(client, monkeypatch):
    from test_forms_selected_details import source
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    c, root, _, _, run = finish(client, source(reverse=True)[0])
    action, = run['generated_actions']
    assert action == dict(kind='selected_detail_filter', form='MATCHING_ROWS', screen='LINES',
                          field='LINK_ITEM', related_screen='BATCH', related_field='DISPLAY_KEY',
                          page=action['page'], destination=action['destination'])
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    assert c.post(endpoint, json=dict(package_sha256=run['package_sha256'], create_build_app=True)).status_code == 202
    assert sql.process(connection(root), root, built)  # simulated APEX builder
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['generated_actions'] == [action]
    for url, member in [(run['download_url'], 'fox-package/README.md'), (endpoint + '/bundle.zip', 'README.txt')]:
        with ZipFile(BytesIO(c.get(url).content)) as archive:
            notes = archive.read(member).decode()
            assert f"MATCHING_ROWS / page {action['page']}: Choose parent" in notes
            assert f"Page {action['destination']} shows only LINES.LINK_ITEM matching BATCH.DISPLAY_KEY" in notes
            assert 'not runtime verified or business accepted' in notes


def test_generated_samples_link_search_to_both_actions_and_download(client, monkeypatch):
    from test_forms_linked_samples import source
    from test_xml_mapping_web import publish_prepared_fixture
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    # Staging DML requires preparation provenance. Model only the hosted extractor.
    publish_prepared_fixture(client, source()[0])
    c, root, _, _, run = finish(client, [])
    assert {a['kind']: a['example_keys'] for a in run['generated_actions']} == {
        'parent_detail_total': 'ABD', 'selected_detail_filter': 'ABD'}
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    request = dict(package_sha256=run['package_sha256'], create_build_app=True)
    assert c.post(endpoint, json=request).status_code == 202
    assert sql.process(connection(root), root, built)
    with ZipFile(BytesIO(c.get(endpoint + '/bundle.zip').content)) as setup:
        notes = setup.read('README.txt').decode()
        assert 'try A, B and D: expect totals 10, 25 and 0' in notes
        assert 'try A, B and D: expect 2, 1 and 0 matching rows' in notes
        samples = setup.read('sample-data.sql')
        assert b'-- Linked synthetic details' in samples
        assert samples == c.get(endpoint + '/sample-data.sql').content
        with ZipFile(BytesIO(c.get(run['download_url']).content)) as package:
            assert samples == package.read(sql.SAMPLE)
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['generated_actions'] == run['generated_actions']


def test_saved_amount_editor_guide_matches_real_generated_pages(client, monkeypatch):
    from test_forms_saved_amount import source
    from test_xml_mapping_web import publish_prepared_fixture
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    publish_prepared_fixture(client, source()[0])
    c, root, _, _, run = finish(client, [])
    total, = [a for a in run['generated_actions'] if a['kind'] == 'parent_detail_total']
    assert all('edit' not in a for a in run['generated_actions'] if a['kind'] != 'parent_detail_total')
    with ZipFile(BytesIO(c.get(run['download_url']).content)) as package:
        op, = json.loads(package.read('fox-package/saved-amounts.json'))['generated_operations']
        assert total['edit'] == {'details': op['entry_page_id'], 'editor': op['page_id']}
        assert b'Edit amount' in package.read(op['entry_file'])
        assert b'Save amount' in package.read(op['page_file'])
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    request = dict(package_sha256=run['package_sha256'], create_build_app=True)
    assert c.post(endpoint, json=request).status_code == 202
    assert sql.process(connection(root), root, built)
    with ZipFile(BytesIO(c.get(endpoint + '/bundle.zip').content)) as archive:
        readme = archive.read('README.txt').decode()
        assert f"Open related records on page {op['entry_page_id']}" in readme
        assert f"On page {op['page_id']}, change" in readme
        assert 'Save amount' in readme and 'synthetic test data only' in readme


def test_related_text_editor_reopens_with_matching_setup_guide(client, monkeypatch):
    from test_forms_saved_text import source
    from test_xml_mapping_web import publish_prepared_fixture
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    publish_prepared_fixture(client, source()[0])
    c, root, _, _, run = finish(client, [])
    guide, = run['saved_text_edits']
    assert guide['examples'] is True and guide['field'] == 'NOTE_TEXT' and guide['max_bytes'] == 30
    assert run['generated_units'] == 0  # no trigger credit for an adapted editor
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    assert c.post(endpoint, json=dict(package_sha256=run['package_sha256'], create_build_app=True)).status_code == 202
    assert sql.process(connection(root), root, built)
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['saved_text_edits'] == [guide]
    for url, member in [(run['download_url'], 'fox-package/README.md'), (endpoint + '/bundle.zip', 'README.txt')]:
        with ZipFile(BytesIO(c.get(url).content)) as z:
            notes = z.read(member).decode()
            assert f"On page {guide['details']}, choose Edit text" in notes
            assert f"On page {guide['editor']}, change NOTES.NOTE_TEXT" in notes
            assert 'Save text' in notes and '30 bytes' in notes and 'key A (two details)' in notes


def test_two_prepared_forms_one_download_and_both_start_pages(client, monkeypatch):
    from test_project_switcher import sources
    from test_xml_mapping_web import publish_prepared_fixture
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    for doc in sources():
        publish_prepared_fixture(client, [doc])
    c, root, _, _, run = finish(client, [])
    assert {m['label'] for m in run['project_forms']} == {'NOTE_FORM', 'AMOUNT_FORM'}
    assert len(run['saved_text_edits']) == 1 and any('edit' in a for a in run['generated_actions'])
    paths = [a['matching_parent'] for a in run['query_actions']]
    assert {p['kind'] for p in paths} == {'amount', 'text'}
    assert {p['kind']: p.get('other_details') for p in paths} == {'amount': 1, 'text': None}
    assert len({p['page'] for p in paths}) == 2
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    assert c.post(endpoint, json=dict(package_sha256=run['package_sha256'], create_build_app=True)).status_code == 202
    assert sql.process(connection(root), root, built)
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['project_forms'] == run['project_forms']
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['query_actions'] == run['query_actions']
    for url, member in [(run['download_url'], 'fox-package/README.md'), (endpoint + '/bundle.zip', 'README.txt')]:
        with ZipFile(BytesIO(c.get(url).content)) as z:
            for route in paths:
                assert f"Open matching parents (page {route['page']})" in z.read(member).decode()
                assert f"Edit {route['kind']} (page {route['editor']})" in z.read(member).decode()
            notes = z.read(member).decode()
            assert notes.count('choose Other details for more read-only reports on that parent (1)') == 1
            for module in run['project_forms']:
                assert f"{module['label']}: page {module['page']}" in notes


def test_saved_dropdowns_and_setup_notes_match_native_choices(client, monkeypatch):
    from test_query_choices import choice_doc
    from test_xml_mapping_web import publish_prepared_fixture
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    publish_prepared_fixture(client, [choice_doc()])
    c, root, _, _, run = finish(client, [])
    query, = run['query_actions']
    assert len(query['choices']) == 2 and run['generated_units'] == 0
    for field in query['choices']:
        assert field == dict(label=field['label'], options=2, first='Open', second='Closed')
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    assert c.post(endpoint, json=dict(package_sha256=run['package_sha256'], create_build_app=True)).status_code == 202
    assert sql.process(connection(root), root, built)
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['query_actions'] == [query]
    for url, member in [(run['download_url'], 'fox-package/README.md'), (endpoint + '/bundle.zip', 'README.txt')]:
        with ZipFile(BytesIO(c.get(url).content)) as z:
            notes = z.read(member).decode()
            assert f"Run query {query['page']}: optional filters" in notes
            assert notes.count('Open (two rows), then Closed (no rows)') == 2
            assert 'Keep Closed and try B (one row)' in notes


def test_reference_lookup_reopens_with_matching_setup_and_catalog(client, monkeypatch):
    from test_query_reference_lists import reference_doc
    from test_xml_mapping_web import publish_prepared_fixture
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    publish_prepared_fixture(client, [reference_doc()])
    c, root, _, _, run = finish(client, [])
    query, = run['query_actions']
    guide, = query['reference_lists']
    assert set(guide) == {'label'} and guide['label']
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    assert c.post(endpoint, json=dict(package_sha256=run['package_sha256'], create_build_app=True)).status_code == 202
    assert sql.process(connection(root), root, built)
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['query_actions'] == [query]
    with ZipFile(BytesIO(c.get(run['download_url']).content)) as package:
        ticket, = json.loads(package.read('fox-package/query-actions.json'))['groups']
        ref, = ticket['reference_lists']
        assert guide['label'] == ref['label']
        assert ref['lov_sql'].encode() in package.read(ticket['page_file'])
        assert 'synthetic reference lists for ' + guide['label'] in package.read('fox-package/README.md').decode()
    with ZipFile(BytesIO(c.get(endpoint + '/bundle.zip').content)) as setup:
        assert 'synthetic reference lists for ' + guide['label'] in setup.read('README.txt').decode()
        assert f"CREATE TABLE {ref['table']} (".encode() in setup.read('supporting-schema.sql')
        assert setup.read('sample-data.sql').count(f"insert into {ref['table']} ".encode()) == 2
        assert b'SOME_DIRECTORY' not in setup.read('sample-data.sql')


@pytest.mark.parametrize('kind', ['draft', 'rate'])
def test_workspace_starters_in_both_downloads_and_reopen(client, monkeypatch, kind):
    from test_workspace_examples import draft_source, rate_source
    from test_xml_mapping_web import publish_prepared_fixture
    monkeypatch.setenv('FOX_SQL_ENABLED', '1')
    publish_prepared_fixture(client, rate_source() if kind == 'rate' else draft_source())
    c, root, _, _, run = finish(client, [])
    guide, = run['workspace_examples']
    assert guide['kind'] == kind and 'tables' not in guide
    assert guide['catalog_count'] == (3 if kind == 'rate' else 0)
    endpoint = run['download_url'].removesuffix('/download') + '/apex-sql'
    assert c.post(endpoint, json=dict(package_sha256=run['package_sha256'], create_build_app=True)).status_code == 202
    assert sql.process(connection(root), root, built)
    assert c.get(endpoint.removesuffix('/apex-sql')).json()['workspace_examples'] == [guide]
    with ZipFile(BytesIO(c.get(run['download_url']).content)) as archive:
        samples = archive.read(sql.SAMPLE)
        assert b'Try a parent-linked workflow' in archive.read('fox-package/README.md')
    with ZipFile(BytesIO(c.get(endpoint + '/bundle.zip').content)) as setup:
        assert setup.read('sample-data.sql') == samples
        assert f"Page {guide['parent_page']}: open related records" in setup.read('README.txt').decode()
        assert b'Try A for two matches' not in setup.read('README.txt')


def test_one_request_and_immutable_files(client,monkeypatch):
    c,root,pid,run,url,body=prepared(client,monkeypatch)
    app=url+'/application.sql'
    assert c.get(app).status_code==409
    assert c.get(url+'/bundle.zip').status_code==409
    assert c.post(url,json={**body,'create_build_app':False}).status_code==409
    assert c.post(url,json={**body,'package_sha256':'a'*64}).status_code==409
    assert c.post(url,json=body).json()==c.post(url,json=body).json()=={'state':'queued'}
    assert c.get(url+'/bundle.zip').status_code==409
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
    status_read(c,root,run,url,'attention')
    assert not sql.process(connection(root),root,built)
    assert c.get(url+'/application.sql').status_code==409
    assert c.get(url+'/bundle.zip').status_code==409


def test_builder_replacing_native_input_cannot_publish_or_retry(client,monkeypatch):
    c,root,_,run,url,body=prepared(client,monkeypatch)
    assert c.post(url,json=body).status_code==202
    def replace(path):
        built(path)
        (path/'native.zip').write_bytes(b'not the input used for the receipt')
    assert sql.process(connection(root),root,replace)
    status_read(c,root,run,url,'attention')
    assert not sql.process(connection(root),root,built)
    assert c.get(url+'/application.sql').status_code==409
    assert c.get(url+'/bundle.zip').status_code==409


def test_interrupted_claim_is_not_retried(client,monkeypatch):
    c,root,pid,run,url,body=prepared(client,monkeypatch)
    assert c.post(url,json=body).status_code==202
    db=connection(root)
    def crash(path):
        raise SystemExit()
    with pytest.raises(SystemExit):
        sql.process(db,root,crash)
    assert c.get(url+'/bundle.zip').status_code==409
    sql.interrupted(db)
    assert c.post(url,json=body).json()['state']=='attention'
    status_read(c,root,run,url,'attention')
    assert not sql.process(db,root,built)
    assert c.get(url+'/bundle.zip').status_code==409


def test_disabled_by_default(client,monkeypatch):
    monkeypatch.delenv('FOX_SQL_ENABLED',raising=False)
    c,root,pid,_,run=finish(client)
    assert 'apex_sql' not in run
    assert c.get(run['download_url'].replace('/download','/apex-sql/bundle.zip')).status_code==409
    assert c.post(run['download_url'].replace('/download','/apex-sql'),
                  json=dict(package_sha256=run['package_sha256'],create_build_app=True)).status_code==409


def ready_bundle(client, monkeypatch, sample=False):
    if sample:
        from test_query_action import example
        from test_xml_mapping_web import publish_prepared_fixture
        monkeypatch.setenv('FOX_SQL_ENABLED', '1')
        docs, _, _ = example()
        publish_prepared_fixture(client, docs)
        c, root, pid, _, run = finish(client, [])
        url = run['download_url'].removesuffix('/download')+'/apex-sql'
        body = dict(package_sha256=run['package_sha256'], create_build_app=True)
    else:
        c, root, pid, run, url, body = prepared(client, monkeypatch)
    assert c.post(url, json=body).status_code == 202
    assert sql.process(connection(root), root, built)
    assert c.get(url.removesuffix('/apex-sql')).json()['apex_sql']['state'] == 'ready'
    return c, root, pid, run, url


@pytest.mark.parametrize('sample', [False, True])
def test_setup_bundle_matches_saved_run_and_is_readonly(client, monkeypatch, sample):
    c, root, pid, run, url = ready_bundle(client, monkeypatch, sample)
    def forbidden(*args, **kwargs):
        pytest.fail('Downloading saved setup must not submit, build or compile')
    monkeypatch.setattr(sql, 'submit', forbidden)
    monkeypatch.setattr(sql, 'process', forbidden)
    monkeypatch.setattr(sql.jobs.xml_mapping, 'validate_xml_package', forbidden)
    monkeypatch.setattr(sql.jobs.xml_mapping, 'validate_offline', forbidden)
    job = sql.jobs.job_path(root, run['id'])
    before = {str(p): p.read_bytes() for p in job.rglob('*') if p.is_file()}
    with connection(root)() as db:
        rows_before = list(db.iterdump())
    response = c.get(url+'/bundle.zip')
    assert response.status_code == 200, response.text
    assert response.headers['content-type'].split(';')[0] == 'application/zip'
    assert response.headers['content-disposition'].endswith(f'"{run["id"]}-APEX-setup.zip"')
    assert response.headers['cache-control'] == 'no-store'  # Global FOX API policy.
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['x-fox-sha256'] == sql.jobs.sha(response.content)
    assert c.get(url+'/bundle.zip').content == response.content
    with ZipFile(BytesIO(response.content)) as archive:
        expected = {'f123.sql', 'supporting-schema.sql', 'README.txt', 'remediation.txt', 'manifest.json', 'check-setup.sql'}
        if sample:
            expected.add('sample-data.sql')
        assert set(archive.namelist()) == expected
        assert len(archive.namelist()) == len(expected)  # No duplicate members or source attachments.
        assert archive.testzip() is None
        manifest = json.loads(archive.read('manifest.json'))
        assert manifest == dict(schema_version=1, run_id=run['id'], app_id=123,
            apex_version='26.1.6', package_sha256=run['package_sha256'],
            source_sha256=run['source_hash'], runtime_verified=False, business_accepted=False,
            files={name: sql.jobs.sha(archive.read(name)) for name in expected-{'manifest.json'}})
        assert archive.read('f123.sql') == c.get(url+'/application.sql').content
        assert archive.read('supporting-schema.sql') == c.get(url+'/supporting-schema.sql').content
        with ZipFile(BytesIO(c.get(run['download_url']).content)) as package:
            assert archive.read('supporting-schema.sql') == package.read(sql.SCHEMA)
            assert (sql.SAMPLE in package.namelist()) is sample
            if sample:
                assert archive.read('sample-data.sql') == package.read(sql.SAMPLE)
                assert archive.read('sample-data.sql') == c.get(url+'/sample-data.sql').content
        readme = archive.read('README.txt').decode()
        assert readme.index('check-setup.sql') < readme.index('supporting-schema.sql')
        assert archive.read('check-setup.sql') == c.get(run['download_url'].removesuffix('download')+'check-setup.sql').content
        assert run['id'] in readme and '123' in readme and '26.1.6' in readme
        assert 'clean' in readme.lower() and 'new' in readme.lower()
        assert readme.index('supporting-schema.sql') < readme.index('f123.sql')
        if sample:
            assert readme.index('supporting-schema.sql') < readme.index('sample-data.sql') < readme.index('f123.sql')
            assert 'Run query 9200' in readme and 'synthetic' in readme.lower()
        else:
            assert c.get(url+'/sample-data.sql').status_code == 409
        remediation = archive.read('remediation.txt').decode()
        assert run['id'] in remediation
        assert 'owner' in remediation.lower()
        assert 'Next:' in remediation or 'action' in remediation.lower()
        assert (f"Source code units: {run['total_units']}. "
                f"Generated or adapted: {run['generated_units']}. "
                f"Not fully converted: {run['unsupported_units']}.") in remediation
    assert before == {str(p): p.read_bytes() for p in job.rglob('*') if p.is_file()}
    with connection(root)() as db:
        assert list(db.iterdump()) == rows_before


@pytest.mark.parametrize('target', ['application.sql', 'receipt.json', 'package'])
def test_setup_bundle_rejects_tampered_saved_evidence(client, monkeypatch, target):
    c, root, _, run, url = ready_bundle(client, monkeypatch)
    assert c.get(url+'/bundle.zip').status_code == 200
    path = (sql.jobs.job_path(root, run['id'])/'xml-mapping'/'apexlang.zip'
            if target == 'package' else sql.location(root, run)/target)
    path.write_bytes(b'tampered synthetic test evidence')
    assert c.get(url+'/bundle.zip').status_code == 409
    assert not sql.process(connection(root), root, built)


def test_setup_archive_rejects_crossed_receipt_and_samples(client, monkeypatch):
    c, root, pid, run, url = ready_bundle(client, monkeypatch, sample=True)
    with connection(root)() as db:
        row = dict(db.execute('SELECT * FROM runs WHERE id=?', (run['id'],)).fetchone())
        package, summary = sql.jobs.checked_output(db, root, row)
        raw, proof = sql.read_ready(db, root, row, summary['package_sha256'])
    for wrong in (dict(proof, sample=False), dict(proof, app_id=9876),
                  dict(proof, binding=dict(proof['binding'], run='fox-'+'0'*20)),
                  dict(proof, binding=dict(proof['binding'], source='0'*64))):
        with pytest.raises(ValueError):
            sql.setup_bundle(row, package, summary, raw, wrong)
    different_release = raw.replace(b'p_default_application_id', b"\np_release=>'25.1'\n,p_default_application_id")
    with pytest.raises(ValueError):
        sql.setup_bundle(row, package, summary, different_release,
                         dict(proof, sql_sha256=sql.jobs.sha(different_release)))


def test_setup_bundle_rejects_different_selected_source(client, monkeypatch):
    from test_source_history_api import upload
    c, root, pid, run, url = ready_bundle(client, monkeypatch)
    assert c.get(url+'/bundle.zip').status_code == 200
    upload(c, pid, [('another.sql', b'CREATE TABLE EXAMPLE (ID NUMBER);')])
    assert c.get(url+'/bundle.zip').status_code == 409
    assert not sql.process(connection(root), root, built)


def test_setup_bundle_authentication_and_run_project_isolation(client, monkeypatch):
    from test_source_history_api import new_project
    c, root, pid, run, url = ready_bundle(client, monkeypatch)
    other = new_project(c)
    assert c.get((url+'/bundle.zip').replace(pid, other)).status_code == 404
    assert c.get((url+'/bundle.zip').replace(run['id'], 'fox-'+'0'*20)).status_code == 404
    with connection(root)() as db:
        db.execute('UPDATE projects SET owner=? WHERE id=?', ('synthetic-other-owner', pid))
    assert c.get(url+'/bundle.zip').status_code == 404
    c.cookies.clear()
    assert c.get(url+'/bundle.zip').status_code == 401


def retained_state(root):
    with connection(root)() as db:
        rows = list(db.iterdump())
    files = {str(p.relative_to(root)): p.read_bytes()
             for p in (root/'jobs').rglob('*') if p.is_file()}
    return rows, files


def status_read(c, root, run, url, state):
    before = retained_state(root)
    response = c.get(url, params={'package_sha256': run['package_sha256']})
    assert response.status_code == 200, response.text
    value = response.json()
    assert set(value) == {'id', 'project_id', 'source_hash', 'selected_source_set_id',
                          'package_sha256', 'apex_sql'}
    assert value == dict(id=run['id'], project_id=run['project_id'],
                         source_hash=run['source_hash'],
                         selected_source_set_id=run['selected_source_set_id'],
                         package_sha256=run['package_sha256'], apex_sql=value['apex_sql'])
    assert (value['apex_sql']['state'] if value['apex_sql'] else None) == state
    assert retained_state(root) == before
    return value['apex_sql']


def test_sql_recovery_readonly_transitions_and_compact_contract(client, monkeypatch):
    c, root, pid, run, url, body = prepared(client, monkeypatch)
    original = sql.jobs.checked_output
    calls = []
    def counted(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)
    def forbidden(*args, **kwargs):
        pytest.fail('Status must not submit, build, compile or construct a full run report')
    monkeypatch.setattr(sql.jobs, 'checked_output', counted)
    monkeypatch.setattr(sql.jobs, 'public_run', forbidden)
    monkeypatch.setattr(sql.jobs.xml_mapping, 'validate_offline', forbidden)
    monkeypatch.setattr(sql.jobs.xml_mapping, 'validate_xml_package', forbidden)
    status_read(c, root, run, url, 'available')
    assert len(calls) == 1
    assert c.post(url, json=body).json() == {'state': 'queued'}
    calls.clear()
    for _ in range(2):
        status_read(c, root, run, url, 'queued')
    assert not calls
    def observe_build(path):
        calls.clear()
        for _ in range(2):
            status_read(c, root, run, url, 'building')
        assert not calls
        built(path)
    assert sql.process(connection(root), root, observe_build)
    monkeypatch.setattr(sql, 'submit', forbidden)
    monkeypatch.setattr(sql, 'process', forbidden)
    calls.clear()
    ready = status_read(c, root, run, url, 'ready')
    assert ready['app_id'] == 123 and len(calls) == 1
    assert set(ready) == {'state', 'app_id', 'apex_version', 'sha256', 'sample'}
    status_read(c, root, run, url, 'ready')
    assert len(calls) == 2


@pytest.mark.parametrize('phase', ['available', 'queued', 'ready'])
def test_sql_recovery_digest_and_project_isolation(client, monkeypatch, phase):
    from test_source_history_api import new_project
    c, root, pid, run, url, body = prepared(client, monkeypatch)
    if phase != 'available':
        assert c.post(url, json=body).status_code == 202
    if phase == 'ready':
        assert sql.process(connection(root), root, built)
    wrong = {**run, 'package_sha256': '0'*64}
    status_read(c, root, wrong, url, 'attention')
    status_read(c, root, run, url, phase)
    other = new_project(c)
    params = {'package_sha256': run['package_sha256']}
    assert c.get(url.replace(pid, other), params=params).status_code == 404
    assert c.get(url.replace(run['id'], 'fox-'+'0'*20), params=params).status_code == 404
    with connection(root)() as db:
        db.execute('UPDATE projects SET owner=? WHERE id=?', ('synthetic-other', pid))
    assert c.get(url, params=params).status_code == 404
    c.cookies.clear()
    assert c.get(url, params=params).status_code == 401


@pytest.mark.parametrize('damage', ['snapshot', 'package', 'receipt', 'sql', 'history', 'run'])
def test_sql_recovery_corrupt_evidence_never_replays(client, monkeypatch, damage):
    c, root, pid, run, url = ready_bundle(client, monkeypatch)
    job = sql.jobs.job_path(root, run['id'])
    paths = {'snapshot': job/'source-snapshot.json',
             'package': job/'xml-mapping'/'apexlang.zip',
             'receipt': sql.location(root, run)/'receipt.json',
             'sql': sql.location(root, run)/'application.sql'}
    if damage in paths:
        paths[damage].write_bytes(b'corrupt synthetic evidence')
    else:
        with connection(root)() as db:
            if damage == 'history':
                db.execute('UPDATE events SET action=? WHERE object_id=? AND action=?',
                           (sql.QUEUED+'0'*64, run['id'], sql.QUEUED+sql.jobs.sha(sql.jobs.encoded(
                               sql.binding(dict(project=pid, id=run['id'], source_hash=run['source_hash']),
                                           run['package_sha256'])))))
            else:
                db.execute("UPDATE runs SET state='PROCESSING' WHERE id=?", (run['id'],))
    def forbidden(*args, **kwargs):
        pytest.fail('Reading corrupt evidence must never replay an operation')
    monkeypatch.setattr(sql, 'submit', forbidden)
    monkeypatch.setattr(sql, 'process', forbidden)
    if damage in {'snapshot', 'run'}:
        before = retained_state(root)
        assert c.get(url, params={'package_sha256': run['package_sha256']}).status_code == 409
        assert before == retained_state(root)
    else:
        status_read(c, root, run, url, 'attention')


@pytest.mark.parametrize('orphan', ['directory', 'file', 'symlink'])
def test_sql_recovery_without_history_blocks_orphan_build(client, monkeypatch, orphan):
    c, root, pid, run, url, body = prepared(client, monkeypatch)
    path = sql.location(root, run)
    if orphan == 'directory':
        path.mkdir()
    elif orphan == 'file':
        path.write_bytes(b'synthetic orphan')
    else:
        try:
            path.symlink_to(path.parent/'missing-synthetic-target', target_is_directory=True)
        except OSError:
            pytest.skip('Host cannot create synthetic symlink')
    status_read(c, root, run, url, 'attention')

    before = retained_state(root)
    assert c.post(url, json=body).status_code == 409
    assert before == retained_state(root)


def test_sql_recovery_checks_current_source_and_version(client, monkeypatch):
    from test_source_history_api import upload
    c, root, pid, run, url, body = prepared(client, monkeypatch)
    params = {'package_sha256': run['package_sha256']}
    with monkeypatch.context() as scoped:
        scoped.setattr(sql.source_history, 'selected_source_set_id', lambda *args: 'ss-'+'f'*32)
        assert c.get(url, params=params).status_code == 409
    status_read(c, root, run, url, 'available')
    upload(c, pid, [('another.sql', b'CREATE TABLE EXAMPLE (ID NUMBER);')])
    before = retained_state(root)
    assert c.get(url, params=params).status_code == 409
    assert before == retained_state(root)


def test_sql_recovery_requires_digest_and_reports_disabled(client, monkeypatch):
    c, root, pid, run, url, body = prepared(client, monkeypatch)
    before = retained_state(root)
    assert c.get(url).status_code == 422
    for digest in ('short', 'A'*64, '../application.sql'):
        assert c.get(url, params={'package_sha256': digest}).status_code == 422
    assert retained_state(root) == before
    monkeypatch.delenv('FOX_SQL_ENABLED')
    assert c.get(url, params={'package_sha256': run['package_sha256']}).status_code == 409
    assert retained_state(root) == before


@pytest.mark.parametrize('field', ['project', 'run', 'source', 'package'])
def test_sql_recovery_pending_requires_exact_admission_binding(client, monkeypatch, field):
    c, root, pid, run, url, body = prepared(client, monkeypatch)
    assert c.post(url, json=body).status_code == 202
    row = dict(project=pid, id=run['id'], source_hash=run['source_hash'])
    binding = sql.binding(row, run['package_sha256'])
    binding[field] = 'wrong-synthetic-binding'
    with connection(root)() as db:
        db.execute('UPDATE events SET action=? WHERE object_id=? AND action LIKE ?',
                   (sql.QUEUED+sql.jobs.sha(sql.jobs.encoded(binding)), run['id'], sql.QUEUED+'%'))
    def forbidden(*args, **kwargs):
        pytest.fail('Untrusted admission must not reconstruct a package or submit')
    monkeypatch.setattr(sql.jobs, 'checked_output', forbidden)
    monkeypatch.setattr(sql, 'submit', forbidden)
    status_read(c, root, run, url, 'attention')
