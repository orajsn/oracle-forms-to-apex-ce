"""Isolated authenticated API/worker tests. Compiler doubles are explicitly synthetic.

No network, paid model, SQLcl or Oracle execution occurs in this suite.
"""
import json
import logging
import sqlite3
import uuid

import pytest
from fastapi.testclient import TestClient

from fox import xml_mapping_job as jobs
from fox.app import create_app
from fox.worker import process_one
from fox.prototype_export_only import _members
from test_source_history_api import settings, no_external_actions, upload, ORIGIN, login, new_project
from test_xml_mapping import source, fake_validator


@pytest.fixture
def client(tmp_path_factory, settings):
    # Deep job/compiler-log paths need short fixture directories on Windows.
    root = tmp_path_factory.mktemp('x') / 'd'
    with TestClient(create_app(root, enable_worker=False), base_url=ORIGIN) as c:
        login(c)
        yield c, root, new_project(c)


@pytest.fixture(autouse=True)
def installed_compiler(monkeypatch, tmp_path):
    compiler = tmp_path / 'synthetic-sqlcl-not-executed'
    compiler.write_text('SYNTHETIC TEST ONLY')
    monkeypatch.setenv('FOX_EXPORT_SQLCL_PATH', str(compiler))
    monkeypatch.setattr('fox.xml_mapping.validate_offline', fake_validator)
    # Provider/adapter configuration is deliberately absent.
    monkeypatch.delenv('FOX_RUN_ADAPTER', raising=False)
    monkeypatch.delenv('FOX_PROTOTYPE_PROFILE_FILE', raising=False)
    original = jobs.run_job
    def diagnostic_job(*args, **kwargs):
        try:
            return original(*args, **kwargs)
        except Exception:
            logging.exception('Synthetic mapping job stopped')
            raise
    monkeypatch.setattr(jobs, 'run_job', diagnostic_job)


def prepare(client, documents=None):
    c, root, pid = client
    if documents != []:
        upload(c, pid, [('order.xml', source())] if documents is None else documents)
    response = c.get(f'/api/projects/{pid}/xml-mapping')
    assert response.status_code == 200, response.text
    assessment = response.json()
    assert assessment['available'] is True, assessment
    body = {key: assessment[key] for key in ('source_hash', 'selected_source_set_id', 'source_binding', 'catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()), approved_synthetic_scope=True, approved_local_source_processing=True)
    return c, root, pid, assessment, body


def connection(root):
    def db():
        c = sqlite3.connect(root / 'fox.sqlite3')
        c.row_factory = sqlite3.Row
        return c
    return db


def queue(client, documents=None):
    c, root, pid, assessment, body = prepare(client, documents)
    response = c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body)
    assert response.status_code == 202, response.text
    return c, root, pid, body, response.json()


def finish(client, documents=None):
    c, root, pid, body, run = queue(client, documents)
    process_one(connection(root), root)
    completed = c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert completed['state'] == 'GENERATED', completed
    return c, root, pid, body, completed


def publish_prepared_fixture(client, docs):
    # The XML contains staging DML and requires hosted preparation provenance.
    # Model that existing server-side handoff, then upload only the attachment.
    import time
    from fox import development_source, source_history
    c, root, pid = client
    prepared = development_source.preserve_development_source(*docs[0])
    doc = prepared['document']
    canonical = json.dumps(prepared['receipt'],sort_keys=True,separators=(',',':'),ensure_ascii=False)
    with connection(root)() as db:
        db.execute('BEGIN IMMEDIATE')
        owner = db.execute('SELECT owner FROM projects WHERE id=?',(pid,)).fetchone()[0]
        db.execute('INSERT INTO source_redaction_receipts VALUES(?,?,?,?,?,?,?)',
                   (pid,doc['name'],doc['sha256'],canonical,jobs.sha(canonical.encode()),owner,time.time()))
        source_history.publish_upload(db,pid,[doc],time.time(),owner)


def _review_form():
    return ('orders.xml', b"""<FormModule Name="ORDERS" MenuModule="TOOLS">
      <AttachedLibrary Name="PRICES" LibraryLocation="/private/PRICES.pll"/>
      <Report Name="PRINT_ORDER" Filename="/private/PRINT_ORDER.rdf"/>
      <Block Name="HEADER" DatabaseBlock="true" QueryDataSourceName="LAB.ORDERS">
       <Item Name="OPEN_LINES" ItemType="Push Button">
        <Trigger Name="WHEN-BUTTON-PRESSED" TriggerText="CALL_FORM('LINES'); -- hidden_example"/>
       </Item>
       <Relation Name="DETAIL" MasterBlock="HEADER" DetailBlock="DETAIL"/>
      </Block>
      <Block Name="DETAIL" DatabaseBlock="false"/>
    </FormModule>""")


def test_form_review_tracks_selected_sources_without_approving_work(client):
    c, root, pid, overview, _ = prepare(client, [_review_form()])
    review = overview['form_review']
    assert review['source_binding'] == overview['source_binding']
    assert review['source_hash'] == overview['source_hash']
    assert review['total'] == 1
    module, = review['modules']
    assert (module['name'],module['file'],module['blocks'],module['items'],module['triggers']) == (
        'ORDERS', 'orders.xml', 2, 1, 1)
    refs = {r['kind']:r for r in module['references']}
    assert refs['form'] == dict(kind='form', name='LINES', status='not_supplied',
        block='HEADER', item='OPEN_LINES', event='WHEN-BUTTON-PRESSED')
    assert refs['menu']['status'] == refs['library']['status'] == 'not_supplied'
    assert refs['database']['status'] == refs['report']['status'] == 'review'
    assert refs['relation']['status'] == 'present'
    assert '/private/' not in json.dumps(review) and 'hidden_example' not in json.dumps(review)
    assert c.get(f'/api/projects/{pid}/xml-mapping').json() == overview
    # Same module name in a different project must not resolve this link.
    other = new_project(c)
    child = ('other.xml', b'<FormModule Name="lines"><Block Name="ALIST" DatabaseBlock="true"/></FormModule>')
    upload(c, other, [child])
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['form_review'] == review
    upload(c, pid, [child, ('prices.pld', b'PROCEDURE price IS BEGIN NULL; END;')])
    later=c.get(f'/api/projects/{pid}/xml-mapping').json()
    assert later['available'] and not later['runs']
    assert later['source_hash'] != overview['source_hash']
    report = later['form_review']
    assert report['total'] == 2
    order = next(m for m in report['modules'] if m['name']=='ORDERS')
    refs = {r['kind']:r for r in order['references']}
    assert refs['form']['status'] == refs['library']['status'] == 'present'
    assert refs['menu']['status'] == 'not_supplied'
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM runs').fetchone()[0] == 0


def test_form_review_bounds_and_duplicate_targets(client):
    children = [(f'other{i}.xml', f'<FormModule Name="LINES"><Block Name="B{i}"/></FormModule>'.encode()) for i in range(2)]
    _,_,_,overview,_ = prepare(client, [_review_form(), *children])
    order = next(m for m in overview['form_review']['modules'] if m['name']=='ORDERS')
    assert next(r for r in order['references'] if r['kind']=='form')['status']=='ambiguous'
    from fox.forms_understanding_packet import _build
    forms = ''.join(f'<FormModule Name="APP{i}"><Block Name="LINES" DatabaseBlock="true">' +
        ''.join(f'<Report Name="TEST{j}"/>' for j in range(202)) + '</Block></FormModule>' for i in range(18))
    packet,_ = _build([('many.xml', ('<Module>'+forms+'</Module>').encode())])
    review = jobs._form_review(packet, [], 'a'*64)
    assert review['total']==18 and len(review['modules'])==16
    assert all(m['reference_count']==202 and len(m['references'])==200 for m in review['modules'])


def test_routine_review_recovers_by_exact_declaration_not_filename(client):
    from test_dependency_guidance import form, spec, body
    raw=form('BEGIN ORDER_API.APPROVE_ORDER; END;')['text'].replace(
        'Block Name="ORDERS"', 'Block Name="ORDERS" DatabaseBlock="true"')
    c,root,pid,initial,_=prepare(client,[('source.xml',raw.encode())])
    base=f'/api/projects/{pid}/xml-mapping'
    def check(view, expected):
        assert view['available'] and not view['runs']
        assert view['source_binding']==initial['source_binding']
        assert view['form_review']['source_hash']==view['source_hash']
        module,=view['form_review']['modules']
        assert module['call_review']=={'total':1,'sites':[dict(name='ORDER_API.APPROVE_ORDER',
            block='ORDERS',item='APPROVE',button=True,event='WHEN-BUTTON-PRESSED',
            unit=None,evidence=expected)]}
        assert 'BEGIN ORDER_API' not in json.dumps(view)
    check(initial,'package_unknown')
    # Neither a similarly named file, a comment nor a different project confirms this call.
    unrelated=new_project(c)
    upload(c,unrelated,[(f['name'],f['text'].encode()) for f in (spec(),body())])
    check(c.get(base).json(),'package_unknown')
    hashes={initial['source_hash']}
    for f, expected in [
        (dict(name='order_api.pks',text='-- CREATE PACKAGE ORDER_API AS PROCEDURE APPROVE_ORDER; END;'),'package_unknown'),
        (spec(),'spec_only'),(body('OTHER_ACTION'),'member_unconfirmed'),(body(),'declarations')]:
        upload(c,pid,[(f['name'],f['text'].encode())])
        view=c.get(base).json()
        check(view,expected)
        assert view['source_hash'] not in hashes
        hashes.add(view['source_hash'])
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM runs').fetchone()[0]==0


def test_routine_review_preserves_location_and_excludes_decoys(client):
    from test_dependency_guidance import body
    form=b"""<FormModule Name="BILLING">
      <AttachedLibrary Name="UTIL" LibraryLocation="UTIL.pll"/>
      <ProgramUnit Name="LOCAL_RULE" ProgramUnitText="PROCEDURE LOCAL_RULE IS BEGIN OWNER.ORDER_API.APPROVE_ORDER; END;"/>
      <Block Name="BILLS" DatabaseBlock="true">
       <Item Name="TOTAL" ItemType="Text Item"><Trigger Name="WHEN-VALIDATE-ITEM"
         TriggerText="begin LOCAL_RULE; LIB_RULE(); ORDER_API.APPROVE_ORDER(:BILLS.TOTAL); UNRELATED(); end;"/></Item>
       <Item Name="BACK" ItemType="PushButton"><Trigger Name="WHEN-BUTTON-PRESSED"
         TriggerText="begin GO_BLOCK('EXAMPLE'); MESSAGE('FAKE.RUN()'); SYS.DBMS_OUTPUT.PUT_LINE('TEST'); /* DECOY.CALL(); */ end;"/></Item>
      </Block>
    </FormModule>"""
    _,_,_,view,_=prepare(client,[('billing.xml',form),('order_api.pkb',body()['text'].encode()),
        ('util.pld',b'PROCEDURE lib_rule IS BEGIN NULL; END;'),
        ('elsewhere.pld',b'PROCEDURE unrelated IS BEGIN NULL; END;')])
    sites=view['form_review']['modules'][0]['call_review']['sites']
    calls={r['name']:r for r in sites}
    assert calls['ORDER_API.APPROVE_ORDER']['evidence']=='body_only'
    assert calls['OWNER.ORDER_API.APPROVE_ORDER']['evidence']=='package_unknown'
    assert calls['OWNER.ORDER_API.APPROVE_ORDER']['unit']=='LOCAL_RULE'
    assert calls['LOCAL_RULE']['evidence']=='local_unit'
    assert calls['LIB_RULE']['evidence']=='library_candidate'
    for name in ('LOCAL_RULE','LIB_RULE','ORDER_API.APPROVE_ORDER'):
        s=calls[name]
        assert (s['block'],s['item'],s['event'],s['button'])==('BILLS','TOTAL','WHEN-VALIDATE-ITEM',False)
    assert calls['GO_BLOCK']['evidence']=='forms_builtin' and calls['GO_BLOCK']['button']
    assert calls['SYS.DBMS_OUTPUT.PUT_LINE']['evidence']=='platform_candidate'
    assert not {'UNRELATED','DECOY.CALL','FAKE.RUN'}.intersection(calls)
    assert 'EXAMPLE' not in json.dumps(sites)


def test_review_call_lexer_excludes_join_binds_and_ambiguous_names():
    from fox.forms_interface_inventory import review_calls
    from fox.forms_understanding_packet import _build
    from test_dependency_guidance import form
    code=("BEGIN FIRST.CHECK_ONE; SECOND . UTIL . TEST(1); "
          "SELECT V INTO :ROW.VALUE FROM DATA WHERE L.ID = R.KEY(+); "
          "MESSAGE(q'[PHANTOM.RUN()]'); /* IGNORE.ME(); */ FIRST.CHECK_ONE(); END;")
    packet,chunks=_build([('sample.xml',form(code)['text'].encode())])
    facts=packet['sources'][0]['facts']
    assert [name for _,name in review_calls(facts,chunks)]==['FIRST.CHECK_ONE','SECOND.UTIL.TEST','MESSAGE']
    assert not list(review_calls(facts,[dict(c,text='OTHER.NAME();') for c in chunks]))


def test_format_variant_history_keeps_original_identity(client):
    from test_query_equivalence import variant
    publish_prepared_fixture(client,[variant(rename=True)])
    c, _, pid, _, run = finish(client, [])
    ticket, = run['query_actions']
    assert ticket['routing']['key_in_group']
    assert run['query_previews'][0]['callers']==3
    assert run['generated_units']==0 and run['unsupported_units']==3
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['runs']==[run]
    response=c.get(run['download_url'])
    assert response.status_code==200 and jobs.sha(response.content)==run['package_sha256']
    metadata=json.loads(_members(response.content)['fox-package/query-refresh.json'])
    assert len(metadata['groups'][0]['variant_unit_sha256'])==1


def test_key_field_guard_reaches_saved_output(client):
    from test_query_key_guard import sample
    publish_prepared_fixture(client, sample(rename=True))
    c, _, pid, _, run = finish(client, [])
    ticket, = run['query_actions']
    assert ticket['key_reject_length']==4 and ticket['routing']['key_other_handler']
    assert not ticket['routing']['key_in_group']
    assert run['query_previews'][0]['callers']==2
    assert run['unsupported_units']==3 and run['generated_units']==0
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['runs']==[run]
    assert jobs.sha(c.get(run['download_url']).content)==run['package_sha256']


@pytest.mark.parametrize('attach',[False,True])
def test_bound_query_request_and_action_history(client, attach):
    from test_query_action import example
    docs, filename, ddl = example()
    publish_prepared_fixture(client,docs)
    c, _, pid, _, run = finish(client, [(filename,ddl)] if attach else [])
    ticket, = run['query_actions']
    assert ticket == dict(preview=9100,page=9200,filename=filename,
                          **({} if attach else {'inferred':True}),
                          request_file='fox-package/metadata-request-'+filename[10:],
                          tables=['ORDERS','LOCATIONS','WORKSET'],reason=None,
                          routing=dict(maximum=20,semantics='UNRESOLVED',case='PRESERVE',
                                       key_in_group=True,other_handlers=0,key_other_handler=False))
    assert run['unsupported_units']==3 and run['generated_units']==0
    assert not run['runtime_verified'] and not run['business_behavior_accepted']
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['runs']==[run]
    assert jobs.sha(c.get(run['download_url']).content)==run['package_sha256']


@pytest.mark.parametrize('renamed', [False, True])
def test_query_binding_issues_survive_authenticated_history(client, renamed):
    from test_query_action import example
    docs, filename, ddl = example(rename=renamed)
    publish_prepared_fixture(client, docs)
    # One join input is missing, and both tables now expose the same filter.
    broken = ddl.replace(b'OPTIONAL_KEY', b'OTHER_KEY').replace(b'ORIGIN ', b'STATE DATE, ORIGIN ')
    c, _, pid, _, run = finish(client, [(filename, broken)])
    ticket, = run['query_actions']
    assert ticket['reason'] == 'COLUMN_MISSING_OR_AMBIGUOUS' and ticket['page'] is None
    issues = dict(missing=['OPTIONAL_KEY'], ambiguous=['STATE'])
    assert ticket['binding_issues'] == dict(issues, total=2)
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['runs'] == [run]
    files = _members(c.get(run['download_url']).content)
    saved, = json.loads(files['fox-package/query-actions.json'])['groups']
    assert saved['binding_issues'] == issues
    assert not any('fox_join_' in name for name in files)
    assert not run['runtime_verified'] and not run['business_behavior_accepted']


def test_query_binding_issues_are_bounded_and_source_bound():
    names = [f'ITEM_{i:02}' for i in range(25)]
    pattern = dict(projection=[dict(source=s) for s in names], optional_join=dict(left='L', right='R'))
    ticket = dict(status='preview_only', reason='COLUMN_MISSING_OR_AMBIGUOUS',
                  binding_issues=dict(missing=names[:9], ambiguous=names[9:]))
    assert jobs._query_binding_issues(ticket, pattern) == dict(
        missing=names[:9], ambiguous=names[9:12], total=25)
    for bad in ([], None, {}, dict(missing=[], ambiguous=[]),
                dict(missing=['R'], ambiguous=['R']), dict(missing=['L','L'], ambiguous=[]),
                dict(missing=['R','L'], ambiguous=[]), dict(missing=['UNRELATED'], ambiguous=[]),
                dict(missing=['L'], ambiguous=[], note='do not expose')):
        with pytest.raises(ValueError):
            jobs._query_binding_issues(dict(ticket, binding_issues=bad), pattern)
    with pytest.raises(ValueError):
        jobs._query_binding_issues(dict(ticket, status='session_action_generated'), pattern)


def test_auth_origin_and_cross_owner(client):
    c, root, pid, assessment, body = prepare(client)
    c.headers['Origin'] = 'https://other.invalid'
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code == 403
    c.headers['Origin'] = ORIGIN
    with connection(root)() as db:
        db.execute('INSERT INTO projects VALUES(?,?,?,?,?,?)', ('other', 'other-owner', 'T', 'Private', '', 1))
    assert c.get('/api/projects/other/xml-mapping').status_code == 404
    assert c.post('/api/projects/other/xml-mapping/runs', json=body).status_code == 404
    c.cookies.clear()
    assert c.get(f'/api/projects/{pid}/xml-mapping').status_code == 401


def test_optional_lookup_reaches_the_downloaded_caller_and_preserves_coverage(client):
    from test_forms_route_lookup_plan import SOURCE
    c, _, _, _, run = finish(client, [('shipping.xml', SOURCE)])
    downloaded = c.get(run['download_url'])
    assert downloaded.status_code == 200 and jobs.sha(downloaded.content) == run['package_sha256']
    files = _members(downloaded.content)
    read = lambda n: json.loads(files['fox-package/' + n + '.json'])
    ledger = read('mapping-ledger')
    op, = ledger['lov_returns']
    assert op['kind'] == 'source_optional_row_lookup' and not ledger['lov_return_gaps']
    group, = ledger['record_group_reports']
    assert len(ledger['code_units']) == run['total_units']
    assert op['source_group_unit_id'] == group['source_unit_id'] and group['connected_return_count'] == 3
    assert op['source_unit_sha256'] == group['source_unit_sha256']
    assert op['native_target']['entry_page_file'] in files and op['chooser_file'] in files
    assert all(f"page: {op['page_id']}" in files[p].decode() for p in op['entry_files'])
    assert op['native_target']['draft_table'].encode() in files['fox-package/supporting-schema.sql']
    assert read('source-to-page')['lookup_draft_pages'][0]['source_block_id'] == op['source_block_id']
    assert read('metadata')['row_lookup_summary'] == {'editors': 1, 'mapped_returns': 3}
    assert any('selected session draft from the synthetic catalog' in u['message'] for u in run['discrepancies']['units'])


def test_download_includes_the_typed_event_and_separate_callable_code(client):
    from test_forms_route_lookup_plan import typed_source
    from xml.etree import ElementTree as ET
    form = ET.fromstring(typed_source())
    block = next(b for b in form.iter("Block") if b.get("Name") == "LINES")
    ET.SubElement(block, "Item", Name="STAMP", ItemType="Display Item", DataType="Datetime")
    block.find("Trigger").set("TriggerText", "BEGIN :STAMP := SYSDATE; END;")
    c, _, _, _, run = finish(client, [("shipping.xml", ET.tostring(form))])
    files = _members(c.get(run["download_url"]).content)
    ledger = json.loads(files["fox-package/mapping-ledger.json"])
    typed, = ledger["typed_draft_lookups"]
    scalar, = ledger["scalar_event_procedures"]
    statuses = {r["source_unit_id"]:r["status"] for r in run["discrepancies"]["units"]}
    assert statuses[typed["source_unit_id"]] == "generated"
    assert typed["source_unit_id"] != ledger["lov_returns"][0]["source_group_unit_id"]
    assert typed["page_file"] in files and typed["changed_input_only"]
    assert statuses[scalar["source_unit_id"]] == "encoded_unwired"
    assert scalar["procedure_name"].encode() in files[scalar["code_member"]]


def test_shared_row_workspace_and_choices_are_in_the_download(client):
    from test_forms_rate_choices import SOURCE
    c, _, _, _, run = finish(client, [('shipping.xml', SOURCE)])
    download = c.get(run['download_url'])
    assert download.status_code == 200 and jobs.sha(download.content) == run['package_sha256']
    files = _members(download.content)
    read = lambda n: json.loads(files['fox-package/' + n + '.json'])
    lookups = read('lov-return-receipt')['generated_operations']
    assert len(lookups) == 3 and len({op['page_file'] for op in lookups}) == 1
    assert len({op['chooser_file'] for op in lookups}) == 3
    meta = read('metadata')
    workspace, = meta['saved_lookup_workspaces']
    assert workspace['choices'] == 3 and workspace['saved_table'].encode() in files['fox-package/supporting-schema.sql']
    editor = files[workspace['page_file']].decode()
    assert 'Supporting files for original data' in editor
    assert all(f'<li>{table}</li>' in editor for table in lookups[0]['original_tables_to_verify'])
    assert meta['row_lookup_summary'] == {'editors':1,'mapped_returns':5}
    assert all(op['durable_synthetic_save'] and op['page_file'] in files and op['chooser_file'] in files for op in lookups)
    assert {op['source_group_unit_id'] for op in lookups} <= {u['source_unit_id'] for u in run['discrepancies']['units'] if u['status']=='generated'}
    assert len([u for u in run['discrepancies']['units'] if 'reopen in another session' in u['message']]) == 3


def test_queue_exact_source_consent_without_ai_approvals(client):
    c, root, pid, body, run = queue(client)
    assert run['conversion_profile'] == 'xml-mapping-v1'
    assert run['request_id'] == body['request_id']
    assert run['generated_units'] is None and run['total_units'] is None
    snapshot = json.loads((root / 'jobs' / run['id'] / 'source-snapshot.json').read_bytes())
    assert snapshot['files'][0]['text'].encode() == source()
    assert snapshot['request'] == body
    assert 'approvals' not in snapshot
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM acceptances').fetchone()[0] == 0
        assert db.execute('SELECT action FROM events WHERE object_id=?', (run['id'],)).fetchone()[0].startswith(jobs.APPROVAL)


@pytest.mark.parametrize('field,value', [('source_hash', 'f'*64), ('source_binding', 'f'*64),
    ('selected_source_set_id', 'ss-'+'f'*32), ('catalog_sha256', 'f'*64),
    ('approved_synthetic_scope', False), ('approved_local_source_processing', False),
    ('approved_local_source_processing', 'true'), ('request_id', 'not-a-uuid')])
def test_stale_or_unapproved_rejected(client, field, value):
    c, root, pid, _, body = prepare(client)
    body[field] = value
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code in (409, 422)
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM runs').fetchone()[0] == 0


def test_idempotent_exact_request_and_conflict(client):
    c, root, pid, body, first = queue(client)
    second = c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body)
    assert second.status_code == 202 and second.json()['id'] == first['id']
    body['source_hash'] = 'e'*64
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code == 409
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM runs').fetchone()[0] == 1


def test_real_render_worker_and_checked_download_compiler_double(client):
    c, root, pid, body, run = finish(client)
    assert run['format_validated'] is True
    assert (run['generated_units'], run['unsupported_units'], run['total_units']) == (1, 0, 1)
    assert run['runtime_verified'] is False and run['business_behavior_accepted'] is False
    response = c.get(run['download_url'])
    assert response.status_code == 200
    assert jobs.sha(response.content) == run['package_sha256']
    assert response.headers['content-disposition'].endswith('-APEXlang.zip"')
    history = c.get(f'/api/projects/{pid}/xml-mapping').json()['runs']
    assert history == [run]
    project_run = c.get(f'/api/projects/{pid}').json()['runs'][0]
    assert project_run == run  # No AI recovery, acceptance or verifier projection.
    with connection(root)() as db:
        assert db.execute('SELECT artifact FROM runs WHERE id=?', (run['id'],)).fetchone()[0] is None
        assert db.execute('SELECT COUNT(*) FROM acceptances').fetchone()[0] == 0


@pytest.mark.parametrize('target', ['candidate.zip', 'apexlang.zip', 'result.json', 'validation-log', 'snapshot'])
def test_tamper_blocks_download_without_repair(client, target):
    c, root, pid, body, run = finish(client)
    job = root / 'jobs' / run['id']
    path = (job / 'source-snapshot.json' if target == 'snapshot' else
            next((job / 'xml-mapping' / 'validation').glob('*.log')) if target == 'validation-log' else
            job / 'xml-mapping' / target)
    path.write_bytes(path.read_bytes() + b'\nTAMPER')
    before = {str(p): p.read_bytes() for p in job.rglob('*') if p.is_file()}
    response = c.get(run['download_url'])
    assert response.status_code == 409
    assert c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()['state'] == 'ATTENTION'
    assert before == {str(p): p.read_bytes() for p in job.rglob('*') if p.is_file()}
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['available'] is False
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json={**body, 'request_id': str(uuid.uuid4())}).status_code == 409


def test_worker_source_change_stops_before_compiler(client, monkeypatch):
    c, root, pid, body, run = queue(client)
    upload(c, pid, [('order.xml', source(module='CHANGED'))])
    def forbidden(*args, **kwargs):
        pytest.fail('Compiler must not run for stale source')
    monkeypatch.setattr('fox.xml_mapping.validate_xml_package', forbidden)
    process_one(connection(root), root)
    result = c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state'] == 'ATTENTION' and result['current_source'] is False
    assert not (root / 'jobs' / run['id'] / 'xml-mapping').exists()


def test_restart_interrupted_attention_never_replays(client):
    c, root, pid, body, run = queue(client)
    with connection(root)() as db:
        db.execute("UPDATE runs SET state='PROCESSING'")
    with TestClient(create_app(root, enable_worker=False), base_url=ORIGIN) as restarted:
        login(restarted)
        value = restarted.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
        assert value['state'] == 'ATTENTION'
        assert restarted.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).json()['id'] == run['id']
        body['request_id'] = str(uuid.uuid4())
        assert restarted.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code == 409
    process_one(connection(root), root)
    assert not (root / 'jobs' / run['id'] / 'xml-mapping').exists()


def test_queued_restart_can_complete_once(client):
    c, root, pid, body, run = queue(client)
    with TestClient(create_app(root, enable_worker=False), base_url=ORIGIN):
        process_one(connection(root), root)
        process_one(connection(root), root)
    with connection(root)() as db:
        assert db.execute('SELECT state FROM runs').fetchone()[0] == 'GENERATED'
        assert db.execute('SELECT COUNT(*) FROM events WHERE action LIKE ?', (jobs.RESULT+'%',)).fetchone()[0] == 1


def test_failure_retains_attempt_and_never_replays(client, monkeypatch):
    c, root, pid, body, run = queue(client)
    def fail(*args, **kwargs):
        raise RuntimeError('Synthetic offline compiler failure; no compiler executed.')
    monkeypatch.setattr('fox.xml_mapping.validate_xml_package', fail)
    process_one(connection(root), root)
    result = c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state'] == 'ATTENTION' and result['format_validated'] is False
    assert (root/'jobs'/run['id']/'xml-mapping'/'candidate.zip').exists()
    body['request_id'] = str(uuid.uuid4())
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code == 409


def test_complete_set_requires_fresh_consent_for_support_and_an_installed_compiler(client, monkeypatch):
    c, root, pid, _, body = prepare(client)
    upload(c, pid, [('order.xml', source()), ('schema.sql', b'CREATE TABLE FOX_TEST (ID NUMBER);')])
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['available'] is True
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code == 409
    monkeypatch.setenv('FOX_EXPORT_SQLCL_PATH', 'nonexistent-synthetic-sqlcl')
    assert c.get(f'/api/projects/{pid}/xml-mapping').json()['available'] is False


def test_supporting_sources_improve_declaration_evidence_and_keep_prior_download(client):
    from test_dependency_guidance import spec, body, ddl, form
    first = form()['text'].replace('Block Name="ORDERS"', 'Block Name="ORDERS" DatabaseBlock="true"')
    first = first.replace('<Item Name="ID"/>','<Item Name="ID" ItemType="Text Item" DataType="Number" DatabaseItem="true"/>')
    c,root,pid,_,prior = finish(client,[('orders.xml',first.encode())])
    old_package=c.get(prior['download_url']).content
    base=f'/api/projects/{pid}/xml-mapping'
    def button(view):
        sites=view['form_review']['modules'][0]['call_review']['sites']
        return next(s['evidence'] for s in sites if s['name']=='ORDER_API.APPROVE_ORDER'
                    and s['item']=='APPROVE' and s['button'])
    assert button(c.get(base).json())=='package_unknown'
    def add_run(files):
        upload(c,pid,[(f['name'],f['text'].encode()) for f in files])
        view=c.get(base).json()
        assert view['available'] and view['source_binding']==prior['saved_source_binding']
        request={k:view[k] for k in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
        request.update(approved_local_source_processing=True,approved_synthetic_scope=True,request_id=str(uuid.uuid4()))
        response=c.post(base+'/runs',json=request)
        assert response.status_code==202,response.text
        process_one(connection(root),root)
        run=c.get(base+'/runs/'+response.json()['id']).json()
        assert run['state']=='GENERATED',run
        return run
    partial=add_run([ddl(),spec()])
    assert button(c.get(base).json())=='spec_only'
    assert partial['supporting_inputs']['source_execution'] is False
    partial_changes=partial['supporting_inputs']['declaration_changes']
    pkg=next(d for d in partial_changes if d['target']=='ORDER_API')
    assert pkg['after']=='source_missing' and pkg['missing_parts']==['package_body']
    latest=add_run([body()])
    assert button(c.get(base).json())=='declarations'
    assert {f['name'] for f in latest['supporting_inputs']['files']}=={'orders.sql','order_api.pks','order_api.pkb'}
    assert any(d['target']=='ORDER_API' and d['after']=='declaration_found' for d in latest['supporting_inputs']['declaration_changes'])
    assert latest['source_hash']!=partial['source_hash']!=prior['source_hash']
    assert latest['generated_units']==prior['generated_units'] and latest['total_units']==prior['total_units']
    members=_members(c.get(latest['download_url']).content)
    evidence=json.loads(members['fox-package/supporting-inputs.json'])
    assert all(r['member'].endswith('.txt') for r in evidence['files'])
    assert [members[r['member']] for r in evidence['files']]==[f['text'].encode() for f in sorted([ddl(),spec(),body()],key=lambda row:row['name'])]
    original=_members(old_package)
    assert {n:v for n,v in members.items() if n.endswith('.apx') or n.endswith('.sql')}=={n:v for n,v in original.items() if n.endswith('.apx') or n.endswith('.sql')}
    assert c.get(prior['download_url']).content==old_package


def test_non_supported_attachment_is_never_dropped(client):
    c,_,pid=client
    upload(c,pid,[('orders.xml',source()),('instructions.txt',b'This is not a declared supporting SQL file.')])
    assert not c.get(f'/api/projects/{pid}/xml-mapping').json()['available']


def test_historical_attention_preserved_but_active_work_blocks(client):
    c, root, pid, _, body = prepare(client)
    with connection(root)() as db:
        db.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?,?)', ('fox-'+'a'*20, pid, body['source_hash'], 'ATTENTION', 'old unknown AI result', 1, 1, None))
    response = c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body)
    assert response.status_code == 202, response.text
    body['request_id'] = str(uuid.uuid4())
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code == 409
    with connection(root)() as db:
        assert db.execute('SELECT message FROM runs WHERE id=?', ('fox-'+'a'*20,)).fetchone()[0] == 'old unknown AI result'


def test_download_owner_and_cross_project_boundaries(client):
    c, root, pid, body, run = finish(client)
    other = new_project(c)
    for suffix in ('', '/download'):
        assert c.get(f"/api/projects/{other}/xml-mapping/runs/{run['id']}{suffix}").status_code == 404
    with connection(root)() as db:
        db.execute('UPDATE projects SET owner=? WHERE id=?', ('another-owner', pid))
    assert c.get(run['download_url']).status_code == 404


def test_download_is_readonly_and_does_not_invoke_compiler(client, monkeypatch):
    c, root, pid, body, run = finish(client)
    def forbidden(*args, **kwargs):
        pytest.fail('Read-only proof must not compile or create files')
    monkeypatch.setattr(jobs.xml_mapping, 'validate_xml_package', forbidden)
    monkeypatch.setattr(jobs.xml_mapping, 'validate_offline', forbidden)
    job = root / 'jobs' / run['id']
    before = {str(p): p.read_bytes() for p in job.rglob('*') if p.is_file()}
    with connection(root)() as db:
        rows_before = list(db.execute('SELECT * FROM events'))
    assert c.get(run['download_url']).status_code == 200
    assert c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()['format_validated'] is True
    assert before == {str(p): p.read_bytes() for p in job.rglob('*') if p.is_file()}
    with connection(root)() as db:
        assert [tuple(row) for row in db.execute('SELECT * FROM events')] == [tuple(row) for row in rows_before]


def test_multiple_forms_one_application_and_visible_unsupported(client):
    c, root, pid = client
    docs = [('one.xml', source(extra='<Trigger Name="WHEN-BUTTON-PRESSED" TriggerText="COMMIT;"/>')),
            ('two.xml', source(module='SECOND', block='OTHER'))]
    upload(c, pid, docs)
    assessment = c.get(f'/api/projects/{pid}/xml-mapping').json()
    body = {key: assessment[key] for key in ('source_hash', 'selected_source_set_id', 'source_binding', 'catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()), approved_synthetic_scope=True, approved_local_source_processing=True)
    queued = c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).json()
    process_one(connection(root), root)
    run = c.get(f"/api/projects/{pid}/xml-mapping/runs/{queued['id']}").json()
    assert (run['generated_units'], run['unsupported_units'], run['total_units']) == (2, 1, 3)
    files = _members(c.get(run['download_url']).content)
    assert json.loads(files['fox-package/metadata.json'])['application_count'] == 1
    for name, raw in docs:
        assert files['fox-package/sources/' + name] == raw


def test_catalog_change_preserves_completed_download_but_rejects_stale_admission(client, monkeypatch):
    c, root, pid, body, run = finish(client)
    original = jobs.xml_mapping.mapping_catalog
    def changed_catalog():
        return {**original(), 'catalog_sha256': 'f'*64}
    monkeypatch.setattr(jobs.xml_mapping, 'mapping_catalog', changed_catalog)
    download = c.get(run['download_url'])
    assert download.status_code == 200 and jobs.sha(download.content) == run['package_sha256']
    assert c.post(f'/api/projects/{pid}/xml-mapping/runs', json={**body, 'request_id': str(uuid.uuid4())}).status_code == 409


def test_interrupted_attempt_marker_prevents_manual_queue_replay(client):
    c, root, pid, body, run = finish(client)
    before = (root/'jobs'/run['id']/'xml-mapping'/'apexlang.zip').read_bytes()
    with connection(root)() as db:
        db.execute("UPDATE runs SET state='QUEUED' WHERE id=?", (run['id'],))
    process_one(connection(root), root)
    with connection(root)() as db:
        assert db.execute('SELECT state FROM runs').fetchone()[0] == 'ATTENTION'
    assert (root/'jobs'/run['id']/'xml-mapping'/'apexlang.zip').read_bytes() == before


def test_hardlinked_package_is_rejected(client):
    c, root, pid, body, run = finish(client)
    package = root/'jobs'/run['id']/'xml-mapping'/'apexlang.zip'
    (root/'extra-link.zip').hardlink_to(package)
    assert c.get(run['download_url']).status_code == 409


def test_fresh_install_route_binding_stays_disabled(client):
    # Isolated route registration tests the explicit disabled binding without
    # constructing or weakening the real fresh-startup admission fence.
    from fastapi import FastAPI
    from fox.xml_mapping_routes import attach_xml_mapping_routes
    c, root, pid, assessment, body = prepare(client)
    app = FastAPI()
    attach_xml_mapping_routes(app, root=root, db=connection(root),
        project=lambda request, project_id: {'id': pid, 'name': 'Test', 'owner': 'Test'}, fresh=True)
    with TestClient(app) as fresh:
        preview = fresh.get(f'/api/projects/{pid}/xml-mapping').json()
        assert preview['available'] is False and 'fresh installations' in preview['reason']
        assert fresh.post(f'/api/projects/{pid}/xml-mapping/runs', json=body).status_code == 503
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM runs').fetchone()[0] == 0


def test_definite_non_admission_has_explicit_browser_reconciliation_signal(client):
    c, root, pid, scope, body = prepare(client)
    body['catalog_sha256'] = 'f' * 64
    response = c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body)
    assert response.status_code == 409
    assert response.headers['X-FOX-Admission'] == 'not-admitted'
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM runs').fetchone()[0] == 0


def test_retained_folder_is_uncertain_not_definite_rejection(client):
    c, root, pid, scope, body = prepare(client)
    rid = 'fox-' + jobs.sha(jobs.encoded([pid, body['request_id']]))[:20]
    jobs.job_path(root, rid).mkdir(parents=True)
    response = c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body)
    assert response.status_code == 409
    assert response.headers['X-FOX-Admission'] == 'uncertain'
    assert not (jobs.job_path(root, rid) / 'source-snapshot.json').exists()
    with connection(root)() as db:
        assert db.execute('SELECT COUNT(*) FROM runs').fetchone()[0] == 0


def test_observed_mapping_completion_counts_generated_without_replay(client, monkeypatch):
    from fox.worker_observability import WorkerMonitor, observed_poll
    c, root, pid, body, run = queue(client)
    calls, events = [], []
    def validator(candidate, directory):
        calls.append(jobs.sha(candidate))
        return fake_validator(candidate, directory)
    monkeypatch.setattr(jobs.xml_mapping, 'validate_offline', validator)
    monitor = WorkerMonitor(emit=events.append)
    monitor.started()
    observed_poll(process_one, connection(root), root, monitor)
    status = monitor.snapshot(thread_alive=True)
    assert status['healthy'] is True and status['jobs_completed'] == 1
    assert status['last_outcome'] == 'GENERATED' and status['errors_observed'] == 0
    assert events[-1]['event'] == 'job_outcome' and events[-1]['outcome'] == 'GENERATED'
    observed_poll(process_one, connection(root), root, monitor)
    assert len(calls) == 1 and monitor.snapshot()['jobs_completed'] == 1
    result = c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state'] == 'GENERATED' and result['format_validated'] is True
    assert result['runtime_verified'] is False and result['business_behavior_accepted'] is False


def test_record_context_summary_keeps_review_assignments_out_of_converted_count(client):
    from pathlib import Path
    c,root,pid=client
    example=Path(__file__).resolve().parents[2]/'examples/xml-mapping/record_context.xml'
    upload(c,pid,[('record_context.xml',example.read_bytes())])
    scope=c.get(f'/api/projects/{pid}/xml-mapping').json()
    body={key:scope[key] for key in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()),approved_synthetic_scope=True,approved_local_source_processing=True)
    response=c.post(f'/api/projects/{pid}/xml-mapping/runs',json=body)
    assert response.status_code==202
    run=response.json();assert run['context_summary'] is None
    process_one(connection(root),root)
    result=c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state']=='GENERATED' and result['format_validated'] is True
    assert (result['generated_units'],result['unsupported_units'],result['total_units'])==(1,2,3)
    assert result['context_summary']=={'relations_generated':2,'relations_not_converted':0,'assignments_generated_unwired':2}
    assert all('not wired' in gap['message'] for gap in result['gaps'])
    package=c.get(result['download_url']);assert package.status_code==200
    files=_members(package.content)
    assert b'GENERATED_UNWIRED' in files['fox-package/assignment-review.sql']
    assert b'CREATE OR REPLACE PACKAGE' in files['fox-package/assignment-review.sql']
    assert not any(b'FOX_ASG_' in raw for name,raw in files.items() if name.endswith('.apx'))


def test_policy_rules_appear_in_download_and_separate_unwired_api_count(client):
    from pathlib import Path
    c,root,pid=client
    example=Path(__file__).resolve().parents[2]/'examples/xml-mapping/policy_rules.xml'
    upload(c,pid,[('policy_rules.xml',example.read_bytes())])
    scope=c.get(f'/api/projects/{pid}/xml-mapping').json()
    body={key:scope[key] for key in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()),approved_synthetic_scope=True,approved_local_source_processing=True)
    response=c.post(f'/api/projects/{pid}/xml-mapping/runs',json=body)
    assert response.status_code==202
    run=response.json();assert run['policy_summary'] is None
    process_one(connection(root),root)
    result=c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state']=='GENERATED' and result['format_validated'] is True
    assert (result['generated_units'],result['unsupported_units'],result['total_units'])==(1,5,6)
    assert result['policy_summary']=={'rules_generated_unwired':5}
    assert all('not wired' in gap['message'] for gap in result['gaps'])
    package=c.get(result['download_url']);assert package.status_code==200
    files=_members(package.content)
    assert b'GENERATED_UNWIRED' in files['fox-package/policy-review.sql']
    assert b'CREATE OR REPLACE PACKAGE' in files['fox-package/policy-review.sql']
    assert not any(b'FOX_POL_' in raw for name,raw in files.items() if name.endswith('.apx'))
    assert not result['runtime_verified']


def test_connected_record_check_appears_in_native_package_and_api(client):
    from pathlib import Path
    c,root,pid=client
    example=Path(__file__).resolve().parents[2]/'examples/xml-mapping/record_buffer.xml'
    upload(c,pid,[('record_buffer.xml',example.read_bytes())])
    scope=c.get(f'/api/projects/{pid}/xml-mapping').json()
    body={key:scope[key] for key in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()),approved_synthetic_scope=True,approved_local_source_processing=True)
    response=c.post(f'/api/projects/{pid}/xml-mapping/runs',json=body)
    assert response.status_code==202
    run=response.json();assert run['buffer_summary'] is None
    process_one(connection(root),root)
    result=c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state']=='GENERATED' and result['format_validated'] is True
    assert (result['generated_units'],result['unsupported_units'],result['total_units'])==(3,0,3)
    assert result['buffer_summary']=={'record_validation_flows':1}
    assert result['policy_summary']=={'rules_generated_unwired':0}
    package=c.get(result['download_url']);assert package.status_code==200
    files=_members(package.content)
    receipt=json.loads(files['fox-package/buffer-receipt.json'])
    assert len(receipt['generated_operations'])==1
    op=receipt['generated_operations'][0]
    assert b'apex_collection.update_member_attribute' in files[op['page_file']]
    assert b'Keep draft' in files[op['page_file']]
    assert op['native_event_wired'] and not op['event_activated']
    assert not result['runtime_verified']


def test_current_row_save_events_are_available_in_the_saved_download(client):
    from pathlib import Path
    c, root, pid = client
    fixture = Path(__file__).resolve().parents[2] / 'examples/xml-mapping/synthetic_record_save.xml'
    upload(c, pid, [(fixture.name, fixture.read_bytes())])
    url = f'/api/projects/{pid}/xml-mapping'
    scope = c.get(url).json()
    body = {key: scope[key] for key in ('source_hash', 'selected_source_set_id', 'source_binding', 'catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()), approved_synthetic_scope=True, approved_local_source_processing=True)
    response = c.post(url + '/runs', json=body)
    assert response.status_code == 202
    assert response.json()['synthetic_save_summary'] is None
    process_one(connection(root), root)
    run = c.get(url + '/runs/' + response.json()['id']).json()
    assert run['state'] == 'GENERATED' and run['format_validated'] is True
    assert run['synthetic_save_summary'] == {'screens': 1, 'before_write_events': 2}
    assert run['context_summary']['assignments_generated_unwired'] == 0
    assert (run['generated_units'], run['unsupported_units'], run['total_units']) == (5, 2, 7)
    assert not run['runtime_verified'] and not run['business_behavior_accepted']
    download = c.get(run['download_url'])
    assert download.status_code == 200
    files = _members(download.content)
    events = json.loads(files['fox-package/synthetic-save-receipt.json'])['generated_operations']
    assert {op['source_event'] for op in events} == {'PRE-INSERT', 'PRE-UPDATE'}
    assert len({op['page_file'] for op in events}) == 1
    assert b'FOX_SYNTHETIC_SAVE' in files[events[0]['page_file']]
    assert files['fox-package/sources/' + fixture.name] == fixture.read_bytes()


def test_partial_source_discrepancies_visible_after_generation(client):
    from pathlib import Path
    c,root,pid=client
    example=Path(__file__).resolve().parents[2]/'examples/xml-mapping/policy_rules.xml'
    raw=example.read_bytes().replace(b'</FormModule>',b'<Trigger Name="KEY-PRINT" TriggerText="BEGIN REMOTE_REPORT.RUN; END;"/></FormModule>')
    upload(c,pid,[('policy_with_gaps.xml',raw)])
    scope=c.get(f'/api/projects/{pid}/xml-mapping').json()
    body={key:scope[key] for key in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()),approved_synthetic_scope=True,approved_local_source_processing=True)
    response=c.post(f'/api/projects/{pid}/xml-mapping/runs',json=body)
    assert response.status_code==202
    run=response.json();assert run['discrepancies'] is None
    process_one(connection(root),root)
    result=c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state']=='GENERATED'
    d=result['discrepancies'];assert d['source_binding']==scope['source_binding']
    assert d['summary']['total_units']==result['total_units']==7
    assert d['summary']['generated_units']==result['generated_units']==1
    assert d['summary']['encoded_unwired_units']==5
    assert d['summary']['unimplemented_units']==1
    assert result['unsupported_units']==6
    assert c.get(result['download_url']).status_code==200


def test_partial_coordination_effects_are_bound_to_downloadable_pages_and_unit_notes(client):
    from test_forms_detail_clear import source as clear_source
    c, root, pid = client
    upload(c, pid, clear_source(renamed=True))
    scope = c.get(f'/api/projects/{pid}/xml-mapping').json()
    body = {key: scope[key] for key in ('source_hash', 'selected_source_set_id', 'source_binding', 'catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()), approved_synthetic_scope=True, approved_local_source_processing=True)
    queued = c.post(f'/api/projects/{pid}/xml-mapping/runs', json=body)
    assert queued.status_code == 202
    process_one(connection(root), root)
    run = c.get(f"/api/projects/{pid}/xml-mapping/runs/{queued.json()['id']}").json()
    assert run['state'] == 'GENERATED'
    files = _members(c.get(run['download_url']).content)
    ledger = json.loads(files['fox-package/mapping-ledger.json'])
    partial = {u['source_unit_id']: u for u in ledger['coordination_partial_units']}
    gaps = {g['source_unit_id']: g for g in run['gaps']}
    notes = {u['source_unit_id']: u for u in run['discrepancies']['units']}
    assert len(partial) == 6
    for uid,record in partial.items():
        assert notes[uid]['status'] != 'generated'
        assert gaps[uid]['reason'] == record['reason']
        assert record['effects'] and all(effect['page_file'] in files for effect in record['effects'])
    assert sum(g['reason']=='master_population_partly_connected' for g in gaps.values()) == 2
    assert sum(g['reason']=='master_clear_partly_connected' for g in gaps.values()) == 2
    assert not run['runtime_verified'] and not run['business_behavior_accepted']


def test_interface_csv_download_uses_exact_saved_register(client):
    c, _, pid, _, completed = finish(client)
    url = f"/api/projects/{pid}/xml-mapping/runs/{completed['id']}/interfaces.csv"
    summary = completed['interface_summary']
    assert summary['csv_available'] and summary['json_available'] and not summary['size_limited']
    files = _members(c.get(completed['download_url']).content)
    response = c.get(url)
    assert response.status_code == 200 and response.headers['content-type'].startswith('text/csv')
    assert response.content == files['fox-package/interface-register.csv']
    register = json.loads(files['fox-package/interface-register.json'])
    assert len(register['records']) == summary['records']
    assert response.content.decode('utf-8-sig').startswith('record_id,name,role')
    c.cookies.clear()
    assert c.get(url).status_code == 401


def test_approval_readiness_is_partial_and_links_both_external_call_sites(client):
    from test_forms_approval_plan import source as approval_source
    c,root,pid=client
    upload(c,pid,approval_source(renamed=True))
    url=f'/api/projects/{pid}/xml-mapping'
    scope=c.get(url).json()
    body={k:scope[k] for k in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()),approved_synthetic_scope=True,approved_local_source_processing=True)
    queued=c.post(url+'/runs',json=body)
    assert queued.status_code==202
    process_one(connection(root),root)
    result=c.get(url+'/runs/'+queued.json()['id']).json()
    assert result['state']=='GENERATED'
    files=_members(c.get(result['download_url']).content)
    ledger=json.loads(files['fox-package/mapping-ledger.json'])
    action,=ledger['approval_readiness']
    # This fixture proves the approval checks but has no numeric field trigger.
    assert not ledger['numeric_corrections']
    links=ledger['approval_interface_links']
    assert action['approval_flag_written'] is False and action['page_file'] in files
    assert [(link['stage_id'],link['supplied_argument_count']) for link in links]==[('external_1',2),('external_2',5)]
    assert all(link['interface_record_id'] and not link['external_outcome_verified'] for link in links)
    unit=next(u for u in result['discrepancies']['units'] if u['source_unit_id']==action['source_unit_id'])
    assert unit['status']=='encoded_unwired'
    assert 'additional commit stages' in unit['message']


def test_saved_xml_commands_and_report_dependency_are_visible_after_download(client):
    from xml.etree import ElementTree as ET
    from test_forms_item_commands import source as command_source

    def add_report(root):
        ET.SubElement(root, 'Report', Name='DISPATCH_SLIP', Filename='slip.rdf')
        ET.SubElement(root, 'Trigger', Name='KEY-PRINT', TriggerText=(
            "BEGIN r:=FIND_REPORT_OBJECT('DISPATCH_SLIP'); SELECT endpoint INTO v FROM APP.REPORT_HOSTS; "
            "APP.PRINT_REQUEST(:GLOBAL.BRANCH); END;"))
    c, _, _, _, run = finish(client, command_source(renamed=True,mutate=add_report))
    response = c.get(run['download_url'])
    assert response.status_code == 200
    files = _members(response.content)
    receipt = json.loads(files['fox-package/item-command-receipt.json'])
    assert len(receipt['generated_operations']) == 6
    ids = {r['source_unit_id'] for r in receipt['generated_operations']}
    assert all(u['status']=='generated' for u in run['discrepancies']['units'] if u['source_unit_id'] in ids)
    gap, = [g for g in run['gaps'] if g['source_name']=='KEY-PRINT']
    assert gap['requirements']['reports']==['DELIVERY_SLIP']
    assert gap['requirements']['tables']==['APP.REPORT_HOSTS'] and gap['requirements']['routines']==['APP.PRINT_REQUEST']
    assert gap['requirements']['forms_state']==['GLOBAL.BRANCH']
    assert gap in json.loads(files['fox-package/mapping-gaps.json'])['gaps']
    assert 'report layout' in gap['requirements']['next_check']


@pytest.mark.parametrize('scope', ['bag','note'])
def test_entry_wiring_is_reported_on_the_existing_source_unit(client, scope):
    from test_forms_bag_entry_wiring import source as bag_source
    from test_forms_note_entry_wiring import source as note_source
    c, _, _, _, run = finish(client, (bag_source if scope == 'bag' else note_source)(renamed=True))
    download = c.get(run['download_url'])
    assert download.status_code == 200 and jobs.sha(download.content) == run['package_sha256']
    members = _members(download.content)
    receipt = json.loads(members[f'fox-package/{scope}-entry-wiring-receipt.json'])
    links = {t['source_unit_id']: t for t in json.loads(members['fox-package/mapping-ledger.json'])['item_entry_workflows']}
    gaps = {g['source_unit_id']: g for g in run['gaps']}
    assert len(receipt['adapted_operations']) == (1 if scope == 'bag' else 2)
    for action in receipt['adapted_operations']:
        uid = action['source_unit_id']
        target = links[uid]
        assert target['page_file'] in members and target['source_unit_sha256'] == action['source_unit_sha256']
        assert target['connected_effects'] == action['connected_effects']
        assert target['required_boundaries'] == action['remaining_boundaries']
        is_routine = target['source_event'] == 'ProgramUnit'
        if is_routine:
            assert target['native_callable']['callable'] == 'window.foxNoteEntryBridge.invoke'
            assert target['native_callable']['operation_id_argument'] == target['operation_id']
            assert target['native_callable']['source_caller_installed'] is False
        assert target['draft_wiring'] == ('routine' if is_routine else scope)
        assert gaps[uid]['reason'] == ('item_entry_draft_callable' if is_routine else 'item_entry_draft_connected')


def test_download_exposes_the_saved_number_correction_on_its_existing_source_rule(client):
    from test_forms_numeric_correction import source as correction_source
    c, _, _, _, run = finish(client, correction_source(renamed=True))
    response = c.get(run['download_url'])
    assert response.status_code == 200 and jobs.sha(response.content) == run['package_sha256']
    files = _members(response.content)
    ledger = json.loads(files['fox-package/mapping-ledger.json'])
    link, = ledger['numeric_corrections']
    ready, = ledger['approval_readiness']
    assert link['entry_file'] == ready['page_file'] and link['approval_source_unit_id'] == ready['source_unit_id']
    assert all(link[k] in files for k in ('entry_file', 'chooser_page_file', 'page_file'))
    assert link['synthetic_table_writes'] and not link['customer_table_writes'] and not link['approval_flag_written']
    units = run['discrepancies']['units']
    unit, = [u for u in units if u['source_unit_id'] == link['source_unit_id']]
    assert unit['status'] == 'generated' and 'separate Save action' in unit['message']
    assert len(units) == len(ledger['code_units'])
    assert run['business_behavior_accepted'] is False and run['runtime_verified'] is False


def test_delete_review_binds_permission_and_posting_dependencies_to_the_selected_action(client):
    from test_forms_delete_plan import source as delete_source
    c, _, _, _, run = finish(client, delete_source(renamed=True))
    response = c.get(run['download_url'])
    assert response.status_code == 200 and jobs.sha(response.content) == run['package_sha256']
    files = _members(response.content)
    get = lambda name: json.loads(files['fox-package/' + name + '.json'])
    ledger = get('mapping-ledger')
    assert len(ledger['delete_workflows']) == 5 and len(ledger['delete_posting_pairs']) == 2
    sites = ledger['delete_interface_links']
    assert sorted(s['supplied_argument_count'] for s in sites) == [1, 1, 5, 5]
    assert all(s['binding'] == 'same_source_span' and not s['target_interface_verified'] for s in sites)
    records = {r['id']: r for r in get('interface-register')['records']}
    for site in sites:
        assert records[site['interface_record_id']]['name'].upper() == site['callee'].upper()
    for work in ledger['delete_workflows']:
        unit, = [u for u in run['discrepancies']['units'] if u['source_unit_id'] == work['source_unit_id']]
        assert unit['status'] == 'encoded_unwired'
        if work['source_event'] == 'PRE-DELETE':
            assert work['native_page'] is None and work['interfaces'][0] in unit['next_action']
        else:
            assert work['entry_file'] in files and work['native_page'] in files
    assert not get('delete-action-receipt')['synthetic_table_writes']


def test_staging_refresh_retains_delete_insert_and_read_for_the_same_action(client):
    from test_forms_manifest_filter import source
    action = ('IF :TRACKING IS NOT NULL THEN DELETE APP.QUERY_ROWS WHERE TRACKING=:TRACKING; '
              'INSERT INTO APP.QUERY_ROWS(TRACKING,KIND,DEPOT,SERIAL) '
              'SELECT TRACKING,KIND,DEPOT,SERIAL FROM APP.ARCHIVE_ROWS WHERE TRACKING=:TRACKING; '
              'EXECUTE_QUERY; ELSE NULL; END IF;')
    item = ('<Item Name="TRACKING" ColumnName="TRACKING" DataType="Char" MaximumLength="20" '
            'DatabaseItem="true" ItemType="Text Item"><Trigger Name="KEY-EXEQRY" TriggerText="' +
            action + '"/></Item>')
    c, root, pid = client
    raw = source(table='APP.QUERY_ROWS', extra=item, kind_extra='MaximumLength="20"',
                 depot_extra='MaximumLength="20"')
    upload(c, pid, [('dispatch.xml', raw)])
    url = f'/api/projects/{pid}/xml-mapping'
    scope = c.get(url).json()
    body = {k: scope[k] for k in ('source_hash', 'selected_source_set_id', 'source_binding', 'catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()), approved_synthetic_scope=True, approved_local_source_processing=True)
    queued = c.post(url + '/runs', json=body)
    assert queued.status_code == 202
    process_one(connection(root), root)
    result = c.get(url + '/runs/' + queued.json()['id']).json()
    assert result['state'] == 'GENERATED'
    files = _members(c.get(result['download_url']).content)
    ledger = json.loads(files['fox-package/mapping-ledger.json'])
    target, = ledger['staged_queries']
    links = ledger['staged_query_interfaces']
    assert target['native_page'] in files and target['whole_source_unit_converted'] is False
    assert [(r['role'], r['source_table']) for r in links] == [
        ('delete', 'APP.QUERY_ROWS'), ('insert', 'APP.QUERY_ROWS'), ('read', 'APP.ARCHIVE_ROWS')]
    assert len({r['interface_record_id'] for r in links}) == 3
    assert all(r['interface_record_id'] and r['position'] and not r['target_interface_verified'] for r in links)
    unit = next(r for r in result['discrepancies']['units'] if r['source_unit_id'] == target['source_unit_id'])
    assert unit['status'] == 'encoded_unwired' and 'APEX session' in unit['message']


def test_retained_interface_csv_requires_its_declared_digest():
    metadata = {'source_binding':'source', 'interface_register':{
        'scope':'fox-source-interface-register-v1','source_binding':'source','record_count':1,
        'size_limited':True,'detail_limited':False,'artifacts':{'csv':{'path':'fox-package/interface-register.csv','sha256':'0'*64}}}}
    with pytest.raises(ValueError,match='interface register evidence changed'):
        jobs._interface_fields(metadata,{'fox-package/interface-register.csv':b'different'})
    assert jobs._interface_fields({}, {}) is None


@pytest.mark.parametrize('incomplete',[False,True])
def test_source_item_validation_reaches_saved_run_with_honest_coverage(client,incomplete):
    from test_forms_item_validation import source as item_source
    c, root, pid = client
    upload(c, pid, item_source(renamed=True, missing_provider=incomplete))
    url = f'/api/projects/{pid}/xml-mapping'
    scope = c.get(url).json()
    body = {key:scope[key] for key in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()),approved_synthetic_scope=True,approved_local_source_processing=True)
    queued = c.post(url+'/runs',json=body)
    assert queued.status_code == 202
    process_one(connection(root),root)
    run = c.get(url+'/runs/'+queued.json()['id']).json()
    assert run['state'] == 'GENERATED'
    assert run['item_validation_summary'] == {'wired':int(not incomplete),'partial':int(incomplete),'encoded_only':0}
    wvi, = [u for u in run['discrepancies']['units'] if u['source_name']=='WHEN-VALIDATE-ITEM']
    assert wvi['status'] == ('encoded_unwired' if incomplete else 'generated')
    if incomplete:
        gap, = [g for g in run['gaps'] if g['source_unit_id'] == wvi['source_unit_id']]
        assert gap['reason']=='item_lookup_partly_connected'
    assert not run['runtime_verified']


def test_source_lookup_handlers_are_generated_but_original_reads_stay_disabled(client):
    from pathlib import Path
    c,root,pid=client
    example=Path(__file__).resolve().parents[2]/'examples/xml-mapping/source_lookups.xml'
    upload(c,pid,[('source_lookups.xml',example.read_bytes())])
    scope=c.get(f'/api/projects/{pid}/xml-mapping').json()
    body={key:scope[key] for key in ('source_hash','selected_source_set_id','source_binding','catalog_sha256')}
    body.update(request_id=str(uuid.uuid4()),approved_synthetic_scope=True,approved_local_source_processing=True)
    response=c.post(f'/api/projects/{pid}/xml-mapping/runs',json=body)
    assert response.status_code==202
    run=response.json();assert run['lookup_summary'] is None
    process_one(connection(root),root)
    result=c.get(f"/api/projects/{pid}/xml-mapping/runs/{run['id']}").json()
    assert result['state']=='GENERATED' and result['format_validated'] is True
    assert (result['generated_units'],result['unsupported_units'],result['total_units'])==(3,0,3)
    assert result['lookup_summary']=={'generated_lookup_handlers':3,'original_reads_enabled':False}
    assert result['discrepancies']['summary']['generated_units']==3
    package=c.get(result['download_url']);assert package.status_code==200
    files=_members(package.content)
    assert files['shared-components/app-items.apx'].count(b'sessionStateProtection: restricted')==3
    assert not result['runtime_verified']


def test_downloaded_create_rules_remain_bound_to_their_modules(client):
    from test_forms_rate_create_defaults import source as rate_source

    docs = [(name.lower() + '.xml', rate_source(name, "BEGIN :VIA := '" + route + "'; :AMOUNT := 1.25; END;"))
            for name, route in [('SHIPPING', 'V1'), ('RETURNS', 'V2')]]
    c, _, _, _, run = finish(client, docs)
    result = c.get(run['download_url'])
    assert result.status_code == 200 and jobs.sha(result.content) == run['package_sha256']
    files = _members(result.content)
    rules = [unit for unit in json.loads(files['fox-package/mapping-ledger.json'])['code_units']
             if unit['reason'] == 'source_literal_new_draft_default']
    assert len(rules) == 2
    detailed = {unit['source_unit_id']:unit for unit in run['discrepancies']['units']}
    for rule in rules:
        assert rule['rule_id'] == 'fox.rate.create-record-default'
        assert detailed[rule['source_unit_id']]['status'] == 'generated'
        target = rule['target']
        assert target['synthetic_create_wired'] and not target['original_forms_runtime_executed']
        assert target['source_unit_sha256'] == rule['source_unit_sha256']
        assert [(v['data_type'], v['column']) for v in target['assignments']] == [('VARCHAR2','F001'),('NUMBER','N001')]
