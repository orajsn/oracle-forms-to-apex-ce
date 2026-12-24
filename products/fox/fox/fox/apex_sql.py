"""One explicit, owner-bound export per validated run; downloads are read only."""
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
from zipfile import ZipFile
from io import BytesIO

from . import xml_mapping_job as jobs, source_history
from . import forms_setup_check
from . import forms_workspace_examples
from .forms_generated_actions import walkthrough
from .forms_query_choices import instructions as choice_instructions
from .forms_query_references import instructions as reference_instructions
from .forms_saved_text import instructions as text_instructions

PREFIX = 'apex-sql-v1:'
QUEUED = PREFIX+'queued:'
CLAIM = PREFIX+'building'
ERROR = PREFIX+'attention'
DONE = PREFIX+'ready:'
SCHEMA = 'fox-package/supporting-schema.sql'
SAMPLE = 'fox-package/sample-data.sql'
MAX_SQL = 40_000_000


def require(value):
    if not value:
        raise ValueError('SQL export evidence unavailable.')


def location(root, run):
    return jobs.job_path(root,run['id']) / 'apex-sql'


def history(c,run):
    return [r[0] for r in c.execute(
        'select e.action from events e join projects p on p.owner=e.owner '
        'where e.object_id=? and p.id=? and substr(e.action,1,?)=? order by e.id',
        (run['id'],run['project'],len(PREFIX),PREFIX))]


def record(c,run,action):
    owner=c.execute('select owner from projects where id=?',(run['project'],)).fetchone()[0]
    c.execute('insert into events(owner,action,object_id,created) values(?,?,?,?)',
              (owner,action,run['id'],time.time()))


def binding(run,digest):
    require(re.fullmatch('[a-f0-9]{64}',digest))
    return dict(version=1,project=run['project'],run=run['id'],source=run['source_hash'],package=digest)


def submit(c,root,run,digest):
    # Caller holds BEGIN IMMEDIATE, has checked authenticated ownership and consent.
    require(os.getenv('FOX_SQL_ENABLED')=='1')
    snap,_=jobs.load_snapshot(c,root,run)
    require(source_history.selected_source_set_id(c,run['project'])==snap['selected_source_set_id'])
    require(run['source_hash']==source_history._hash(source_history.selected_sources(c,run['project'])))
    _,summary=jobs.checked_output(c,root,run)
    require(summary['package_sha256']==digest)
    event=QUEUED+jobs.sha(jobs.encoded(binding(run,digest)))
    prior=history(c,run)
    if prior:
        require(prior[0]==event)
    else:
        path=location(root,run)
        require(not path.exists() and not path.is_symlink())
        record(c,run,event)
    return status(c,root,run,digest)


def validate_sql(raw,app):
    require(type(app) is int and 0<app<10**10 and 0<len(raw)<=MAX_SQL and b'\x00' not in raw)
    text=raw.decode('utf-8').lower()
    text=re.sub(r'(wwv_flow_imp\.import_begin)\s+\(',r'\1(',text)
    require(text.count('wwv_flow_imp.import_begin(')==1 and text.count('wwv_flow_imp.import_end(')==1)
    require(text.index('wwv_flow_imp.import_begin(')<text.index('wwv_flow_imp_page.create_page(')
            <text.index('wwv_flow_imp.import_end('))
    require(re.findall(r'p_default_application_id\s*=>\s*([0-9]+)\b',text)==[str(app)])


def read_ready(c,root,run,digest):
    path=location(root,run)
    ref=binding(run,digest)
    receipt=jobs.read_file(root,path/'receipt.json',65536)
    require(history(c,run)==[QUEUED+jobs.sha(jobs.encoded(ref)),CLAIM,DONE+jobs.sha(receipt)])
    r=json.loads(receipt)
    require(r['binding']==ref and re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,4}',r['apex_version']))
    raw=jobs.read_file(root,path/'application.sql',MAX_SQL)
    require(jobs.sha(raw)==r['sql_sha256'])
    validate_sql(raw,r['app_id'])
    return raw,r


def status(c,root,run,digest):
    events=history(c,run)
    if not events:
        # Missing admission history is not proof that an earlier build never ran.
        path=location(root,run)
        if path.exists() or path.is_symlink():
            return {'state':'attention'}
        return {'state':'available'} if os.getenv('FOX_SQL_ENABLED')=='1' else None
    try:
        first=QUEUED+jobs.sha(jobs.encoded(binding(run,digest)))
        if events==[first]:
            return {'state':'queued'}
        if events==[first,CLAIM]:
            return {'state':'building'}
        _,r=read_ready(c,root,run,digest)
        return dict(state='ready',app_id=r['app_id'],apex_version=r['apex_version'],
                    sha256=r['sql_sha256'],sample=r['sample'])
    except (KeyError,ValueError,TypeError,OSError):
        return {'state':'attention'}


def recovery_status(c,root,run,digest):
    """Read only; caller verified ownership, snapshot and current selection.

    Admission binds the queued digest to this exact project/run/source. Pending
    reads need no package reconstruction. Available/ready always check retained
    package evidence before allowing a new explicit request or saved download.
    """
    require(run['state']=='GENERATED' and run['artifact'] is None)
    first=QUEUED+jobs.sha(jobs.encoded(binding(run,digest)))
    events=history(c,run)
    if events==[first]:
        return {'state':'queued'}
    if events==[first,CLAIM]:
        return {'state':'building'}
    if events and not (len(events)==3 and events[:2]==[first,CLAIM]
                       and events[2].startswith(DONE)):
        return {'state':'attention'}
    if not events:
        path=location(root,run)
        if path.exists() or path.is_symlink():
            return {'state':'attention'}
    try:
        _,summary=jobs.checked_output(c,root,run)
        require(summary['package_sha256']==digest)
        return status(c,root,run,digest)
    except (KeyError,ValueError,TypeError,OSError,RuntimeError):
        return {'state':'attention'}


def _remediation(summary, run_id):
    """Only the reviewed, non-executable presentation fields belong here."""
    total = summary['total_units']
    generated = summary['generated_units']
    pending = summary['unsupported_units']
    require(all(type(n) is int and n >= 0 for n in (total, generated, pending))
            and total == generated + pending)
    lines = [
        'FOX | What still needs work',
        f'Run: {run_id}',
        f'Source code units: {total}. Generated or adapted: {generated}. Not fully converted: {pending}.',
        'These counts do not establish runtime behavior or business acceptance.',
        'Database owner: check inferred types, keys and privileges before using real tables.',
        'Business owner: verify navigation, permissions, transactions and error handling.',
        'Next action: compare the prototype with the expected workflow before accepting it.',
        'Use only approved test data. Never run original Forms code to reproduce a reset.',
        '',
    ]
    if not summary['gaps_available']:
        lines.append('This older export has no detailed gap report. Review the saved mapping in FOX.')
    else:
        gaps = summary['gaps']
        require(len(gaps) == pending)
        if not gaps:
            lines.append('No open code units listed. Test the workflow before accepting it.')
        owners = {'FOX_ENGINE': 'FOX team', 'SOURCE_OWNER': 'Source owner', 'REVIEWER': 'Reviewer'}
        for i, gap in enumerate(gaps, 1):
            # No original XML, PL/SQL bodies, arbitrary requirements or uploaded attachments.
            def field(key):
                return ' '.join(gap[key].split())
            lines.extend([
                f"{i}. {field('source_name')} ({field('source_file')}, line {gap['source_line']})",
                '   Owner: ' + owners[gap['owner']],
                '   Issue: ' + field('message'),
                '   Next action: ' + field('next_action'),
                '',
            ])
    return ('\n'.join(lines) + '\n').encode('utf-8')


def _setup_notes(proof, summary, filename):
    lines = [
        'FOX | Install a prototype in a clean test workspace',
        f"Run: {proof['binding']['run']}",
        f"Exported from APEX {proof['apex_version']} (build application {proof['app_id']}).",
        'This is the export origin, not a guarantee for another version or environment.',
        'This archive is for manual setup. Unzip it first. Keep the files from this run together.',
        '',
        *forms_setup_check.instructions(summary.get('setup_table_count')),
        '1. Review supporting-schema.sql. Run it once in an empty test parsing schema.',
        '   Stop on any error or existing object. Do not replay setup on a partial installation.',
    ]
    if proof['sample']:
        lines.extend(['2. Review and run sample-data.sql in that same schema. Commit only on success.',
                      '   These are synthetic records, not customer data.'])
    else:
        lines.append('2. No sample data was generated for this run. Empty reports may be expected.')
    lines.extend([
        f'3. In App Builder > Import, select {filename}, not this ZIP or a setup script.',
        '   Choose the same parsing schema and a new application ID. Never replace an existing app.',
        '   Do not run the application export directly against the original build ID.',
        '4. Use an authorized test login. Open the new application and check its landing page.',
        '',
    ])
    lines.extend(jobs.xml_mapping.project_instructions(summary.get('project_forms', [])))
    lines.extend(walkthrough(summary.get('generated_actions', [])))
    lines.extend(text_instructions(summary.get('saved_text_edits', [])))
    lines.extend(forms_workspace_examples.instructions(summary.get('workspace_examples', [])))
    walkthroughs = [a for a in summary.get('query_actions', []) if a.get('inferred') is True]
    if proof['sample'] and walkthroughs:
        for action in walkthroughs:
            page = action['page']
            require(type(page) is int and 9200 <= page < 9300)
            lines.extend([
                f"From the report, open Run query {page}. Choose a field and enter a key.",
                'Select Execute query. Try A for two matches, B for one, then Z for none.',
                'The example uses private results and inferred tables, not the original shared writes.',
            ])
            lines.extend(choice_instructions(page, action.get('choices', [])))
            lines.extend(reference_instructions(page, action.get('reference_lists', [])))
    else:
        lines.append('Review the report and available navigation using approved synthetic records only.')
    lines.extend([
        'See remediation.txt for outstanding work. Confirm expected behavior with the form owner.',
        'manifest.json records the source and package hashes and a SHA-256 for each handoff file.',
    ])
    return ('\n'.join(lines) + '\n').encode('utf-8')


def setup_bundle(run, package, summary, raw, proof):
    """Caller verifies project ownership, checked_output and read_ready in one read transaction."""
    from zipfile import ZipInfo
    from .prototype_export_only import _members

    digest = jobs.sha(package)
    require(re.fullmatch(r'fox-[a-f0-9]{20}', run['id'])
            and re.fullmatch(r'[a-f0-9]{64}', run['source_hash'])
            and proof['binding'] == binding(run, digest)
            and summary['package_sha256'] == digest and proof['sql_sha256'] == jobs.sha(raw)
            and re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,4}', proof['apex_version']))
    validate_sql(raw, proof['app_id'])
    releases = re.findall(rb"(?im)^\s*,?\s*p_release\s*=>\s*'([0-9.]+)'", raw)
    require(not releases or releases == [proof['apex_version'].encode('ascii')])
    source = _members(package)
    require(proof['sample'] is (SAMPLE in source))
    filename = f"f{proof['app_id']}.sql"
    files = {filename: raw, 'supporting-schema.sql': source[SCHEMA]}
    count = forms_setup_check.verified(source, json.loads(source['fox-package/metadata.json']))
    require(summary.get('setup_table_count') == count)
    if count is not None:
        files['check-setup.sql'] = source[forms_setup_check.CHECK]
    if proof['sample']:
        files['sample-data.sql'] = source[SAMPLE]
    require(all(data.strip() and b'\0' not in data for data in files.values()))
    files['README.txt'] = _setup_notes(proof, summary, filename)
    files['remediation.txt'] = _remediation(summary, run['id'])
    files['manifest.json'] = jobs.encoded(dict(
        schema_version=1, run_id=run['id'], app_id=proof['app_id'], apex_version=proof['apex_version'],
        package_sha256=digest, source_sha256=run['source_hash'],
        files={name: jobs.sha(data) for name,data in files.items()},
        runtime_verified=False, business_accepted=False))
    # Fixed allowlist, timestamps and order. No extracted paths or server-side cache.
    buf = BytesIO()
    with ZipFile(buf, 'w') as archive:
        for name, data in files.items():
            archive.writestr(ZipInfo(name, (1980, 1, 1, 0, 0, 0)), data)
    return buf.getvalue()


def write_once(path,raw):
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def process(db,root,builder):
    # A crash after claim is never an instruction to import again.
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        row=c.execute("select r.* from runs r join events e on e.object_id=r.id "
            "join projects p on r.project=p.id and p.owner=e.owner "
            "where e.action like ? and not exists (select 1 from events h where "
            "h.object_id=r.id and h.action in (?,?)) order by e.id limit 1",
            (QUEUED+'%',CLAIM,ERROR)).fetchone()
        if row is None:
            return False
        run=dict(row)
        record(c,run,CLAIM)
    try:
        with db() as c:
            c.execute('BEGIN')
            package,summary=jobs.checked_output(c,root,run)
            ref=binding(run,jobs.sha(package))
            require(history(c,run)==[QUEUED+jobs.sha(jobs.encoded(ref)),CLAIM])
        path=location(root,run)
        path.mkdir(mode=0o700)
        # Never pass source XML, customer scripts or supporting DDL to the builder.
        native=BytesIO()
        with ZipFile(BytesIO(package)) as archive, ZipFile(native,'w') as dest:
            has_sample=SAMPLE in archive.namelist()
            for name in archive.namelist():
                if name.startswith('fox-package/'):
                    continue
                require(not name.startswith('/') and '..' not in name.split('/') and chr(92) not in name)
                dest.writestr(name,archive.read(name))
        write_once(path/'native.zip',native.getvalue())
        write_once(path/'request.json',jobs.encoded(ref))
        builder(path)
        result=json.loads(jobs.read_file(root,path/'build.json',65536))
        raw=jobs.read_file(root,path/'application.sql',MAX_SQL)
        validate_sql(raw,result['app_id'])
        require(result['native_sha256']==jobs.sha(native.getvalue())
                and result['sql_sha256']==jobs.sha(raw)
                and re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,4}',result['apex_version']))
        receipt=jobs.encoded(dict(binding=ref,sample=has_sample,**result))
        write_once(path/'receipt.json',receipt)
        with db() as c:
            c.execute('BEGIN IMMEDIATE')
            _,current=jobs.checked_output(c,root,run)
            require(current['package_sha256']==ref['package'])
            record(c,run,DONE+jobs.sha(receipt))
        return True
    except Exception:
        with db() as c:
            record(c,run,ERROR)
        return True


def interrupted(db):
    # Only the single supervisor holding the instance lock calls this at startup.
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        for row in c.execute('select r.* from runs r join events e on r.id=e.object_id where e.action=?',(CLAIM,)).fetchall():
            if history(c,row)[-1:]==[CLAIM]:
                record(c,row,ERROR)


def serve(adapter):
    root=Path(os.environ['FOX_DATA_DIR'])
    def db():
        con=sqlite3.connect(root/'fox.sqlite3',timeout=30)
        con.row_factory=sqlite3.Row
        return con
    def build(path):
        subprocess.run([sys.executable,'-B',str(adapter),str(path)],stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=1800)
    interrupted(db)
    while True:
        if not process(db,root,build):
            time.sleep(2)


if __name__=='__main__':
    serve(Path(sys.argv[1]))
