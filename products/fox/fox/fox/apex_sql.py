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
        require(not location(root,run).exists())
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
