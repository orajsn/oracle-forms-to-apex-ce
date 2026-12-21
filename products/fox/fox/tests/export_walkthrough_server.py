"""Opt-in isolated UI/API fixture, NOT a Forms exporter or Oracle builder.

Real queue, mapping, SQLite and SQLcl /nolog checks; synthetic paired native
XML and a deliberately non-installable SQL download. Serve only via a private
Unix socket with a restricted offline SQLcl wrapper. Never use operator data.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
from io import BytesIO
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import sys
import threading
from zipfile import ZipFile


FMB = b'SYNTHETIC_NOT_REAL_FMB'
ORIGIN = 'http://127.0.0.1:18391'


def private_parent(path):
    """Require an existing, unlinked, caller-owned private Unix directory."""
    if not path.is_absolute() or path != path.resolve():
        raise ValueError('Fixture paths must be absolute and contain no symlinks.')
    info = path.parent.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise ValueError('Fixture parent must be caller-owned and private (0700).')
    if path.exists() or path.is_symlink():
        raise ValueError('Fixture destination already exists; use a new path.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--socket', type=Path, required=True)
    parser.add_argument('--sqlcl', type=Path, required=True)
    args = parser.parse_args()
    if os.name != 'posix' or not hasattr(socket, 'AF_UNIX'):
        parser.error('This fixture requires a private Unix socket on POSIX.')
    if os.environ.get('FOX_E2E_FIXTURE') != '1':
        parser.error('Set FOX_E2E_FIXTURE=1 only for isolated synthetic QA.')
    try:
        private_parent(args.root)
        private_parent(args.socket)
        if args.root == args.socket:
            raise ValueError('Fixture root and socket must be separate paths.')
        if (not args.sqlcl.is_absolute() or not args.sqlcl.is_file()
                or not os.access(args.sqlcl, os.X_OK)):
            raise ValueError('Supply an existing absolute executable offline SQLcl wrapper.')
    except (ValueError, OSError) as exc:
        parser.error(str(exc))

    os.umask(0o077)
    args.root.mkdir(mode=0o700, exist_ok=False)
    root = args.root / 'data'
    # Do not inherit adapters, verification authority, URLs or credential paths.
    # This touches variable names only, never reads credential files or values.
    for key in list(os.environ):
        if key.startswith(('FOX_', 'F2A_', 'OPAF_', 'OCI_')):
            del os.environ[key]
    os.environ.update(FOX_E2E_FIXTURE='1', FOX_DATA_DIR=str(root),
                      FOX_HOSTED_FORMS_QUEUE=str(args.root / 'queue'),
                      FOX_PUBLIC_ORIGIN=ORIGIN,
                      FOX_ADMIN_USERNAME='synthetic-hosted-qa',
                      FOX_CONVERSION_PROFILE='native-project-v1',
                      FOX_SQL_ENABLED='1', FOX_EXPORT_SQLCL_PATH=str(args.sqlcl))
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from fox import hosted_forms_jobs

    class SyntheticQueue(hosted_forms_jobs.HostedFormsJobs):
        def submit(self, **kwargs):
            if kwargs.get('raw') != FMB or kwargs.get('name') != 'synthetic.fmb':
                raise hosted_forms_jobs.HostedFormsJobError('Only the synthetic walkthrough FMB is allowed.')
            return super().submit(**kwargs)

    # Installed before app import: its module-level app also stays isolated.
    hosted_forms_jobs.HostedFormsJobs = SyntheticQueue
    from fox.app import create_app, password_hash
    from fox import apex_sql, xml_mapping_job
    from fox.native_preparation import prepare_native_source
    from fox.worker import process_one
    from test_native_preparation import factory, pair
    import uvicorn

    os.environ['FOX_PASSWORD_HASH'] = password_hash('synthetic-local-test-only')
    app = create_app(root, enable_worker=False)
    queue = SyntheticQueue(args.root / 'queue')
    stop = threading.Event()
    failed = threading.Event()

    @contextmanager
    def db():
        with closing(sqlite3.connect(root / 'fox.sqlite3', timeout=30)) as con:
            con.row_factory = sqlite3.Row
            con.execute('PRAGMA foreign_keys=ON')
            with con:
                yield con

    def prepare(source, output, **kwargs):
        if source.name != 'synthetic.fmb' or source.read_bytes() != FMB:
            raise ValueError('Refusing nonfixture FMB bytes.')
        outputs = pair('BEGIN ORDER_API.APPROVE_ORDER(); END;')
        outputs['ALL'] = outputs['ALL'].replace(
            b'S_default:DatabaseBlock="false"',
            b'S_default:DatabaseBlock="true" S_default:QueryDataSourceName="TEST_ORDERS"'
        ).replace(b'S_default:ItemType=', b'S_default:DatabaseItem="true" S_default:ItemType=')
        return prepare_native_source(source, output, backend_factory=factory(outputs), **kwargs)

    def synthetic_builder(path):
        """Follow test_apex_sql.built; these SQL bytes are NOT installable."""
        path.relative_to(root / 'jobs')
        native = (path / 'native.zip').read_bytes()
        with ZipFile(BytesIO(native)) as archive:
            if ('application.apx' not in archive.namelist()
                    or any(n.startswith('fox-package/') for n in archive.namelist())):
                raise ValueError('Unexpected synthetic builder input.')
        raw = (b'-- SYNTHETIC TEST FIXTURE ONLY. NOT INSTALLABLE. DO NOT EXECUTE.\n'
               b'-- No Oracle import, runtime verification or business acceptance occurred.\n'
               b'wwv_flow_imp.import_begin (p_default_application_id=>123); '
               b'wwv_flow_imp_page.create_page(); wwv_flow_imp.import_end();\n')
        apex_sql.write_once(path / 'application.sql', raw)
        apex_sql.write_once(path / 'build.json', xml_mapping_job.encoded(dict(
            app_id=123, apex_version='26.1.6', sql_sha256=xml_mapping_job.sha(raw),
            native_sha256=xml_mapping_job.sha(native))))

    def guard_mapping_queue():
        # process_one claims the oldest run. Do not let any other profile reach
        # its adapter branches, even if someone calls a different API route.
        with db() as con:
            rows = con.execute("SELECT * FROM runs WHERE state='QUEUED'").fetchall()
            if any(not xml_mapping_job.is_mapping_run(con, row) for row in rows):
                raise RuntimeError('Fixture refuses non-XML-mapping work.')

    def process():
        try:
            while not stop.wait(0.1):
                for jid in queue.list_pending():
                    result = queue.process(jid, prepare=prepare)
                    print(json.dumps(dict(synthetic_native_only=True, job_id=jid,
                                          status=result['status'])), flush=True)
                guard_mapping_queue()
                process_one(db, root)
                apex_sql.process(db, root, synthetic_builder)
        except Exception:
            # No raw source/tool exception text in the log. Never retry an
            # uncertain claim; shutdown preserves its private evidence.
            print('Synthetic fixture worker stopped; inspect retained private evidence.',
                  file=sys.stderr, flush=True)
            failed.set()
            server.should_exit = True

    # Block outbound Python transports. Use only the offline /nolog compiler
    # wrapper and run the test browser in a network-disabled container.
    def no_outbound(*args, **kwargs):
        raise RuntimeError('Outbound connections are forbidden in this fixture.')

    socket.socket.connect = no_outbound
    socket.socket.connect_ex = no_outbound
    socket.create_connection = no_outbound
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    identity = None
    thread = None
    try:
        listener.bind(str(args.socket))
        os.chmod(args.socket, 0o600)
        identity = args.socket.stat()
        listener.listen(128)
        config = uvicorn.Config(app, log_level='info', access_log=False,
                                lifespan='on', proxy_headers=False)
        server = uvicorn.Server(config)
        thread = threading.Thread(target=process, name='synthetic-walkthrough-worker')
        thread.start()
        # The already-bound AF_UNIX listener is the ONLY listening endpoint.
        server.run(sockets=[listener])
    finally:
        stop.set()
        if thread is not None:
            thread.join()  # SQLcl is bounded by the normal offline tool timeout.
        listener.close()
        if identity is not None and args.socket.exists():
            current = args.socket.lstat()
            if stat.S_ISSOCK(current.st_mode) and (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                args.socket.unlink()
    if failed.is_set() or not server.started:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
