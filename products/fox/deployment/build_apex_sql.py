"""Operator adapter entry point inside a private, pinned SQLcl runner.
Input is a previously verified native-only ZIP. Never execute setup or Forms code.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import sys
import zipfile


def _project_title(project: Path) -> str | None:
    """Read only the generated app header; unknown or unsafe titles fall back."""
    try:
        with (project / 'application.apx').open(encoding='utf-8') as handle:
            if handle.readline(256) != 'app FOX_BLUEPRINT_PROTOTYPE (\n':
                return None
            line = handle.readline(1024)
        match = re.fullmatch(r'    name: ("[^\r\n]*")\n?', line)
        if match is None:
            return None
        title = json.loads(match.group(1))
        if (not isinstance(title, str)
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}', title)
                or '--' in title or title.endswith(' ')):
            return None
        return title
    except (OSError, UnicodeError, ValueError):
        return None


def build(directory,expected,job,sql,connection,workspace):
    from forms2apex import sqlcl
    alias=sqlcl.alias_for_job(job)
    native=directory/'native.zip'
    if not re.fullmatch('[a-f0-9]{64}',expected) or hashlib.sha256(native.read_bytes()).hexdigest()!=expected:
        raise ValueError('Native package changed.')
    project=directory/'application'
    project.mkdir(mode=0o700)
    with zipfile.ZipFile(native) as z:
        if 'application.apx' not in z.namelist() or sum(i.file_size for i in z.infolist())>20000000:
            raise ValueError('Invalid native application.')
        for name in z.namelist():
            path=project/name
            if (not path.resolve().is_relative_to(project.resolve()) or path.exists()
                    or name.startswith('fox-package/') or '..' in path.parts):
                raise ValueError('Unexpected native member.')
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as f:
                f.write(z.read(name))
    proof=sqlcl.validate_apexlang(sql,project,directory/'validate.log')
    if not proof['passed']:
        raise ValueError('SQLcl validation failed.')
    draft=sqlcl._input_members(project)['sha256']
    def fresh():
        result=sqlcl._run_script(sql,['-S','-L','-name',connection],[
            sqlcl._target_guard(workspace),
            f"select 'APP='||count(*) from apex_applications where upper(alias)='{alias}';",
            f"select 'WS='||count(*) from apex_workspace_schemas where workspace_name='{workspace}' and schema='{workspace}';",
            "select 'VER='||version_no from apex_release;"],directory)
        if result.returncode or not {'APP=0','WS=1','VER=26.1.6'}<=set(result.stdout.split()):
            raise ValueError('Unexpected build target.')
    r=sqlcl.import_apexlang_durable(sql,connection,workspace,job,project,directory/'import.log',
        intent_path=directory/'intent.json',expected_draft_sha256=draft,
        artifact_binding={'job_id':job,'draft_sha256':draft,'package_sha256':expected},pre_write_check=fresh,
        application_name=_project_title(project))
    app=r['application_id']
    if type(app) is not int or r['application_alias']!=alias or not r['compiled_metadata_sha256']:
        raise ValueError('Unconfirmed build app.')
    check=f"""declare n integer; begin select count(*) into n from apex_applications
where workspace='{workspace}' and owner='{workspace}' and application_id={app} and upper(alias)='{alias}';
if n<>1 then raise_application_error(-20101,'Wrong app');end if;end;
/"""
    out=directory/'conventional'
    out.mkdir(mode=0o700)
    result=sqlcl._run_script(sql,['-S','-L','-name',connection],[sqlcl._target_guard(workspace),
        check,f'apex export -applicationid {app} -exptype SQL',check],out)
    if result.returncode:
        raise ValueError('SQL export failed.')
    raw=(out/f'f{app}.sql').read_bytes()
    if alias.encode() not in raw.upper() or not 0<len(raw)<=40000000:
        raise ValueError('SQL identity mismatch.')
    return dict(app_id=app,native_sha256=expected,apex_version='26.1.6',
                compiled_sha256=r['compiled_metadata_sha256'],sql_sha256=hashlib.sha256(raw).hexdigest())


if __name__=='__main__':
    os.umask(0o077)
    print(json.dumps(build(Path(__file__).resolve().parent,sys.argv[1],sys.argv[2],
        Path('/opt/sqlcl/bin/sql'),'F2A_APEX','FORMS2APEX_POC')))
