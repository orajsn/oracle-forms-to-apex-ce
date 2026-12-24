"""Rehearse the native build handoff on a protected Linux operator host.

No database connection, installation, SQL export, schema execution or OCI calls.
Use only independently authenticated local evidence from the same FOX release.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'fox'), str(ROOT / 'converter')]
from fox import apex_sql, forms_setup_check, xml_mapping
from fox import xml_mapping_job as jobs
from fox.prototype_export_only import _members, _validated_log, validate_offline


def _need(ok):
    if not ok:
        raise ValueError('Build rehearsal evidence is incomplete or inconsistent.')


def _directory(path):
    path = Path(path).absolute()
    _need(path.is_dir() and not path.is_symlink() and path.resolve(strict=True) == path)
    return path


def prepare(source, expected, output, *, package_file='prototype.zip'):
    """Bind an immutable candidate and compile its native-only projection again."""
    _need(os.name == 'posix' and package_file in ('prototype.zip', 'apexlang.zip'))
    source = _directory(source)
    output = Path(output).absolute()
    parent = _directory(output.parent)
    _need(not output.is_relative_to(source) and not output.is_symlink() and not output.exists())
    _need(parent.stat().st_uid == os.getuid() and not parent.stat().st_mode & 0o022)
    _need(isinstance(expected, str) and re.fullmatch('[a-f0-9]{64}', expected))
    package = jobs.read_file(source, source / package_file)
    _need(jobs.sha(package) == expected)
    candidate = jobs.read_file(source, source / 'candidate.zip')
    files = _members(package)
    evidence = json.loads(files['fox-package/xml-validation.json'])
    # Current-source regeneration and exact original log must reproduce the
    # sealed ZIP. A copied manifest or self-declared member map cannot suffice.
    resealed, proof = xml_mapping._seal_validated_xml_package(
        candidate, evidence, _directory(source / 'validation'))
    _need(resealed == package and proof['package_sha256'] == expected)
    native = apex_sql.native_build_input(package, expected)
    members = _members(native)
    meta = json.loads(files['fox-package/metadata.json'])
    count = forms_setup_check.verified(files, meta)
    _need(count is not None)
    deployment = json.loads(members['deployments/default.json'])
    workspace = deployment['workspace']['name']
    schema = deployment['app']['databaseSession']['parsingSchema']
    _need(workspace == schema and re.fullmatch('[A-Z][A-Z0-9_]{1,29}', workspace))

    # Keep live builder input separate from manual setup scripts. No network
    # operations are needed. Retain any failed check without a success manifest.
    output.mkdir(mode=0o700)
    check_dir = output / 'offline'
    verified = _validated_log(check_dir, validate_offline(native, check_dir))
    _need(verified['sqlcl_version'] == proof['validation']['sqlcl_version'])
    setup = output / 'setup'
    setup.mkdir(mode=0o700)
    artifacts = {'native.zip': native}
    for member in (forms_setup_check.CHECK, apex_sql.SCHEMA, apex_sql.SAMPLE):
        if member in files:
            artifacts['setup/' + member.split('/')[-1]] = files[member]
    for name, raw in artifacts.items():
        apex_sql.write_once(output / name, raw)
        _need(jobs.read_file(output, output / name) == raw)
    manifest = {
        'schema_version': 1, 'scope': 'fox-native-build-rehearsal-v1',
        'package_sha256': expected, 'candidate_sha256': jobs.sha(candidate),
        'source_binding': meta['source_binding'], 'catalog_sha256': meta['catalog_sha256'],
        'files': {name: jobs.sha(raw) for name, raw in artifacts.items()},
        'native_members': {name: jobs.sha(raw) for name, raw in members.items()},
        'validation': verified, 'setup_tables': count,
        'template_workspace': workspace, 'template_parsing_schema': schema,
        'target_checked': False, 'import_authorized': False, 'import_verified': False,
        'runtime_verified': False, 'business_accepted': False,
    }
    # Never publish a complete rehearsal receipt across a changed input.
    _need(jobs.read_file(source, source / package_file) == package
          and jobs.read_file(source, source / 'candidate.zip') == candidate)
    apex_sql.write_once(output / 'rehearsal.json', jobs.encoded(manifest))
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', type=Path, required=True)
    parser.add_argument('--package-file', choices=('prototype.zip', 'apexlang.zip'), default='prototype.zip')
    parser.add_argument('--sha256', required=True, help='Previously recorded digest of the complete validated ZIP')
    parser.add_argument('--output', type=Path, required=True, help='New private directory outside the input case')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = prepare(args.case, args.sha256, args.output, package_file=args.package_file)
    except (ValueError, OSError, RuntimeError, KeyError, TypeError, OverflowError):
        print('Build rehearsal failed. Check version, digest, source files, compiler and private paths. No import attempted.',
              file=sys.stderr)
        return 1
    print(json.dumps(dict(native_sha256=result['files']['native.zip'], members=len(result['native_members']),
                          setup_tables=result['setup_tables'], sqlcl=result['validation']['sqlcl_version'],
                          target_checked=False, import_authorized=False, runtime_verified=False)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
