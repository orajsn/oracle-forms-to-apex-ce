"""Offline operator handoff with synthetic source and modeled compiler evidence."""
import importlib.util
import json
import os
from pathlib import Path
import sys

import pytest

from fox import xml_mapping
from fox.opaf import OpafError
from fox.prototype_export_only import _members
from test_xml_mapping import fake_validator, generate, sha

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='Private operator directories require POSIX.')
TOOL = Path(__file__).resolve().parents[2] / 'tools' / 'prepare_native_build.py'


@pytest.fixture
def rehearsal(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location('prepare_native_build', TOOL)
    tool = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(sys, 'path', sys.path.copy())
    spec.loader.exec_module(tool)
    source = tmp_path / 'source'
    source.mkdir(mode=0o700)
    candidate, _ = generate()
    package, _ = xml_mapping.validate_xml_package(candidate, source / 'validation', validator=fake_validator)
    (source / 'candidate.zip').write_bytes(candidate)
    (source / 'prototype.zip').write_bytes(package)
    monkeypatch.setattr(tool, 'validate_offline', fake_validator)
    return tool, source, sha(package), tmp_path / 'fresh'


def test_rehearsal_recompiles_projection_not_full_package(rehearsal, monkeypatch):
    tool, source, digest, output = rehearsal
    seen = []
    def record(raw, directory):
        seen.append(raw)
        return fake_validator(raw, directory)
    monkeypatch.setattr(tool, 'validate_offline', record)
    receipt = tool.prepare(source, digest, output)
    assert json.loads((output / 'rehearsal.json').read_bytes()) == receipt
    assert seen == [(output / 'native.zip').read_bytes()]
    assert receipt['native_members'] == {k: sha(v) for k, v in _members(seen[0]).items()}
    assert receipt['files'] == {k: sha((output / k).read_bytes()) for k in receipt['files']}
    assert 'setup/check-setup.sql' in receipt['files'] and receipt['setup_tables'] > 0
    assert not any(k.startswith('fox-package/') for k in receipt['native_members'])
    assert not any(receipt[k] for k in ('target_checked', 'import_authorized', 'import_verified',
                                        'runtime_verified', 'business_accepted'))
    with pytest.raises(ValueError):
        tool.prepare(source, digest, output)
    assert len(seen) == 1


@pytest.mark.parametrize('case', ['wrong-hash', 'candidate', 'original-log', 'inside', 'alias'])
def test_rehearsal_rejects_changed_or_unsafe_inputs_before_compile(rehearsal, monkeypatch, case):
    tool, source, digest, output = rehearsal
    monkeypatch.setattr(tool, 'validate_offline', lambda *_: pytest.fail('unexpected compilation'))
    if case == 'wrong-hash':
        digest = 'f' * 64
    elif case == 'candidate':
        (source / 'candidate.zip').write_bytes((source / 'prototype.zip').read_bytes())
    elif case == 'original-log':
        next((source / 'validation').glob('offline-*.log')).write_bytes(b'changed')
    elif case == 'inside':
        output = source / 'new'
    else:
        alias = output.parent / 'alias'
        alias.symlink_to(source, target_is_directory=True)
        source = alias
    with pytest.raises((OpafError, ValueError)):
        tool.prepare(source, digest, output)
    assert not output.exists()


def test_rehearsal_never_publishes_receipt_on_compiler_drift(rehearsal, monkeypatch):
    tool, source, digest, output = rehearsal
    def changed(raw, directory):
        return dict(fake_validator(raw, directory), sqlcl_version='different')
    monkeypatch.setattr(tool, 'validate_offline', changed)
    with pytest.raises(ValueError):
        tool.prepare(source, digest, output)
    assert (output / 'offline').is_dir()
    assert not (output / 'rehearsal.json').exists()
