"""Large-package delivery: exact evidence, bounded readers, no weakened seals."""
import gzip
import hashlib
import json

import pytest

from fox.forms_plan_delivery import INDEX, PLAN_NAMES, pack_large_plans
from fox import xml_mapping
from fox.forms_native_plan import POLICY_ID, MAX_BLOCKS
from fox.prototype_export_only import _members, _zip
from forms2apex import native_blueprint
from test_query_preview import module, body


def test_exact_plans_round_trip_and_ordinary_output_unchanged():
    assert MAX_BLOCKS == native_blueprint.MAX_BLOCKS == 64
    plans = {'fox-package/' + n + '.json': json.dumps({'rows': list(range(5000))}).encode()
             for n in PLAN_NAMES}
    original = {**plans, 'fox-package/README.md': b'notes', 'application.apx': b'unchanged',
                'fox-package/sources/example.xml': b'preserve exactly', 'fox-package/supporting-schema.sql': b'schema'}
    size = len(_zip(original))
    first = dict(original)
    pack_large_plans(first, max_bytes=size + 100, reserve=100)
    assert first == original
    for _ in range(2):
        current = dict(original)
        pack_large_plans(current, max_bytes=size + 100, reserve=101)
        if _ == 0:
            baseline = current
        assert current == baseline
        assert len(_zip(current)) < size
        index = json.loads(current[INDEX])
        assert {e['original'] for e in index['plans']} == set(plans)
        for row in index['plans']:
            compressed = current[row['member']]
            raw = gzip.decompress(compressed)
            assert raw == original[row['original']] and len(raw) == row['bytes']
            assert hashlib.sha256(raw).hexdigest() == row['sha256']
            assert hashlib.sha256(compressed).hexdigest() == row['gzip_sha256']
        for name in set(original) - set(plans) - {'fox-package/README.md'}:
            assert original[name] == current[name]


@pytest.mark.parametrize('collision', [INDEX, 'fox-package/policy-plan.json.gz'])
def test_plan_collision_preserves_existing_evidence(collision):
    files = {collision: b'old', 'fox-package/README.md': b'notes',
             'fox-package/policy-plan.json': b' ' * 8000}
    before = dict(files)
    with pytest.raises(ValueError):
        pack_large_plans(files, max_bytes=5000, reserve=100)
    assert files == before


def test_compact_candidate_rejects_replacement_and_removal(monkeypatch):
    docs = [module('PARCEL', [body()] * 3)]
    create = lambda: xml_mapping.generate_xml_package(docs, 'audit', 'Evidence test', POLICY_ID)[0]
    default = create()
    assert INDEX not in _members(default)
    # Exercise the normal size decision with a tighter test-only threshold.
    monkeypatch.setattr(xml_mapping, 'MAX_ZIP', len(default) // 2)
    raw = create()
    files, _ = xml_mapping._check_candidate(raw)
    index = json.loads(files[INDEX])
    for member in (INDEX, index['plans'][0]['member']):
        for change in ('modify', 'remove'):
            candidate = dict(files)
            if change == 'modify':
                candidate[member] += b'bad'
            else:
                candidate.pop(member)
            with pytest.raises(ValueError, match='differs'):
                xml_mapping._check_candidate(_zip(candidate))
