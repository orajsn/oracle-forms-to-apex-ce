"""Synthetic package/profile checks, not SQLcl, Oracle or browser acceptance.

The caller authenticates the original package. These cases do not manufacture
fresh validation proofs for changed bytes or model a hostile authenticated owner.
"""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from xml.etree import ElementTree as ET

import pytest

from fox.forms_native_plan import POLICY_ID
from fox.native_build import native_build_input
from fox.prototype_export_only import _members, _zip
from fox.xml_mapping import generate_xml_package, validate_xml_package
from test_project_switcher import sources
from test_xml_mapping import fake_validator


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture(scope='module')
def profile_module():
    # Import the adjacent private helper, never Python's stdlib profile module.
    spec = importlib.util.spec_from_file_location(
        '_fox_matching_journey_profile_under_test', Path(__file__).with_name('profile.py'))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def documents(renamed=False, filters=False):
    docs = sources(renamed)
    if not filters:
        return docs
    result = []
    for name, raw in docs:
        root = ET.fromstring(raw)
        item = root.find("Block/Item[@Name='LOCATION']")
        assert item is not None
        item.set('ItemType', 'List Item')
        for index, (label, value) in enumerate((('East', 'E'), ('West', 'W')), 1):
            ET.SubElement(item, 'ListItemElement', Index=str(index), Name=label, Value=value)
        result.append((name, ET.tostring(root)))
    return result


def build(docs, directory):
    before = deepcopy(docs)
    candidate, _ = generate_xml_package(docs, 'matching-qa', 'Synthetic matching QA', POLICY_ID)
    package, _ = validate_xml_package(candidate, directory, validator=fake_validator)
    native = native_build_input(package, sha(package))
    assert docs == before
    files = _members(package)
    for name, raw in docs:
        assert files['fox-package/sources/' + name] == raw
    return package, native, files


@pytest.fixture(scope='module')
def paired(tmp_path_factory):
    return build(documents(), tmp_path_factory.mktemp('matching-pair'))


def derive(module, package, native):
    return module.derive(package, sha(package), sha(native))


@pytest.mark.parametrize('renamed', [False, True])
@pytest.mark.parametrize('filters', [False, True])
def test_paired_routes_bind_exact_source_modules_and_native_pages(
        profile_module, tmp_path, renamed, filters):
    docs = documents(renamed, filters)
    package, native, files = build(docs, tmp_path)
    before = dict(files)
    actual = derive(profile_module, package, native)
    assert actual == derive(profile_module, package, native)
    assert _members(package) == before
    assert set(actual) == {'schema_version', 'scope', 'package_sha256', 'native_sha256', 'routes'}
    assert type(actual['schema_version']) is int and actual['schema_version'] == 1
    assert actual['scope'] == 'fox-matching-journey-v1'
    assert actual['package_sha256'] == sha(package)
    assert actual['native_sha256'] == sha(native)
    assert len(actual['routes']) == 2
    routes = {row['kind']: row for row in actual['routes']}
    assert set(routes) == {'text', 'amount'}
    homes = json.loads(files['fox-package/project-switcher.json'])['modules']
    tickets = json.loads(files['fox-package/query-actions.json'])['groups']
    text_ops = json.loads(files['fox-package/saved-text.json'])['generated_operations']
    expected_keys = {'kind', 'home', 'label', 'query', 'matches', 'details', 'editor',
                     'origin', 'filters', 'menu', 'reports', 'key_cells', 'max_bytes'}
    assert len(tickets) == 2
    for ticket in tickets:
        match, = ticket['matching_parents']
        row = routes[match['kind']]
        home, = [entry for entry in homes if entry['page_file'] == ticket['entry']]
        assert set(row) == expected_keys
        assert (row['home'], row['label']) == (home['page'], home['label'])
        assert row['label'] == ('NOTE_FORM' if row['kind'] == 'text' else 'AMOUNT_FORM')
        assert row['query'] == ticket['page_id']
        assert row['matches'] == match['page_id']
        assert row['details'] == match['entry_page_id']
        assert row['editor'] == match['editor_page_id']
        for field in ('home', 'query', 'matches', 'details', 'editor'):
            assert type(row[field]) is int and row[field] > 0
        assert len({row[key] for key in ('query', 'matches', 'details', 'editor')}) == 4
        guard_token = ticket.get('key_guard', {}).get('token')
        ordinary = [origin['token'] for origin in ticket['routing']['origins']
                    if origin['token'] != guard_token]
        assert re.fullmatch(r'[A-F0-9]{24}', row['origin'])
        assert row['origin'] in ordinary
        page = files[ticket['page_file']].decode()
        assert row['origin'] in page
        expected_filters = [item['item'] for key in ('choices', 'reference_lists')
                            for item in ticket.get(key, [])]
        assert row['filters'] == expected_filters
        assert bool(row['filters']) is filters
        for item in row['filters']:
            assert f'pageItem {item} (' in page
        menu = match.get('other_details')
        assert row['menu'] == (menu['page_id'] if menu else None)
        assert row['reports'] == ([report['page_id'] for report in menu['reports']] if menu else [])
        assert all(type(page_id) is int for page_id in row['reports'])
        assert len(row['key_cells']) == len(row['reports'])
        assert all(0 <= index < width for index, width in row['key_cells'])
        if row['kind'] == 'text':
            op, = [op for op in text_ops if op['page_id'] == row['editor']]
            assert type(row['max_bytes']) is int and row['max_bytes'] == op['max_bytes'] == 30
        else:
            assert row['max_bytes'] is None
    # Route destinations from one module must never be mistaken for the other.
    assert {routes['text'][key] for key in ('home', 'query', 'matches', 'details', 'editor')}.isdisjoint(
        {routes['amount'][key] for key in ('home', 'query', 'matches', 'details', 'editor')})
    assert routes['amount']['menu'] is not None and routes['amount']['reports']
    meta = json.loads(files['fox-package/metadata.json'])
    assert meta['format_validated'] is True
    assert meta['validation']['sqlcl_version'] == 'SYNTHETIC-TEST-ONLY'
    assert meta['runtime_verified'] is False
    assert meta['business_behavior_accepted'] is False


@pytest.mark.parametrize('field', ['package', 'native'])
def test_wrong_digest_rejected(profile_module, paired, field):
    package, native, _ = paired
    with pytest.raises(ValueError):
        profile_module.derive(package, '0' * 64 if field == 'package' else sha(package),
                              '0' * 64 if field == 'native' else sha(native))


def test_unsealed_generated_package_rejected(profile_module, paired):
    candidate, _ = generate_xml_package(documents(), 'matching-qa', 'Synthetic matching QA', POLICY_ID)
    _, native, _ = paired
    assert 'fox-package/xml-validation.json' not in _members(candidate)
    with pytest.raises(ValueError):
        derive(profile_module, candidate, native)


def test_validated_single_module_is_unsupported(profile_module, tmp_path):
    package, native, files = build(documents()[:1], tmp_path)
    assert 'fox-package/project-switcher.json' not in files
    with pytest.raises(ValueError):
        derive(profile_module, package, native)


@pytest.mark.parametrize('member', ['query', 'matches', 'details', 'editor'])
def test_changed_page_cannot_reuse_retained_validation(profile_module, paired, member):
    package, native, original = paired
    files = dict(original)
    ticket = json.loads(files['fox-package/query-actions.json'])['groups'][0]
    match, = ticket['matching_parents']
    filename = {'query': ticket['page_file'], 'matches': match['page_file'],
                'details': match['entry_file'], 'editor': match['editor_file']}[member]
    files[filename] += b'\n// Synthetic changed page, not revalidated.\n'
    changed = _zip(files)
    assert sha(changed) != sha(package)
    # Even the current archive digest must not bless obsolete native-page proof.
    with pytest.raises(ValueError):
        derive(profile_module, changed, native)
    assert _members(package) == original
