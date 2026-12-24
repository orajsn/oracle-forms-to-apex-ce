"""Synthetic native-build admission; no SQLcl, provider or Oracle execution.

The validator double establishes only modeled format-validation evidence, never
runtime verification, a successful import or human business acceptance.
"""
from io import BytesIO
import json
from pathlib import Path
import stat
import warnings
from zipfile import ZipFile, ZipInfo

import pytest

from fox import apex_sql, xml_mapping
from fox.opaf import OpafError
from fox.prototype_export_only import _members, _zip
from test_xml_mapping import fake_validator, generate, sha


META = 'fox-package/metadata.json'
PROOF = 'fox-package/xml-validation.json'
COMPANIONS = {'deployments/default.json', 'supporting-objects/deinstall-script.sql'}
TEMPLATE = (Path(__file__).resolve().parents[2] / 'converter' / 'forms2apex'
            / 'templates' / 'native-table-v1')
REJECTED = (ValueError, OpafError)


@pytest.fixture
def sealed(tmp_path):
    candidate, _ = generate()
    package, _ = xml_mapping.validate_xml_package(
        candidate, tmp_path / 'v', validator=fake_validator)
    return package


def build(package, digest=None):
    return apex_sql.native_build_input(package, sha(package) if digest is None else digest)


def changed_json(files, member, key, value):
    document = json.loads(files[member])
    document[key] = value
    files[member] = xml_mapping._bytes(document)


def raw_zip(entries):
    """Do not sanitize adversarial names/duplicates through dictionary conversion."""
    target = BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)  # Intentional duplicate names.
        with ZipFile(target, 'w') as archive:
            for name, content in entries:
                archive.writestr(name, content)
    return target.getvalue()


def test_exact_validated_native_members_and_two_template_companions_only(sealed):
    before = _members(sealed)
    metadata = json.loads(before[META])
    proof = json.loads(before[PROOF])
    # Historical inventories seal .apx/.apex only, not the two companions.
    assert metadata['apex_members'] == proof['apex_members']
    assert not COMPANIONS.intersection(proof['apex_members'])
    expected = {name: before[name] for name in proof['apex_members']}
    assert 'application.apx' in expected and '.apex/apexlang.json' in expected
    assert any(name.endswith('.apx') and name != 'application.apx' for name in expected)
    for name in COMPANIONS:
        assert before[name] == (TEMPLATE / name).read_bytes()
        expected[name] = before[name]
    original = bytes(sealed)
    native = build(sealed)
    assert type(native) is bytes
    assert _members(native) == expected
    assert native == _zip(expected) == build(sealed)
    assert sealed == original
    assert not any(name.startswith('fox-package/') for name in _members(native))
    assert not any(name.endswith(('.xml', 'supporting-schema.sql', 'sample-data.sql'))
                   for name in _members(native))


def test_native_output_is_canonical_even_for_different_input_zip_order(sealed):
    reordered = raw_zip(reversed(list(_members(sealed).items())))
    assert reordered != sealed
    assert build(reordered) == build(sealed)


@pytest.mark.parametrize('digest', ['', 'a' * 64, '0' * 63, 'g' * 64, None, 12])
def test_requires_exact_package_sha256(sealed, digest):
    with pytest.raises(REJECTED):
        apex_sql.native_build_input(sealed, digest)


def test_changed_outer_bytes_cannot_use_previous_package_hash(sealed):
    files = _members(sealed)
    files['fox-package/README.md'] += b'\nChanged after validation.\n'
    with pytest.raises(REJECTED):
        build(_zip(files), sha(sealed))


@pytest.mark.parametrize('member', ['application.apx', '.apex/apexlang.json',
                                  'deployments/default.json',
                                  'supporting-objects/deinstall-script.sql'])
def test_modified_native_or_companion_rejected_even_with_updated_outer_hash(sealed, member):
    files = _members(sealed)
    files[member] += b'\n-- synthetic changed content\n'
    with pytest.raises(REJECTED):
        build(_zip(files))


@pytest.mark.parametrize('member', ['application.apx', '.apex/apexlang.json', META, PROOF,
                                  'deployments/default.json',
                                  'supporting-objects/deinstall-script.sql'])
def test_missing_required_member_rejected(sealed, member):
    files = _members(sealed)
    del files[member]
    with pytest.raises(REJECTED):
        build(_zip(files))


def test_every_validated_page_is_required_and_byte_bound(sealed):
    files = _members(sealed)
    page = next(name for name in files if name.endswith('.apx') and name != 'application.apx')
    for replacement in (None, files[page] + b'\nchanged'):
        altered = dict(files)
        if replacement is None:
            del altered[page]
        else:
            altered[page] = replacement
        with pytest.raises(REJECTED):
            build(_zip(altered))


@pytest.mark.parametrize('member', ['unexpected.apx', '.apex/extra.json', 'extra.sql',
                                  'deployments/extra.json', 'supporting-objects/install.sql'])
def test_unexpected_executable_or_native_member_rejected(sealed, member):
    files = _members(sealed)
    files[member] = b'synthetic unexpected member'
    with pytest.raises(REJECTED):
        build(_zip(files))


@pytest.mark.parametrize('member', ['../escape.apx', '/absolute.apx', 'a/../escape.apx',
                                  'a/./escape.apx', 'a\\escape.apx', 'C:/escape.apx',
                                  'application.apx', 'APPLICATION.APX',
                                  'FOX-PACKAGE/METADATA.JSON', 'DEPLOYMENTS/DEFAULT.JSON'])
def test_unsafe_duplicate_or_case_colliding_member_rejected(sealed, member):
    malicious = raw_zip([*_members(sealed).items(), (member, b'synthetic unsafe member')])
    with pytest.raises(REJECTED):
        build(malicious)


def test_symlink_member_rejected(sealed):
    link = ZipInfo('linked.apx')
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    malicious = raw_zip([*_members(sealed).items(), (link, b'application.apx')])
    with pytest.raises(REJECTED):
        build(malicious)


@pytest.mark.parametrize('member', ['application.apx', '.apex/apexlang.json'])
def test_absent_entry_point_rejected_even_if_omitted_from_both_maps(sealed, member):
    files = _members(sealed)
    del files[member]
    for name in (META, PROOF):
        doc = json.loads(files[name])
        del doc['apex_members'][member]
        files[name] = xml_mapping._bytes(doc)
    with pytest.raises(REJECTED):
        build(_zip(files))


def test_unsealed_candidate_is_not_build_input():
    candidate, _ = generate()
    with pytest.raises(REJECTED):
        build(candidate)


@pytest.mark.parametrize(('member', 'key', 'value'), [
    (META, 'format_validated', False),
    (META, 'format_validated', 1),
    (META, 'status', 'GENERATED_FORMAT_UNVALIDATED'),
    (META, 'validation', None),
    (META, 'apex_members', {}),
    (PROOF, 'schema_version', 999),
    (PROOF, 'scope', 'unknown'),
    (PROOF, 'candidate_sha256', 'not-a-sha256'),
    (PROOF, 'validation', None),
    (PROOF, 'apex_members', {}),
])
def test_invalid_or_inconsistent_seal_rejected(sealed, member, key, value):
    files = _members(sealed)
    changed_json(files, member, key, value)
    with pytest.raises(REJECTED):
        build(_zip(files))


@pytest.mark.parametrize(('key', 'value'), [('passed', False), ('passed', 1),
                                         ('return_code', 1), ('connection_mode', 'connected'),
                                         ('validation_log_sha256', 'bad')])
def test_failed_or_unknown_validation_rejected_even_when_seals_agree(sealed, key, value):
    files = _members(sealed)
    for member in (META, PROOF):
        document = json.loads(files[member])
        document['validation'][key] = value
        files[member] = xml_mapping._bytes(document)
    with pytest.raises(REJECTED):
        build(_zip(files))


@pytest.mark.parametrize('member', [META, PROOF])
@pytest.mark.parametrize('content', [b'{', b'null', b'[]'])
def test_malformed_seal_is_rejected_with_controlled_error(sealed, member, content):
    files = _members(sealed)
    files[member] = content
    with pytest.raises(REJECTED):
        build(_zip(files))


@pytest.mark.parametrize('package', [b'', b'not a zip'])
def test_invalid_archive_is_rejected_with_controlled_error(package):
    with pytest.raises(REJECTED):
        build(package)
