"""Synthetic ZIP delivery regressions; no SQLcl, Oracle or business acceptance.

The API scenario uses isolated SQLite and the existing synthetic compiler double.
"""
from io import BytesIO
import json
import struct
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

import pytest

from fox import prototype_export_only, xml_mapping
from fox.native_build import native_build_input
from fox.opaf import OpafError
from fox.prototype_export_only import _members, _zip
from test_xml_mapping import docs, fake_validator, generate, sha
from test_xml_mapping_web import (
    client, finish, installed_compiler, no_external_actions, settings,
)


META = 'fox-package/metadata.json'
PROOF = 'fox-package/xml-validation.json'


def assert_layout(raw, method):
    with ZipFile(BytesIO(raw)) as archive:
        entries = archive.infolist()
        assert entries
        assert archive.namelist() == sorted(archive.namelist())
        assert all(info.compress_type == method for info in entries)
        assert all(info.date_time == (1980, 1, 1, 0, 0, 0) for info in entries)
        assert archive.testzip() is None


def test_candidate_stays_deterministic_stored_and_delivery_only_is_deflated(tmp_path):
    documents = docs()
    candidate, report = generate(documents)
    assert generate(documents) == (candidate, report)
    assert_layout(candidate, ZIP_STORED)
    before = _members(candidate)
    seen = []

    def validator(raw, directory):
        seen.append(raw)
        return fake_validator(raw, directory)

    sealed, receipt = xml_mapping.validate_xml_package(
        candidate, tmp_path / 'v', validator=validator)
    assert seen == [candidate]
    assert_layout(sealed, ZIP_DEFLATED)
    after = _members(sealed)
    assert set(after) == set(before) | {PROOF}
    assert {name for name in before if before[name] != after[name]} == {META}
    assert after['fox-package/sources/order.xml'] == documents[0][1]
    assert receipt['candidate_sha256'] == sha(candidate)
    assert receipt['package_sha256'] == sha(sealed)
    assert receipt['package_bytes'] == len(sealed)
    assert receipt['apex_members'] == report['apex_members']
    assert all(after[name] == before[name] for name in receipt['apex_members'])
    metadata = json.loads(after[META])
    expected = json.loads(before[META])
    expected.update(status='GENERATED_FORMAT_VALIDATED_RUNTIME_UNVERIFIED',
                    format_validated=True, validation=receipt['validation'])
    assert metadata == expected
    assert json.loads(after[PROOF]) == {
        key: value for key, value in receipt.items()
        if key not in {'package_sha256', 'package_bytes'}
    }
    assert all(metadata[key] is False for key in xml_mapping._FALSE)
    assert receipt['runtime_verified'] is False
    assert receipt['business_behavior_accepted'] is False
    again, repeated = xml_mapping.validate_xml_package(
        candidate, tmp_path / 'v2', validator=fake_validator)
    assert (again, repeated) == (sealed, receipt)
    assert generate(documents) == (candidate, report)


def test_delivery_helper_preserves_exact_names_and_bytes_in_any_input_order():
    files = {
        'fox-package/sources/order.xml': docs()[0][1],
        'application.apx': b'application: synthetic\n' * 100,
        '.apex/apexlang.json': b'{"synthetic":true}',
    }
    original = dict(files)
    compressed = xml_mapping._delivery_zip(files)
    assert compressed == xml_mapping._delivery_zip(dict(reversed(list(files.items()))))
    assert files == original
    assert_layout(compressed, ZIP_DEFLATED)
    assert _members(compressed) == original
    assert len(compressed) < len(_zip(original))


def test_native_builder_stays_stored_and_identical_for_both_delivery_formats(tmp_path):
    candidate, _ = generate()
    sealed, _ = xml_mapping.validate_xml_package(
        candidate, tmp_path / 'v', validator=fake_validator)
    files = _members(sealed)
    stored_equivalent = _zip(files)
    assert stored_equivalent != sealed
    assert_layout(stored_equivalent, ZIP_STORED)
    native = native_build_input(sealed, sha(sealed))
    assert native == native_build_input(sealed, sha(sealed))
    assert native == native_build_input(stored_equivalent, sha(stored_equivalent))
    expected = {name: raw for name, raw in files.items()
                if not name.startswith('fox-package/')}
    assert native == _zip(expected)
    assert _members(native) == expected
    assert_layout(native, ZIP_STORED)


def test_retained_stored_api_delivery_downloads_without_regeneration(client, monkeypatch):
    delivery = xml_mapping._delivery_zip
    # Author the old format during the original API job, not by replacing a
    # completed archive or retroactively changing its retained package hash.
    with monkeypatch.context() as old_format:
        old_format.setattr(xml_mapping, '_delivery_zip', prototype_export_only._zip)
        c, root, pid, body, result = finish(client)
    assert xml_mapping._delivery_zip is delivery
    rid = result['id']
    directory = root / 'jobs' / rid / 'xml-mapping'
    before = (directory / 'apexlang.zip').read_bytes()
    assert_layout(before, ZIP_STORED)
    assert sha(before) == result['package_sha256']

    def forbidden(*args, **kwargs):
        raise AssertionError('Retained download must not regenerate, validate or reseal')

    monkeypatch.setattr(xml_mapping, 'generate_xml_package', forbidden)
    monkeypatch.setattr(xml_mapping, 'validate_xml_package', forbidden)
    monkeypatch.setattr(xml_mapping, 'validate_offline', forbidden)
    monkeypatch.setattr(xml_mapping, '_seal_validated_xml_package', forbidden)
    assert xml_mapping._delivery_zip is delivery
    response = c.get(f'/api/projects/{pid}/xml-mapping/runs/{rid}/download')
    assert response.status_code == 200, response.text
    assert response.content == before
    current = c.get(f'/api/projects/{pid}/xml-mapping/runs/{rid}').json()
    assert current['state'] == 'GENERATED'
    assert current['package_sha256'] == result['package_sha256']
    assert current['generated_units'] == result['generated_units']
    assert current['runtime_verified'] is False
    assert current['business_behavior_accepted'] is False
    assert (directory / 'apexlang.zip').read_bytes() == before


def test_compressed_archive_still_enforces_decompressed_limit(monkeypatch):
    files = {'application.apx': b'a' * 2048, '.apex/apexlang.json': b'{}'}
    compressed = xml_mapping._delivery_zip(files)
    assert len(compressed) < 1024
    monkeypatch.setattr(prototype_export_only, 'MAX_ZIP', 1024)
    with pytest.raises(OpafError, match='unsafe or invalid members'):
        _members(compressed)


def test_corrupted_deflate_member_is_rejected_as_package_error():
    compressed = xml_mapping._delivery_zip({
        'application.apx': b'synthetic application\n' * 100,
        '.apex/apexlang.json': b'{}',
    })
    with ZipFile(BytesIO(compressed)) as archive:
        member = archive.getinfo('application.apx')
        assert member.compress_type == ZIP_DEFLATED
        offset = member.header_offset
    name_length, extra_length = struct.unpack_from('<HH', compressed, offset + 26)
    payload_offset = offset + 30 + name_length + extra_length
    corrupted = bytearray(compressed)
    # Reserved DEFLATE block type (BTYPE=3), without altering ZIP structure.
    corrupted[payload_offset] = (corrupted[payload_offset] & 0xf8) | 0x07
    with pytest.raises(OpafError, match='unsafe or invalid members'):
        _members(bytes(corrupted))
