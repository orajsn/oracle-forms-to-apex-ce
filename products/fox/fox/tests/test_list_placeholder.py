"""Pure and synthetic Linux runner tests. No original data or tool output."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from fox.extractor import ExtractionError, NS, digest
from fox.list_placeholder import warning_item, verify_pair
from fox.native_preparation import prepare_native_source, NativePreparationError
from fox.hosted_forms_jobs import HostedFormsJobs
from fox import development_source as dev
from test_linux_forms import runtime, inputs

NOTICE = b'WARNING: Item OPT - all ListItemElements must have an Index, Name and Value.'
SOURCE = (f'<Module xmlns="{NS[1:-1]}"><FormModule Name="MOD"><Block Name="BL">'
          '<Item Name="OPT" ItemType="List Item">'
          '<ListItemElement Index="1" Name="One" Value="Y"/>'
          '<ListItemElement Index="2" Name="" Value=""/>'
          '</Item></Block></FormModule></Module>').encode()


def check(a=SOURCE, b=SOURCE, change=None):
    views = {'OVERRIDDEN': a, 'ALL': b}
    runs = [dict(dump_mode=k, list_warning_item='OPT', input_sha256='a'*64,
                 output_sha256=digest(v), original_unchanged=True) for k, v in views.items()]
    runs[1].update(change or {})
    return verify_pair(views, runs, 'a'*64)


@pytest.mark.parametrize('extra', [b'\nWARNING: x', b'\n'+NOTICE, b' extra', b' ORA-00001', b' PLS-00201', b'\nexception',
                                    b'\nFRM-123', b'\nerror', b'\nWarning'])
def test_other_diagnostics_block(extra):
    with pytest.raises(ExtractionError):
        warning_item(NOTICE + extra)


@pytest.mark.parametrize('change', [dict(input_sha256='b'*64), dict(output_sha256='b'*64),
                                    dict(dump_mode='OVERRIDDEN'), dict(list_warning_item=None),
                                    dict(list_warning_item='OTHER'), dict(original_unchanged=False)])
def test_identity_change_blocks(change):
    with pytest.raises(ExtractionError):
        check(change=change)


@pytest.mark.parametrize('old,new', [(b'Index="2"',b'Index="0"'),(b'Value=""',b'Value=" "'),
    (b'Name=""',b'Name="X"'),(b'Value=""',b'Value="N"'),(b'Name=""',b''),
    (b'Value="Y"',b'Value=""'), (b'Name="OPT"',b'Name="OTHER"'),
    (b'</Block>',b'<Item Name="OPT"/></Block>'),(b'List Item',b'Text Item')])
def test_unproven_blank_blocks_even_if_views_agree(old, new):
    changed = SOURCE.replace(old, new)
    with pytest.raises(ExtractionError):
        check(changed, changed)


@pytest.mark.parametrize('old,new', [(b'MOD',b'OTHER'),(b'BL',b'B2'),(b'One',b'Changed')])
def test_inconsistent_pair_blocks(old, new):
    with pytest.raises(ExtractionError):
        check(b=SOURCE.replace(old, new))


def test_scoped_exception_keeps_both_xml_views_and_reports_notice(tmp_path, runtime, monkeypatch):
    def run(args, **kwargs):
        source = Path(args[-1])
        source.with_name('synthetic_fmb.xml').write_bytes(SOURCE)
        return SimpleNamespace(returncode=0, stdout=NOTICE)
    monkeypatch.setattr('fox.linux_forms.subprocess.run', run)
    source, dest = inputs(tmp_path)
    with pytest.raises(ExtractionError):
        runtime.extract(source, dest)
    def backend(mode):
        runtime.dump_mode = mode
        return runtime
    with pytest.raises(NativePreparationError):
        prepare_native_source(source, tmp_path/'masked', backend_factory=backend)
    q = HostedFormsJobs(tmp_path/'queue')
    key = dict(project_id='pilot', owner_id='tester')
    q.submit(request_id='test-1', **key, source_set_sha256='a'*64,
             name='synthetic.fmb', raw=source.read_bytes(), preparation_mode=dev.MODE)
    state = q.process('test-1', prepare=lambda p, out, **kw:
                      prepare_native_source(p, out, backend_factory=backend, **kw))
    assert state['status'] == dev.PREPARED
    assert state['list_placeholder'] == check()
    for variant in ('overridden','all'):
        assert q.read_source_attachment('test-1', **key, variant=variant) == SOURCE
    assert not state['model_submission_allowed'] and not state['business_accepted']
