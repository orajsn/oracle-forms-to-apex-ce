"""Real application connection factory; isolated empty store, no providers."""
import gc
import os
from pathlib import Path
import sqlite3

import pytest
from fox import app as application
from fox.worker import process_one


@pytest.fixture
def store(tmp_path, monkeypatch):
    from fox import xml_mapping_routes
    captured = {}
    def capture(*args, **kwargs):
        captured.update(kwargs)
    monkeypatch.setattr(xml_mapping_routes, 'attach_xml_mapping_routes', capture)
    if hasattr(application, 'attach_xml_mapping_routes'):
        monkeypatch.setattr(application, 'attach_xml_mapping_routes', capture)
    root = tmp_path / 'store'
    application.create_app(root, enable_worker=False)
    return captured['db'], root


def test_connections_close_after_commit_and_rollback(store):
    db, _ = store
    with db() as first:
        assert first.execute('PRAGMA foreign_keys').fetchone()[0] == 1
        first.execute('CREATE TABLE lifetime_test (value INTEGER)')
        first.execute('INSERT INTO lifetime_test VALUES (1)')
    with pytest.raises(sqlite3.ProgrammingError):
        first.execute('SELECT 1')
    with pytest.raises(RuntimeError, match='test rollback'):
        with db() as second:
            second.execute('INSERT INTO lifetime_test VALUES (2)')
            raise RuntimeError('test rollback')
    with pytest.raises(sqlite3.ProgrammingError):
        second.execute('SELECT 1')
    with db() as third:
        assert [r[0] for r in third.execute('SELECT value FROM lifetime_test')] == [1]


@pytest.mark.skipif(not Path('/proc/self/fd').exists(), reason='Linux descriptor measurement')
def test_idle_poll_descriptors_stay_bounded_without_gc(store, record_property):
    db, root = store
    def handles():
        return len(os.listdir('/proc/self/fd'))
    gc.collect()
    enabled = gc.isenabled()
    gc.disable()
    try:
        start = peak = handles()
        for i in range(2048):
            assert process_one(db, root) is None
            if (i+1) % 64 == 0:
                peak = max(peak, handles())
                assert peak <= start + 4, (i+1, start, peak)
        record_property('idle_polls', 2048)
        record_property('fd_start', start)
        record_property('fd_peak', peak)
    finally:
        if enabled:
            gc.enable()
        gc.collect()
