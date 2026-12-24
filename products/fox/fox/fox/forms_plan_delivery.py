"""Lossless delivery of large audit plans, after all native renderers have run.

Only trusted in-memory JSON produced by this generation may be packed. The
server never decompresses customer inputs or retained package members here.
The original archive limits still apply after this step and after sealing.
"""
import gzip
import hashlib
import io
import json

INDEX = 'fox-package/plan-index.json'
PLAN_NAMES = ('policy-plan', 'buffer-plan', 'lookup-plan', 'native-plan')
MAX_PLAN_BYTES = 8_000_000
MAX_ORIGINAL_BYTES = 32_000_000


def _compressed(raw):
    target = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=target, compresslevel=6, mtime=0) as stream:
        stream.write(raw)
    return target.getvalue()


def pack_large_plans(files, *, max_bytes, reserve):
    """Reduce redundant audit bytes, keeping ordinary small ZIP layouts intact."""
    # Deterministic ZIP_STORED writer, fixed headers, no ZIP64 at FOX sizes.
    size = 22 + sum(76 + 2 * len(n.encode('utf-8')) + len(raw) for n, raw in files.items())
    if size + reserve <= max_bytes:
        return
    additions, entries = {}, []
    for name in PLAN_NAMES:
        path = 'fox-package/' + name + '.json'
        raw = files.get(path)
        if not raw or not 4096 <= len(raw) <= MAX_PLAN_BYTES:
            continue
        packed = _compressed(raw)
        if len(packed) + 1024 >= len(raw):
            continue
        additions[path + '.gz'] = packed
        entries.append({'original': path, 'member': path + '.gz', 'bytes': len(raw),
                        'sha256': hashlib.sha256(raw).hexdigest(),
                        'gzip_sha256': hashlib.sha256(packed).hexdigest()})
    if not additions:
        return
    if sum(row['bytes'] for row in entries) > MAX_ORIGINAL_BYTES or INDEX in files or additions.keys() & files.keys():
        raise ValueError('Invalid planner evidence size or destination.')
    additions[INDEX] = json.dumps({'schema_version': 1, 'encoding': 'gzip', 'plans': entries},
                                  separators=(',', ':'), sort_keys=True).encode()
    for row in entries:
        del files[row['original']]
    files.update(additions)
    files['fox-package/README.md'] += (
        b'\n## Large project evidence\n\n'
        b'Large internal JSON plans are stored as .json.gz files. Extract each once with a gzip reader. '
        b'plan-index.json records the original filenames, byte counts and SHA-256 values. '
        b'These files are for inspection only and are not required for application import.\n')
