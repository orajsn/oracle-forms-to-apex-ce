"""Narrow Forms2XML diagnostic for a preserved, trailing blank list entry."""
import re
from defusedxml import ElementTree as XML
from .extractor import NS, ExtractionError, digest

_WARNING = re.compile(rb'WARNING: Item ([A-Za-z][A-Za-z0-9_$#]{0,127}) - all ListItemElements must have an Index, Name and Value\.')
_DIAGNOSTIC = re.compile(rb'(?i)\b(error|exception|warning)\b|(?:FRM|ORA|PLS|REP|PDE|PDI)-\d+')


def _require(ok):
    if not ok:
        raise ExtractionError('Oracle list warning does not match a preserved blank entry.')


def warning_item(stdout):
    """Do not persist raw vendor output or accept a second diagnostic."""
    lines = [line for line in stdout.splitlines() if _DIAGNOSTIC.search(line)]
    _require(len(lines) == 1)
    match = _WARNING.fullmatch(lines[0].strip())
    _require(match and len(_DIAGNOSTIC.findall(lines[0])) == 1)
    return match[1].decode('ascii')


def _attribute(node, key):
    found = [v for k, v in node.attrib.items() if k in (key, NS + key)]
    _require(len(found) == 1)
    return found[0]


def _identity(node):
    name = _attribute(node, 'Name')
    _require(re.fullmatch(r'[A-Za-z][A-Za-z0-9_$#]{0,127}', name))
    return name


def _view(raw, name):
    tree = XML.fromstring(raw)
    _require(tree.tag == NS+'Module' and len(tree) == 1 and tree[0].tag == NS+'FormModule')
    matches = [i for i in tree.iter(NS+'Item') if _attribute(i, 'Name').casefold() == name.casefold()]
    _require(len(matches) == 1)
    item = matches[0]
    parents = [b for b in tree[0].findall(NS+'Block') if item in b]
    _require(len(parents) == 1 and _identity(item) == name and _attribute(item, 'ItemType') == 'List Item')
    entries = item.findall(NS+'ListItemElement')
    _require(2 <= len(entries) <= 10000)
    rows = []
    for index, e in enumerate(entries, 1):
        _require(not len(e) and not (e.text or '').strip() and set(e.attrib) == {'Index','Name','Value'})
        _require(e.get('Index') == str(index))
        row = e.get('Name'), e.get('Value')
        _require(row == ('','') if index == len(entries) else all(v.strip() for v in row))
        rows.append(row)
    return _identity(tree[0]), _identity(parents[0]), rows


def verify_pair(pair, runs, binary_sha256):
    """Do not infer the meaning of the blank row or invent a default."""
    _require(len(runs) == 2)
    names = [r.get('list_warning_item') for r in runs]
    if names == [None, None]:
        return None
    _require(names[0] == names[1] and isinstance(names[0], str))
    views = []
    for mode, run in zip(('OVERRIDDEN', 'ALL'), runs):
        _require(run['dump_mode'] == mode and run['input_sha256'] == binary_sha256
                 and run['output_sha256'] == digest(pair[mode]) and run['original_unchanged'] is True)
        views.append(_view(pair[mode], names[0]))
    _require(views[0] == views[1])
    module, block, rows = views[0]
    return {'code': 'preserved_blank_list_entry_v1', 'module': module,
            'block': block, 'item': names[0], 'index': len(rows)}
