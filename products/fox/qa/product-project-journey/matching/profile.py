"""Derive installed-browser destinations from an authenticated paired package.

The caller authenticates the retained package before calling this pure helper.
Matching digests and generated navigation are not install authority or evidence
of installed behavior, customer-table integration, or business acceptance.
"""
from __future__ import annotations

import hashlib
import json
import re

from fox.forms_saved_text import SCOPE as TEXT_SCOPE, verified as verified_text
from fox.forms_search_parents import guide as matching_guide
from fox.forms_search_related import verified as verified_reports
from fox.native_build import _members, native_build_input


_ERROR = 'Matching journey profile is not verified.'
_HASH = re.compile(r'[a-f0-9]{64}\Z')
_TOKEN = re.compile(r'[A-F0-9]{24}\Z')
_PAGE = re.compile(r'pages/p([0-9]{5})-[a-z0-9_-]+\.apx\Z')


def _need(ok):
    if not ok:
        raise ValueError(_ERROR)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result)
        result[key] = value
    return result


def _json(files, path):
    return json.loads(files[path], object_pairs_hook=_unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError(_ERROR)))


def _page(files, path, number):
    _need(type(number) is int and 0 < number < 9999 and type(path) is str)
    match = _PAGE.fullmatch(path)
    _need(match is not None and int(match[1]) == number)
    text = files[path].decode('utf-8')
    _need(text.startswith(f'page {number} (\n') and text.endswith(')\n')
          and len(re.findall(r'^page [0-9]+ \(', text, re.M)) == 1
          and re.search(r'^        authentication: required$', text, re.M)
          and re.search(r'^        pageAccessProtection: argumentsMustHaveChecksum$', text, re.M))
    return text


def _redirect(text, label, target):
    # Restrict checks to one complete native button, not incidental page/label text.
    labels = {label, json.dumps(label, ensure_ascii=False)}
    buttons = re.findall(r'^    button [^\n]+ \(\n(.*?)^    \)\n', text, re.M | re.S)
    matches = [button for button in buttons if any(
        re.search(r'^        label: ' + re.escape(value) + r'$', button, re.M)
        for value in labels)]
    _need(len(matches) == 1
          and re.search(r'^            action: redirectThisApp$', matches[0], re.M)
          and re.search(r'^                page: ' + str(target) + r'$', matches[0], re.M))


def _controls(ticket, text):
    query = ticket['page_id']
    items = re.findall(r'^    pageItem ([A-Z0-9_]+) \(\n(.*?)^    \)\n', text, re.M | re.S)
    _need(len({name for name, _ in items}) == len(items))
    fields = dict(items)
    origin_name = f'P{query}_ORIGIN'
    origin = fields[origin_name]
    _need(re.search(r'^        type: selectList$', origin, re.M))
    values, = re.findall(r'^            staticValues: ("[^\n]*")$', origin, re.M)
    values = json.loads(values)
    _need(values.startswith('STATIC:'))
    tokens = [pair.rsplit(';', 1)[1] for pair in values[7:].split(',')]
    ordinary = [row['token'] for row in ticket['routing']['origins']]
    guard = ticket.get('key_guard', {}).get('token')
    _need(ordinary and all(type(token) is str and _TOKEN.fullmatch(token) for token in ordinary)
          and len(set(ordinary)) == len(ordinary) and guard not in ordinary
          and tokens == ordinary + ([guard] if guard is not None else []))
    if guard is not None:
        _need(type(guard) is str and _TOKEN.fullmatch(guard))

    expected = []
    for key, suffix, lov in (('choices', 'CHOICE', 'staticValues'),
                             ('reference_lists', 'REF', 'sqlQuery')):
        rows = ticket.get(key, [])
        _need(type(rows) is list and len(rows) <= 6)
        for index, row in enumerate(rows, 1):
            name = row['item']
            _need(name == f'P{query}_{suffix}_{index}')
            field = fields[name]
            _need(re.search(r'^        type: selectList$', field, re.M)
                  and re.search(r'^            type: ' + lov + r'$', field, re.M)
                  and re.search(r'^            nullDisplayValue: All$', field, re.M))
            if key == 'reference_lists':
                _need(row['synthetic_only'] is True and row['customer_table_writes'] is False
                      and row['original_reads'] is False and row['original_events'] is False)
            expected.append(name)
    actual = [name for name, _ in items
              if re.fullmatch(fr'P{query}_(?:CHOICE|REF)_[1-9][0-9]*', name)]
    _need(actual == expected)
    return ordinary[0], actual


def derive(package: bytes, package_sha256: str, native_sha256: str) -> dict:
    """Return the narrowly supported two-module synthetic matching journey.

    Both digests bind exact bytes; neither authenticates a caller's package.
    Errors are deliberately bounded and never include private module labels.
    """
    try:
        _need(type(package) is bytes and all(type(value) is str and _HASH.fullmatch(value)
                                            for value in (package_sha256, native_sha256)))
        native = native_build_input(package, package_sha256)
        _need(_sha(native) == native_sha256)
        files = _members(package)
        native_files = _members(native)
        # The existing builder checks every native/template hash and companion.
        _need(all(files[path] == raw for path, raw in native_files.items()))
        metadata = _json(files, 'fox-package/metadata.json')
        binding = metadata['source_binding']
        _need(type(binding) is str and _HASH.fullmatch(binding))
        query_receipt = _json(files, 'fox-package/query-actions.json')
        switcher = _json(files, 'fox-package/project-switcher.json')
        _need(query_receipt['source_binding'] == switcher['source_binding'] == binding
              and type(query_receipt['schema_version']) is int and query_receipt['schema_version'] == 1
              and type(switcher['schema_version']) is int and switcher['schema_version'] == 1
              and switcher['scope'] == 'fox-project-form-switcher-v1'
              and all(switcher[key] is False for key in
                      ('runtime_verified', 'business_accepted', 'original_events_executed'))
              and _sha(files['fox-package/query-actions.json']) == metadata['query_actions_sha256'])
        homes, tickets = switcher['modules'], query_receipt['groups']
        _need(type(homes) is list and len(homes) == 2 and type(tickets) is list
              and len({home['module_id'] for home in homes}) == 2
              and len({home['page'] for home in homes}) == 2
              and len({home['page_file'] for home in homes}) == 2
              and len({home['label'].casefold() for home in homes}) == 2)
        pages = [int(match[1]) for path in native_files if (match := _PAGE.fullmatch(path))]
        _need(len(pages) == len(set(pages)))
        operations = {}
        for kind, member, scope in (
                ('amount', 'fox-package/saved-amounts.json', 'fox-synthetic-amount-update-v1'),
                ('text', 'fox-package/saved-text.json', TEXT_SCOPE)):
            receipt = _json(files, member)
            _need(receipt['scope'] == scope and receipt['source_binding'] == binding
                  and receipt['runtime_verified'] is False and receipt['business_accepted'] is False
                  and type(receipt['schema_version']) is int and receipt['schema_version'] == 1)
            operations[kind] = receipt['generated_operations']
            _need(type(operations[kind]) is list and operations[kind])
            for op in operations[kind]:
                _need(op['synthetic_update_only'] is True and op['customer_table_writes'] is False
                      and op['runtime_verified'] is False and op['business_accepted'] is False
                      and op['original_event_wired'] is False
                      and _sha(files[op['entry_file']]) == op['entry_sha256']
                      and _sha(files[op['page_file']]) == op['editor_sha256'])
        verified_text(files, binding)
        units = _json(files, 'fox-package/mapping-ledger.json')['code_units']
        ledger = {row['source_unit_id']: row for row in units}
        _need(len(ledger) == len(units))
        routes, selected = [], []
        for home in homes:
            label = home['label']
            _need(type(label) is str and label and label.isprintable() and len('Open ' + label) <= 128)
            home_text = _page(native_files, home['page_file'], home['page'])
            other, = [row for row in homes if row is not home]
            _redirect(home_text, 'Open ' + other['label'], other['page'])
            ticket, = [row for row in tickets if row.get('status') == 'session_action_generated'
                       and row.get('entry') == home['page_file']]
            selected.append(ticket)
            _need(all(ticket[key] is False for key in
                      ('original_reads', 'original_writes', 'original_commits', 'runtime_verified'))
                  and ticket['scope'] == 'synthetic_inputs_private_replacement'
                  and ticket['prototype']['mode'] == 'inferred'
                  and ticket['prototype']['integrated'] is False)
            route, = ticket['matching_parents']
            guide = matching_guide(ticket, files)
            kind = route['kind']
            _need(kind in ('amount', 'text'))
            op, = [row for row in operations[kind] if row['page_id'] == guide['editor']]
            _need(op['entry_page_id'] == guide['details'] and op['entry_file'] == route['entry_file']
                  and op['page_file'] == route['editor_file']
                  and op['parent_table'] == route['parent_table']
                  and op['parent_column'] == route['parent_column'])
            query = ticket['page_id']
            text = _page(native_files, ticket['page_file'], query)
            _redirect(home_text, f'Run query {query}', query)
            _page(native_files, route['page_file'], guide['page'])
            _page(native_files, route['entry_file'], guide['details'])
            _page(native_files, route['editor_file'], guide['editor'])
            _redirect(text, 'Open matching parents', guide['page'])
            origin, filters = _controls(ticket, text)
            menu, reports, key_cells = None, [], []
            if 'other_details' in route:
                related = route['other_details']
                menu = related['page_id']
                _page(native_files, related['page_file'], menu)
                for report in verified_reports(related, files):
                    detail = _page(native_files, report['page_file'], report['page_id'])
                    unit = ledger[report['source_unit_id']]
                    target = unit['target']
                    pair, = target['join_pairs']
                    _need(unit['status'] == 'generated_wired_adapted'
                          and unit['source_unit_sha256'] == report['source_unit_sha256']
                          and target['page_file'] == report['page_file']
                          and target['page_id'] == report['page_id']
                          and target['source_module_id'] == home['module_id']
                          and pair['parent_column'] == op['parent_column']
                          and detail.count('savedReport primary (') == 1
                          and 'linkColumn: customTarget' not in detail)
                    fields = sorted((int(seq), column) for column, seq in re.findall(
                        r'displayColumn (\w+) \(\s*sequence: (\d+)', detail))
                    _need(len({seq for seq, _ in fields}) == len(fields))
                    index, = [i for i, (_, name) in enumerate(fields) if name == pair['child_column']]
                    key_cells.append([index, len(fields)])
                    reports.append(report['page_id'])
            maximum = op['max_bytes'] if kind == 'text' else None
            _need(maximum is None or (type(maximum) is int and 0 < maximum <= 4000))
            routes.append(dict(kind=kind, home=home['page'], label=label, query=query,
                               matches=guide['page'], details=guide['details'], editor=guide['editor'],
                               origin=origin, filters=filters, menu=menu, reports=reports, key_cells=key_cells,
                               max_bytes=maximum))
        _need({route['kind'] for route in routes} == {'amount', 'text'}
              and len({route['query'] for route in routes}) == 2
              and len({route['matches'] for route in routes}) == 2
              and sum(bool(ticket.get('matching_parents')) for ticket in tickets) == len(selected))
        return dict(schema_version=1, scope='fox-matching-journey-v1', package_sha256=package_sha256,
                    native_sha256=native_sha256, routes=routes)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, UnicodeError, RuntimeError):
        raise ValueError(_ERROR) from None
