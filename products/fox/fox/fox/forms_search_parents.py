"""Connect the last session query to stored synthetic parents and existing editors.

No user-entered key or original table is used. The private collection can
contain duplicates. A semi-join shows each saved identity exactly once and
never guesses a row, even when two saved parents have identical values.
"""
from __future__ import annotations

import hashlib
import re

from forms2apex import native_relations
from forms2apex.native_buffer import _expand_groups
from .forms_manifest_filter import _report
from . import forms_search_related


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _button(name, label, target, sequence, region='scope'):
    slot = 'change' if region == 'scope' else 'rightOfInteractiveReportSearchBar'
    return _expand_groups(f'''    button {name} (
        buttonName: FOX_{name.upper().replace('-', '_')}
        label: {label}
        layout {{ sequence: {sequence}
            region: @{region}
            slot: {slot} }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: redirectThisApp
            target: {{ page: {target} }} }}
    )
''')


def _sql(ticket, op, columns, kind):
    parent, key = op['parent_table'], op['parent_column']
    select = f'p.FOX_ROW_ID, p.FOX_ROW_ID AS FOX_RECORD, p.{key}'
    if kind == 'amount':
        select += (f", (SELECT NVL(SUM(d.{op['column']}),0) FROM {op['detail_table']} d"
                   f" WHERE d.{op['child_column']}=p.{key}) AS FOX_TOTAL")
    terms = [f'm.{key}=p.{key}']
    for col in columns:
        if col != key:
            terms.append(f'(m.{col}=p.{col} OR (m.{col} IS NULL AND p.{col} IS NULL))')
    # Read exactly the typed JSON_TABLE projection used by the session report,
    # not the current value of the editable search box or an unfiltered table.
    match = '\nAND '.join(terms)
    return (f'SELECT {select}\nFROM {parent} p\nWHERE p.{key} IS NOT NULL\n'
            f"AND EXISTS (SELECT 1 FROM (\n{ticket['report_sql']}\n) m\nWHERE {match})")


def _page(page, query, op, sql, kind):
    def field(column, label, dtype='NUMBER'):
        return dict(column=column, source_item_name=label, data_type=dtype)
    columns = [field('FOX_ROW_ID', 'Details'), field('FOX_RECORD', 'Saved row'),
               field(op['parent_column'], 'Search key', 'VARCHAR2')]
    if kind == 'amount':
        columns.append(field('FOX_TOTAL', 'Saved total'))
    text = _report(page, columns, sql, f'Matching parents {page}', 0)
    text = text.replace(f'alias: FOX_FILTER_{page}', f'alias: FOX_MATCHES_{page}')
    text = native_relations._link(text, op['entry_page_id'], 'Open details')
    hint = ('These are saved synthetic rows matching the last successful query in this session, '
            'before report filters. A new search in another tab also changes these matches. '
            'Rows sharing a search key can share details. Choose a saved row to open its details. '
            'If no rows appear, go back and execute a query with a saved example key.')
    text = text.replace('name: Source query scope', 'name: Choose a saved row', 1)
    text = re.sub(r'^            htmlCode: .*$', f'            htmlCode: "{hint}"', text, count=1, flags=re.M)
    return (text[:-2] + _button('back-query', 'Back to search', query, 10) + ')\n').encode()


def attach(group, ticket, covered, editors, occupied, files):
    """One unambiguous route per inferred search. Keep unrelated paths intact."""
    matches = []
    for source in covered:
        if source['kind'] == 'parent_detail_total':
            op = editors.get(source['source_unit_id'])
            if op and op['relation_id'] == source['relation_id'] and op['column'] == source['detail_column']:
                matches.append(('amount', op))
        elif source['kind'] == 'saved_detail_text':
            matches.append(('text', source))
    if len(matches) != 1:
        return
    kind, op = matches[0]
    page = next((p for p in range(9300, 9400) if p not in occupied), None)
    fields = group['visible_columns']
    columns = [f['column'] for f in fields]
    key = op['parent_column']
    if (not page or op['parent_table'] != group['synthetic_table']
            or [f['source_item_name'] for f in fields if f['column'] == key] != [group['key_item']]
            or len(columns) != len(set(columns))
            or not op['synthetic_update_only'] or op['customer_table_writes']
            or not 0 < op['entry_page_id'] < 9000):
        return
    sql = _sql(ticket, op, columns, kind)
    if len(sql.encode()) > 29000:
        return
    entry = files[op['entry_file']]
    query = files[ticket['page_file']]
    if (_digest(entry) != op['entry_sha256'] or _digest(files[op['page_file']]) != op['editor_sha256']
            or not entry.endswith(b')\n') or not query.endswith(b')\n')
            or b'    region records (' not in entry or b'    region scope (' not in query
            or b'FOX_BACK_MATCHES' in entry):
        raise ValueError('Search parent navigation lost its native page binding.')
    filename = f'pages/p{page:05d}-fox_matches_{page}.apx'
    files[filename] = _page(page, ticket['page_id'], op, sql, kind)
    files[ticket['page_file']] = query[:-2] + _button(
        'matching-parents', 'Open matching parents', page, 25).encode() + b')\n'
    files[op['entry_file']] = entry[:-2] + _button(
        'back-matches', 'Back to matches', page, 9550, 'records').encode() + b')\n'
    related = forms_search_related.attach(group, covered, op, occupied, files)
    op['entry_sha256'] = _digest(files[op['entry_file']])
    occupied.add(page)
    ticket['matching_parents'] = [dict(
        kind=kind, page_id=page, page_file=filename, report_sql=sql,
        collection=ticket['collection'], parent_table=op['parent_table'], parent_column=key,
        entry_page_id=op['entry_page_id'], editor_page_id=op['page_id'],
        query_sha256=_digest(files[ticket['page_file']]), report_sha256=_digest(files[filename]),
        entry_file=op['entry_file'], entry_sha256=op['entry_sha256'],
        editor_file=op['page_file'], editor_sha256=op['editor_sha256'],
        runtime_verified=False, business_accepted=False)]
    if related:
        ticket['matching_parents'][0]['other_details'] = related


def guide(ticket, files):
    route, = ticket['matching_parents']
    for path, digest in ((ticket['page_file'], 'query_sha256'), (route['page_file'], 'report_sha256'),
                         (route['entry_file'], 'entry_sha256'), (route['editor_file'], 'editor_sha256')):
        if _digest(files[path]) != route[digest]:
            raise ValueError('Saved search path changed.')
    if (route['collection'] != ticket['collection'] or ticket['report_sql'] not in route['report_sql']
            or route['runtime_verified'] is not False or route['business_accepted'] is not False):
        raise ValueError('Saved search binding changed.')
    guide = dict(kind=route['kind'], page=route['page_id'], details=route['entry_page_id'],
                 editor=route['editor_page_id'])
    if 'other_details' in route:
        guide['other_details'] = len(forms_search_related.verified(route['other_details'], files))
    return guide


def instructions(page, route):
    if not route:
        return []
    field = route['kind']
    lines = [f"From Run query {page}, execute A and choose Open matching parents (page {route['page']}).",
            f"Choose Open details on a saved row (page {route['details']}), then Edit {field} "
            f"(page {route['editor']}). Save and choose Back to matches.",
            "Matches use the last successful query in this session, not report filters. Synthetic rows only."]
    if 'other_details' in route:
        lines.append(f"On page {route['details']}, choose Other details for more read-only reports "
                     f"on that parent ({route['other_details']}). Return to details keeps your selection.")
    return lines
