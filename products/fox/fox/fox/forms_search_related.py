"""Request-scoped links to other saved details under one selected parent."""
import hashlib
import re

from forms2apex import native_relations
from forms2apex.native_buffer import _expand_groups


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _link(page, target, region='records'):
    label = 'Return to details' if region != 'records' else 'Other details'
    slot = 'regionBody' if region != 'records' else 'rightOfInteractiveReportSearchBar'
    return _expand_groups(f'''    button other-details (
        buttonName: FOX_OTHER_DETAILS
        label: {label}
        layout {{ sequence: 9540
            region: @{region}
            slot: {slot} }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: redirectThisApp
            target: {{ page: {target}
                clearCache: {target}
                items: {{ P{target}_PARENT_ID: "&P{page}_PARENT_ID." }} }} }}
    )
''').encode()


def _append(raw, page, target, region='records'):
    if (not raw.startswith(f'page {page} (\n'.encode()) or not raw.endswith(b')\n')
            or f'    region {region} ('.encode() not in raw
            or f'    pageItem P{page}_PARENT_ID ('.encode() not in raw
            or b'storage: request' not in raw or b'storage: session' in raw
            or b'authentication: required' not in raw or b'argumentsMustHaveChecksum' not in raw
            or b'sessionStateProtection: checksumRequiredSessionLevel' not in raw
            or b'buttonName: FOX_OTHER_DETAILS\n' in raw or b'    button other-details (' in raw):
        raise ValueError('Other detail destination lost its protected parent context.')
    return raw[:-2] + _link(page, target, region) + b')\n'


def attach(group, covered, editor, occupied, files):
    eligible = [r for r in covered if r['kind'] in ('selected_detail_filter', 'matched_relation_filter')
                and r['source_module_id'] == group['source_module_id']
                and r['parent_block_id'] == group['source_block_id']
                and len(r['join_pairs']) == 1 and r['join_pairs'][0]['parent_column'] == editor['parent_column']
                and r['page_id'] != editor['entry_page_id'] and not r['customer_table_writes']]
    if not eligible or len(eligible) > 50:
        return None
    menu = next((p for p in range(9400, 9500) if p not in occupied), None)
    if menu is None:
        return None
    if (len({r['page_file'] for r in eligible}) != len(eligible)
            or len({r['source_unit_id'] for r in eligible}) != len(eligible)
            or len({r['page_id'] for r in eligible}) != len(eligible)):
        raise ValueError('Duplicate detail navigation binding.')
    reports, destinations, links, changes = [], {}, [], {}
    for r in sorted(eligible, key=lambda item: item['page_id']):
        dest, filename = r['page_id'], r['page_file']
        raw = files[filename]
        if b'    process ' in raw or f'pageItemsToSubmit: P{dest}_PARENT_ID'.encode() not in raw:
            raise ValueError('Additional report is not a read-only parent selection.')
        changes[filename] = _append(raw, dest, menu)
        uid = r['source_unit_id']
        destinations[uid] = dest
        name = r['detail_label']
        label = name if re.fullmatch(r'[A-Za-z][A-Za-z0-9_ .-]{0,99}', name or '') else None
        links.append(({'relation_id': uid}, None, {'name': label}))
        reports.append(dict(page_id=dest, page_file=filename, source_unit_id=uid,
                            source_unit_sha256=r['source_unit_sha256'], kind=r['kind'],
                            page_sha256=_sha(changes[filename])))
    page = native_relations._selector(links, destinations, menu)
    page = page.replace(b'Choose related records', b'Other details', 2).replace(
        b'FOX_RELATION_SELECTOR_', b'FOX_OTHER_DETAILS_', 1)
    page = _append(page, menu, editor['entry_page_id'], 'related-actions')
    path = f'pages/p{menu:05d}-fox_other_details_{menu}.apx'
    entry = editor['entry_file']
    changes[entry] = _append(files[entry], editor['entry_page_id'], menu)
    changes[path] = page
    files.update(changes)
    occupied.add(menu)
    return dict(page_id=menu, page_file=path, page_sha256=_sha(page), reports=reports)


def verified(menu, files):
    reports = menu['reports']
    if (not 1 <= len(reports) <= 50 or len({r['page_id'] for r in reports}) != len(reports)
            or any(_sha(files[r['page_file']]) != r['page_sha256'] for r in [menu, *reports])):
        raise ValueError('Other detail report evidence changed.')
    return reports
