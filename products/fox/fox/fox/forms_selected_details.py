"""Manual detail queries from a whole Forms block predicate, on synthetic rows only."""
from collections import defaultdict
import hashlib
import re

from forms2apex import native_relations as native
from forms2apex.native_display_projection import _report, _show_column
from .forms_behavior_plan import _source_objects, decode_control_entities, UnsupportedBehavior
from .forms_manifest_filter import _direct_fields, _identifier


_ID = r'([A-Za-z][A-Za-z0-9_$#]{0,127})'
_BIND = rf':{_ID}\.{_ID}'
_FORWARD = re.compile(rf'{_ID}\s*=\s*{_BIND}')
_REVERSE = re.compile(rf'{_BIND}\s*=\s*{_ID}')


def _one(rows, reason):
    if len(rows) != 1:
        raise ValueError(reason)
    return rows[0]


def _term(text):
    if match := _FORWARD.fullmatch(text.strip()):
        child, block, item = match.groups()
    elif match := _REVERSE.fullmatch(text.strip()):
        block, item, child = match.groups()
    else:
        raise ValueError('complete_parent_equality_required')
    if block.upper() in {'GLOBAL', 'SYSTEM', 'PARAMETER'}:
        raise ValueError('not_a_parent_block')
    return tuple(_identifier(value.upper()) for value in (child, block, item))


def _field(block, target, items, props, objects, name, *, bind):
    # A Forms bind names the item, whereas a bare SQL operand names its column.
    candidates = [i for i in items if (i['name'] if bind else
                  props[i['id']].get('ColumnName', '').strip() or i['name'] or '').upper() == name]
    item = _one(candidates, 'filter_field_not_unique')
    direct, _ = _direct_fields(block, target, objects, props)
    return _one([f for f in direct if f['source_item_id'] == item['id']], 'stored_filter_field_required')


def _page(text, page, alias, label):
    for attr, value in (('alias', alias), ('name', label), ('title', label)):
        text, count = re.subn(rf'^    {attr}: .*$', f'    {attr}: {value}', text, count=1, flags=re.M)
        if count != 1:
            raise ValueError('report_header_changed')
    if (not text.startswith(f'page {page} (\n') or '        authentication: required\n' not in text
            or '        pageAccessProtection: argumentsMustHaveChecksum\n' not in text):
        raise ValueError('report_security_changed')
    return text


def _render(pristine, parent, child, pair, picker, page, displays):
    # Use source-bound pre-navigation reports. No existing row link, assignment
    # authority, draft context or automatic relation is replaced or inherited.
    source = pristine[parent['report_file']].decode()
    native._report_source(source, parent)
    source = source.replace(f"page {parent['report_page_id']} (\n", f'page {picker} (\n', 1)
    source = _page(source, picker, f'FOX_PICK_{picker}', f"Choose parent for report {child['report_page_id']}")
    source = native._link(source, page, 'Show matching details')
    source = _show_column(source, pair['parent_column'])
    detail = native._clone(pristine[child['report_file']].decode(),
                           {'parent': {'table': parent['table_name']}, 'join_pairs': [pair]},
                           child, page, request_context=True)
    detail = _page(detail, page, f'FOX_MATCH_{page}', f"Matching details for report {child['report_page_id']}")
    detail = _show_column(detail, pair['child_column'])
    detail = detail.replace('Manual navigation adapts the source join.',
                            'This view applies the Forms filter to saved synthetic rows. The original report shows all rows.')
    def calculated(text, block, number, related):
        ops = displays[block['source_block_id']]
        if not ops:
            return text.encode()
        return _report(text.encode(), block, number, ops, related)

    return calculated(source, parent, picker, False), calculated(detail, child, page, True)


def _launcher(picker):
    return f'''    button choose-parent-{picker} (
        buttonName: FOX_PICK_{picker}
        label: Choose parent
        layout {{
            sequence: {picker}
            region: @records
            slot: rightOfInteractiveReportSearchBar
        }}
        appearance {{
            buttonTemplate: @/text
        }}
        behavior {{
            action: redirectThisApp
            target: {{
                page: {picker}
                clearCache: {picker}
            }}
        }}
    )
'''


def _same_relation(plan, receipt, owner, master, parent, child, pair, files):
    """Accept only the same single-key predicate on an existing request-scoped view."""
    route = _one([r for r in plan['operations'] if r['child_block_id'] == owner['id']],
                 'no_exact_incoming_relation')
    entry = _one([r for r in receipt['generated_operations'] if r['relation_id'] == route['relation_id']],
                 'missing_native_relation')
    if (route['parent_block_id'] != master['id'] or route['join_pairs'] != [pair]
            or route['parent']['table'] != parent['table_name'] or route['child']['table'] != child['table_name']
            or any(route[k] != entry[k] for k in ('parent_block_id', 'child_block_id', 'source_module_id'))
            or entry.get('selection_storage') != 'request' or entry['write_lifecycle'] is not False):
        raise ValueError('relation_does_not_match_filter')
    page = entry['page_id']
    raw = files[entry['page_file']].decode()
    predicate = (f"where exists (select 1 from {parent['table_name']} fox_parent\n"
                 f"where fox_parent.FOX_ROW_ID = :P{page}_PARENT_ID\n"
                 f"and fox_parent.{pair['parent_column']} = fox_child.{pair['child_column']})")
    if (predicate not in '\n'.join(line.strip() for line in raw.splitlines())
            or f"from {child['table_name']}) fox_child" not in raw
            or f'pageItemsToSubmit: P{page}_PARENT_ID' not in raw
            or 'sessionStateProtection: checksumRequiredSessionLevel' not in raw
            or 'storage: session' in raw or '    process ' in raw):
        raise ValueError('unverified_relation_filter_view')
    return entry


def selected_details(documents, packet, chunks, trace, pristine, files, display_receipt,
                     *, relation_plan=None, relations=None, related=None):
    if trace['source_binding'] != packet['source_binding']:
        raise ValueError('Detail selection source changed.')
    objects, props = _source_objects(documents, packet)
    displays = defaultdict(list)
    for op in display_receipt['applied']:
        displays[op['source_block_id']].append(op)
    texts = {chunk['code_unit_id']: chunk for chunk in chunks}
    targets = {b['source_block_id']: b for b in trace['blocks']}
    by_name, items, incoming = defaultdict(list), defaultdict(list), set()
    for obj in objects.values():
        if obj['kind'] == 'Block':
            by_name[obj['module_id'], (obj['name'] or '').upper()].append(obj)
        elif obj['kind'] == 'Item':
            items[obj['block_id']].append(obj)
        elif obj['kind'] == 'Relation':
            incoming.add((obj['module_id'], props[obj['id']].get('DetailBlock', '').strip().upper()))
    occupied = {int(m[1]) for path in files if (m := re.fullmatch(r'pages/p(\d+)-[^/]+\.apx', path))}
    next_id = 8500
    operations, gaps = [], []
    for entry in packet['sources']:
        for unit in entry['facts']['code_units']:
            if unit['source_attribute'] != 'WhereClause':
                continue
            owner = objects[unit['owner_id']]
            text = texts[unit['id']]['text']
            if hashlib.sha256(text.encode()).hexdigest() != unit['sha256']:
                raise ValueError('Filter source hash changed.')
            try:
                decoded, _ = decode_control_entities(text)
                column, block, item = _term(decoded)
            except (ValueError, UnsupportedBehavior):
                continue  # Other predicates retain their own adapter and gaps.
            try:
                module = owner['module_id']
                child_key = module, (owner['name'] or '').upper()
                if owner['kind'] != 'Block' or len(by_name[child_key]) != 1:
                    raise ValueError('ambiguous_or_already_related_detail')
                master = _one(by_name[module, block], 'parent_block_not_unique')
                if master['id'] == owner['id']:
                    raise ValueError('distinct_parent_required')
                for b in (owner, master):
                    target = targets.get(b['id'])
                    if (not target or b['classification'] != 'database'
                            or target['source_module_id'] != module or target['name'] != b['name']
                            or target.get('classification') != 'database' or not target.get('report_file')
                            or target.get('synthetic_key', {}).get('column') != 'FOX_ROW_ID'
                            or not re.fullmatch(r'FOX_NATIVE_[A-F0-9]+', target.get('table_name', ''))
                            or props[b['id']].get('QueryDataSourceType', '').upper() != 'TABLE'):
                        raise ValueError('direct_table_reports_required')
                parent, child = targets[master['id']], targets[owner['id']]
                left = _field(owner, child, items[owner['id']], props, objects, column, bind=False)
                right = _field(master, parent, items[master['id']], props, objects, item, bind=True)
                if left['data_type'] not in ('VARCHAR2', 'NUMBER') or left['data_type'] != right['data_type']:
                    raise ValueError('equal_direct_types_required')
                pair = {'parent_column': right['column'], 'child_column': left['column'],
                        'parent_item_id': right['source_item_id'], 'child_item_id': left['source_item_id'],
                        'data_type': left['data_type']}
                if child_key in incoming:
                    if (related is None or not relation_plan or not relations
                            or not packet['source_binding'] == relation_plan['source_binding'] == relations['source_binding']):
                        raise ValueError('ambiguous_or_already_related_detail')
                    entry = _same_relation(relation_plan, relations, owner, master, parent, child, pair, files)
                    # Pending until the matching-parent menu actually reaches this report.
                    related.append(dict(kind='matched_relation_filter', source_unit_id=unit['id'],
                        source_unit_sha256=unit['sha256'], operation_id='related-filter-' + unit['id'],
                        source_module_id=module, source_owner_id=owner['id'], relation_id=entry['relation_id'],
                        child_block_id=owner['id'], parent_block_id=master['id'], join_pairs=[pair],
                        page_file=entry['page_file'], page_id=entry['page_id'], customer_table_writes=False,
                        runtime_verified=False, business_accepted=False, block_wide_filter_applied=False))
                    gaps.append(dict(source_unit_id=unit['id'], reason='no_matching_search_route'))
                    continue
                while next_id in occupied or next_id + 1 in occupied:
                    next_id += 1
                if next_id >= 8600:
                    raise ValueError('filter_page_capacity')
                picker, page = next_id, next_id + 1
                picker_file, page_file = f'pages/p{picker:05d}-fox_pick_{picker}.apx', f'pages/p{page:05d}-fox_match_{page}.apx'
                entry_file = child['report_file']
                original = files[entry_file].decode()
                if not original.endswith(')\n') or original.count('    region records (\n') != 1:
                    raise ValueError('detail_launch_region_not_unique')
                selector, detail = _render(pristine, parent, child, pair, picker, page, displays)
            except ValueError as exc:
                gaps.append({'source_unit_id': unit['id'], 'reason': str(exc)})
                continue
            files[entry_file] = (original[:-2] + _launcher(picker) + ')\n').encode()
            files[picker_file], files[page_file] = selector, detail
            occupied.update((picker, page))
            next_id = page + 1
            operations.append({
                'kind': 'selected_detail_filter', 'operation_id': 'selected-details-' + unit['id'],
                'source_unit_id': unit['id'], 'source_unit_sha256': unit['sha256'],
                'source_owner_id': owner['id'], 'source_module_id': module,
                'child_block_id': owner['id'], 'parent_block_id': master['id'],
                'report_file': entry_file, 'report_page_id': child['report_page_id'],
                'picker_id': picker, 'picker_file': picker_file, 'page_id': page, 'page_file': page_file,
                'join_pairs': [pair], 'synthetic_predicate_applied': True, 'block_wide_filter_applied': False,
                'customer_table_writes': False, 'runtime_verified': False, 'business_accepted': False,
                'adaptation': 'Choose a saved synthetic parent to filter this view. The independent report remains unfiltered.',
            })
    return {'schema_version': 1, 'scope': 'fox-selected-details-v1', 'source_binding': packet['source_binding'],
            'generated_operations': operations, 'gaps': gaps, 'runtime_verified': False, 'business_accepted': False}
