"""Bind parent report totals only through a proven native parent/detail relation."""
from collections import defaultdict
import re

from .forms_behavior_plan import _source_objects, decode_control_entities, UnsupportedBehavior


_NAME = r'[A-Za-z][A-Za-z0-9_$#]{0,127}'
_TOTAL = re.compile(rf'NVL\s*\(\s*:(?:({_NAME})\.)?({_NAME})\s*,\s*0\s*\)', re.I | re.ASCII)


def _one(rows):
    return rows[0] if len(rows) == 1 else None


def parent_totals(documents, packet, chunks, trace, relation_plan):
    """A complete NVL of a unique detail SUM. Never sum stored formula placeholders."""
    if not relation_plan['operations']:
        return []
    if not trace['source_binding'] == packet['source_binding'] == relation_plan['source_binding']:
        raise ValueError('Detail total source mismatch.')
    objects, props = _source_objects(documents, packet)
    blocks = {b['source_block_id']: b for b in trace['blocks']}
    fields = {f['source_item_id']: f for b in trace['blocks'] for f in b['items']}
    by_name = defaultdict(list)
    for item in objects.values():
        if item['kind'] == 'Item':
            by_name[item['module_id'], (item['name'] or '').upper()].append(item)
    texts = {c['code_unit_id']: c for c in chunks}
    projections = []
    for entry in packet['sources']:
        for unit in entry['facts']['code_units']:
            if unit['source_attribute'] != 'Formula':
                continue
            owner = objects[unit['owner_id']]
            if owner['kind'] != 'Item' or owner['id'] not in fields:
                continue
            try:
                formula, _ = decode_control_entities(texts[unit['id']]['text'])
            except UnsupportedBehavior:
                continue
            match = _TOTAL.fullmatch(formula.strip())
            if not match:
                continue
            module = owner['module_id']
            parent_id = owner['block_id']
            target = props[owner['id']]
            if (target.get('DatabaseItem', '').lower() != 'false'
                    or target.get('CalculateMode', '').upper() != 'FORMULA'
                    or target.get('DataType', '').upper() != 'NUMBER'
                    or target.get('ItemType', '').upper() != 'DISPLAY ITEM'
                    or target.get('Formula') != texts[unit['id']]['text']
                    or fields[owner['id']]['data_type'] != 'NUMBER'):
                continue
            qualifier, name = match.groups()
            summary = _one([item for item in by_name[module, name.upper()]
                            if not qualifier or objects[item['block_id']]['name'].upper() == qualifier.upper()])
            if not summary:
                continue
            child_id = summary['block_id']
            child = blocks.get(child_id)
            relation = _one([op for op in relation_plan['operations']
                             if op['parent_block_id'] == parent_id and op['child_block_id'] == child_id])
            if not relation or child is None or child_id == parent_id:
                continue
            s = props[summary['id']]
            if (s.get('SummaryBlockName', '').upper() != child['name'].upper()
                    or s.get('CalculateMode', '').upper() != 'SUMMARY'
                    or s.get('SummaryFunction', '').upper() != 'SUM'
                    or s.get('DataType', '').upper() != 'NUMBER'
                    or s.get('DatabaseItem', '').lower() != 'false'
                    or s.get('Formula') or props[child_id].get('WhereClause', '').strip()):
                continue
            value = _one([item for item in by_name[module, s.get('SummaryItemName', '').upper()]
                          if item['block_id'] == child_id])
            if not value or value['id'] not in fields:
                continue
            a, field = props[value['id']], fields[value['id']]
            if (a.get('DatabaseItem', '').lower() != 'true' or not field['database_bound']
                    or a.get('DataType', '').upper() != 'NUMBER' or field['data_type'] != 'NUMBER'
                    or a.get('Formula') or any(a.get(k, '').strip().upper() not in ('', 'NONE')
                        for k in ('CalculateMode', 'CalculationMode', 'SummaryFunction'))):
                continue
            parent = blocks[parent_id]
            projections.append({
                'kind': 'parent_detail_total', 'source_block_id': parent_id,
                'source_unit_id': unit['id'], 'source_unit_sha256': unit['sha256'],
                'operation_id': 'parent-total-' + unit['id'],
                'source_owner_id': owner['id'], 'source_item_id': owner['id'],
                'summary_item_id': summary['id'], 'detail_item_id': value['id'],
                'relation_id': relation['relation_id'], 'join_pairs': relation['join_pairs'],
                'detail_table': child['table_name'], 'detail_column': field['column'],
                'target_column': fields[owner['id']]['column'],
                'target': {'report_file': parent['report_file'], 'report_page_id': parent['report_page_id']},
                'qualified_target': parent['name'] + '.' + owner['name'],
                'detail_field': child['name'] + '.' + value['name'],
                'whole_source_units': [], 'runtime_verified': False, 'business_accepted': False,
                'adaptation': 'Total of matching saved synthetic rows; no unsaved Forms buffer or original database.',
            })
    return projections
