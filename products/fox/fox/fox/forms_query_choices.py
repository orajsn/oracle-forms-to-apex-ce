"""Static Forms list values as optional filters on an inferred synthetic query.

This does not grant edit rights, execute a record group, or translate list events.
Only the source's complete ordered display/return pairs supply choices.
"""
import json
import re

from forms2apex.native_buffer import _expand_groups
from . import forms_facts
from .forms_native_plan import _safe_label


_CHANGE = re.compile(r'\b(?:ADD_LIST_ELEMENT|DELETE_LIST_ELEMENT|CLEAR_LIST|POPULATE_LIST|'
                     r'SET_LIST_ELEMENT_VALUE|SET_LIST_ELEMENT_LABEL)\b', re.I)
_VALUE = re.compile(r'[A-Za-z0-9_-]{1,24}')


def _options(node, maximum):
    entries = [child for child in node if forms_facts._local(child.tag) == 'ListItemElement']
    if not 2 <= len(entries) <= 41:
        return []
    result, seen_labels, seen_values = [], {'all'}, set()
    for index, child in enumerate(entries, 1):
        if (not forms_facts._supported(child.tag) or len(child) or (child.text or '').strip()
                or set(child.attrib) != {'Index', 'Name', 'Value'} or child.get('Index') != str(index)):
            return []
        label, value = child.get('Name'), child.get('Value')
        if index == len(entries) and label == value == '':
            break  # A terminal empty Forms placeholder is never a submitted option.
        if (not _safe_label(label) or label != label.strip()
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 _/().+-]{0,79}', label)
                or not _VALUE.fullmatch(value) or len(value) > maximum
                or label.casefold() in seen_labels or value.casefold() in seen_values):
            return []
        seen_labels.add(label.casefold())
        seen_values.add(value.casefold())
        result.append({'label': label, 'value': value})
    if not 2 <= len(result) <= 40 or len(_static(result)) > 4000:
        return []
    return result


def _static(options):
    return 'STATIC:' + ','.join(row['label'] + ';' + row['value'] for row in options)


def collect(documents, packet, chunks, objects, props):
    if not any(p.get('ItemType', '').upper() == 'LIST ITEM' for p in props.values()):
        return {}
    units = {u['id']: u for s in packet['sources'] for u in s['facts']['code_units']}
    dynamic = {objects[units[c['code_unit_id']]['owner_id']]['module_id'] for c in chunks
               if _CHANGE.search(c['text'])}
    sources = {s['source']['name']: s for s in packet['sources']}
    lists = {}
    for name, raw in documents:
        root, locations = forms_facts._safe_input(name, raw)
        nodes = {loc['path']: node for node, loc in zip(root.iter(), locations, strict=True)}
        for item in sources[name]['facts']['objects']:
            if item['kind'] != 'Item' or item['module_id'] in dynamic:
                continue
            p = props[item['id']]
            if (p.get('ItemType', '').upper() != 'LIST ITEM' or p.get('LovName')
                    or p.get('DatabaseItem', '').lower() != 'true'
                    or p.get('DataType', '').upper() not in ('CHAR', 'VARCHAR2')
                    or p.get('ConcealData', '').lower() not in ('', 'false')
                    or p.get('Visible', '').lower() not in ('', 'true')
                    or not re.fullmatch('[1-9][0-9]{0,3}', p.get('MaximumLength', ''))):
                continue
            options = _options(nodes[item['location']['path']], int(p['MaximumLength']))
            if options:
                lists[item['id']] = options
    return lists


def bind(group, mapping, target, lists, refs, proof, page):
    pattern = group['pattern']
    reserved = {pattern['key'], pattern['optional_join']['right']}
    reserved.update(f['source'] for f in pattern['filters'] if f['op'] == 'equals')
    choices = []
    for part in pattern['projection']:
        source = part['source']
        field = mapping.get(source)
        if not field or source in reserved or field['data_type'] != 'VARCHAR2':
            continue
        uid = field['source_item_id']
        if uid not in lists or proof['owners'][source] != proof['left']:
            continue
        dtype = proof['tables'][proof['left']][source]['type']
        width = re.fullmatch(r'VARCHAR2\(([0-9]+) BYTE\)', dtype)
        if not width or any(len(o['value']) > int(width[1]) for o in lists[uid]):
            continue
        label = target['query_labels'][uid]
        if not _safe_label(label) or not re.fullmatch(r'L\.C[0-9]{3}', refs[source]):
            continue
        choices.append(dict(source_item_id=uid, source_column=source, column=refs[source],
                            item=f'P{page}_CHOICE_{len(choices)+1}', label=label, options=lists[uid]))
        if len(choices) == 6:
            break
    return choices


def render(choices):
    """Validate submitted return codes before touching the session collection."""
    controls, predicates, guards = [], [], []
    for index, choice in enumerate(choices, 1):
        item = choice['item']
        allowed = ','.join("'" + opt['value'] + "'" for opt in choice['options'])
        guards.append(f"""if :{item} is not null and :{item} not in ({allowed}) then
    raise_application_error(-20061,'Choose a listed filter or All. Prior results retained.');
  end if;""")
        predicates.append(f"\nAND (:{item} IS NULL OR {choice['column']} = :{item})")
        controls.append(_expand_groups(f'''    pageItem {item} (
        type: selectList
        label {{ label: {json.dumps('Filter: ' + choice['label'], ensure_ascii=False)} }}
        layout {{ sequence: {10+index*10}
            region: @scope
            slot: regionBody }}
        appearance {{ template: @/optional-floating }}
        lov {{ type: staticValues
            staticValues: {json.dumps(_static(choice['options']))}
            displayExtraValues: false
            displayNullValue: true
            nullDisplayValue: All }}
        sessionState {{ storage: session
            dataType: varchar2 }}
        security {{ sessionStateProtection: unrestricted }}
    )
'''))
    return ''.join(controls), ''.join(predicates), '\n  '.join(guards)


def guide(ticket):
    return [dict(label=c['label'], options=len(c['options']), first=c['options'][0]['label'],
                 second=c['options'][1]['label']) for c in ticket.get('choices', [])]


def instructions(page, fields):
    if not fields:
        return []
    lines = [f'Run query {page}: optional filters from static Forms lists. Start with All. '
             'These filters only narrow synthetic results; they do not change saved values or run list events.']
    for field in fields:
        lines.append(f"  Filter: {field['label']}. With the other filters set to All, try key A "
                     f"and {field['first']} (two rows), then {field['second']} (no rows). "
                     f"Keep {field['second']} and try B (one row). Select Execute query after each change.")
    return lines
