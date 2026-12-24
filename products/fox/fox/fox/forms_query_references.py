"""Source-bound optional LOV filters with a separate, synthetic reference catalog.

Only the LOV-to-item return relationship is reused. No legacy query, original
lookup permissions, item change event or write is enabled by this adaptation.
"""
from collections import Counter
import json
import re

from forms2apex.native_buffer import _expand_groups
from .forms_native_plan import _safe_label


_DYNAMIC = re.compile(
    r'\b(?:SET_LOV_PROPERTY|POPULATE_GROUP_WITH_QUERY|CREATE_GROUP_FROM_QUERY|'
    r'DELETE_GROUP|ADD_GROUP_ROW|DELETE_GROUP_ROW|SET_GROUP_\w+_CELL|LOV_NAME)\b', re.I)
_IDENT = re.compile(r'[A-Z][A-Z0-9_$#]{0,127}')
OPTIONS = (('1', 'Example one'), ('2', 'Example two'))


def collect(receipt, packet, chunks, objects, props):
    """Bind declared, unique, single-field returns to the same source module."""
    if not receipt or not receipt['generated_operations']:
        return {}
    if receipt['source_binding'] != packet['source_binding']:
        raise ValueError('Reference lookup source changed.')
    units = {u['id']: u for s in packet['sources'] for u in s['facts']['code_units']}
    dynamic = {objects[units[c['code_unit_id']]['owner_id']]['module_id'] for c in chunks
               if _DYNAMIC.search(c['text'])}
    names = Counter((o['module_id'], o['kind'], (o['name'] or '').upper()) for o in objects.values())
    result = {}
    for group in receipt['generated_operations']:
        query, mid = group['query'], group['source_module_id']
        if (mid in dynamic or group['source_bindings'] or group['global_bindings']
                or query['predicates'] or len(query['tables']) != 1 or query.get('dual_wildcard')
                or group['original_interface_enabled'] or group['source_query_executed']
                or group['customer_table_writes']):
            continue
        owner = objects[group['source_owner_id']]
        if names[mid, 'RecordGroup', (owner['name'] or '').upper()] != 1:
            continue
        columns = [o for o in objects.values() if o['kind'] == 'RecordGroupColumn'
                   and o['parent_id'] == owner['id']]
        for lov in group['associated_lovs']:
            lname = (lov['source_lov_name'] or '').upper()
            if not lname or names[mid, 'LOV', lname] != 1 or len(lov['return_mappings']) != 1:
                continue
            callers = [o for o in objects.values() if o['kind'] == 'Item' and o['module_id'] == mid
                       and props[o['id']].get('LovName', '').upper() == lname]
            if len(callers) != 1:
                continue
            item, mapping = callers[0], lov['return_mappings'][0]
            p = props[item['id']]
            if (p.get('ItemType', '').upper() != 'TEXT ITEM'
                    or p.get('DatabaseItem', '').lower() != 'true'
                    or p.get('ValidateFromList', '').lower() != 'true'
                    or p.get('DataType', '').upper() not in ('CHAR', 'VARCHAR2')
                    or p.get('DataLengthSemantics', '').upper() not in ('BYTE', 'CHAR')
                    or not re.fullmatch(r'[1-9][0-9]{0,3}', p.get('MaximumLength', ''))
                    or p.get('Visible', '').lower() not in ('', 'true')
                    or p.get('ConcealData', '').lower() not in ('', 'false')):
                continue
            parts = (mapping['return_item'] or '').upper().split('.')
            if len(parts) not in (1, 2) or not all(_IDENT.fullmatch(x) for x in parts):
                continue
            matches = [o for o in objects.values() if o['kind'] == 'Item' and o['module_id'] == mid
                       and (o['name'] or '').upper() == parts[-1] and (len(parts) == 1 or
                       (objects[o['block_id']]['name'] or '').upper() == parts[0])]
            code = (mapping['source_column_name'] or '').upper()
            slots = [i for i, col in enumerate(query['projections']) if col[-1] == code]
            if (len(matches) != 1 or matches[0]['id'] != item['id'] or len(slots) != 1
                    or len(columns) != len(query['projections'])
                    or props[columns[slots[0]]['id']]['ColumnDataType'].upper() != 'CHARACTER'):
                continue
            result[item['id']] = dict(source_lov_id=lov['source_lov_id'],
                source_unit_id=group['source_unit_id'], source_unit_sha256=group['source_unit_sha256'],
                return_column=code, projection_index=slots[0]+1, source_module_id=mid,
                source_block_id=item['block_id'])
    return result


def bind(group, mapping, target, candidates, refs, proof, page, suffix):
    query = group['pattern']
    excluded = {query['key'], query['optional_join']['right']} | {f['source'] for f in query['filters']}
    entries = []
    for projection in query['projection']:
        source = projection['source']
        field = mapping.get(source)
        if not field or source in excluded or field['data_type'] != 'VARCHAR2':
            continue
        uid = field['source_item_id']
        evidence = candidates.get(uid)
        if (not evidence or evidence['source_module_id'] != group['source_module_id']
                or evidence['source_block_id'] != group['source_block_id']
                or proof['owners'][source] != proof['left'] or not re.fullmatch(r'L\.C[0-9]{3}', refs[source])):
            continue
        label = target['query_labels'][uid]
        if not _safe_label(label):
            continue
        slot = len(entries)+1
        table = 'FOX_REF_' + suffix
        select = (f'SELECT DISPLAY_LABEL, RETURN_CODE FROM {table} '
                  f'WHERE SLOT_ID = {slot} ORDER BY DISPLAY_LABEL, RETURN_CODE')
        entries.append(dict(evidence, item=f'P{page}_REF_{slot}', label=label, slot=slot,
                            source_item_id=uid, column=refs[source], source_column=source,
                            table=table, lov_sql=select, original_reads=False, original_events=False,
                            synthetic_only=True, customer_table_writes=False))
        if slot == 6:
            break
    return entries

def render(entries):
    controls, predicates, guards = [], [], []
    for entry in entries:
        slot, item, table = entry['slot'], entry['item'], entry['table']
        lookup = f"FROM {table} WHERE SLOT_ID = {slot} AND RETURN_CODE = :{item}"
        guards.append(f"""if :{item} is not null then
    select count(*) into l_ref_count {lookup};
    if l_ref_count<>1 then
      raise_application_error(-20061,'This reference choice is no longer available. Choose again or select All. Prior results retained.');
    end if;
  end if;""")
        predicates.append(f"\nAND (:{item} IS NULL OR ({entry['column']} = :{item} AND EXISTS (SELECT 1 {lookup})))")
        controls.append(_expand_groups(f'''    pageItem {item} (
        type: selectList
        label {{ label: {json.dumps('Look up: ' + entry['label'], ensure_ascii=False)} }}
        layout {{ sequence: {100+slot*10}
            region: @scope
            slot: regionBody }}
        appearance {{ template: @/optional-floating }}
        lov {{ type: sqlQuery
            sqlQuery:
                ```sql
                {entry['lov_sql']}
                ```
            displayExtraValues: false
            displayNullValue: true
            nullDisplayValue: All }}
        sessionState {{ storage: session
            dataType: varchar2 }}
        security {{ sessionStateProtection: unrestricted }}
    )
'''))
    return ''.join(controls), ''.join(predicates), '\n  '.join(guards)


def ddl(entries):
    if not entries:
        return b''
    return (f"CREATE TABLE {entries[0]['table']} (\n"
            "  SLOT_ID NUMBER(2) NOT NULL,\n"
            "  RETURN_CODE VARCHAR2(1 BYTE) NOT NULL,\n"
            "  DISPLAY_LABEL VARCHAR2(80 BYTE) NOT NULL,\n"
            "  PRIMARY KEY (SLOT_ID, RETURN_CODE),\n"
            "  UNIQUE (SLOT_ID, DISPLAY_LABEL)\n);\n").encode('ascii')


def seed(entries):
    if not entries:
        return []
    table = entries[0]['table']
    lines = [f'  select count(*) into n from {table};',
             "  if n<>0 then raise_application_error(-20065,'Reference examples already populated.'); end if;"]
    for entry in entries:
        for code, label in OPTIONS:
            lines.append(f"  insert into {table} (SLOT_ID, RETURN_CODE, DISPLAY_LABEL) "
                         f"values ({entry['slot']}, '{code}', '{label}');")
    return lines


def guide(entries):
    return [{'label': e['label']} for e in entries]


def instructions(page, fields):
    if not fields:
        return []
    return [f"Run query {page}: synthetic reference lists for " + ', '.join(f['label'] for f in fields) + '.',
            'Keep other filters on All. Select Example one with A (two rows), Example two with A (none),',
            'then Example two with B (one). Execute query after each change.',
            'Only test codes are returned to search criteria. Original reference tables and field events are not used.']
