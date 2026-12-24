"""Scope synthetic amount edits to statically resolved permissions or a proven entry branch."""
import re

from .forms_behavior_plan import _Parser, _tokens, _decode_controls, decode_control_entities
from .forms_interface_inventory import _arguments, _lex


def _need(test):
    if not test:
        raise ValueError('amount_dynamic_policy_unresolved')


def protected_items(objects, props, relation_plan, selected):
    """A relation that failed to render is not evidence of a nonkey."""
    plans = relation_plan['operations']
    planned = {op['relation_id'] for op in plans}
    keys = {p[side] for op in plans + selected['generated_operations']
            for p in op['join_pairs'] for side in ('parent_item_id', 'child_item_id')}
    unresolved, unknown_modules = set(), set()
    for obj in objects.values():
        if obj['kind'] != 'Relation' or obj['id'] in planned:
            continue
        name = props[obj['id']].get('DetailBlock', '').strip().upper()
        matches = [b['id'] for b in objects.values() if b['kind'] == 'Block'
                   and b['module_id'] == obj['module_id'] and name
                   and (b['name'] or '').upper() == name]
        if len(matches) != 1 or not obj['block_id']:
            unknown_modules.add(obj['module_id'])
        else:
            unresolved.update((obj['block_id'], matches[0]))
    keys.update(o['id'] for o in objects.values() if o['kind'] == 'Item'
                and (o['block_id'] in unresolved or o['module_id'] in unknown_modules))
    return keys


def _entry(text, block_name):
    # Never execute the called routine. Exclude its entire branch; permit
    # only the explicit positive branch in this synthetic test adaptation.
    p = _Parser(_tokens(text))
    p.take('IF')
    parts = p.reference()
    p.take('=')
    flag = p.take(kind='string')
    _need(re.fullmatch('[a-zA-Z0-9]', flag))
    p.take('THEN')
    routine = p.take(kind='word')
    p.take(';')
    p.take('ELSE')
    for prop in ('INSERT_ALLOWED', 'UPDATE_ALLOWED', 'DELETE_ALLOWED'):
        p.take('SET_BLOCK_PROPERTY')
        p.take('(')
        _need(p.take(kind='string').upper() == block_name)
        p.take(',')
        p.take(prop)
        p.take(',')
        p.take('PROPERTY_TRUE')
        p.take(')')
        p.take(';')
    p.take('END')
    p.take('IF')
    p.take(';')
    p.end()
    return parts, flag, routine


def _one_word(arg):
    return arg[0][1].upper() if len(arg) == 1 and arg[0][0] == 'word' else None


def edit_guard(item, parent, objects, props, units, texts, *, static_only=False):
    block = objects[item['block_id']]
    block_name = block['name'].upper()
    module = item['module_id']
    item_name = item['name'].upper()
    entry, restrictions = [], []
    for unit in units:
        owner = objects[unit['owner_id']]
        if owner['module_id'] != module:
            continue
        raw = texts[unit['id']]['text']
        if static_only:
            text, _ = _decode_controls(raw, opaque_strings=True)
        else:
            text, _ = decode_control_entities(raw)
        if owner['kind'] == 'Trigger' and (owner['name'] or '').upper() == 'WHEN-NEW-RECORD-INSTANCE':
            _need(owner['block_id'] is not None)
            if owner['block_id'] == item['block_id']:
                _need(not static_only and owner['parent_id'] == item['block_id'])
                entry.append((_entry(text, block_name), unit))
        tokens, errors = _lex(text)
        _need(not errors)
        for idx, token in enumerate(tokens):
            call = token[1].strip('"').upper()
            if call not in {'SET_ITEM_PROPERTY', 'SET_ITEM_INSTANCE_PROPERTY',
                            'SET_BLOCK_PROPERTY', 'SET_RECORD_PROPERTY'}:
                continue
            _need(token[0] == 'word' and idx+1 < len(tokens) and tokens[idx+1][1] == '(')
            args, _, error = _arguments(tokens, idx+1)
            _need(not error and call != 'SET_RECORD_PROPERTY')
            block_call = call == 'SET_BLOCK_PROPERTY'
            _need(len(args) == (4 if call == 'SET_ITEM_INSTANCE_PROPERTY' else 3))
            prop = _one_word(args[-2])
            if block_call and prop == 'COORDINATION_STATUS':
                continue
            _need(len(args[0]) == 1 and args[0][0][0] == 'literal')
            _, _, start, end = args[0][0]
            target = text[start:end].upper()
            _need(re.fullmatch(r"'[A-Z][A-Z0-9_$#]*(?:\.[A-Z][A-Z0-9_$#]*)?'", target))
            target = target[1:-1]
            if not block_call:
                _need(target not in (item_name, block_name + '.' + item_name))
            elif target == block_name:
                if prop in {'INSERT_ALLOWED', 'DELETE_ALLOWED'}:
                    continue  # This editor has neither operation.
                _need(prop == 'UPDATE_ALLOWED')
                value = _one_word(args[-1])
                _need(value in {'PROPERTY_TRUE', 'PROPERTY_FALSE'})
                if value == 'PROPERTY_FALSE':
                    restrictions.append(owner)
    if not entry:
        _need(not restrictions)
        return None
    _need(len(entry) == 1 and len(restrictions) == 1)
    (parts, flag, routine), proof = entry[0]
    lock = restrictions[0]
    _need(lock['kind'] == 'ProgramUnit' and (lock['name'] or '').upper() == routine)
    _need(sum(o['kind'] == 'ProgramUnit' and o['module_id'] == module and
              (o['name'] or '').upper() == routine for o in objects.values()) == 1)
    _need(len(parts) == 1 or parts[0] == parent['name'].upper())
    matches = [o for o in objects.values() if o['kind'] == 'Item' and o['module_id'] == module
               and (o['name'] or '').upper() == parts[-1]
               and (len(parts) == 1 or o['block_id'] == parent['source_block_id'])]
    _need(len(matches) == 1 and matches[0]['block_id'] == parent['source_block_id'])
    oid = matches[0]['id']
    p = props[oid]
    fields = [f for f in parent['items'] if f['source_item_id'] == oid]
    _need(len(fields) == 1 and fields[0]['database_bound'] and fields[0]['data_type'] == 'VARCHAR2'
          and p.get('DatabaseItem', '').lower() == 'true' and not p.get('Formula')
          and p.get('CalculateMode', '').upper() in ('', 'NONE')
          and p.get('MaximumLength', '').strip() == '1')
    return dict(column=fields[0]['column'], item_id=oid, excluded_code=ord(flag),
                source_unit_id=proof['id'], source_unit_sha256=proof['sha256'],
                excluded_routine_id=lock['id'], original_routine_executed=False)
