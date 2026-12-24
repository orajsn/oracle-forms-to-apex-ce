"""Disposable catalog examples for an already verified parent-linked workspace.

This returns data, never SQL. It neither reads original objects nor creates
draft/saved rows. Call only after the ordinary source and renderer checks.
"""
from __future__ import annotations

import re

from forms2apex.native_record_groups import _identifier


def _need(ok, reason):
    if not ok:
        raise ValueError('CHOICE_EXAMPLES_' + reason)


def _column(value):
    _need(type(value) is str, 'COLUMN')
    _identifier(value.upper())
    return value.upper()


def _width(value):
    _need(type(value) is int and 1 <= value <= 4000, 'WIDTH')
    return value


def _direct(parts, source_table):
    _need(type(parts) is list and len(parts) in (1, 2), 'DIRECT_COLUMN')
    if len(parts) == 2:
        _need(_column(parts[0]) == source_table, 'COLUMN_QUALIFIER')
    return _column(parts[-1])


def _predicate(predicate, source_table):
    if predicate is None:
        return None
    _need(type(predicate) is dict and set(predicate) == {'left', 'op', 'right'}, 'PREDICATE')
    left, right = predicate['left'], predicate['right']
    _need(type(left) is dict and set(left) == {'kind', 'parts'} and left['kind'] == 'column'
          and type(right) is dict and set(right) == {'kind', 'value'}
          and right['kind'] == 'string' and type(right['value']) is str
          and right['value'] in ('1', 'Y') and predicate['op'] == '=', 'CLOSED_STATUS')
    return _direct(left['parts'], source_table), right['value']


def _ddl_columns(ddl, table):
    # Only the renderer's plain catalog declarations are supported, not general
    # Oracle DDL. In particular no quoted names, defaults or expressions qualify.
    sql = re.sub(r'--[^\r\n]*', '', ddl)
    starts = list(re.finditer(r'\bcreate\s+table\s+' + re.escape(table) + r'\b', sql, re.I))
    _need(len(starts) == 1, 'DDL_TABLE')
    match = re.match(r'\s*\(([^;]*?)\)\s*;', sql[starts[0].end():], re.S)
    _need(match is not None, 'DDL_DECLARATION')
    columns = {}
    for declaration in match[1].split(','):
        field = re.fullmatch(r'\s*([A-Za-z][A-Za-z0-9_$#]{0,127})\s+'
                             r'(number|varchar2\(\s*([1-9][0-9]{0,3})\s+(byte|char)\s*\))\s*',
                             declaration, re.I)
        _need(field is not None, 'DDL_COLUMN')
        name = _column(field[1])
        _need(name not in columns, 'DDL_COLUMN_COLLISION')
        columns[name] = (('NUMBER', None, None) if field[2].upper() == 'NUMBER'
                         else ('VARCHAR2', _width(int(field[3])), field[4].upper()))
    return columns


def _rows(catalog, ddl, prefix, source_table, predicate, seen_fields):
    table = catalog.get('catalog_table')
    _need(type(table) is str and re.fullmatch(prefix + r'[A-F0-9]{18}', table), 'CATALOG_TABLE')
    declared = _ddl_columns(ddl, table)
    columns, returns = catalog.get('catalog_columns'), catalog.get('return_mappings')
    _need(type(columns) is list and 1 <= len(columns) <= 18
          and type(returns) is list and 1 <= len(returns) <= len(columns), 'FIELDS')
    names, capacities, types = [], {}, {}
    for col in columns:
        _need(type(col) is dict, 'PROJECTION')
        name = _column(col.get('name'))
        _need(name not in capacities and name not in ('FOX_CHOICE', 'FOX_ROW_UUID'), 'COLUMN_COLLISION')
        dtype, maximum, semantics = col.get('data_type'), _width(col.get('max_length')), col.get('length_semantics')
        _need(dtype in ('VARCHAR2', 'NUMBER') and semantics in (('BYTE', 'CHAR') if dtype == 'VARCHAR2' else (None,)), 'COLUMN_TYPE')
        expected = (dtype, maximum, semantics) if dtype == 'VARCHAR2' else (dtype, None, None)
        _need(declared.get(name) == expected, 'DDL_PROJECTION')
        names.append(name)
        capacities[name], types[name] = maximum, dtype
    returned = []
    for field in returns:
        _need(type(field) is dict, 'RETURN')
        name = _column(field.get('source_column'))
        index = field.get('projection_index')
        _need(type(index) is int and 1 <= index <= len(names) and names[index - 1] == name
              and name not in returned and types[name] == 'VARCHAR2'
              and field.get('data_type') == 'VARCHAR2'
              and field.get('length_semantics') in ('BYTE', 'CHAR'), 'RETURN_COLUMN')
        storage, item = _column(field.get('column')), field.get('source_item_id')
        _need(type(item) is str and item and ('item', item) not in seen_fields
              and ('storage', storage) not in seen_fields, 'RETURN_COLLISION')
        seen_fields.update({('item', item), ('storage', storage)})
        capacities[name] = min(capacities[name], _width(field.get('max_length')))
        returned.append(name)
    active = _predicate(predicate, source_table)
    if active:
        name, literal = active
        _need(name in declared and declared[name][0] == 'VARCHAR2', 'DDL_STATUS')
        if name not in capacities:
            names.append(name)
            capacities[name], types[name] = declared[name][1], 'VARCHAR2'
        _need(len(literal) <= capacities[name], 'STATUS_WIDTH')
    _need(set(names) == set(declared), 'DDL_EXTRA_COLUMNS')
    rows = []
    for number in (1, 2):
        values = {}
        for position, name in enumerate(names):
            # These numbers are invented display values, not exchange rates or
            # other recovered customer data. ASCII also fits BYTE semantics.
            text = (chr(ord('A') + position) if name in returned else 'Sample ') + str(number)
            values[name] = (number if types[name] == 'NUMBER' else
                            text if len(text) <= capacities[name] else str(number))
        if active:
            values[active[0]] = active[1]
        rows.append([values[name] for name in names])
    keys = [tuple(row[names.index(name)] for name in returned) for row in rows]
    _need(len(set(keys)) == 2, 'RETURN_KEYS_COLLIDE')
    # Keep the renderer's natural spelling for projected names.
    spellings = {col['name'].upper(): col['name'] for col in columns}
    if active and active[0] not in spellings:
        spellings[active[0]] = predicate['left']['parts'][-1]
    return table, [spellings[name] for name in names], rows


def _catalog_rows(op, ddl):
    _need(type(op) is dict, 'OPERATION')
    target = op.get('native_target')
    if (op.get('kind') != 'source_optional_row_lookup'
            or op.get('durable_synthetic_save') is not True):
        return []
    _need(type(target) is dict, 'TARGET')
    if 'parent_launcher' not in target:
        return []
    _need(type(ddl) is str and type(target['parent_launcher']) is dict
          and target['parent_launcher'].get('scope') == 'fox-native-rate-parent-workspace-v1'
          and target.get('scope') == 'fox-native-rate-workspace-v1'
          and target.get('durable_synthetic_save') is True, 'WORKSPACE')
    contract = op.get('contract')
    _need(type(contract) is dict, 'CONTRACT')
    source_table = _column(contract.get('source_table'))
    _need(target.get('return_mappings') == op.get('return_mappings') == contract.get('returns')
          and target.get('catalog_columns') == contract.get('columns')
          and target.get('catalog_active_predicate') == contract.get('active_predicate')
          and target.get('catalog_active_predicate') is not None, 'PRIMARY_BINDING')
    seen_fields = set()
    result = [_rows(target, ddl, 'FOX_WC_', source_table, target.get('catalog_active_predicate'), seen_fields)]
    companions = target.get('companion_choices')
    _need(type(companions) is list and 1 <= len(companions) <= 8, 'COMPANIONS')
    tables = {result[0][0]}
    for choice in companions:
        _need(type(choice) is dict and choice.get('catalog_table') not in tables, 'CATALOG_COLLISION')
        source_table = _column(choice.get('source_table'))
        query = choice.get('query')
        _need(type(query) is dict and set(query) in (
            {'tables', 'projections', 'predicates', 'order'},
            {'tables', 'projections', 'predicates', 'order', 'select_all'}), 'QUERY')
        _need(query.get('select_all', True) is True and query['tables'] == [[choice['source_table']]]
              and type(query['projections']) is list and type(choice.get('catalog_columns')) is list
              and [_direct(parts, source_table) for parts in query['projections']]
              == [_column(col.get('name')) for col in choice['catalog_columns']], 'QUERY_PROJECTIONS')
        predicates = query['predicates']
        _need(type(predicates) is list and len(predicates) <= 1 and type(query['order']) is list, 'QUERY_FILTER')
        for term in query['order']:
            _need(type(term) is dict and set(term) == {'parts', 'direction'}
                  and term['direction'] in (None, 'ASC', 'DESC')
                  and _direct(term['parts'], source_table) in {
                      _column(col['name']) for col in choice['catalog_columns']}, 'QUERY_ORDER')
        predicate = predicates[0] if predicates else None
        _need(choice.get('active_predicate') == predicate
              and choice.get('columns') == choice.get('catalog_columns')
              and choice.get('returns') == choice.get('return_mappings'), 'COMPANION_BINDING')
        rowset = _rows(choice, ddl, 'FOX_WL_', source_table, predicate, seen_fields)
        tables.add(rowset[0])
        result.append(rowset)
    return result


def catalog_rows(op, ddl: str) -> list[tuple[str, list[str], list[list[str | int]]]]:
    """Return two safe invented choices per eligible renderer-owned catalog.

    Ineligible operations return no rows. Once eligible, inconsistent metadata
    or DDL fails closed with ValueError; no partially constructed list escapes.
    Source SQL is neither executed nor included in the returned data.
    """
    try:
        return _catalog_rows(op, ddl)
    except (KeyError, TypeError, IndexError, AttributeError):
        raise ValueError('CHOICE_EXAMPLES_MALFORMED') from None
