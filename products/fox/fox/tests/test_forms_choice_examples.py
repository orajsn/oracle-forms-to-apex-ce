"""Source-bound renderer examples; no Oracle, source-query or live-flow claim."""
from copy import deepcopy
import re

import pytest

from fox.forms_choice_examples import catalog_rows
from fox.forms_rate_parent_page import render_parent_page
from fox.forms_rate_workspace import render_rate_workspace
from test_forms_rate_parent_workspace import compiled, context


@pytest.fixture
def rendered():
    primary, bundle, parent, numbers = deepcopy(compiled())
    result = render_rate_workspace(primary, bundle, 7800, numbers=numbers, parent=parent)
    target = result['metadata']
    target['parent_launcher'] = render_parent_page(
        primary, bundle, parent, 7800, 7900, context(parent), numbers=numbers)['metadata']
    op = {'kind': 'source_optional_row_lookup', 'durable_synthetic_save': True,
          'contract': primary, 'native_target': target, 'return_mappings': primary['returns']}
    return op, result['supporting_sql'].decode()


def test_all_renderer_catalogs_have_two_unique_safe_width_bound_examples(rendered):
    op, ddl = rendered
    before = deepcopy(rendered)
    result = catalog_rows(op, ddl)
    target = op['native_target']
    catalogs = [target, *target['companion_choices']]
    assert result == catalog_rows(op, ddl) and rendered == before
    assert [rowset[0] for rowset in result] == [c['catalog_table'] for c in catalogs]
    assert len(result) == 3
    for (table, names, rows), catalog in zip(result, catalogs, strict=True):
        assert re.fullmatch(r'FOX_W[CL]_[A-F0-9]{18}', table)
        assert table not in (target['draft_table'], target['saved_table'], op['contract']['source_table'])
        assert len(rows) == 2 and all(len(row) == len(names) for row in rows)
        assert all(type(v) is int and v in (1, 2) or type(v) is str
                   and re.fullmatch(r'[A-Za-z0-9 ]+', v) for row in rows for v in row)
        projected = {col['name']: col for col in catalog['catalog_columns']}
        keys = []
        for row in rows:
            values = dict(zip(names, row, strict=True))
            for name, col in projected.items():
                if col['data_type'] == 'NUMBER':
                    assert type(values[name]) is int
                else:
                    assert len(values[name].encode('ascii')) <= col['max_length']
            for field in catalog['return_mappings']:
                assert len(values[field['source_column']]) <= field['max_length']
            keys.append(tuple(values[f['source_column']] for f in catalog['return_mappings']))
        assert len(set(keys)) == 2
    numeric = next(c for c in target['companion_choices']
                   if any(col['data_type'] == 'NUMBER' for col in c['catalog_columns']))
    _, names, rows = next(rowset for rowset in result if rowset[0] == numeric['catalog_table'])
    name = next(col['name'] for col in numeric['catalog_columns'] if col['data_type'] == 'NUMBER')
    assert [row[names.index(name)] for row in rows] == [1, 2]
    assert name not in {field['source_column'] for field in numeric['return_mappings']}


@pytest.mark.parametrize('literal', ['1', 'Y'])
def test_proven_closed_status_is_preserved_and_predicate_only_column_is_included(rendered, literal):
    op, ddl = rendered
    target, contract = op['native_target'], op['contract']
    predicate = contract['active_predicate']
    predicate['right']['value'] = literal
    target['catalog_active_predicate'] = deepcopy(predicate)
    table, names, rows = catalog_rows(op, ddl)[0]
    active = predicate['left']['parts'][-1]
    assert table == target['catalog_table']
    assert all(row[names.index(active)] == literal for row in rows)
    assert set(names) == {col['name'] for col in target['catalog_columns']} | {active}


def test_narrow_source_and_return_widths_still_produce_distinct_keys(rendered):
    op, ddl = rendered
    target = op['native_target']
    for field in op['contract']['returns']:
        field['max_length'] = 1
    target['return_mappings'] = deepcopy(op['contract']['returns'])
    # Return widths can be narrower than record-group/DDL widths; never truncate
    # a customer key or invent wider return storage to fit an example.
    for catalog in target['companion_choices']:
        for field in catalog['returns']:
            field['max_length'] = 1
        catalog['return_mappings'] = deepcopy(catalog['returns'])
    for _, _, rows in catalog_rows(op, ddl):
        assert rows[0] != rows[1]
    for (_, names, rows), catalog in zip(catalog_rows(op, ddl), [target, *target['companion_choices']], strict=True):
        for field in catalog['return_mappings']:
            assert [row[names.index(field['source_column'])] for row in rows] == ['1', '2']


@pytest.mark.parametrize('change', ['kind', 'durable', 'launcher'])
def test_unselected_operation_scopes_are_not_seeded(rendered, change):
    op, ddl = rendered
    if change == 'kind':
        op['kind'] = 'source_companion_row_lookup'
    elif change == 'durable':
        op['durable_synthetic_save'] = False
    else:
        del op['native_target']['parent_launcher']
    assert catalog_rows(op, ddl) == []


@pytest.mark.parametrize('change', [
    'original_table', 'saved_table', 'draft_table', 'missing_table', 'duplicate_table',
    'extra_ddl_column', 'duplicate_ddl_column', 'ddl_expression', 'ddl_wrong_type',
    'column_expression', 'duplicate_column', 'duplicate_return', 'return_expression',
    'bad_width', 'bad_status', 'foreign_status', 'bad_numeric_return',
    'colliding_catalog', 'colliding_storage', 'malformed_projection', 'malformed_query',
])
def test_ambiguous_or_malformed_eligible_workspace_fails_closed(rendered, change):
    op, ddl = rendered
    target = op['native_target']
    first = target['companion_choices'][0]
    primary_table = target['catalog_table']
    if change in ('original_table', 'saved_table', 'draft_table'):
        target['catalog_table'] = (op['contract']['source_table'] if change == 'original_table'
                                   else target[change])
    elif change == 'missing_table':
        ddl = ddl.replace(primary_table, 'FOX_MISSING')
    elif change == 'duplicate_table':
        ddl += ddl
    elif change in ('extra_ddl_column', 'duplicate_ddl_column', 'ddl_expression', 'ddl_wrong_type'):
        column = target['catalog_columns'][0]
        declaration = f"{column['name']} varchar2({column['max_length']} {column['length_semantics'].lower()})"
        replacements = {'extra_ddl_column': declaration + ', UNPROVEN number',
                        'duplicate_ddl_column': declaration + ', ' + declaration,
                        'ddl_expression': declaration + " default 'private'",
                        'ddl_wrong_type': column['name'] + ' number'}
        ddl = ddl.replace(declaration, replacements[change], 1)
    elif change == 'column_expression':
        first['catalog_columns'][0]['name'] = 'upper(CODE)'
    elif change == 'duplicate_column':
        first['catalog_columns'].append(deepcopy(first['catalog_columns'][0]))
    elif change == 'duplicate_return':
        first['return_mappings'].append(deepcopy(first['return_mappings'][0]))
    elif change == 'return_expression':
        first['return_mappings'][0]['source_column'] = 'CODE;DELETE'
    elif change == 'bad_width':
        first['return_mappings'][0]['max_length'] = True
    elif change == 'bad_status':
        op['contract']['active_predicate']['right']['value'] = "Y' OR '1'='1"
    elif change == 'foreign_status':
        op['contract']['active_predicate']['left']['parts'] = ['FOREIGN_TABLE', 'ACTIVE']
    elif change == 'bad_numeric_return':
        first['catalog_columns'][0]['data_type'] = 'NUMBER'
    elif change == 'colliding_catalog':
        target['companion_choices'][1]['catalog_table'] = first['catalog_table']
    elif change == 'colliding_storage':
        first['return_mappings'][0]['column'] = target['return_mappings'][0]['column']
    elif change == 'malformed_projection':
        first['catalog_columns'][0] = None
    elif change == 'malformed_query':
        first['query']['projections'] = [None]
    with pytest.raises(ValueError):
        catalog_rows(op, ddl)


def test_natural_identifier_spelling_is_preserved_without_allowing_quoted_names(rendered):
    op, ddl = rendered
    first = op['native_target']['companion_choices'][0]
    # The safe unquoted spelling can differ in case; Oracle identity cannot.
    first['catalog_columns'][0]['name'] = first['catalog_columns'][0]['name'].lower()
    first['columns'][0]['name'] = first['catalog_columns'][0]['name']
    _, names, _ = catalog_rows(op, ddl)[1]
    assert names[0] == first['catalog_columns'][0]['name']
    first['catalog_columns'][0]['name'] = '"CODE"'
    with pytest.raises(ValueError):
        catalog_rows(op, ddl)
