"""Synthetic boundary/unit checks only; generated PL/SQL is not run here."""
from copy import deepcopy
from decimal import Decimal

import pytest

from fox.forms_rate_numbers import numeric_rules
from fox.forms_saved_amount_rules import amount_rules, numeric_plsql, validate_numeric_value


PROPS = {'Name': 'AMOUNT', 'ColumnName': 'AMOUNT', 'ItemType': 'Text Item',
         'DataType': 'Number', 'DatabaseItem': 'true', 'FormatMask': '99,990',
         'MaximumLength': '6', 'LowestAllowedValue': '      1',
         'HighestAllowedValue': '  5,000'}


def test_grouped_integer_source_bounds_reuse_shared_rules_without_mutation():
    props, block = deepcopy(PROPS), {'Name': 'DETAIL'}
    before = deepcopy((props, block))
    rules = amount_rules(props, block)
    assert (props, block) == before
    assert rules == numeric_rules(dict(PROPS, LowestAllowedValue='1', HighestAllowedValue='5000'))
    assert rules['min_value'] == '1' and rules['max_value'] == '5000'
    assert rules['integer_digits'] == 5 and rules['scale'] == 0
    assert rules['max_length'] == 6 and not rules['required']


def test_missing_update_flag_only_allows_the_synthetic_update_adaptation():
    # No source permission receipt is fabricated or added to the numeric rules.
    rules = amount_rules(PROPS, {})
    assert rules == amount_rules(dict(PROPS, UpdateAllowed='true'), {'UpdateAllowed': 'true'})
    assert not any('allowed' in k or 'verified' in k for k in rules)


def test_safe_name_can_stand_for_independently_proven_generated_column():
    props = {k: v for k, v in PROPS.items() if k != 'ColumnName'}
    assert amount_rules(props, {}) == amount_rules(PROPS, {})
    assert amount_rules(dict(props, InitialValue=':UNEXECUTED.DEFAULT'), {}) == amount_rules(PROPS, {})


@pytest.mark.parametrize('value,expected', [(None, None), ('', None), ('1', '1'),
    ('5000', '5000'), ('+5000', '5000'), ('000001', '1')])
def test_integer_reference_boundary(value, expected):
    result = validate_numeric_value(value, amount_rules(PROPS, {}))
    assert result == (None if expected is None else Decimal(expected))


@pytest.mark.parametrize('value', ['0', '-1', '5001', '99999', '100000', '0000001',
    '1.0', '1,000', '1e3', '.5', '1.', '+', '--1', ' 1', '1 ', '1\n',
    'NaN', 'Infinity', '１', '١', 1, False])
def test_invalid_user_notation_length_picture_and_bounds_fail_closed(value):
    with pytest.raises(ValueError):
        validate_numeric_value(value, amount_rules(PROPS, {}))


@pytest.mark.parametrize('key,value', [('DatabaseItem', 'false'), ('DatabaseItem', ''),
    ('DataType', 'Char'), ('ItemType', 'Display Item'), ('ItemType', 'List Item'),
    ('ColumnName', 'T.AMOUNT'), ('ColumnName', 'AMOUNT;delete from x')])
def test_only_direct_stored_number_text_items_are_eligible(key, value):
    with pytest.raises(ValueError):
        amount_rules(dict(PROPS, **{key: value}), {})


@pytest.mark.parametrize('key,value', [('Formula', ':X+1'), ('CalculateMode', 'Summary'), ('CalculationMode', 'Formula'),
    ('SummaryFunction', 'SUM'), ('SummarizedBlockName', 'X'), ('SummarizedItemName', 'X'),
    ('CopyValueFromItem', 'X.Y'), ('SynchronizeWithItem', 'X.Y'), ('LovName', 'X'),
    ('ValidateFromList', 'true'), ('PrimaryKey', 'true'), ('QueryOnly', 'true'),
    ('ReadOnly', 'true'), ('UpdateOnlyIfNull', 'true'), ('UpdateIfNull', 'true'),
    ('PropertyClass', 'INHERITED'), ('ImplementationClass', 'custom.Java'),
    ('SubclassModule', 'BASE'), ('SubclassObjectName', 'BASE'),
    ('UpdateProcedureName', 'X'), ('InsertProcedureName', 'X'), ('DeleteProcedureName', 'X'),
    ('QueryDataSourceType', 'Procedure'), ('DMLDataTargetType', 'Procedure'),
    ('DatabaseBlock', 'false')])
@pytest.mark.parametrize('on_block', [False, True])
def test_computed_keys_inheritance_and_unsupported_restrictions_are_rejected(key, value, on_block):
    props, block = deepcopy(PROPS), {}
    (block if on_block else props)[key] = value
    with pytest.raises(ValueError):
        amount_rules(props, block)


@pytest.mark.parametrize('key', ['Enabled', 'UpdateAllowed', 'InsertAllowed', 'Visible',
                               'Displayed', 'Navigable', 'KeyboardNavigable', 'QueryAllowed'])
@pytest.mark.parametrize('value', ['false', 'unknown', '0', 'yes'])
@pytest.mark.parametrize('on_block', [False, True])
def test_explicit_denial_and_unresolved_policy_are_not_default_permissions(key, value, on_block):
    props, block = deepcopy(PROPS), {}
    (block if on_block else props)[key] = value
    with pytest.raises(ValueError, match='EDIT_RESTRICTION'):
        amount_rules(props, block)


@pytest.mark.parametrize('props,block', [(None, {}), ({}, None), (dict(PROPS, Enabled=True), {}),
                                       (PROPS, {'UpdateAllowed': None})])
def test_non_text_properties_raise_value_error(props, block):
    with pytest.raises(ValueError, match='STRING_PROPERTIES'):
        amount_rules(props, block)


@pytest.mark.parametrize('bound', ['5,00', '50,00', '5,000,', '1,,000', ',500',
    '1,000.5', '1.000,5', '1e3', ':OTHER.VALUE', "1');execute immediate 'bad", '１,０００'])
def test_malformed_or_ambiguous_metadata_bounds_are_never_interpreted(bound):
    with pytest.raises(ValueError):
        amount_rules(dict(PROPS, HighestAllowedValue=bound), {})


@pytest.mark.parametrize('mask', ['99990', '99,990.00', '99G990', '99.990'])
def test_grouped_metadata_is_supported_only_by_explicit_grouped_integer_picture(mask):
    with pytest.raises(ValueError):
        amount_rules(dict(PROPS, FormatMask=mask), {})


@pytest.mark.parametrize('changes', [
    {'FormatMask': '999,90'}, {'FormatMask': '99D00'}, {'FormatMask': '9.9EEEE'},
    {'MaximumLength': ''}, {'MaximumLength': '4001'}, {'Required': 'maybe'},
    {'LowestAllowedValue': '5001'}, {'HighestAllowedValue': '500,000'},
    {'HighestAllowedValue': '1.' + '0' * 38 + '1'},
])
def test_shared_picture_limits_and_exact_bound_validation_remain_required(changes):
    with pytest.raises(ValueError):
        amount_rules(dict(PROPS, **changes), {})


def test_signed_fraction_rules_keep_no_rounding_and_optional_null_contract():
    rules = amount_rules(dict(PROPS, FormatMask='990.00', MaximumLength='7', Required='true',
                              LowestAllowedValue=' -1.25 ', HighestAllowedValue=' +2.50 '), {})
    assert rules['min_value'] == '-1.25' and rules['max_value'] == '2.5'
    for value in ('-1.25', '+2.50', '-0', '0001.25'):
        assert validate_numeric_value(value, rules) == Decimal(value)
    for value in (None, '', '2.501', '-1.26', '2.51', '0,25'):
        with pytest.raises(ValueError):
            validate_numeric_value(value, rules)


def test_plsql_is_one_local_exact_nls_independent_function_without_source_tokens():
    rules = amount_rules(PROPS, {})
    before = deepcopy(rules)
    code = numeric_plsql(rules)
    assert rules == before and code == numeric_plsql(rules)
    assert code.startswith('function parse_amount(p_text varchar2) return number is\n')
    assert code.endswith('end parse_amount;\n')
    assert 'lengthb(p_text)>6' in code
    assert "regexp_like(p_text,'[^0-9.+-]','c')" in code
    assert "'^[+-]?[0-9]+([.][0-9]+)?$'" in code
    assert '),1)>5' in code and 'length(l_fraction),0)>0' in code
    assert 'if p_text is null then return null; end if;' in code
    assert 'if l_value<1 then invalid_amount;' in code
    assert 'if l_value>5000 then invalid_amount;' in code
    assert 'if l_roundtrip<>l_canonical then invalid_amount;' in code
    assert code.count("NLS_NUMERIC_CHARACTERS=''.,''") == 3
    assert "elsif substr(l_roundtrip,1,2)='-.'" in code
    assert 'exception when others then raise_application_error(-20031,' in code
    assert 'execute immediate' not in code.lower() and 'sqlerrm' not in code.lower()
    assert 'round(' not in code.lower() and 'trunc(' not in code.lower()
    assert '5,000' not in code and 'AMOUNT' not in code


def test_required_plsql_has_no_optional_null_escape_and_preserves_signed_bounds():
    rules = amount_rules(dict(PROPS, FormatMask='990.00', MaximumLength='7', Required='true',
                              LowestAllowedValue='-1.25', HighestAllowedValue='2.5'), {})
    code = numeric_plsql(rules)
    assert 'if p_text is null then invalid_amount; end if;' in code
    assert 'if l_value<-1.25' in code and 'if l_value>2.5' in code


@pytest.mark.parametrize('key,value', [('picture', "9');bad;--"), ('max_length', '6;bad'),
    ('max_length', True), ('integer_digits', True), ('integer_digits', 6), ('scale', 1),
    ('required', 0), ('min_value', '0 or 1=1'), ('max_value', '5000;bad'),
    ('input_notation', 'locale'), ('conversion_nls', 'NLS_NUMERIC_CHARACTERS=,.'),
    ('rounding_or_truncation', True), ('rounding_or_truncation', 0),
    ('precision', 5), ('extra', 'untrusted')])
def test_retained_rule_tampering_cannot_supply_executable_tokens_or_weaken_checks(key, value):
    rules = amount_rules(PROPS, {})
    rules[key] = value
    with pytest.raises(ValueError):
        numeric_plsql(rules)


@pytest.mark.parametrize('key', list(numeric_rules(dict(PROPS, LowestAllowedValue='1', HighestAllowedValue='5000'))))
def test_missing_rule_keys_fail_with_value_error_instead_of_partial_generation(key):
    rules = amount_rules(PROPS, {})
    rules.pop(key)
    with pytest.raises(ValueError):
        numeric_plsql(rules)
