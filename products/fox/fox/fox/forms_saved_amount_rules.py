"""Exact numeric boundary for an explicitly synthetic, update-only amount edit.

Absent edit flags are permitted for this adaptation only. They do not prove
legacy rights, implement source defaults/events, or authorize original-table DML.
Source identity, dynamic policy and synthetic storage are the caller's gates.
"""
from __future__ import annotations

from copy import deepcopy
import re

from .forms_rate_numbers import numeric_rules, validate_numeric_value


__all__ = ('amount_rules', 'numeric_plsql', 'validate_numeric_value')


_IDENTIFIER = re.compile(r'[A-Za-z][A-Za-z0-9_$#]*')
_MESSAGE = ('Enter an amount in plain decimal notation within the allowed '
            'format and range; no rounding is applied.')


def _need(condition, reason):
    if not condition:
        raise ValueError('SAVED_AMOUNT_' + reason)


def _properties(value):
    _need(type(value) is dict and
          all(type(k) is str and type(v) is str for k, v in value.items()),
          'STRING_PROPERTIES_REQUIRED')
    return {k: v.strip() for k, v in value.items()}


def _policy(properties):
    # Unknown values of a policy flag are not evidence of permission. Missing
    # flags below mean synthetic-only scope, not inferred source edit rights.
    for key in ('Enabled', 'UpdateAllowed', 'InsertAllowed', 'Visible',
                'Displayed', 'Navigable', 'KeyboardNavigable', 'QueryAllowed'):
        _need(properties.get(key, '').lower() in ('', 'true'), 'EDIT_RESTRICTION')
    for key in ('PrimaryKey', 'QueryOnly', 'ReadOnly', 'UpdateOnlyIfNull',
                'UpdateIfNull', 'ValidateFromList'):
        _need(properties.get(key, '').lower() in ('', 'false'), 'UNSUPPORTED_RESTRICTION')
    for key in ('CalculateMode', 'CalculationMode'):
        _need(properties.get(key, '').upper() in ('', 'NONE'), 'COMPUTED_AMOUNT')
    for key in ('Formula', 'SummaryFunction', 'SummarizedBlockName',
                'SummarizedItemName', 'CopyValueFromItem', 'SynchronizeWithItem',
                'LovName', 'ImplementationClass', 'PropertyClass', 'SubclassModule',
                'SubclassObjectName', 'InsertProcedureName', 'UpdateProcedureName',
                'DeleteProcedureName'):
        _need(not properties.get(key, ''), 'UNSUPPORTED_RESTRICTION')
    for key in ('QueryDataSourceType', 'DMLDataTargetType'):
        _need(properties.get(key, '').upper() in ('', 'TABLE'), 'UNSUPPORTED_RESTRICTION')
    _need(properties.get('DatabaseBlock', '').lower() in ('', 'true'),
          'UNSUPPORTED_RESTRICTION')


def _bound(raw, picture):
    """Only explicit integer grouping in an integer picture is normalized.

    User input always remains ungrouped ASCII dot notation. In particular,
    decimal-comma and locale-dependent D/G pictures are never inferred.
    """
    text = raw.strip()
    if ',' not in text:
        return text
    _need(',' in picture and '.' not in picture and
          re.fullmatch(r'[+-]?[0-9]{1,3}(?:,[0-9]{3})+', text),
          'EXPLICIT_GROUPED_INTEGER_BOUND_REQUIRED')
    whole = picture.split('.')[0]
    _need(len(text.lstrip('+-').replace(',', '')) <= len(whole.replace(',', '')),
          'BOUND_PICTURE')
    return text.replace(',', '')


def amount_rules(props, block_props):
    """Return rate-number-compatible rules, or fail closed on source policy.

    A missing ColumnName may use a safe Name: the caller independently proves
    its generated synthetic column. InitialValue is inert for this update-only
    adaptation; it is neither executed nor described as converted behavior.
    """
    p, bp = _properties(props), _properties(block_props)
    _need(p.get('DatabaseItem', '').lower() == 'true' and
          p.get('ItemType', '').upper() == 'TEXT ITEM' and
          p.get('DataType', '').upper() == 'NUMBER', 'DIRECT_NUMBER_REQUIRED')
    _need(_IDENTIFIER.fullmatch(p.get('ColumnName') or p.get('Name', '')),
          'DIRECT_COLUMN_REQUIRED')
    _policy(p)
    _policy(bp)
    return amount_limits(p)


def amount_limits(props):
    """Validate examples against numeric constraints, independent of edit policy."""
    p = _properties(props)
    picture = p.get('FormatMask', '')
    for key in ('LowestAllowedValue', 'HighestAllowedValue'):
        p[key] = _bound(p.get(key, ''), picture)
    # The shared compiler establishes picture grammar, bounds, precision and
    # canonical metadata. Reuse its reference validator for numeric input.
    return numeric_rules(p)


def _checked_rules(rules):
    """Rebuild every emitted token; never interpolate a retained rule blindly."""
    _need(type(rules) is dict and type(rules.get('picture')) is str and
          type(rules.get('max_length')) is int and
          type(rules.get('required')) is bool and
          all(type(rules.get(k)) is int for k in ('integer_digits', 'scale')) and
          all(rules.get(k) is None or type(rules.get(k)) is str
              for k in ('min_value', 'max_value')), 'RULES_REQUIRED')
    fresh = numeric_rules({
        'FormatMask': rules['picture'], 'MaximumLength': str(rules['max_length']),
        'Required': str(rules['required']).lower(),
        'LowestAllowedValue': rules.get('min_value') or '',
        'HighestAllowedValue': rules.get('max_value') or '',
    })
    _need(rules == fresh and all(type(rules.get(k)) is type(v) for k, v in fresh.items()),
          'CANONICAL_RULES_REQUIRED')
    return deepcopy(fresh)


def numeric_plsql(rules):
    """Emit one local parse_amount function; this is not Oracle compile proof.

    All values use exact decimal-dot conversion with explicit NLS. A canonical
    round-trip check rejects unrepresentable input rather than accepting a
    rounded result. No source label, expression, identifier or message is used.
    """
    r = _checked_rules(rules)
    null_case = 'invalid_amount;' if r['required'] else 'return null;'
    bounds = ''.join(
        f'if l_value{op}{r[key]} then invalid_amount; end if;\n'
        for key, op in (('min_value', '<'), ('max_value', '>'))
        if r[key] is not None)
    return f"""function parse_amount(p_text varchar2) return number is
l_unsigned varchar2(4000); l_integer varchar2(4000); l_fraction varchar2(4000);
l_canonical varchar2(4000); l_roundtrip varchar2(4000); l_dot pls_integer; l_value number;
procedure invalid_amount is begin raise_application_error(-20031,'{_MESSAGE}'); end;
begin
if p_text is null then {null_case} end if;
if lengthb(p_text)>{r['max_length']} then invalid_amount; end if;
if regexp_like(p_text,'[^0-9.+-]','c') or not regexp_like(p_text,'^[+-]?[0-9]+([.][0-9]+)?$','c') then invalid_amount; end if;
l_unsigned:=ltrim(p_text,'+-'); l_dot:=instr(l_unsigned,'.');
if l_dot=0 then l_integer:=l_unsigned;
else l_integer:=substr(l_unsigned,1,l_dot-1); l_fraction:=substr(l_unsigned,l_dot+1); end if;
l_integer:=ltrim(l_integer,'0');
if greatest(nvl(length(l_integer),0),1)>{r['integer_digits']} or nvl(length(l_fraction),0)>{r['scale']} then invalid_amount; end if;
l_value:=nvl(to_number(l_integer,'{'9' * 38}','NLS_NUMERIC_CHARACTERS=''.,'''),0);
if l_fraction is not null then
l_value:=l_value+to_number(l_fraction,'{'9' * 38}','NLS_NUMERIC_CHARACTERS=''.,''')/power(10,length(l_fraction)); end if;
if substr(p_text,1,1)='-' then l_value:=-l_value; end if;
l_canonical:=nvl(l_integer,'0'); l_fraction:=rtrim(l_fraction,'0');
if l_fraction is not null then l_canonical:=l_canonical||'.'||l_fraction; end if;
if substr(p_text,1,1)='-' and l_canonical<>'0' then l_canonical:='-'||l_canonical; end if;
l_roundtrip:=to_char(l_value,'TM9','NLS_NUMERIC_CHARACTERS=''.,''');
if substr(l_roundtrip,1,1)='.' then l_roundtrip:='0'||l_roundtrip;
elsif substr(l_roundtrip,1,2)='-.' then l_roundtrip:='-0'||substr(l_roundtrip,2); end if;
if l_roundtrip<>l_canonical then invalid_amount; end if;
{bounds}return l_value;
exception when others then raise_application_error(-20031,'{_MESSAGE}');
end parse_amount;
"""
