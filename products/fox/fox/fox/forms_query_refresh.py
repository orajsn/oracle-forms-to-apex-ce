"""Read-only adaptation of repeated, whole-stage KEY-EXEQRY triggers.

The original inputs have bare projection names. In the absence of the
authoritative schema, do not guess their table ownership or emit their SQL.
Use the generated block table as an already joined synthetic projection.
"""
import re

from .forms_behavior_plan import _Parser, decode_control_entities
from .forms_manifest_filter import _direct_fields, _identifier, _name
from .forms_staged_query_plan import _resolve
from .forms_synthetic_save import _table_proof

MEMBER = 'fox-package/query-refresh.json'
RULE = 'fox.query.synthetic-refresh'
_TOKEN = re.compile(r"(?P<space>\s+|\\t|--[^\r\n]*)|(?P<string>'[^'\r\n]*')|(?P<word>[A-Za-z][A-Za-z0-9_$#]*)|(?P<symbol>[:(),.;=+])")


def _need(ok, cause):
    if not ok:
        raise ValueError('REFRESH_' + cause)


def parse_refresh(raw):
    """Recognize a closed transaction envelope, never a substring."""
    _need(isinstance(raw, str) and 0 < len(raw) <= 32767, 'SIZE')
    src, _ = decode_control_entities(raw)
    tokens, pos = [], 0
    while pos < len(src):
        match = _TOKEN.match(src, pos)
        _need(match and len(tokens) < 2048, 'TOKEN')
        pos = match.end()
        kind, val = match.lastgroup, match.group()
        if kind != 'space':
            tokens.append((kind, val[1:-1] if kind == 'string' else val.upper()))
    p = _Parser(tokens)

    def take(*words):
        for word in words:
            p.take(word)

    def ident():
        key = _identifier(p.take(kind='word'))
        _need(key not in {'SYSDATE','USER','ROWNUM','ROWID','CURRENT_DATE','SYSTIMESTAMP',
                          'LEVEL','CURRENT_TIMESTAMP','SESSION_USER','CURRENT_USER'}, 'PSEUDO')
        return key

    def table():
        first = ident()
        if p.peek('.'):
            take('.')
            return first + '.' + ident()
        return first

    def columns():
        names = [ident()]
        while p.peek(','):
            take(',')
            names.append(ident())
        _need(len(names) <= 255 and len(set(names)) == len(names), 'COLUMNS')
        return names

    take('BEGIN')
    if p.peek('FORMS_DDL'):
        take('FORMS_DDL', '(')
        ddl = re.fullmatch(r'TRUNCATE\s+TABLE\s+([A-Z][A-Z0-9_$#]*(?:\.[A-Z][A-Z0-9_$#]*)?)',
                           p.take(kind='string').strip(), re.I | re.ASCII)
        _need(ddl, 'DDL')
        mode, stage = 'truncate', _name(ddl[1])
        take(')')
    else:
        take('DELETE', 'FROM')
        mode, stage = 'delete', table()
    take(';','COMMIT',';','INSERT','INTO')
    _need(table() == stage, 'DIFFERENT_STAGE')
    take('(')
    dest = columns()
    take(')','SELECT')
    selected = columns()
    _need(len(dest) == len(selected), 'ARITY')
    take('FROM')
    first = table()
    take(',')
    second = table()
    tables = [stage, first, second]
    _need(len({x.split('.')[-1] for x in tables}) == 3, 'TABLES')
    take('WHERE')
    key = ident()
    take('=')
    ref = [_identifier(k) for k in p.reference()]
    take('AND')
    left = ident()
    take('=')
    right = ident()
    take('(', '+', ')')
    _need(key in selected and left == key and right not in selected, 'JOIN')
    filters = []
    if p.peek('AND'):
        take('AND')
        required = ident()
        take('IS','NOT','NULL','AND')
        eq = ident()
        take('=')
        literal = p.take(kind='string')
        _need(re.fullmatch('[A-Za-z0-9_]{1,32}', literal), 'LITERAL')
        _need(required in selected and eq in selected, 'FILTER')
        filters = [dict(source=required, op='not_null'), dict(source=eq, op='equals', value=literal)]
    take(';','COMMIT',';','EXECUTE_QUERY',';','END',';')
    p.end()
    return dict(clear=mode, staging_table=stage, input_tables=[first, second],
                projection=[dict(source=a, destination=b) for a, b in zip(selected, dest)],
                key=key, reference=ref, optional_join=dict(left=left, right=right), filters=filters)


def _bind(query, block, objects, props, trace, files):
    p = props[block['id']]
    _need(block['classification']=='database' and p.get('QueryDataSourceType','').upper()=='TABLE',
          'DATABASE_BLOCK')
    declared = _name(p.get('QueryDataSourceName', ''))
    stage = query['staging_table']
    _need(declared == stage or ('.' not in declared and declared == stage.split('.')[-1]), 'TARGET')
    _need(not any(p.get(k,'').strip() for k in ('WhereClause','OrderByClause')), 'BLOCK_CLAUSE')
    query['schema_resolution_pending'] = declared != stage
    key = _resolve(query['reference'], block, objects)
    targets = [t for t in trace['blocks'] if t['source_block_id']==block['id']]
    _need(len(targets)==1 and targets[0]['source_module_id']==block['module_id'], 'BLOCK')
    target = targets[0]
    fields, _ = _direct_fields(block, target, objects, props)
    by_name = {f['source_column']: f for f in fields}
    mapping = {r['source']:by_name.get(r['destination']) for r in query['projection']}
    for source in [query['key']] + [f['source'] for f in query['filters']]:
        _need(mapping[source] and mapping[source]['data_type']=='VARCHAR2', 'FILTER_TYPE')
    _need(mapping[query['key']]['source_item_id']==key['id'], 'KEY_COLUMN')
    visible = [f for f in mapping.values() if f]
    table = _table_proof(files, target, {f['column'] for f in visible})
    return target, table, mapping, visible
