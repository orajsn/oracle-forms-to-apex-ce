"""Source-bound schema evidence for synthetic, session-only query execution.

These declarations are data. They are never run, or pasted into generated SQL.
"""
import re

from .forms_manifest_filter import _sha

_ID = r'[A-Z][A-Z0-9_$#]{0,127}'
_TABLE = rf'{_ID}(?:\.{_ID})?'
_TYPE = (r'VARCHAR2\s*\(\s*[1-9][0-9]{0,3}\s+(?:BYTE|CHAR)\s*\)'
         r'|NUMBER(?:\s*\(\s*[1-9][0-9]?\s*(?:,\s*[0-9]{1,2}\s*)?\))?|DATE')
_COLUMN = re.compile(rf'({_ID})\s+({_TYPE})(?:\s+(NOT\s+NULL|NULL))?\s*([,)])', re.ASCII)
_HEADER = re.compile(rf'CREATE\s+TABLE\s+({_TABLE})\s*\(\s*',re.ASCII)


class ContractError(ValueError):
    def __init__(self, reason, *, binding_issues=None):
        super().__init__(reason)
        self.binding_issues = binding_issues


def require(ok, reason):
    if not ok:
        raise ContractError(reason)


def _type(text):
    values = [int(n) for n in re.findall('[0-9]+',text)]
    if text.startswith('VARCHAR2'):
        size = values[1]  # the first digit is the 2 in VARCHAR2
        require(size <= 4000, 'TEXT_SIZE')
        return 'VARCHAR2(%d %s)' % (size, 'CHAR' if re.search(r'\bCHAR\s*\)',text) else 'BYTE')
    if text == 'DATE' or not values:
        return text
    p, s = values[0], values[1] if len(values)>1 else 0
    require(p<=38 and s<=p,'NUMBER_SIZE')
    return f'NUMBER({p},{s})'


def declarations(raw, operation_id, stage):
    require(0<len(raw)<=512000 and raw.isascii() and b'\x00' not in raw, 'SCHEMA_ENCODING')
    source = raw.decode('ascii').replace('\r\n','\n')
    header, sep, rest = source.partition('\n')
    require(sep and header == f'-- FOX-QUERY {operation_id} SESSION_PRIVATE {stage}', 'BINDING_OR_POLICY')
    text = rest.strip().upper()
    tables = {}
    pos = 0
    while pos < len(text):
        m = _HEADER.match(text,pos)
        require(m and m[1] not in tables and len(tables)<3,'TABLE_DECLARATION')
        table = tables[m[1]] = {}
        pos = m.end()
        while True:
            c = _COLUMN.match(text,pos)
            require(c and c[1] not in table and len(table)<1000,'COLUMN_DECLARATION')
            table[c[1]] = {'type':_type(c[2]), 'required':bool(c[3] and c[3].startswith('NOT'))}
            pos = c.end()
            while pos<len(text) and text[pos].isspace():
                pos += 1
            if c[4] == ')':
                break
        require(text[pos:pos+1]==';','TABLE_TERMINATOR')
        pos += 1
        while pos<len(text) and text[pos].isspace():
            pos += 1
    return tables


def requirement(op, query):
    names = query['input_tables'] + [query['staging_table']]
    refs = sorted({p['source'] for p in query['projection']} | set(query['optional_join'].values()))
    return {'filename':f'fox-query-{op[:20]}.sql','tables':names,
            'operation_id':op,'source_columns':refs,
            'target_columns':[p['destination'] for p in query['projection']],
            'header':f"-- FOX-QUERY {op} SESSION_PRIVATE {names[2]}",
            'decision':'Confirm private replacement, no external readers, no commit of other edits and preserve prior rows on failure.',
            'definitions':'Supply complete normalized column declarations for both inputs and the resolved work table. Do not include data, credentials or executable scripts.'}


def resolve(op, query, supporting, visible):
    need = requirement(op,query)
    found = [raw for row,raw in supporting if row['name'].casefold()==need['filename']]
    require(len(found)==1,'MISSING_CONTRACT')
    snapshot = None
    if found[0].startswith(b'-- FOX-META-1 '):
        from .forms_query_metadata import read_snapshot
        tables,snapshot = read_snapshot(found[0],need)
    else:
        tables = declarations(found[0],op,query['staging_table'])
    require(set(tables)==set(need['tables']),'TABLE_SET')
    require(all(len(tables[t])<=500 for t in tables),'TABLE_WIDTH')
    stage = tables[query['staging_table']]
    roles = {}
    missing, ambiguous = [], []
    for name in need['source_columns']:
        owners = [t for t in query['input_tables'] if name in tables[t]]
        if not owners:
            missing.append(name)
        elif len(owners) > 1:
            ambiguous.append(name)
        else:
            roles[name] = owners[0]
    if missing or ambiguous:
        # Only logical names required by this source query may leave this boundary.
        # Never publish a partial list or any of the supplied declarations.
        names = missing + ambiguous
        issues = None
        if 1 <= len(names) <= 1000 and all(re.fullmatch(_ID, name, re.ASCII) for name in names):
            issues = dict(missing=missing, ambiguous=ambiguous)
        raise ContractError('COLUMN_MISSING_OR_AMBIGUOUS', binding_issues=issues)
    key, optional = query['key'], query['optional_join']['right']
    left,right=roles[key],roles[optional]
    require(left!=right and query['optional_join']['left']==key,'JOIN_ENDPOINTS')
    key_type=tables[left][key]['type']
    require(key_type.startswith('VARCHAR2(') and tables[right][optional]['type']==key_type,'JOIN_TYPES')
    for f in query['filters']:
        require(tables[roles[f['source']]][f['source']]['type'].startswith('VARCHAR2('),'FILTER_TYPE')
    require(all(not v['required'] or k in need['target_columns'] for k,v in stage.items()),'REQUIRED_TARGET')
    for pair in query['projection']:
        source,target=pair['source'],pair['destination']
        require(target in stage,'TARGET_COLUMN')
        decl=tables[roles[source]][source]
        require(decl['type']==stage[target]['type'],'INCOMPATIBLE_COLUMN')
        require(not stage[target]['required'] or (decl['required'] and roles[source]==left),'NULLABLE_TARGET')
    for field in visible:
        require(stage[field['source_column']]['type'].split('(')[0]==field['data_type'],'REPORT_TYPE')
    return dict(schema_sha256=_sha(found[0]),left=left,right=right,owners=roles,tables=tables,
                snapshot=snapshot,policy='session_private_replace',key_type=key_type)
