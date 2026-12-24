"""Provisional relational models for a source-bound, self-contained demo.

No physical source table is contacted or emitted as an executable identifier.
"""
import csv
import io
import re

from .forms_manifest_filter import _canonical, _sha
from .forms_query_contract import require
from .forms_linked_samples import linked_examples
from . import forms_query_references

SEED = 'fox-package/sample-data.sql'
MAPPING = 'fox-package/column-mapping.csv'


def infer(group, routing, files):
    q = group['pattern']
    key, optional = q['key'], q['optional_join']['right']
    first, second = q['input_tables']
    # Roles, not asserted ownership. A prefix can suggest the optional side.
    prefix = optional[:-len(key)] if optional.endswith('_'+key) else ''
    if not prefix and '_' in optional:
        prefix = optional.split('_',1)[0]+'_'
    if key.startswith(prefix):
        prefix = ''
    require(q['optional_join']['left']==key and key!=optional,'KEY_PAIR')
    require(all(f['source']!=key for f in q['filters']),'FILTER_ON_KEY')
    policy = routing['key_policy']
    size = policy['maximum']
    require(size is not None and 1<=size<=4000,'KEY_POLICY')
    key_type = f"VARCHAR2({size} {'CHAR' if policy['semantics']=='CHAR' else 'BYTE'})"
    fields = {f['source_column']:f for f in group['visible_columns']}
    table = group['synthetic_table']
    require(re.fullmatch('FOX_NATIVE_[0-9A-F]{19}',table),'DEMO_TABLE')
    ddl = files['fox-package/supporting-schema.sql'].decode()
    segment = ddl.split('CREATE TABLE '+table+' (',1)
    require(len(segment)==2,'DEMO_DDL')
    decl = segment[1].split(';',1)[0]
    widths = dict(re.findall(r'(F_[0-9A-F]{24}) VARCHAR2\(([0-9]+)\)',decl))
    types,owners,basis = {},{},{}
    for pair in q['projection']:
        source,dest=pair['source'],pair['destination']
        field=fields.get(dest)
        owners[source]=second if prefix and source.startswith(prefix) else first
        dtype='VARCHAR2(255 BYTE)'
        if field:
            dtype=field['data_type']
            if dtype=='VARCHAR2':
                width=int(widths.get(field['column'],'255'))
                require(1<=width<=4000,'FIELD_WIDTH')
                dtype=f'VARCHAR2({width} BYTE)'
            require(dtype in ('NUMBER','DATE') or dtype.startswith('VARCHAR2('),'FIELD_TYPE')
        types[source]=key_type if source==key else dtype
        basis[source]='Forms item' if field else 'Text placeholder'
    for f in q['filters']:
        if f['op']=='equals':
            require(re.fullmatch('[A-Za-z0-9_]{1,32}',f['value']),'LITERAL')
            width=int(types[f['source']].split('(')[1].split()[0])
            require(len(f['value'])<=width,'FILTER_WIDTH')
    owners[key],owners[optional]=first,second
    types[optional]=key_type
    basis[optional]='Join key'
    tables={first:{},second:{}}
    for col,dtype in types.items():
        tables[owners[col]][col]=dict(type=dtype,required=False)
    model=dict(tables=tables,owners=owners,basis=basis,left=first,right=second,
               optional_prefix=prefix,key_type=key_type,snapshot=None,policy='inferred_prototype_v1')
    model['schema_sha256']=_sha(_canonical(model))
    return model


def _literal(col, dtype, key, ordinal, filters):
    if col in filters:
        rule=filters[col]
        if rule['op']=='equals':
            actual=rule['value']
            if key=='E':
                actual='2' if actual=='1' else '1'
            return "'"+actual+"'"
        if key=='C':
            return 'NULL'
    if dtype=='DATE':
        return "DATE '2026-01-15'"
    if dtype=='NUMBER':
        return str(ordinal+1)
    width=int(dtype.split('(')[1].split()[0])
    return "'"+('Demo '+key+' '+str(ordinal+1))[:width]+"'"


def sample(group,proof,inputs,select,expression,files,linked=(),choices=(),lookups=()):
    q=group['pattern']
    keys={q['key'],q['optional_join']['right']}
    filters={f['source']:f for f in q['filters']}
    codes={c['source_column']: c['options'] for c in choices}
    lines=['declare','  n number;','begin','  savepoint fox_sample;']
    lines.extend(forms_query_references.seed(lookups))
    reference_fields = {entry['source_column'] for entry in lookups}
    for source in inputs:
        table=source['table']
        lines.extend([f'  select count(*) into n from {table};',
                      "  if n<>0 then raise_application_error(-20062,'Demo inputs already populated.'); end if;"])
    for i,source in enumerate(inputs):
        table=source['table']
        names=source['columns']
        columns=', '.join(names.values())
        for key in (('AABZ' if i else 'ABD')+('CE' if filters else '')):
            stored = key.lower() if expression.startswith('LOWER(') else key
            values=[]
            for ordinal,col in enumerate(names):
                dtype=proof['tables'][source['source']][col]['type']
                if col in reference_fields:
                    values.append("'" + forms_query_references.OPTIONS[int(key == 'B')][0] + "'")
                elif col in codes and key in ('A','B','D'):
                    values.append("'" + codes[col][int(key == 'B')]['value'] + "'")
                else:
                    values.append("'"+stored+"'" if col in keys else _literal(col,dtype,key,ordinal,filters))
            lines.extend([f'  insert into {table} ({columns})', '  values ('+', '.join(values)+');'])
    home=group['synthetic_table']
    fields=group['visible_columns']
    original=files['fox-package/supporting-schema.sql'].decode().split(
        'CREATE TABLE '+home+' (',1)[1].split(';',1)[0]
    required=set(re.findall(r'(F_[A-F0-9]{24}) [^,\n]+NOT NULL',original))
    # Seed only an empty, fully nullable report. The join works independently.
    covered = []
    if not required:
        positions={p['destination']:i for i,p in enumerate(q['projection'],1)}
        cols=', '.join(f['column'] for f in fields)
        slots=', '.join('V'+str(positions[f['source_column']]) for f in fields)
        examples = "'a','b','d'" if expression.startswith('LOWER(') else "'A','B','D'"
        sql=select.replace(' = '+expression," IN ("+examples+")")
        require(sql!=select and ':' not in sql,'SEED_BIND')
        details, covered = linked_examples(group, linked, expression.startswith('LOWER('))
        lines.extend([f'  select count(*) into n from {home};','  if n=0 then',
                      f'    insert into {home} ({cols})',f'    select {slots} from (',sql,'    );'])
        if details:
            lines.extend(["  else raise_application_error(-20063,'Demo parents already populated.');",
                          '  end if;', '  -- Linked synthetic details', *details])
        else:
            lines.append('  end if;')
    lines.extend(['exception when others then','  rollback to fox_sample;','  raise;','end;','/'])
    return ('\n'.join(lines)+'\n').encode('ascii'), covered


def attach(files, ticket, group, proof, seed):
    data=io.StringIO()
    writer=csv.writer(data,lineterminator='\n')
    if MAPPING not in files:
        writer.writerow(['operation','position','source','provisional_owner','test_table','test_column',
                         'test_type','type_basis','target','report_field','mapping_status'])
    inputs={s['source']:s for s in ticket['inputs']}
    visible={f['source_column']:f['source_item_name'] for f in group['visible_columns']}
    q=group['pattern']
    for i,p in enumerate(q['projection']+[dict(source=q['optional_join']['right'],destination='')],1):
        name,dest=p['source'],p['destination']
        owner=proof['owners'][name]
        src=inputs[owner]
        label=visible.get(dest,'')
        if label and not label[0].isalpha():
            label="'"+label
        writer.writerow([group['operation_id'],i if dest else 'join',name,owner,src['table'],
                         src['columns'][name],proof['tables'][owner][name]['type'],proof['basis'][name],
                         dest,label,'PROVISIONAL'])
    files[MAPPING]=files.get(MAPPING,b'')+data.getvalue().encode('utf-8')
    files[SEED]=files.get(SEED,b'-- Synthetic rows only. Run after supporting-schema.sql on a new test schema.\n')+seed
    ticket.update(prototype=dict(mode='inferred',schema_verified=False,integrated=False,
        sample_keys=['A','B','D','Z'],typed=len(visible),projected=len(q['projection']),
        mapping=MAPPING,sample_data=SEED,optional_prefix=proof['optional_prefix'],
        owner_rule='Provisional input order; optional join prefix when available. Verify before integration.'))
