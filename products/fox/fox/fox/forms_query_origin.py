"""Bound manual Execute Query origins, not emulated keyboard dispatch."""
import json
import re

from forms2apex.native_buffer import _expand_groups
from .forms_manifest_filter import _canonical, _sha
from .forms_query_contract import require


def describe(group, objects, props, key_id):
    p = props[key_id]
    length = p.get('MaximumLength','').strip()
    maximum = int(length) if re.fullmatch(r'[1-9][0-9]{0,3}',length) else None
    semantics = p.get('DataLengthSemantics','').strip().upper()
    case = p.get('CaseRestriction','').strip().upper()
    policy = dict(maximum=maximum,semantics=semantics if semantics in ('BYTE','CHAR') else
                  'UNRESOLVED' if semantics in ('','NULL') else 'UNSUPPORTED',
                  case=case if case in ('UPPER','LOWER') else
                  'PRESERVE' if case in ('','NULL','MIXED','NONE') else 'UNSUPPORTED')
    caller_ids = {c['item'] for c in group['callers']}
    routes = []
    for c in group['callers']:
        item = objects[c['item']]
        name = item.get('name') or ''
        routes.append(dict(unit=c['unit'],item=c['item'],name=name,line=c['line']))
    nearby = []
    events = {'KEY-EXEQRY','POST-CHANGE','WHEN-VALIDATE-ITEM','WHEN-VALIDATE-RECORD',
              'PRE-QUERY','POST-QUERY','ON-ERROR','ON-MESSAGE','KEY-COMMIT','ON-COMMIT',
              'WHEN-NEW-RECORD-INSTANCE','ON-POPULATE-DETAILS'}
    for o in objects.values():
        if o['kind']!='Trigger' or o['module_id']!=group['source_module_id']:
            continue
        event=(o.get('name') or '').upper()
        parent = o['parent_id']
        if event not in events or (event=='KEY-EXEQRY' and parent in caller_ids):
            continue
        if parent not in caller_ids | {key_id,group['source_block_id'],group['source_module_id']}:
            if event!='KEY-EXEQRY' or o['block_id']!=group['source_block_id']:
                continue
        nearby.append(dict(trigger=o['id'],parent=parent,event=event,line=o['location']['line'],
                           on_key=parent==key_id))
    return dict(key_item_id=key_id,key_policy=policy,origins=routes,
                key_in_group=key_id in caller_ids,other_events=nearby)


def key_expression(policy, item):
    case = policy['case']
    return ':'+item if case not in ('UPPER','LOWER') else f'{case}(:{item})'


def key_checks(policy, item):
    size = policy['maximum']
    unit = policy['semantics']
    case = policy['case']
    if size is None or size>4000 or 'UNSUPPORTED' in (case,unit):
        return ['1=0']
    value = key_expression(policy,item)
    length = 'LENGTHB' if unit=='BYTE' else 'LENGTH'
    checks = [f'{length}({value}) <= {size}']
    if unit=='UNRESOLVED':
        checks.append(f'LENGTHB(:{item}) = LENGTH(:{item})')
    if case in ('UPPER','LOWER'):
        checks.append(f'ASCIISTR(:{item}) = :{item}')
    return checks


def selector(info, page, suffix):
    routes = info['origins']
    require(2<=len(routes)<=100,'ROUTE_CAPACITY')
    labels, ids = set(), []
    for origin in routes:
        label = origin['name']
        require(re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_$#]{0,127}',label)
                and label.upper() not in labels,'ORIGIN_LABEL')
        labels.add(label.upper())
        code = _sha(_canonical([suffix,origin['item'],origin['unit']]))[:24].upper()
        ids.append(code)
    require(len(set(ids))==len(ids),'ORIGIN_CONFLICT')
    values = 'STATIC:' + ','.join(o['name']+';'+v for o,v in zip(routes,ids,strict=True))
    require(len(values)<=4000,'ROUTE_CAPACITY')
    for origin,code in zip(routes,ids,strict=True):
        origin['token']=code
    field=f'P{page}_ORIGIN'
    options = ','.join("'" + value + "'" for value in ids)
    guard = f":{field} is null or lengthb(:{field})<>24 or :{field} not in ({options})"
    return guard, _expand_groups(f'''    pageItem {field} (
        type: selectList
        label {{ label: Execute Query from field }}
        layout {{ sequence: 5
            region: @scope
            slot: regionBody }}
        appearance {{ template: @/optional-floating }}
        lov {{ type: staticValues
            staticValues: {json.dumps(values)}
            displayExtraValues: false
            displayNullValue: true
            nullDisplayValue: Choose the source field }}
        sessionState {{ storage: session
            dataType: varchar2 }}
        security {{ sessionStateProtection: unrestricted }}
    )
''')
