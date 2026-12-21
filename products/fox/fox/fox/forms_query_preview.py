"""Render only pre-bound, synthetic report fields. Never emit source statements."""
import json
import re
from forms2apex.native_buffer import _expand_groups
from .forms_manifest_filter import _report, _canonical, _sha
from .forms_query_refresh import _need, _bind, parse_refresh, MEMBER
from .forms_behavior_plan import _source_objects


def _append(value, addition):
    _need(value.endswith(')\n'), 'PAGE_ANCHOR')
    return (value[:-2] + addition + ')\n').encode()


def _render(page, query, table, mapping, fields, target, count):
    item = f'P{page}_KEY'
    key = mapping[query['key']]
    conditions = [f':{item} IS NOT NULL', f"{key['column']} = :{item}"]
    for f in query['filters']:
        col = mapping[f['source']]['column']
        conditions.append(col + (' IS NOT NULL' if f['op']=='not_null' else " = '" + f['value'] + "'"))
    sql = ('SELECT ' + ', '.join(f['column'] for f in fields) + '\nFROM ' + table
           + '\nWHERE ' + '\nAND '.join(conditions))
    label = f'Query preview {page}'
    body = _report(page, fields, sql, label, 0)
    a = body.index('    region scope (')
    end = body.index('    region records (')
    text = (f'{count} query actions share this preview. Enter a key to filter already joined '
            'synthetic rows. A blank key returns no rows. The source join, clearing, copying '
            'and commits are not executed. Verify column ownership and transaction scope before migration.')
    scope = _expand_groups(f'''    region scope (
        name: Query preview
        type: staticContent
        source {{ htmlCode: "{text}" }}
        layout {{ sequence: 5
            slot: body }}
        appearance {{ template: @/standard
            templateOptions: #DEFAULT# }}
    )
''')
    body = (body[:a]+scope+body[end:]).replace(f'alias: FOX_FILTER_{page}',f'alias: FOX_REFRESH_{page}')
    controls = _expand_groups(f'''    pageItem {item} (
        type: textField
        settings {{ trimSpaces: none }}
        label {{ label: {json.dumps(key['source_item_name'])} }}
        layout {{ sequence: 10
            region: @scope
            slot: regionBody }}
        appearance {{ template: @/optional-floating }}
        sessionState {{ storage: session
            dataType: varchar2 }}
        security {{ sessionStateProtection: unrestricted }}
    )
    button refresh-rows (
        buttonName: FOX_REFRESH
        label: Refresh results
        layout {{ sequence: 20
            region: @scope
            slot: change }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: submitPage
            executeValidations: false }}
    )
''')
    button = _expand_groups(f'''    button query-refresh-{page} (
        buttonName: FOX_PREVIEW_{page}
        label: Query preview {page}
        layout {{ sequence: {page}
            region: @records
            slot: rightOfInteractiveReportSearchBar }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: redirectThisApp
            target: {{ page: {page} }} }}
    )
''')
    return _append(body, controls), button, sql


def attach(documents, packet, chunks, trace, files):
    objects, props = _source_objects(documents, packet)
    by_id = {c['code_unit_id']:c for c in chunks}
    groups, owners = {}, {}
    for source in packet['sources']:
        for u in source['facts']['code_units']:
            owner = objects[u['owner_id']]
            if (owner['kind']!='Trigger' or (owner.get('name') or '').upper()!='KEY-EXEQRY'
                    or u['source_attribute']!='TriggerText'):
                continue
            item = objects.get(owner['parent_id'])
            if not item or item['kind']!='Item' or item['block_id']!=owner['block_id']:
                continue
            chunk = by_id[u['id']]
            group = owner['module_id'], owner['block_id'], chunk['sha256']
            owners[item['id']] = owners.get(item['id'], 0) + 1
            groups.setdefault(group, []).append(dict(unit=u['id'], item=item['id'], line=owner['location']['line']))
    occupied = {int(m[1]) for f in files if (m:=re.fullmatch(r'pages/p(\d+)-[^/]+\.apx',f))}
    pages, links = [], {}
    for (module,bid,body), callers in groups.items():
        if len(callers)<2 or any(owners[x['item']]!=1 for x in callers):
            continue
        try:
            block = objects[bid]
            _need(block['module_id']==module and block['kind']=='Block','MODULE')
            query = parse_refresh(by_id[callers[0]['unit']]['text'])
            target, table, mapping, fields = _bind(query,block,objects,props,trace,files)
            page = next((p for p in range(9100,9200) if p not in occupied),None)
            _need(page is not None and len(pages)<20,'PAGE_CAPACITY')
            old = files[target['report_file']].decode()
            _need(old.startswith(f"page {target['report_page_id']} (") and
                  old.count('    region records (')==1, 'REPORT')
            output, button, sql = _render(page,query,table,mapping,fields,target,len(callers))
            amended = _append(old, button)
        except ValueError:
            # The ordinary per-unit gap stays authoritative for unproved variants.
            continue
        ident = _sha(_canonical([packet['source_binding'],module,bid,body]))
        file = f'pages/p{page:05d}-fox_refresh_{page}.apx'
        files[file], files[target['report_file']] = output, amended
        occupied.add(page)
        pages.append(dict(operation_id=ident,source_module_id=module,source_block_id=bid,
            source_unit_sha256=body,callers=callers,pattern=query,synthetic_table=table,
            visible_columns=fields,report_sql=sql,page_id=page,page_file=file,
            report_page_id=target['report_page_id'],entry=target['report_file'],
            key_item=mapping[query['key']]['source_item_name'],
            original_reads=False,original_writes=False,original_join=False,commit=False,
            whole_trigger_converted=False))
        for caller in callers:
            links[caller['unit']]=dict(operation_id=ident,native_page=file,page_id=page,
                source_unit_id=caller['unit'],source_unit_sha256=body,
                whole_source_unit_converted=False,plan_member=MEMBER)
    if pages:
        files[MEMBER]=_canonical(dict(schema_version=1,source_binding=packet['source_binding'],
            groups=pages,scope='prejoined_synthetic_projection_only'))
    return links
