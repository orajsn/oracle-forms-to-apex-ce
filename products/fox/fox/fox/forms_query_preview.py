"""Render only pre-bound, synthetic report fields. Never emit source statements."""
import json
import re
from forms2apex.native_buffer import _expand_groups
from .forms_manifest_filter import _report, _canonical, _sha
from .forms_query_refresh import _need, _bind, parse_refresh, MEMBER
from .forms_behavior_plan import _source_objects
from . import forms_query_action as actions
from .forms_query_key_guard import find_guard
from .forms_query_equivalence import include_siblings, with_capacity
from .forms_query_origin import describe, key_checks, key_expression
from .forms_native_plan import _safe_label
from .native_source import _humanize


def _append(value, addition):
    _need(value.endswith(')\n'), 'PAGE_ANCHOR')
    return (value[:-2] + addition + ')\n').encode()


def _query_labels(fields, props):
    """Use safe, distinct headings. Never change the IDs or underlying query."""
    labels = {}
    for field in fields:
        uid = field['source_item_id']
        prompt = props[uid].get('Prompt')
        label = prompt.strip() if _safe_label(prompt) else _humanize(field['source_item_name'])
        labels[uid] = label if _safe_label(label) else field['source_item_name']
    # A fallback can itself collide with a different proposed label.
    while True:
        values = [v.casefold() for v in labels.values()]
        duplicates = {v for v in values if values.count(v)>1}
        changed = False
        for field in fields:
            uid = field['source_item_id']
            if labels[uid].casefold() in duplicates and labels[uid]!=field['source_item_name']:
                labels[uid] = field['source_item_name']
                changed = True
        if not changed:
            return labels


def _render(page, query, table, mapping, fields, target, count, *, policy, action=None, inferred=False):
    item = f'P{page}_KEY'
    key = mapping[query['key']]
    conditions = [f':{item} IS NOT NULL', key['column']+' = '+key_expression(policy,item)]
    conditions.extend(key_checks(policy,item))
    for f in query['filters']:
        col = mapping[f['source']]['column']
        conditions.append(col + (' IS NOT NULL' if f['op']=='not_null' else " = '" + f['value'] + "'"))
    sql = ('SELECT ' + ', '.join(f['column'] for f in fields) + '\nFROM ' + (table or '')
           + '\nWHERE ' + '\nAND '.join(conditions))
    label = f'Query preview {page}'
    if action:
        sql = action[0]
        label = f'Run query {page}'
    labels = target['query_labels']
    display = [dict(f,source_item_name=labels[f['source_item_id']]) for f in fields]
    body = _report(page, display, sql, label, 0)
    a = body.index('    region scope (')
    end = body.index('    region records (')
    text = ('Enter a search key and choose Refresh results. A blank key shows no rows. '
            'This preview filters prepared sample rows. It does not run the source join or change shared data.')
    if action:
        text = ('Choose a source field, enter a search key and select Execute query. '
                'Results are private to this session. No shared writes, Forms keyboard events or original commits are reproduced.')
        if action[2]:
            text += f" Only the key field choice rejects exactly {action[2]} characters."
    if key_checks(policy,item)==['1=0']:
        text += ' Key format unresolved. This preview cannot return rows.'
    else:
        units = {'BYTE':'bytes','CHAR':'characters','UNRESOLVED':'single-byte characters'}[policy['semantics']]
        text += f" Key limit: {policy['maximum']} {units}."
        if policy['case'] in ('UPPER','LOWER'):
            text += ' Use ASCII keys only. Matching uses ' + policy['case'].lower() + 'case.'
    if action and len(action) > 3 and action[3]:
        text += (' Use the optional list filters to narrow results. Choose All to remove a filter. '
                 'Select Execute query after each change. These filters do not edit records or run Forms triggers.')
    if action and len(action) > 4 and action[4]:
        text += (' Look up fields use synthetic reference codes only. Choose All to clear a lookup. '
                 'Original reference tables, validations and edit events are not invoked.')
    if inferred:
        text = ('Prototype: inferred tables and sample data. Try A for two matches, B for one or Z for none. ' + text)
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
    alias = 'FOX_JOIN' if action else 'FOX_REFRESH'
    if action:
        scope = scope.replace('name: Query preview', 'name: Run query', 1)
    body = body[:a].replace(f'alias: FOX_FILTER_{page}',f'alias: {alias}_{page}',1)+scope+body[end:]
    controls = _expand_groups(f'''    pageItem {item} (
        type: textField
        settings {{ trimSpaces: none }}
        label {{ label: {json.dumps('Search key: ' + labels[key['source_item_id']])} }}
        layout {{ sequence: 10
            region: @scope
            slot: regionBody }}
        appearance {{ template: @/optional-floating }}
        sessionState {{ storage: session
            dataType: varchar2 }}
        security {{ sessionStateProtection: unrestricted }}
    )
    button refresh-rows (
        buttonName: {'FOX_RUN_JOIN' if action else 'FOX_REFRESH'}
        label: {'Execute query' if action else 'Refresh results'}
        layout {{ sequence: 20
            region: @scope
            slot: change }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: submitPage
            executeValidations: false }}
    )
''')
    controls += _expand_groups(f'''    button return-to-report (
        buttonName: FOX_BACK_TO_REPORT
        label: Back to report
        layout {{ sequence: 30
            region: @scope
            slot: change }}
        appearance {{ buttonTemplate: @/text }}
        behavior {{ action: redirectThisApp
            target: {{ page: {target['report_page_id']} }} }}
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
    if action:
        controls += action[1]
        button = button.replace('query-refresh-', 'query-join-').replace('FOX_PREVIEW_', 'FOX_JOIN_').replace('Query preview','Run query')
    return _append(body, controls), button, sql


def attach(documents, packet, chunks, trace, files, *, supporting=(), detail_actions=(), record_groups=None,
           editors=None):
    from .forms_linked_samples import candidates
    from .forms_query_choices import collect
    from . import forms_query_references
    objects, props = _source_objects(documents, packet)
    lists = collect(documents, packet, chunks, objects, props)
    references = forms_query_references.collect(record_groups, packet, chunks, objects, props)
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
    pages, links, tickets = [], {}, []
    additions=include_siblings(groups,owners,by_id,objects)
    samples = candidates(trace, files, detail_actions, groups, props)
    for (module,bid,body), callers in groups.items():
        if len(callers)<2 or any(owners[x['item']]!=1 for x in callers):
            continue
        try:
            block = objects[bid]
            _need(block['module_id']==module and block['kind']=='Block','MODULE')
            query = parse_refresh(by_id[callers[0]['unit']]['text'])
            target, table, mapping, fields = _bind(query,block,objects,props,trace,files)
            target = dict(target,query_labels=_query_labels(fields,props))
            page = next((p for p in range(9100,9200) if p not in occupied),None)
            _need(page is not None and len(pages)<20,'PAGE_CAPACITY')
            old = files[target['report_file']].decode()
            _need(old.startswith(f"page {target['report_page_id']} (") and
                  old.count('    region records (')==1, 'REPORT')
            key_id = mapping[query['key']]['source_item_id']
            routing = describe(dict(callers=callers,source_module_id=module,source_block_id=bid),
                               objects,props,key_id)
            guard = find_guard(query,routing,groups,by_id,objects,block)
            extended = with_capacity(callers,additions.get((module,bid,body),[]),guard,objects)
            if extended is not callers:
                callers = extended
                routing = describe(dict(callers=callers,source_module_id=module,source_block_id=bid),
                                   objects,props,key_id)
            output, button, sql = _render(page,query,table,mapping,fields,target,len(callers),
                                          policy=routing['key_policy'])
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
        variants = {c['unit']:by_id[c['unit']]['sha256'] for c in callers
                    if by_id[c['unit']]['sha256']!=body}
        if variants:
            pages[-1]['variant_unit_sha256']=variants
        ticket = actions.build(pages[-1], supporting, occupied, files, _render, _append, mapping, target, routing,
                               guard, linked=samples.get(bid, ()), lists=lists, references=references, editors=editors)
        if 'key_guard' in ticket:
            extra=ticket['key_guard']
            links[extra['unit']]=dict(operation_id=ident,native_page=ticket['page_file'],
                action_page=ticket['page_id'],source_unit_id=extra['unit'],
                source_unit_sha256=extra['source_unit_sha256'],reject_characters=extra['reject_characters'],
                whole_source_unit_converted=False,plan_member=actions.MEMBER)
        tickets.append(ticket)
        for caller in callers:
            links[caller['unit']]=dict(operation_id=ident,native_page=file,page_id=page,
                source_unit_id=caller['unit'],source_unit_sha256=variants.get(caller['unit'],body),
                whole_source_unit_converted=False,plan_member=MEMBER)
            if ticket['status']=='session_action_generated':
                links[caller['unit']].update(action_page=ticket['page_id'],action_member=actions.MEMBER)
    if pages:
        files[actions.MEMBER]=_canonical(dict(schema_version=1,source_binding=packet['source_binding'],
            groups=tickets))
        files[MEMBER]=_canonical(dict(schema_version=1,source_binding=packet['source_binding'],
            groups=pages,scope='prejoined_synthetic_projection_only'))
    return links
