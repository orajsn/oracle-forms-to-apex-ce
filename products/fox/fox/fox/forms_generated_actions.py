"""Small, source-linked instructions shared by FOX and the offline handoff."""


def action_for(operation, objects):
    def label(obj):
        value = obj.get('name') or ''
        if not value.strip() or len(value.encode('utf-16-le')) > 256 or not value.isprintable():
            return obj['kind'] + ' ' + obj['id'][-8:]
        return value

    total = operation['kind'] == 'parent_detail_total'
    field = operation['source_item_id'] if total else operation['join_pairs'][0]['child_item_id']
    related = operation['detail_item_id'] if total else operation['join_pairs'][0]['parent_item_id']
    item, other = objects[field], objects[related]
    page = operation['target']['report_page_id'] if total else operation['report_page_id']
    return {'kind': operation['kind'], 'form': label(objects[item['module_id']]),
            'screen': label(objects[item['block_id']]), 'field': label(item),
            'related_screen': label(objects[other['block_id']]), 'related_field': label(other),
            'page': page, 'destination': page if total else operation['page_id']}


def verified_actions(ledger, files):
    """Only the retained, already-authenticated result can contribute guidance."""
    actions = []
    examples = None
    for row in ledger['code_units']:
        op = row.get('target') or {}
        if not isinstance(op, dict) or 'try_action' not in op:
            continue
        action = op['try_action']
        total = op['kind'] == 'parent_detail_total'
        paths = [op['target']['report_file']] if total else [op['report_file'], op['picker_file'], op['page_file']]
        page = op['target']['report_page_id'] if total else op['report_page_id']
        if (row['status'] != 'generated_wired_adapted' or row['source_unit_id'] != op['source_unit_id']
                or row['source_unit_sha256'] != op['source_unit_sha256']
                or op['kind'] not in ('parent_detail_total', 'selected_detail_filter')
                or op['runtime_verified'] is not False or op['business_accepted'] is not False
                or any(path not in files for path in paths)
                or action['kind'] != op['kind'] or action['page'] != page
                or action['destination'] != (page if total else op['page_id'])):
            raise ValueError('Generated action does not match its retained native operation.')
        if 'example_keys' in action:
            if examples is None:
                from .forms_linked_samples import linked_keys
                examples = linked_keys(files)
            if action['example_keys'] not in ('ABD', 'abd') or examples.get(row['source_unit_id']) != action['example_keys']:
                raise ValueError('Unproven sample keys.')
        if 'edit' in action:
            import hashlib
            import json
            receipt = json.loads(files['fox-package/saved-amounts.json'])
            editor, = [e for e in receipt['generated_operations'] if e['source_unit_id'] == row['source_unit_id']]
            if (not total or not editor['synthetic_update_only'] or editor['customer_table_writes']
                    or editor['source_item_id'] != op['detail_item_id']
                    or editor['source_unit_sha256'] != row['source_unit_sha256']
                    or action['edit'] != {'details': editor['entry_page_id'], 'editor': editor['page_id']}
                    or hashlib.sha256(files[editor['entry_file']]).hexdigest() != editor['entry_sha256']
                    or hashlib.sha256(files[editor['page_file']]).hexdigest() != editor['editor_sha256']):
                raise ValueError('Saved amount editor evidence changed.')
        actions.append(action)
    return actions


def walkthrough(actions):
    if not actions:
        return []
    lines = ['', 'What to try in APEX (saved synthetic records only)',
             'Generated, not runtime verified or business accepted. Ask the form owner to confirm results.']
    for a in actions:
        field = f"{a['screen']}.{a['field']}"
        other = f"{a['related_screen']}.{a['related_field']}"
        lines.append(f"- {a['form']} / page {a['page']}: " + (
            f"Refresh the report. {field} totals matching {other} values; no amounts gives zero."
            if a['kind'] == 'parent_detail_total' else
            f"Choose parent, then Show matching details on a row in {a['related_screen']}. "
            f"Page {a['destination']} shows only {field} matching {other}. The starting report is unfiltered."))
        if 'example_keys' in a:
            first, second, empty = a['example_keys']
            expected = ('totals 10, 25 and 0' if a['kind'] == 'parent_detail_total' else '2, 1 and 0 matching rows')
            lines.append(f"  After sample-data.sql, try {first}, {second} and {empty}: expect {expected}, respectively.")
        if 'edit' in a:
            lines.append(f"  Open related records on page {a['edit']['details']}. Choose Edit amount on a row. "
                         f"On page {a['edit']['editor']}, change {other}, select Save amount and reopen the row. "
                         f"Refresh page {a['page']} to check the new total. This updates synthetic test data only.")
    return lines + ['']
