"""Link native detail examples to the inferred search's own saved parent keys."""
from collections import Counter, defaultdict
import json

from .forms_synthetic_save import _table_proof


def linked_keys(files):
    """Tie instructions only to sample groups which actually produced setup SQL."""
    if 'fox-package/sample-data.sql' not in files:
        return {}
    keys = {}
    for ticket in json.loads(files['fox-package/query-actions.json'])['groups']:
        for uid in ticket.get('prototype', {}).get('linked_units', ()):
            if uid in keys:
                raise ValueError('Multiple sample owners for one action.')
            keys[uid] = 'abd' if ticket['routing']['key_policy']['case'] == 'LOWER' else 'ABD'
    return keys


def candidates(trace, files, actions, query_groups, properties):
    """Only seed a uniquely owned synthetic detail, never original source tables."""
    blocks = {b['source_block_id']: b for b in trace['blocks'] if b.get('table_name')}
    by_table = {b['table_name']: b for b in blocks.values()}
    owners = Counter(bid for (_, bid, _), callers in query_groups.items() if len(callers) >= 2)
    plans = defaultdict(list)
    for op in actions:
        total = op['kind'] == 'parent_detail_total'
        parent = blocks.get(op['source_block_id'] if total else op['parent_block_id'])
        child = by_table.get(op['detail_table']) if total else blocks.get(op['child_block_id'])
        if not parent or not child or parent is child or len(op['join_pairs']) != 1:
            continue
        if owners[parent['source_block_id']] != 1 or owners[child['source_block_id']]:
            continue
        key, = op['join_pairs']
        if key['data_type'] != 'VARCHAR2':
            continue
        amount = op['detail_column'] if total else None
        cols = {key['child_column']}
        if op['kind'] == 'saved_detail_text':
            if op['max_bytes'] < 7:
                continue
            cols.add(op['column'])
        if amount:
            cols.add(amount)
        try:
            if amount:
                item = properties[op['detail_item_id']]
                if any(item.get(k, '').strip() for k in ('FormatMask', 'LowestAllowedValue', 'HighestAllowedValue')):
                    from .forms_saved_amount_rules import amount_limits
                    from .forms_rate_numbers import validate_numeric_value
                    rules = amount_limits(item)
                    for _, example in EXAMPLES:
                        validate_numeric_value(str(example), rules)
            _table_proof(files, parent, {key['parent_column']})
            _table_proof(files, child, cols, insert=True)
        except ValueError:
            continue
        if op['kind'] in ('selected_detail_filter', 'matched_relation_filter'):
            op = dict(op, detail_label=child['name'])
        plans[child['table_name']].append((parent, key, amount, op))

    result = defaultdict(list)
    for table, records in plans.items():
        parent, key, _, _ = records[0]
        if any(p is not parent or k != key for p, k, _, _ in records):
            continue
        result[parent['source_block_id']].append((table, key, records))
    return result


EXAMPLES = (('A', 6), ('A', 4), ('B', 25))


def linked_examples(group, plans, lower):
    """Deduplicate the query's optional-side fanout before adding detail rows."""
    lines, covered = [], []
    fields = group['visible_columns']
    for table, pair, records in plans:
        key = pair['parent_column']
        if not any(f['source_item_id'] == pair['parent_item_id'] and f['column'] == key
                   and f['source_item_name'] == group['key_item'] for f in fields):
            continue
        amounts = sorted({a for _, _, a, _ in records if a})
        texts = [op['column'] for _, _, _, op in records if op['kind'] == 'saved_detail_text']
        columns = ', '.join([pair['child_column'], *amounts, *texts])
        lines.extend([f'  select count(*) into n from {table};',
                      "  if n<>0 then raise_application_error(-20063,'Demo details already populated.'); end if;"])
        for (value, amount), note in zip(EXAMPLES, ('Demo A1', 'Demo A2', 'Demo B1'), strict=True):
            literal = value.lower() if lower else value
            values = ', '.join([key] + [str(amount)] * len(amounts) + [f"'{note}'"] * len(texts))
            lines.extend([f'  insert into {table} ({columns})',
                          f"  select distinct {values} from {group['synthetic_table']} where {key} = '{literal}';",
                          "  if sql%rowcount<>1 then raise_application_error(-20064,'Expected one example key.'); end if;"])
        covered.extend(op for _, _, _, op in records)
    return lines, covered
