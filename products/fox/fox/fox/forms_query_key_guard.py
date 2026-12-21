"""Recognize one key-field rejection followed by the exact group operation."""
import re

from .forms_behavior_plan import decode_control_entities
from .forms_query_refresh import parse_refresh

_NAME = r'[A-Z][A-Z0-9_$#]{0,127}'
_MESSAGE = r"MESSAGE\s*\(\s*'(?:''|[^'\r\n])+'\s*\)\s*;\s*"
_PREFIX = re.compile(
    rf'\s*BEGIN\s+IF\s+LENGTH\s*\(\s*:(?:({_NAME})\.)?({_NAME})\s*\)'
    rf'\s*=\s*([1-9][0-9]{{0,3}})\s+THEN\s+{_MESSAGE}{_MESSAGE}'
    r'RAISE\s+FORM_TRIGGER_FAILURE\s*;\s*END\s+IF\s*;',
    re.ASCII | re.IGNORECASE)


def guarded_key(query, block, key, raw):
    """Return only the exact prohibited character length, never source text."""
    if not isinstance(raw,str) or not 0 < len(raw) <= 32767:
        return None
    try:
        text,_ = decode_control_entities(raw)
        match = _PREFIX.match(text)
        if not match or match[2].upper()!=key or (match[1] and match[1].upper()!=block):
            return None
        length = int(match[3])
        if length>4000:
            return None
        tail = parse_refresh('BEGIN '+text[match.end():])
    except ValueError:
        return None
    expected = {k:v for k,v in query.items() if k!='schema_resolution_pending'}
    return length if tail==expected else None


def find_guard(query, routing, groups, chunks, objects, block):
    # Never let a variant silently claim a second query or another block.
    if routing['key_in_group']:
        return None
    adjacent = [e for e in routing['other_events'] if e['event']=='KEY-EXEQRY' and e['on_key']]
    entries = [rows for (module,bid,_),rows in groups.items()
               if module==block['module_id'] and bid==block['id']]
    if len(adjacent)!=1 or sum(len(rows)>=2 for rows in entries)!=1:
        return None
    matches = [r for rows in entries for r in rows if r['item']==routing['key_item_id']]
    if len(matches)!=1:
        return None
    row=matches[0]
    name=objects[row['item']].get('name') or ''
    chunk=chunks[row['unit']]
    length=guarded_key(query,(block.get('name') or '').upper(),name.upper(),chunk['text'])
    if length is None:
        return None
    return dict(**row,name=name,trigger=adjacent[0]['trigger'],source_unit_sha256=chunk['sha256'],
                reject_characters=length,original_messages_preserved=False)
