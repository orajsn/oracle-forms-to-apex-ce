"""Extend one proven group with whole-query, whitespace-only siblings."""
from collections import defaultdict
import re

from .forms_behavior_plan import decode_control_entities
from .forms_query_refresh import _TOKEN, parse_refresh


def signature(raw):
    # Require the complete grammar before comparing tokens. In particular,
    # comment boundaries and whitespace *within* a literal are significant.
    parse_refresh(raw)
    text,_=decode_control_entities(raw)
    tokens=[]
    pos=0
    while pos<len(text):
        m=_TOKEN.match(text,pos)
        if not m or m.end()==pos:
            raise ValueError('Unrecognized query token')
        pos=m.end()
        if m.lastgroup=='space' and m.group().strip(' '+chr(9)+chr(10)+chr(13))=='':
            continue
        tokens.append((m.lastgroup,m.group()))
    return tuple(tokens)


def include_siblings(groups,owners,by_id,objects):
    """Keep primary membership/order stable. Never merge two established groups."""
    eligible=defaultdict(list)
    blocks={k[:2] for k,v in groups.items() if len(v)>=2}
    for key,rows in groups.items():
        if key[:2] not in blocks or any(owners[r['item']]!=1 for r in rows):
            continue
        try:
            sig=signature(by_id[rows[0]['unit']]['text'])
        except ValueError:
            continue
        eligible[key[:2],sig].append(key)
    additions={}
    for candidates in eligible.values():
        primary=[k for k in candidates if len(groups[k])>=2]
        if len(primary)!=1 or len(candidates)==1:
            continue
        anchor=primary[0]
        additions[anchor]=[groups[k][0] for k in candidates if k!=anchor]
    return additions


def with_capacity(callers,extras,guard,objects):
    """Leave the original routes intact if new labels cannot fit in the LOV."""
    if not extras:
        return callers
    combined=callers+extras
    names=[objects[c['item']].get('name') or '' for c in combined]
    if guard:
        names.append(guard['name'])
    if (len(names)>100 or len(set(n.upper() for n in names))!=len(names)
            or any(not re.fullmatch('[A-Za-z][A-Za-z0-9_$#]{0,127}',n) for n in names)
            or len('STATIC:')+sum(len(n)+26 for n in names)-1>4000):
        return callers
    return combined
