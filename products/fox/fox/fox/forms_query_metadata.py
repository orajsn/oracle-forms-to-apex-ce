"""Read a reviewed dictionary snapshot as data; never execute the attachment."""
from datetime import datetime
from pathlib import Path
import re

from .forms_query_contract import _ID, _TABLE, require, ContractError

_DECISIONS = ('REVIEW_REQUIRED','SHARED_REQUIRED','PRIVATE_TEST_CONFIRMED')


def request(need):
    op = need['operation_id']
    require(re.fullmatch('[a-f0-9]{64}',op),'OPERATION')
    text = Path(__file__).with_name('query_metadata.sql').read_text(encoding='ascii')
    # Source identifiers are comments and string constants only, never FROM targets.
    text = text[text.index('with requested '):].replace(':fox_operation',"'" + op + "'")
    notes = ['-- Metadata only. Use an approved schema snapshot, not production.',
             '-- Bind fox_context to a non-sensitive uppercase snapshot alias.',
             '-- Resolve names as the original Forms user. Check synonyms first.']
    for i,logical in enumerate(need['tables'],1):
        require(re.fullmatch(_TABLE,logical),'OBJECT_NAME')
        owner,_,name = logical.rpartition('.')
        text = text.replace(f':fox_table_{i}',"'" + name + "'")
        if owner:
            text = text.replace(f':fox_owner_{i}',"'" + owner + "'")
        notes.append(f'-- {i}: {logical} / ' + ('fixed owner' if owner else f'bind fox_owner_{i} to resolved owner'))
    notes += ['-- Stop if names differ, resolution is uncertain or privileges are incomplete.',
              '-- Export only EVIDENCE lines without headings, wrapping or footer.',
              '-- Keep REVIEW_REQUIRED until owner review. Return the result as '+need['filename']]
    return ('\n'.join(notes)+'\n'+text).encode('ascii')


def _decode(code):
    if code=='N':
        return 'NUMBER'
    if code=='D':
        return 'DATE'
    text=re.fullmatch(r'([BC])([1-9][0-9]{0,3})',code)
    if text and int(text[2])<=4000:
        unit='BYTE' if text[1]=='B' else 'CHAR'
        return f'VARCHAR2({text[2]} {unit})'
    number=re.fullmatch(r'N([1-9][0-9]?):(0|[1-9][0-9]?)',code)
    if number and int(number[2])<=int(number[1])<=38:
        return f'NUMBER({number[1]},{number[2]})'
    raise ContractError('COLUMN_TYPE_UNSUPPORTED')


def read_snapshot(raw,need):
    require(0<len(raw)<=1024000 and raw.isascii(),'SCHEMA_ENCODING')
    lines=raw.decode('ascii').replace('\r\n','\n').removesuffix('\n').split('\n')
    require(5<=len(lines)<=1502 and all(len(line)<=600 for line in lines),'INCOMPLETE_SNAPSHOT')
    op=need['operation_id']
    header=re.fullmatch(r'-- FOX-META-1 ([a-f0-9]{64}) ([A-Z][A-Z0-9_]{0,39}) ([0-9]{14}) ([A-Z_]+)',lines[0])
    require(header and header[1]==op and header[4] in _DECISIONS and lines[-1]=='-- END '+op,
            'SNAPSHOT_BINDING')
    try:
        captured=datetime.strptime(header[3],'%Y%m%d%H%M%S')
    except ValueError:
        raise ContractError('SNAPSHOT_TIME') from None
    prefix='-- FIELD '+' '.join(header.groups()[:3])+' '
    tables, resolved, extras = {}, {}, []
    pos=1
    for slot,logical in enumerate(need['tables'],1):
        table=tables[logical]={}
        total=None
        while total is None or len(table)<total:
            require(pos<len(lines)-1 and lines[pos].startswith(prefix),'INCOMPLETE_SNAPSHOT')
            row=re.fullmatch(rf'{slot} ([1-9][0-9]{{0,2}})/([1-9][0-9]{{0,2}}) '
                             rf'({_ID}\.{_ID}) ({_ID}) ([A-Z0-9:-]+) ([YN]) ([PDV])',
                             lines[pos][len(prefix):])
            require(row and int(row[1])==len(table)+1 and int(row[2])<=500
                    and (total is None or total==int(row[2])),'SNAPSHOT_ORDER')
            total=int(row[2])
            name,column=row[3],row[4]
            require((name==logical if '.' in logical else name.split('.')[1]==logical)
                    and resolved.setdefault(logical,name)==name,'OBJECT_RESOLUTION')
            require(column not in table,'DUPLICATE_COLUMN')
            table[column]=dict(type=_decode(row[5]),required=row[6]=='N')
            if row[7]!='P':
                extras.append(dict(table=logical,column=column,
                                   review='virtual' if row[7]=='V' else 'default'))
            pos+=1
    require(pos==len(lines)-1 and len(set(resolved.values()))==3,'SNAPSHOT_TRAILING_ROWS')
    return tables,dict(context=header[2],observed_utc=captured.isoformat()+'Z',resolved=resolved,
                       decision=header[4],review_columns=extras,owner_verified_by_fox=False)
