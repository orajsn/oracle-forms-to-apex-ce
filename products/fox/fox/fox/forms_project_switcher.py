"""Additive project navigation between rendered Forms modules in one APEX app.

This is a generated convenience, not CALL_FORM/OPEN_FORM, a source event, or
proof of runtime/business acceptance. The caller supplies its validated packet
and final decorated trace/pages and owns packaging and technical validation.
"""
from collections import Counter
import re

from forms2apex import native

from .forms_native_plan import MAX_BLOCKS


SCOPE = 'fox-project-form-switcher-v1'
_REGION = 'fox-project-forms'
# Leave room for the Open prefix and a deterministic disambiguation suffix.
_NAME = re.compile(r'[A-Za-z][A-Za-z0-9_$# .-]{0,99}\Z')
_PAGE = re.compile(r'pages/p([0-9]{5})-[a-z0-9_-]+\.apx\Z')


def _need(condition, reason):
    if not condition:
        raise ValueError('PROJECT_SWITCHER_' + reason)


def _labels(homes, objects):
    proposed = []
    for index, home in enumerate(homes, 1):
        value = objects[home['module_id']].get('name')
        safe = type(value) is str and _NAME.fullmatch(value) is not None
        if safe:
            try:
                native._label(value)
            except ValueError:
                safe = False
        proposed.append(value if safe else f'Form {index}')
    counts = Counter(label.casefold() for label in proposed)
    labels = [label if counts[label.casefold()] == 1 else f'{label} (Form {index})'
              for index, label in enumerate(proposed, 1)]
    _need(len({label.casefold() for label in labels}) == len(labels), 'LABEL_COLLISION')
    _need(all(len('Open ' + label) <= 128 for label in labels), 'LABEL_LENGTH')
    return labels


def _page_text(files, block):
    page, filename = block.get('page_id'), block.get('page_file')
    _need(type(page) is int and 0 < page < 9999 and type(filename) is str, 'PAGE_BINDING')
    match = _PAGE.fullmatch(filename)
    _need(match is not None and int(match[1]) == page and filename in files, 'PAGE_BINDING')
    try:
        text = files[filename].decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError('PROJECT_SWITCHER_PAGE_ENCODING') from exc
    _need(text.startswith(f'page {page} (\n') and text.endswith(')\n')
          and len(re.findall(r'^page\s+[0-9]+\s*\(', text, re.M)) == 1, 'PAGE_SHAPE')
    _need(re.search(r'^        authentication: required$', text, re.M)
          and re.search(r'^        pageAccessProtection: argumentsMustHaveChecksum$', text, re.M),
          'PAGE_PROTECTION')
    return text


def _region():
    return '''    region fox-project-forms (
        name: Project forms
        type: staticContent
        source {
            htmlCode: "<p>Open another generated form in this project. Unsaved input is not transferred. Original Forms startup and return events are not executed.</p>"
        }
        layout {
            sequence: 5
            slot: body
        }
        appearance {
            template: @/standard
            templateOptions: #DEFAULT#
        }
    )
'''


def _button(target, index):
    # Native APEX redirect targets inherit the application's session and checksum
    # handling. Deliberately omit request, clearCache, item values and submission.
    return f'''    button fox-project-form-{index} (
        buttonName: FOX_PROJECT_FORM_{index}
        label: {native._label('Open ' + target['label'])}
        layout {{
            sequence: {index * 10}
            region: @{_REGION}
            slot: regionBody
        }}
        appearance {{
            buttonTemplate: @/text
        }}
        behavior {{
            action: redirectThisApp
            target: {{
                page: {target['page']}
            }}
        }}
    )
'''


def attach_project_switcher(packet, trace, files):
    """Mutate home page members only; return a receipt, or None for one module.

    A home is the first rendered source block by sequence, not a source-proven
    startup block. Validate every identity/target before writing any member so
    errors preserve all prior pages, relations, filters, edits and original files.
    Neither packet nor trace is changed, and no new page/block/event is claimed.
    """
    _need(type(packet) is dict and type(trace) is dict and type(files) is dict, 'INPUT')
    binding = packet.get('source_binding')
    _need(type(binding) is str and re.fullmatch(r'[0-9a-f]{64}', binding)
          and trace.get('source_binding') == binding, 'SOURCE_BINDING')
    _need(all(type(name) is str and type(content) is bytes for name, content in files.items()), 'MEMBERS')
    sources, blocks = packet.get('sources'), trace.get('blocks')
    _need(type(sources) is list and type(blocks) is list and len(blocks) <= MAX_BLOCKS, 'SOURCE_SHAPE')
    objects, source_owners = {}, {}
    for source_index, entry in enumerate(sources):
        _need(type(entry) is dict and type(entry.get('facts')) is dict
              and type(entry['facts'].get('objects')) is list, 'SOURCE_SHAPE')
        for obj in entry['facts']['objects']:
            _need(type(obj) is dict and type(obj.get('id')) is str
                  and obj['id'] and obj['id'] not in objects, 'OBJECT_IDENTITY')
            objects[obj['id']] = obj
            source_owners[obj['id']] = source_index
    modules = {key: obj for key, obj in objects.items() if obj.get('kind') == 'FormModule'}
    _need(all(obj.get('module_id') == key for key, obj in modules.items()), 'MODULE_IDENTITY')
    rendered, seen_blocks, seen_pages, sequences = {}, set(), set(), set()
    for block in blocks:
        _need(type(block) is dict and type(block.get('source_block_id')) is str
              and type(block.get('source_module_id')) is str, 'BLOCK_IDENTITY')
        bid, mid = block['source_block_id'], block['source_module_id']
        obj = objects.get(bid, {})
        _need(bid not in seen_blocks and mid in modules and obj.get('kind') == 'Block'
              and obj.get('module_id') == mid and obj.get('name') == block.get('name')
              and source_owners.get(bid) == source_owners[mid], 'BLOCK_IDENTITY')
        sequence, page = block.get('sequence'), block.get('page_id')
        _need(type(sequence) is int and sequence > 0 and sequence not in sequences
              and type(page) is int and page not in seen_pages, 'BLOCK_TARGET_CONFLICT')
        _page_text(files, block)
        sequences.add(sequence)
        seen_blocks.add(bid)
        seen_pages.add(page)
        if mid not in rendered or sequence < rendered[mid]['sequence']:
            rendered[mid] = block
    if len(rendered) < 2:
        return None

    homes = [{'module_id': mid, 'page': block['page_id'], 'page_file': block['page_file']}
             for mid, block in sorted(rendered.items(), key=lambda pair: pair[1]['sequence'])]
    for home, label in zip(homes, _labels(homes, objects), strict=True):
        home['label'] = label
    # Multiple filenames for the same native page number make a target ambiguous,
    # even when only one of those members appears in the source trace.
    page_members = Counter(int(match[1]) for filename in files
                           if (match := _PAGE.fullmatch(filename)))
    _need(all(page_members[home['page']] == 1 for home in homes), 'PAGE_TARGET_CONFLICT')
    amended = {}
    for home in homes:
        block = rendered[home['module_id']]
        text = _page_text(files, block)
        _need(not re.search(r'^    (?:region|button) fox-project-(?:forms|form-[0-9]+)\s*\(',
                            text, re.M | re.I)
              and not re.search(r'^\s+buttonName:\s*"?FOX_PROJECT_FORM_[0-9]+"?\s*$',
                                text, re.M | re.I), 'COMPONENT_COLLISION')
        fragment = _region() + ''.join(_button(target, index)
                                       for index, target in enumerate(homes, 1)
                                       if target['module_id'] != home['module_id'])
        amended[home['page_file']] = (text[:-2] + fragment + ')\n').encode('utf-8')
    files.update(amended)
    return {'schema_version': 1, 'scope': SCOPE, 'source_binding': binding, 'modules': homes,
            'home_policy': 'first_rendered_source_block_by_sequence_not_forms_startup',
            'runtime_verified': False, 'business_accepted': False,
            'original_events_executed': False}
