"""Emitted synthetic edit-session contracts, not APEX/Oracle runtime proof."""
import json
import re

import pytest

from test_forms_saved_amount import MEMBER as AMOUNT_MEMBER
from test_forms_saved_amount import source as amount_source
from test_forms_saved_text import MEMBER as TEXT_MEMBER
from test_forms_saved_text import source as text_source
from test_query_preview import render


@pytest.fixture(params=[('amount', False), ('amount', True),
                       ('text', False), ('text', True)],
                ids=['amount', 'renamed-amount', 'text', 'renamed-text'])
def editor(request):
    kind, renamed = request.param
    factory, member = ((amount_source, AMOUNT_MEMBER) if kind == 'amount'
                       else (text_source, TEXT_MEMBER))
    files, _ = render(factory(renamed=renamed)[0])
    op, = json.loads(files[member])['generated_operations']
    page = files[op['page_file']].decode()
    opening, saving = re.findall(r'```plsql\n(.*?)\n\s*```', page, re.S)
    return kind, op, page, files[op['entry_file']].decode(), opening, saving


def item(page, name):
    match = re.search(r'^    pageItem ' + re.escape(name)
                      + r' \(\n(.*?)^    \)', page, re.M | re.S)
    assert match, name
    return match[1]


def test_selection_and_nonce_are_signed_request_bound_not_shared_session_state(editor):
    kind, op, page, entry, opening, saving = editor
    prefix = f"P{op['page_id']}_"
    assert 'authentication: required' in page
    assert 'pageAccessProtection: argumentsMustHaveChecksum' in page
    for name in ('ROW_ID', 'PARENT_ID', 'NONCE'):
        field = item(page, prefix + name)
        assert 'type: hidden' in field
        assert 'storage: request' in field and 'storage: session' not in field
        assert 'sessionStateProtection: checksumRequiredSessionLevel' in field
    assert 'storage: request' in item(page, prefix + 'VALUE')
    parent_item = f"P{op['entry_page_id']}_PARENT_ID"
    assert 'storage: request' in item(entry, parent_item)
    assert f'pageItemsToSubmit: {parent_item}' in entry
    assert f'{prefix}PARENT_ID: "&{parent_item}."' in entry
    assert f'{prefix}ROW_ID: "#FOX_ROW_ID#"' in entry
    request = f'FOX_{kind.upper()}_SAVE'
    assert f":REQUEST<>'{request}'" in saving
    assert f'buttonName: {request}' in page
    assert 'if :REQUEST is not null then return; end if;' in opening


def test_open_preserves_other_tokens_and_prunes_only_expired_or_oldest_edits(editor):
    kind, op, page, _, opening, saving = editor
    prefix = f"P{op['page_id']}_"
    collection = f"FOX_{kind.upper()}_{op['page_id']}"
    assert f"collection_exists(p_collection_name=>'{collection}')" in opening
    assert f"create_collection(p_collection_name=>'{collection}')" in opening
    assert f':{prefix}NONCE:=rawtohex(sys_guid());' in opening
    assert f'p_c001=>:{prefix}NONCE' in opening
    assert 'p_c002=>l_now,p_n001=>l_row,p_n002=>l_parent' in opening
    assert 'p_d001=>sysdate+30/1440' in opening
    assert 'row_number() over (order by case when d001 is null then 1 else 0 end, d001 desc, seq_id desc)' in opening
    assert 'expires_at is null or expires_at<=sysdate or position_no>32' in opening
    assert f"from apex_collections where collection_name='{collection}'" in opening
    assert re.search(r'apex_collection\.delete_members\(\s*p_collection_name=>'
                     + re.escape(f"'{collection}'")
                     + r',\s*p_attr_number=>1,\s*p_attr_value=>retired\.token\);', opening)
    assert opening.index('apex_collection.add_member(') < opening.index('for retired in (')
    assert 'latest 32 edits' in page and 'up to 30 minutes' in page
    for forbidden in ('create_or_truncate_collection', 'truncate_collection',
                      'delete_collection', 'delete_all_collections', 'delete_member('):
        assert forbidden not in (opening + saving).lower()


def test_save_binds_nonce_to_row_parent_expiry_and_consumes_only_successful_token(editor):
    kind, op, _, _, _, saving = editor
    prefix = f"P{op['page_id']}_"
    collection = f"FOX_{kind.upper()}_{op['page_id']}"
    assert f'if :{prefix}NONCE is null then' in saving
    assert f"where collection_name='{collection}' and c001=:{prefix}NONCE" in saving
    assert 'and n001=l_row and n002=l_parent and d001>sysdate' in saving
    assert 'if l_base is null or l_now is null or l_now<>l_base then' in saving
    assert 'for update nowait' in saving.lower()
    calls = re.findall(r'apex_collection\.delete_members\((.*?)\);', saving, re.S)
    assert len(calls) == 1
    assert re.fullmatch(r'\s*p_collection_name=>'
                        + re.escape(f"'{collection}'")
                        + r',\s*p_attr_number=>1,\s*p_attr_value=>:'
                        + re.escape(prefix + 'NONCE') + r'\s*', calls[0])
    assert saving.index('if sql%rowcount<>1 then') < saving.index('apex_collection.delete_members(')
    assert saving.index('apex_collection.delete_members(') < saving.index('l_error:=sqlcode;')


def test_failed_save_rolls_back_and_separates_reopen_from_manual_retry(editor):
    _, op, _, _, _, saving = editor
    failure = saving[saving.index('l_error:=sqlcode;'):]
    assert failure.index('rollback to fox_amount_save;') < failure.index('apex_error.add_error(')
    # Invalid input and NOWAIT contention keep the same edit for a manual retry;
    # inactive, stale, unavailable and unknown outcomes require a fresh open.
    assert f"if l_error not in (-20052,-54) then :P{op['page_id']}_NONCE:=null; end if;" in failure
    messages = dict(re.findall(r"when l_error=(-?\d+) then '([^']*)'", failure))
    assert set(messages) == {'-20052', '-54', '-20053', '-20054', '-20055'}
    assert 'Nothing was saved.' in messages['-20052']
    assert 'busy' in messages['-54'] and 'Try Save again' in messages['-54']
    assert 'expired or is no longer active' in messages['-20053']
    assert 'check for an earlier save' in messages['-20053']
    assert 'Reopen saved value' in messages['-20053']
    assert 'saved record changed' in messages['-20054']
    assert 'compare before editing' in messages['-20054']
    assert 'row or parent is unavailable' in messages['-20055']
    assert "else 'Nothing saved. Copy your input and choose Reopen saved value to check the record before trying again.'" in failure
    assert len(set(messages.values())) == 5
    assert not re.search(r'\b(commit|retry)\s*;', saving, re.I)
    assert 'apex_collection.' not in failure


@pytest.mark.parametrize('renamed', [False, True])
def test_amount_and_text_in_one_application_keep_collection_and_item_names_separate(renamed):
    amounts, _ = amount_source(renamed=renamed, name='SESSION_AMOUNT')
    texts, _ = text_source(renamed=renamed, name='SESSION_TEXT')
    files, _ = render(amounts + texts)
    amount, = json.loads(files[AMOUNT_MEMBER])['generated_operations']
    text, = json.loads(files[TEXT_MEMBER])['generated_operations']
    assert amount['page_id'] != text['page_id']
    assert amount['detail_table'] != text['detail_table']
    for kind, own, other in (('amount', amount, text), ('text', text, amount)):
        page = files[own['page_file']].decode()
        assert set(re.findall(r"collection_name(?:=>|=)'([^']+)'", page)) == {
            f"FOX_{kind.upper()}_{own['page_id']}"}
        assert not re.search(r'\bP' + str(other['page_id']) + r'_', page)
        for flag in ('runtime_verified', 'business_accepted', 'customer_table_writes'):
            assert own[flag] is False
