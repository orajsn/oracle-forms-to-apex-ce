# Executing a repeated query with test data

This adapter covers a repeated, exact item-level KEY-EXEQRY routine in one
block: reset a work table, commit, reload an ordered projection from two
tables with one optional match, commit, execute the block query. It accepts
one bound text key and either zero filters or the recognized pair of
non-null and equality filters. This is a **manual button adaptation**, not
a claim of legacy keyboard, commit, validation or error equivalence.

## Prototype mode (default)

With no query contract attached, the supported pattern above no longer waits
for database access. FOX generates a runnable candidate with **inferred**
test tables, a native query page, sample keys and a mapping file. This changes
neither the original Forms code nor the customer's database. The shared reset
and commit behavior remains an explicit gap. Other constructs can still
require remediation.

1. Upload the FMB using hosted preparation. Review the extracted module and
   generate the synthetic APEX package. Keep the ZIP private: the evidence
   directory may contain the original XML.
2. Use a clean test schema. Check for collisions before creating objects.
   Review and run `fox-package/supporting-schema.sql` once, then
   `fox-package/sample-data.sql`. Commit only after successful seeding.
   Do not run the source evidence or replay a partial installation.
3. Import the validated native APEXlang into a **new** application. The
   application export does not replace the test schema or sample rows.
   Navigate from the owning report to **Run query**, choose a source field,
   enter a key and select **Execute query**. Try A (two matching rows), B
   (one match), D (no optional match; a filter may exclude it), and Z
   (orphan only, no results). The preview remains a separate snapshot.
4. Inspect `fox-package/column-mapping.csv`. A row is present for every
   projected value, including positions without a screen field, plus the
   optional join endpoint. The two input roles follow the parsed table order.
   The input key and optional endpoint are assigned to opposite sides;
   a distinct optional key prefix suggests the placement of other fields.
   That is a synthetic layout, **not** evidence of real column ownership.
   Direct items supply type hints. Unmapped columns use text placeholders.
5. To replace provisional mappings, attach the exact operation-specific
   metadata return described below and generate a new version. A reserved
   query attachment disables inference; stale, missing, conflicting or
   unreviewed definitions cannot silently fall back to guessed mappings.
   For multiple query groups provide a separate reviewed file for each.

Generated means the package exists. Runnable requires a successful install
and actual page checks. Customer integration and business acceptance are
separate decisions. Prototype generation is not automatic production wiring.

### Installed prototype evidence (0.64.0)

Two independent FMB-only projects exercised the hosted extraction worker
on JSN, not a public-site upload. Both used native APEX reports and the
manual Run query button. Each opened with four starter rows. The first
preserved 106 projected positions and displayed 79; the second preserved
103 and displayed 58. A returned two rows, B and D one each, Z none.
The filtered case excluded C and E. The uppercase case matched lowercase
a. All 77 field choices were submitted across the two applications, with
one timeout and a targeted fresh-session retest. Conventional exports were
captured, not separately reimported. Unrelated pages, automatic events and
production integration are outside the verified flow.

## Review input columns

When the three table definitions are readable and match the requested
objects, FOX checks each required source name against both inputs. For
example, a missing OPTIONAL_KEY means neither definition lists that join
column. An ambiguous STATE means both definitions list it. Ask the schema
owner to check the resolved tables or views, aliases and the original
projection. Do not delete a real column just to make the check pass.

The result shows up to 12 affected names. The complete lists for each
operation are under `binding_issues` in `fox-package/query-actions.json`.
Return corrected, complete metadata for that operation and generate a new
version. If the original query actually needs a qualified reference,
the source and mapping require review. FOX does not choose a side.
The query stays preview-only for this conflict; other valid output can
still be reviewed. Older saved results may have only the summary reason.
This check neither confirms a shared-table policy nor enables shared writes.

## Metadata request

Instead of transcribing column lists, open **Connect customer tables later** or **Setup for preview**
and locate the matching `fox-package/metadata-request-….sql` inside the ZIP.
Only share the request with an authorized DBA. The ZIP itself can contain
source. The [generic query](../fox/fox/query_metadata.sql) has bind
placeholders; the generated request already binds the operation, table names
and any explicit owners. FOX does not connect to the legacy database.

1. Resolve both inputs and the work table in the Forms schema context. Use an
   approved non-production metadata snapshot. Check the database, schema,
   object names, views and synonyms. If the base name differs, visibility is
   incomplete or the stage resolves differently, stop and review with the DBA.
2. Review the single SELECT. Bind a non-sensitive uppercase snapshot alias
   such as LAB_01 to fox_context and supply each requested owner exactly.
   Save just the EVIDENCE column as plain UTF-8 (no BOM), one unwrapped line
   per result, no headings, row counts or blank lines. Return it under the
   filename in the request. Do not upload the SELECT itself.
3. Attach this comment-only file to the prepared project. Generate again.
   REVIEW_REQUIRED checks ownership without creating an executable action.
   Check query-actions.json for resolved objects, column owners, capture time
   and columns with virtual or default behavior. Keep the original receipt.
4. Review keys, constraints, triggers, cross-session readers, pending edits,
   failure semantics and external reports. For a shared requirement, use
   SHARED_REQUIRED in place of REVIEW_REQUIRED on the first line. Only after
   the owner explicitly approves an isolated synthetic test with atomic
   replacement, no shared writes and no original commits, use
   PRIVATE_TEST_CONFIRMED instead. Reattach under the same name and regenerate.
   These labels record a decision, not proof of permission or equivalence.

The format limits each role to 500 columns. It checks role order, ordinals,
counts, names, common snapshot and operation, type compatibility and nulls.
It is not a signature. A changed or stale schema requires a fresh extraction.
Quoted identifiers, missing rows, unsupported types and ambiguous owners
stay in preview. Never remove columns or change types to force approval.

## Reviewed declarations instead of inference

1. Generate the package. The results screen names the two input tables, work
   table and attachment file. In the ZIP, open
   `fox-package/query-actions.json`. Each group has a request, including
   `filename`, `header`, and required source and target column names.
   `query-refresh.json` preserves the ordered pairs and exact trigger callers.
2. Ask the schema owner to resolve bare names and synonyms, verify each
   column's sole owner and provide complete normalized column lists. Include
   columns not in the projection: otherwise ownership cannot be checked
   reliably. Never send records, secrets, grants or production credentials.
   Confirm that **private results are intended**, no other user or report
   needs these rows, and unrelated pending edits must not be committed.
   Check work-table triggers, constraints, keys, defaults, block validation
   and caller error handling separately. If not confirmed, keep the preview.
3. Copy the exact header from the request only after this decision. Append
   exactly three declarations, using the exact table names in that request.
   Example (illustrative only; replace the first line with the actual header):

   ```sql
   -- FOX-QUERY <operation-id> SESSION_PRIVATE WORKSET
   CREATE TABLE ORDERS (IDENTIFIER VARCHAR2(20 BYTE), STATE VARCHAR2(20 BYTE));
   CREATE TABLE LOCATIONS (OPTIONAL_KEY VARCHAR2(20 BYTE), ORIGIN VARCHAR2(20 BYTE));
   CREATE TABLE WORKSET (CODE VARCHAR2(20 BYTE), LOCATION VARCHAR2(20 BYTE), FLAG VARCHAR2(20 BYTE));
   ```

   Use ASCII unquoted names and VARCHAR2(n BYTE), VARCHAR2(n CHAR), DATE,
   NUMBER or NUMBER(p[,s]) with optional NULL or NOT NULL. The type subset
   is intentionally narrow. Equal types are required; optional-side values
   cannot fill required targets. This declaration is a reviewed input, not
   a database attestation. It cannot prove completeness, grants or synonyms.
4. Attach the named SQL file with the unchanged XML and generate again.
   Supporting text is subject to standard intake checks and never executed.
   A changed source requires a fresh request. An invalid definition keeps
   the preview; check its reason in the results. Do not edit a sealed ZIP.
5. In a disposable test schema, have the administrator review the generated
   supporting schema and the refresh guard. The generated FOX_QL and FOX_QR
   tables are empty. Use the ticket's inputs and column aliases to load
   synthetic rows only. Open **Run query** from the report and enter the key.
   The separate **Query preview** still filters the old prejoined projection.

## What to request from the database owner

Ask for **metadata only**. The owner can run the following read-only query
once per resolved object with their approved tooling. Supply the actual
owner and object name as bind variables, not the Forms synonym. Resolve
unqualified names, synonyms and views in the same schema context as Forms.
This is a collection aid, not an instruction to grant access.

```sql
select owner, table_name, column_id, column_name, data_type,
       data_length, char_length, char_used, data_precision, data_scale,
       nullable, default_length, virtual_column
from all_tab_cols
where owner = :resolved_owner
  and table_name = :resolved_name
  and hidden_column = 'NO'
order by column_id;
```

Return a separate list of keys, checks, work-table triggers, defaults and
readers, plus the mapping of each source name to the resolved object. If
the list is empty or the metadata is incomplete, keep the preview. A DBA
should review the normalized declarations before attaching them. Describe
computed values, dependencies and cross-session use separately; reducing
those to column lists is not a safe production migration.

## Field routing

The item used as a search key is not necessarily one of the fields that
runs the shared routine. Check the saved result and `routing` in
`fox-package/query-actions.json`:

- `origins` maps source item, trigger unit and line to the reviewed group.
  The generated **Execute Query from field** list contains only these
  fields. Choosing an origin is a manual way to exercise that routine;
  it does not establish actual keyboard focus or grant access.
- The server checks the chosen value against this exact operation and
  schema before requesting the refresh lock. A missing, unrelated or stale
  selection is rejected. An ambiguous label or oversized list leaves the
  group in preview. Labels are not used as identities.
- `key_in_group` and `other_events` flag a separate handler on the key
  field, adjacent validation and query events, detail coordination, or
  module error and commit hooks. These are review leads, not proof of
  execution order. No such handler is silently run by the button.
- The source item and declared input column have independent limits. An
  explicit upper/lower setting normalizes the lookup value; test this with
  ASCII only. With missing or Null length semantics, only keys whose byte
  and character counts agree are accepted. Resolve the original setting
  before claiming multibyte parity. An unhandled case or invalid limit
  disables execution. A preview shows no rows for a rejected key.
- Try a valid field and key, a different field in the same group, a blank
  origin, a different operation's token and a key over each limit. For a
  failed submission, verify the previous private result survives and cannot
  be mistaken for a successful refresh. Test two browser sessions and two
  overlapping submissions in one session separately.

## Whitespace-only variants

Starting in 0.66.1, a field with a single Execute Query handler can join
an existing repeated group in its own module and block when the entire
handler parses and the token sequences match exactly. Only ordinary spaces,
tabs and line breaks between tokens are ignored. Quoted values, line comment
content and boundaries, identifier spelling, case, operators and additional
statements remain significant.

FOX appends qualifying choices without changing the earlier choices or the
primary operation ID for the same input. The preview receipt records each
additional unit's own source digest in `variant_unit_sha256`. The original
XML and per-unit ledger retain the actual source. A changed XML revision
still needs new validation. Two competing repeated groups are not merged.
If additional fields would exceed selector capacity or collide by label,
the original choices remain and the extras stay unresolved.

This extends the manual selector, not automatic keyboard routing. A validation
guard, an extra insert or an ambiguous quoted expression cannot qualify as
a spacing difference. Existing downloads are not regenerated.

## Key field length check

In 0.66.0 the key field can appear alongside the shared origins under one
narrow condition: its own Execute Query trigger must first reject an exact
character count and then perform the same parsed refresh. FOX checks the
module, block, key item and full expression. A supported rejection consists
of a LENGTH equality against a positive integer, two literal messages and
FORM_TRIGGER_FAILURE. The messages become one generic APEX validation
error. Their exact wording is not copied into the generated page.

For example, if only the key field rejects a length of four, try ABC, ABCD
and ABCDE. ABCD must stop before locking or replacing the private results
for that field. The same value from another origin must not trigger this
rejection. Independent size and character rules still apply to every choice.
The comparison uses characters, not bytes. The new origin is bound to its
own source unit and recorded separately as key_guard in query-actions.json;
the original shared caller count and mapping remain unchanged.

An ambiguous key reference, duplicate handler, nonliteral message, extra
effect or changed refresh must not gain a route. Other Forms events and
database transaction semantics remain unresolved. This source increment
does not change previously generated packages or installed applications.

## Refresh guard

For two-input Run query pages generated from 0.63.1 onward, use the exact
supporting-schema.sql paired with the ZIP. It creates a FOX_QG table per
operation and schema, alongside FOX_QL and FOX_QR. This replaces the
DBMS_LOCK requirement for this path only. Do not reuse a partial setup.
The guard stores only 4,096 integers, not keys, users or result rows.
The session's application ID, session ID and collection name select a bucket.
A collision can cause an unnecessary retry but must never mix results.

The process takes a row lock with FOR UPDATE NOWAIT before replacing the
collection. A competing request gets a retry error; it does not wait or replay.
A missing guard row is a setup error. Failure rolls back to the refresh
savepoint and re-raises. The caller owns the outer transaction.

Before rollout in an approved **disposable test schema**:

1. Verify that the guard named in the receipt has 4,096 distinct slots,
   from 0 to 4,095. Test an unmatched key, duplicate matches and replacement.
2. Hold the relevant guard row in a separate test transaction. Check that
   the page reports busy and that the prior result is unchanged. Roll back
   that test transaction; retry once and confirm replacement succeeds.
3. Verify a failed query leaves the prior result and pre-refresh unrelated
   changes intact. Check two overlapping sessions with different row sets.
   A test using an inline bucket list cannot verify actual lock contention.
4. Verify that the chosen key field, validations, error handlers, detail
   population and downstream reports behave as required. A private result
   does not reproduce an original shared commit or a cross-session workflow.

### What has been exercised

The isolated lab ran the collection logic in new sessions of an existing
synthetic APEX app. The test substituted inline inputs and an inline bucket
list, so it did not acquire a physical guard lock. It verified duplicate and
unmatched rows, different simultaneous results, whole-result replacement,
an empty result, invalid origin rejection, and rollback after a query error.
A separate fault injection after the first add checked that the prior rows
returned without committing or discarding unrelated pending work. Missing
and duplicate simulated slots were rejected. All temporary sessions were
closed. This was not a browser submission of an installed generated page.

### Installed browser test

On 21 December 2026, one isolated synthetic application from 0.63.1 was
imported into APEX 26.1.6 with SQLcl 26.1.2. Its supporting schema included
two input tables, the report table and a 4,096-row guard. The following
checks used actual authenticated submissions, not substituted SQL:

1. From the report, open **Run query 9200**. Select **BILL_REF**, enter
   **A**, then **Execute query**. Two identical East rows must appear.
2. In an independent database transaction, hold just this session's guard
   row. Select **LOCATION**, enter **B** and submit. The page reported
   “Refresh busy” in about 1.6 seconds during a 20-second hold. Both East
   rows remained, including after navigating back to the page.
3. Roll back the holding transaction. Submit B once more. Exactly one
   West row replaced both East rows. **D** returned one row without a
   location. **Z**, present only on the optional side, returned no rows.
4. Two separate browser sessions (desktop and mobile viewport) submitted
   A and B concurrently. After the desktop changed to D, reloading mobile
   still returned only B. The test used one QA identity in distinct sessions,
   not an authorization check across different users.

The conventional SQL export and compiled APEXlang were retained privately.
This tests the unfiltered renamed sample only. Wide mappings and the filtered
variant have separate generation and SQL evidence, not an installed-page
result. No customer data, original table writes or public site rollout.

## Verification boundary

The generated SELECT uses a left join and applies filters in WHERE. Repeated
matches stay repeated. Every projected value has a V-number in source order;
only directly mapped fields are displayed. The session collection is replaced
for the whole operation, not just one key. A successful miss empties it.
A blank or overlong key is rejected. A transaction lock refuses overlapping
refreshes; a savepoint protects the prior result on error. Capacity is 5,000
rows, 1 Mi characters per row and 16 Mi characters total. No original table
is addressed and no original commit is issued.

Before relying on this behavior, exercise a real installed page, two sessions,
overlapping requests, overflow/rollback, date and numeric fidelity, stale key
display, tab navigation and all relevant Forms validation and error paths.
SQLcl format checks and read-only SELECT tests do not prove these behaviors.
Never substitute private replacement for a required shared transaction.
