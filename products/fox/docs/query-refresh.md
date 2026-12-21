# Query previews for repeated Forms actions

If several fields run the same Execute Query trigger, the result card shows a
single preview page, the source report that opens it, the key to enter, the
number of callers and the number of directly mapped fields. The ZIP contains
the native page and a private `fox-package/query-refresh.json` file. Old
downloads are not regenerated or reclassified.

## Try it

Use the synthetic [example form](../examples/xml-mapping/query_refresh.xml)
in an empty project under Other readable or prepared sources. Choose readable
files without a manifest and upload the XML. Open Convert, confirm local
synthetic processing and generate. Review the result. In the generated app,
open the listed report and choose Query preview. A test schema must contain
prejoined synthetic rows for the selected block. An empty table shows no data.
Use the page key and **Refresh results**. Blank and absent keys return no rows.
The filter uses a session page item; different tabs sharing one APEX session
are not separate users. Synthetic records are not private user data.

## Supported contract

- Two or more byte-identical decoded item trigger bodies within the same
  module and database block. The report retains each unit ID, hash, source
  line and owner. Another block or source revision has a different identity.
- A literal whole-table truncate through Forms DDL or a whole-table delete;
  commit; explicit insert columns and matching direct select columns; two
  named inputs; local text key; a legacy optional match on that key; optional
  projected non-null and fixed-value conditions; commit and execute query.
- Named block, key and column mapping must be proved. Ordered insert/select
  pairs are recorded even where no native report field is available.
  Unmatched statements, ambiguous items, unsupported expressions and
  distinct variants remain separate findings. A new filename is not a rule.
- The native report reads the generated synthetic table, never the original
  inputs or staging table. It assumes a prepared join result. Matching keys,
  null checks, exact constant filters and duplicate rows are retained.
  There is no delete, truncate, reload, commit, original query execution,
  inferred table ownership or automatic interception of Forms keystrokes.
  No additional whole source unit is counted as converted.

## Before replacing a legacy workflow

Ask the data owner to supply the input table definitions and verify which
table owns each unqualified column, optional matches, duplicate cardinality
and any schema synonym. Review commit boundaries, sharing and downstream
readers with the DBA. Compare the selected result with the legacy form under
multiple users. Do not activate legacy writes from this preview.

Tests use renamed synthetic inputs, changed trigger bodies, independent
readers, missing/quoted keys, unmatched extra operations and damaged bindings.
Real source packages were format-validated and the emitted report SQL was
checked on Oracle using synthetic rows. No new app import or full business
acceptance is implied.
