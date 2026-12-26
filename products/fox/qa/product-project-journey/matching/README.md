# Testing two linked synthetic searches

Developer tooling only. This adapter supports the paired FOX 0.89.0 shape:
one amount editor, one text editor, each reachable from the corresponding
module's home query. Other applications must be reviewed separately. Never
put original Forms files, profiles, login data or browser traces in Git.

## What the checks establish

- `profile.py` derives page IDs, field controls, editor limits, report
  order and relationship key positions from an authenticated FOX package.
  Compare both the downloaded ZIP digest and native builder digest to
  independent operator records. A matching hash is not authorization.
- `browser.mjs` walks the selected synthetic application. It checks the
  rendered application and page, signed-in session, query controls,
  optional filters, result windows, parent, saved-row identity and values.
  It attempts invalid input and a stale submission and reads the saved
  value again after a fresh login. A generic rejection is not a diagnosis
  of an Oracle locking conflict.
- `offline.chromium.mjs` serves invented pages in a network-disabled QA
  container. It makes no database connections. A passing fixture is evidence
  about the test code, not evidence of a successful APEX installation.

## Offline operator procedure

Use the existing pinned developer environment. From the product root,
with `fox`, `fox/tests` and `converter` on PYTHONPATH, run
`python -m pytest qa/product-project-journey/matching/test_profile.py`.
Inside the pinned QA image with network disabled and the QA directory
mounted read-only, run `node --test offline.chromium.mjs` from this directory.
The optional `FOX_MATCHING_PROFILE` points to an already verified private
JSON file mounted read-only. Only the profile is needed; never mount the
source archive, credentials or database wallet in the fixture.

## Installed test boundary

There is intentionally no live command or credential loader here.
Only an operator with separate approval for a specific fresh installation
may provide an adapter. Do not use the fixture's synthetic binding.
Before an installed trial:

1. Verify the actual deployment receipts and isolated target, empty schema,
   seed values, application ID, alias and workspace. Confirm authorization
   for synthetic changes. Never use the original data interfaces.
2. Verify the retained FOX result event, package and rehearsal. Load
   `profile.py` with `runpy.run_path`, call
   `derive(package_bytes, package_sha256, native_sha256)` and privately
   retain its exact JSON bytes and SHA-256. Reject any mismatched version
   or modified source. The profile includes private module labels.
3. Supply `runMatchingJourney` with `profileBytes` (Buffer), an independently
   verified `binding`, `openSession` and `reserve`. Binding must match JSN
   scope and carry workspace, parsing_schema, workspace_id (string),
   application_id (number), alias, package_sha256, native_sha256,
   profile_sha256, import_receipt_sha256, clean_install and synthetic_qa_approved.
   These fields are preconditions, not a replacement for validating receipts.
4. `openSession({role, kind, base})` must return a fresh, already authenticated
   `{page, verifyAccount, close}` on the approved module home. The operator
   must independently restrict requests to the exact app and approved assets
   before login, verify the login destination and account, block external
   requests, and enforce timeouts. Provide bound async functions which check
   the expected account and close the entire context. Never reuse session
   storage. No credentials enter this adapter.
5. `reserve({application_id, import_receipt_sha256, profile_sha256, attempt})`
   must durably reserve each attempt exactly once before allowing a click.
   Return true only after that reservation. Any failure, timeout or ambiguous
   result needs reconciliation; do not replay. A new trial requires fresh
   authority. Never infer business acceptance from the observations.

Expected synthetic changes: one amount 6 to 7 (total 10 to 11) and one
text value Demo A1 to Edited. B must retain its original values. D must
have no details. Review desktop/mobile presentation and same-session
cross-tab behavior separately. Reimport the exported SQL under a fresh ID
and separate schema, then repeat with that installation's verified receipts.
