# FOX developer project observer

This component is separate from the hosted FOX application. Its tags use
`fox-qa-vX.Y.Z`; changing the observer does not relabel an installed image or
alter the product's version, conversion rules or human-review gates.

## Documentation updates - 2026-12-26

### [docs] Correct the date of QA 0.2.0

The branch metadata now follows the December 26 UTC commit for 5d5e3db.
The original QA tag remains unchanged with its December 24 date field.

## [0.2.0] - 2026-12-26

### [testing] Check a paired search, related reports and saved edits in the browser

Impact: Developer testing only. No new converter capability or hosted change.
Change: Derive the two query and editor paths from the retained FOX package
and native ZIP digests. Check the selected parent, relationship keys, filters,
failed writes, stale submission and persisted reopen in separate sessions.
Verification: 12 offline profile tests and two network-disabled Chromium
tests, including a profile derived from a private FOX 0.89.0 download. The
browser pages were simulated, including the negative and wrong-column cases.
Remaining: The operator must supply an authorized isolated installation,
verified sessions and durable reservations. No installed APEX run or business
acceptance is claimed.

## [0.1.1] - 2026-11-05

- Allow the exact same-origin `GET /api/release` used by the version panel.
  Cross-origin, query/fragment variants, mutations and downloads remain denied.
- Let offline browser tests select an existing measured UI bundle/interpreter
  explicitly and serve that bundle's release metadata in the synthetic backend.
  These overrides do not affect live target/deployment selection.
- Verification:47 observer/browser checks passed against the FOX0.4.1 bundle,
  using a synthetic HTTP backend. No live conversion/import or business
  acceptance is established by these offline checks.

Earlier experimental observer source had no separate component release record.
