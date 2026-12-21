# FOX user flow

One project represents one application being modernized. Upload related modules
and their readable dependencies into that project; create separate projects for
separate applications. Selected supported forms become pages in one APEX app,
not one unrelated app per uploaded file.

## Find the right project

Search **Your projects** by name, team, description or a filename in the
selected version. For example, `ORDERS.fmb` also finds `ORDERS_fmb.xml`.
The search covers up to 50 selected filenames per project, prepared Forms
first. It does not search inside source code, unconfirmed preparations or
unselected versions.

Use **With runs** to find projects with recorded attempts, including
unfinished attempts. A count is not proof that a download is ready. Cards
show runs with the current file contents separately from runs with other
files. Open the project to check actual results. Use **Source history and
preparation receipt** to inspect earlier versions if needed.

**All projects** takes you back to the same search during this session.
Choose **Clear filters** to reset the view. Signing out clears the search.

## Short demo: one FMB to an APEX download

Use the hosted export-only workflow with Forms preparation and SQL export
configured (source version 0.76.0). Check the version served by your site.
Use only an approved demo file. Never upload credentials or production data.
For a presentation, also open an existing result from the same source so you
can identify it as a saved example if the live build takes time.

1. **Upload.** Choose **New project**, name the application, then **Create
   project**. Drop one FMB and choose **Prepare FMB**. The server extracts
   the file. If the connection drops, return to **Upload** and use **Check
   preparation status**. Do not upload the same file again.
2. **Review and generate.** Choose **Next**, then expand **Related files and where used**.
   Search for a field or event. A reference is not proof something is missing.
   Use **Add supporting files** for readable XML, PLD, SQL, PKS or PKB, then
   **Upload and review**. Earlier versions stay available. You can leave
   unresolved business decisions for review when a prototype is supported.
3. **Confirm the scope.** Review any **Routine and button impacts**.
   Acknowledge the synthetic-data scope once and choose **Generate APEX
   package**. FOX opens Output after the request is confirmed.
   A validated APEXlang ZIP is not the application SQL file.
4. **Output.** Show the generated and unfinished counts. If SQL is already ready, skip preparation.
   Otherwise, **Prepare APEX SQL** creates a new app in the configured build
   workspace. Use it only if authorized. It does not deploy to your target.
   **Check SQL status** reads the same request; a build under review is never
   automatically retried. [Recovery steps](apex-sql.md#recover-an-interrupted-request).
5. **Download.** Choose **Download APEX SQL** for the application alone or
   **Download setup ZIP** for a first install. Unzip the latter, open README.txt
   and show one item in remediation.txt. The displayed APEX version is the
   export origin. [Install order and prerequisites](apex-sql.md#download-the-setup-zip).

For an installed example that includes a synthetic **Run query** walkthrough,
follow the page number in README.txt. Try A, B and Z for two, one and zero
matches. A generated package, a tested workflow and business acceptance are
three different outcomes. The sample does not verify a customer's data model.

## Example: the Approve button

Suppose the **APPROVE** button in **ORDERS** references
`ORDER_API.APPROVE_ORDER`. In the form review, search for the button
or routine. Use the evidence to decide what to request:

| What FOX finds | What you can do |
| --- | --- |
| No matching package | Ask the application owner whether this is a database package. If so, request its readable specification and body. |
| Only the specification | Ask the database owner for its body (.pkb or SQL). |
| Only the body | Ask for its specification (.pks or SQL). |
| Both parts, but the named routine is not confirmed | Check the package owner, version and exact routine name. |
| Both parts name the routine | Review its parameters, side effects and expected outcome. A name match is not proof the button works. |
| A Forms built-in | Check the expected APEX interaction. Do not request a custom package for the built-in. |

Use **Add supporting files** and **Upload and review** to check the new
selection. A readable PLD with the same name as an attached library can
also supply a candidate declaration. FOX does not execute uploaded code.
The list is a bounded static scan, not a complete call graph. If the
definition is unavailable, keep the behavior on the review list and
continue with a supported prototype. Test business behavior separately.

## Other configured conversion routes

The following controls and limits apply to the separate native or connected
routes, not the export-only demo above.

1. **Create project.** Give the application a recognizable name.
2. **Prepare and upload.** In a hosted installation with its Forms worker
   configured, choose **Choose file**, **Prepare FMB**, then **Next**.
   Extraction runs on the server; the browser does not need
   Forms Builder. The current hosted route accepts one FMB per request, not a
   complete library/menu bundle. Other modules can use the separate supported
   preparation path and readable-source upload. See
   [server-side FMB preparation](server-side-fmb-preparation.md).
3. **Resolve findings.** Review each module, missing object and unsupported
   construct. Supply missing files. When human interpretation is needed, the
   complete conversion stops with a specific decision rather than inventing it.
   For an early demo, use **Convert → Partial draft / demo** to preview and
   explicitly omit unsupported behavior; see [partial drafts](partial-drafts.md).
4. **Process.** In a connected installation, embedded OPAF mapping and independent
   review feed deterministic APEX generation and SQLcl validation. Local assessment
   mode does not offer this connected action.
5. **Review results.** Inspect per-form traceability, exceptions and target
   requirements. Generated, technically verified and business accepted are
   separate states. An error is not an invitation to click Process repeatedly.
6. **Download.** For a generated prototype, use **View prototype output** and
   **Download generated prototype** when its validation, import, runtime and
   export evidence pass. This does not claim an independent reimport or clean
   installation of the final package. The stricter **Download development draft**
   path requires its normal technical proof; accepted-package download additionally
   needs genuine human review. Each package includes its applicable target and
   schema requirements. See [generated prototype output](generated-prototype-output.md).
   Import only into a compatible, approved non-production target.
7. **Validate behavior.** A genuine business reviewer decides whether the
   application behaves as intended. Technical verification cannot accept it.

Source edits create a new source version. Previous runs and artifacts remain
bound to their original source hash; they do not silently become current.

For complex forms, the authenticated localhost app now offers **Extract and
assess locally**. This inventories all FMB/XML blocks and code metadata even
when ordinary business SQL does not fit the old conversion recipe. It stays
local: no project source handoff, OPAF call or generation occurs. See
[broad local assessment](broad-local-assessment.md) for the precise boundaries.

The initial native profile is deliberately narrow: one table-backed block per
form, explicit identity primary key, 2–20 NUMBER/DATE/VARCHAR2 columns and
report/search/insert/update pages. The intake budget is 50 readable files and
300 KB total, including dependencies/DDL, not 50 forms plus unlimited assets.
Navigation order does not prove the original business process. Reports, complex
LOVs, libraries/triggers, master-detail and external calls may need remediation.

No universal import or behavioral-equivalence guarantee is made. Never upload
credentials, production records, customer identifiers or restricted material.

## When technical checks need attention

The updated workbench keeps **APEX generated** distinct from technical
verification and human acceptance. If the managed verifier reports attention,
or its status/contact cannot be established, the technical-check step no longer
appears to be actively progressing. The saved generated output remains visible;
review and download do not become available without their required evidence.

Use **Check run status** to refresh the existing result. This is read-only: it
does not submit another conversion, select sources, retry SQL/import, or accept
anything. Give FOX support the run ID. Do not create a new run to bypass an
uncertain result. Where **Check repair plan** offers **Review saved mapping
again**, FOX has identified a specific invalid AI review response. It preserves
the mapping and requests one new independent review with fresh processing
confirmation. See [review-scope correction](review-scope-correction.md). Genuine
semantic rejection and unknown operations do not become approvals. Other failures
still need their applicable recovery path; QA tools stay outside the business UI.

If **Review recognized names and continue** appears, FOX found column names
already stored in the original Form but missed by the older analysis. You do
not need to upload another file for that naming issue. The panel separates
unchanged saved sections, mappings needing a fresh review, and sections not yet
started. Confirm the displayed processing scope to continue the same run.
FOX preserves the original mappings and reviews; it does not repeat completed
mapping calls or turn an old negative review into an approval. Further processing
requires fresh independent approval and the usual APEX validation. If submission
is uncertain, check the existing run rather than submitting again. This bounded
repair does not resolve missing business logic, libraries or database definitions.

Check the installed version and the evidence for the selected run. Local tests,
source publication and a healthy deployment do not establish end-to-end conversion
readiness. Earlier failed observations remain in run history.
