# Conventional APEX application download

Open a project, select **Output**, then choose **Prepare APEX SQL** on a
validated current run. This creates a separate application in the configured
build workspace. It does not install an application in a customer database.
Wait for **Download APEX SQL** or reopen the saved result later. Use the
original ZIP for mapping details, not as the App Builder SQL file.

## Recover an interrupted request

1. Open the same project and source version. Use **View saved output**
   or **Output**. The APEXlang package and the SQL export are separate.
2. **Queued** means FOX recorded the request. **Building** means a worker
   claimed it; this does not prove an application was installed. Wait or
   choose **Check SQL status**. Automatic checks stop after 120 attempts
   or a read error. Checking reads status only.
3. After a lost response, keep the tab and reopen Output. FOX checks the
   saved request for that version. **Retry SQL preparation** is offered
   only after an explicit status read finds no recorded build. It requires
   a click and uses the original run and package. Never retry by generating
   another package.
4. **Needs operator review** means the build outcome or its evidence needs
   investigation. Give the operator the run ID; do not delete or repeat the
   build. If SQL is ready, download the existing SQL or setup ZIP.

The browser stores a per-run marker in session storage, not credentials.
Closing the tab can remove the marker. Server-side deduplication and build
history remain authoritative. A status check for a different source version
or package cannot authorize a download or a build.

## Download the setup ZIP

Open **Output** for the saved source version. **Download APEX SQL** gives
you just the application. Use **Download setup ZIP** for a first install.
Unzip it first. Do not upload the whole archive to App Builder.

| File | Purpose |
| --- | --- |
| README.txt | Install order, export origin, and sample checks when available |
| supporting-schema.sql | Run once, in an empty test parsing schema |
| sample-data.sql | Optional synthetic records, always after schema setup |
| f&lt;id&gt;.sql | Conventional application export for App Builder |
| remediation.txt | Outstanding work by source location, owner and next action |
| manifest.json | Run ID, source and package hashes, APEX origin and SHA-256 of each other file |

The ZIP is assembled on request from the selected run and its verified
export receipt. The original Forms XML and uploaded evidence files are
not included as attachments. The generated SQL and notes can still name
business objects. Keep the ZIP private. Its manifest supports consistency
checks, not independent authentication. A matching app ID identifies the
build only; always use a different ID at the destination. Check the
[Oracle APEX import instructions](https://docs.oracle.com/en/database/oracle/apex/26.1/htmdb/importing-export-files.html)
for the target release. No customer connection, runtime test or business
approval is implied by the download.

## Import into a fresh test workspace

1. Download the schema and, if offered, sample data from the same result.
   Review them first. In an empty test parsing schema, run the schema once,
   then the sample script and commit only on success. Do not replay setup in
   a schema containing any of these objects. A source can be reused across
   projects, so some table names can overlap.
2. Use **Download APEX SQL** to save the single application export. In APEX
   App Builder, choose **Import**, upload that file and select the intended
   parsing schema and a fresh application ID. Do not overwrite another app
   or run an export against its original build ID.
3. Check authentication, sample queries and any remaining source gaps.
   SQL export does not certify business behavior, target privileges or
   compatibility with every release. The displayed version is the origin.

## Installed-file verification

The isolated 0.65.1 UI was tested with copies of two authenticated saved
runs. Both application downloads matched the respective SQLcl export and
imported under unused IDs on APEX 26.1.6. The report and query tests
covered duplicates, unmatched rows, empty results, filters and case handling.
The target had the correct supporting objects. This is not a clean-schema
installation test or a guarantee for other APEX versions.

In a second browser pass, the two reimported applications exposed the exact
35 and 42 origin label/value pairs recorded by the converter. Every option
was selected and submitted. Alternating A and B returned two rows and one
row respectively. All 79 or 58 displayed values per row were checked for
consistency against the same key in that application. This tests manual
routing on synthetic data, not automatic keyboard dispatch or shared writes.

## Application titles

For a new build with the matching 0.73.0 adapter and SQLcl wrapper, use a
recognizable project name such as **Order inquiry**. The title comes from
the generated application, never a separate browser-supplied import argument.
The adapter accepts 1–80 ASCII letters, numbers, spaces, periods, hyphens and
underscores, starting with a letter or number. A trailing space, double
hyphen or unsupported header keeps the earlier technical title.
The application ID and alias still identify the particular build. A title
is not an identifier. Earlier downloads and installed apps are unchanged.

## Operator contract

By default no builder is enabled and existing ZIP delivery is unchanged.
The export-preview launcher accepts an optional absolute `sql_export_builder`
path to a trusted Python adapter in the private instance secure directory,
owned by the operator with permissions 0600. The worker runs it with the
absolute per-run apex-sql directory. Never accept a browser-supplied target,
file path, ID, SQL script, workspace, or connection. No credentials belong
in public UI configuration.

The immutable request binds project, run, source and package. The worker
takes native application members only. An operator adapter checks the
target, transfers native.zip and trusted runtime code into a new private
directory in its build runner and launches deployment/build_apex_sql.py
with the verified native SHA-256 and a unique job identity. The supplied
lab helper is pinned to its test environment, not a customer installer.
The adapter writes application.sql plus build.json (app_id, native_sha256,
sql_sha256, compiled_sha256 and apex_version). The application export
is captured through SQLcl after an independently validated APEXlang import.
The site does not execute uploaded scripts, create missing business tables,
or provide customers with build workspace access.

Once claimed, an interrupted build is never automatically repeated. Check
the retained request, SQLcl intent, confirmation, alias and workspace under
operator control. Do not delete a reservation or silently reimport. A stale
or tampered result blocks SQL delivery without destroying the original ZIP.
Preserve all post-cutover data when rolling back. Build app cleanup requires
separate approval. Monitor app counts and storage.
