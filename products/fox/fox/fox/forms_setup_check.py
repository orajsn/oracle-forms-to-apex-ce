"""Read-only collision report for FOX's generated test schema, never source SQL."""
import hashlib
import re

SCHEMA = 'fox-package/supporting-schema.sql'
CHECK = 'fox-package/check-setup.sql'
MAX_TABLES = 256
_TABLE = re.compile(
    r'CREATE TABLE (FOX_(?:NATIVE_[A-F0-9]{19}|(?:QL|QR|QG|REF)_[A-F0-9]{20}|'
    r'(?:CD|RD|RC|WC|WD|WS|WL)_[A-F0-9]{18}))\s*\(', re.I | re.ASCII)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _tables(ddl):
    """Recognize only the generated statement family, not general Oracle DDL.

    A partial inventory would be misleading. If a future renderer adds a
    different statement type, omit this aid until its targets are understood.
    No source fragments or SQL expressions are copied to the report.
    """
    text = re.sub(r'(?m)^[ \t]*--[^\n]*', '', ddl.decode('utf-8')).strip()
    if not text.endswith(';'):
        return []
    names = []
    for part in text[:-1].split(';'):
        match = _TABLE.match(part.strip())
        if not match:
            return []
        name = match[1].upper()
        if name in names:
            raise ValueError('Duplicate generated setup table.')
        names.append(name)
    return sorted(names) if len(names) <= MAX_TABLES else []


def _report(names):
    identifiers = ',\n    '.join("'" + name + "'" for name in names)
    return f"""-- FOX: table-name check only. Run as the intended test schema owner.
-- Stop on any error, wrong owner or conflict. No schema changes are made.
-- No conflict does not verify privileges, APEX compatibility or installation.
SELECT CASE
         WHEN session_owner IS NULL OR target_schema IS NULL OR session_owner <> target_schema
           THEN 'STOP: connect as the schema owner'
         WHEN conflicts > 0 THEN 'STOP: use a new empty test schema'
         ELSE 'NO NAME CONFLICTS'
       END AS setup_status,
       session_owner, target_schema, {len(names)} AS planned_tables,
       conflicts, first_conflict
FROM (
  SELECT SYS_CONTEXT('USERENV', 'SESSION_USER') AS session_owner,
         SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS target_schema
  FROM SYS.DUAL
) context_info
CROSS JOIN (
  SELECT COUNT(DISTINCT object_name) AS conflicts, MIN(object_name) AS first_conflict
  FROM SYS.USER_OBJECTS
  WHERE object_name IN (
    {identifiers}
  )
) occupied;
""".encode('ascii')


def attach(files, metadata):
    names = _tables(files[SCHEMA])
    if not names:
        return
    if CHECK in files or 'setup_check' in metadata:
        raise ValueError('Duplicate setup report.')
    raw = _report(names)
    files[CHECK] = raw
    metadata['setup_check'] = dict(version=1, tables=len(names), schema_sha256=_sha(files[SCHEMA]),
                                   sha256=_sha(raw))
    files['fox-package/README.md'] += ('\n' + '\n'.join(instructions(len(names))) + '\n').encode()


def verified(files, metadata):
    """Called after authenticating the exact retained candidate and sealed ZIP."""
    if 'setup_check' not in metadata and CHECK not in files:
        return None
    descriptor = metadata['setup_check']
    ddl, raw = files[SCHEMA], files[CHECK]
    names = _tables(ddl)
    if (not names or type(descriptor) is not dict or type(descriptor.get('tables')) is not int
            or type(descriptor.get('version')) is not int
            or descriptor != dict(version=1, tables=len(names), schema_sha256=_sha(ddl), sha256=_sha(raw))
            or raw != _report(names)):
        raise ValueError('The setup check no longer matches this package.')
    return len(names)


def instructions(count):
    if count is None:
        return []
    return [f'Before setup: run check-setup.sql as the intended test schema owner ({count} planned tables).',
            'Confirm the owner and target schema. Stop on an error, a STOP result or any conflict.',
            'NO NAME CONFLICTS checks only object names, not access rights or installation readiness.', '']
