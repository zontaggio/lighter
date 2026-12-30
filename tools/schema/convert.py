#!/usr/bin/env python3
"""Turns the output of dump.php (run inside a Coolify container) into internal/store/schema.json.

  docker cp tools/schema/dump.php <container>:/tmp/ && docker exec <container> php /tmp/dump.php | tools/schema/convert.py

Column: [name, kind, nullable, default, hidden]. Kinds: i integer, f float, b boolean, s text, j JSON,
t time shown as ISO 8601, r time shown as "Y-m-d H:i:s", d date, e encrypted text, x encrypted JSON.
"""
import json, os, re, sys

SKIP = {'migrations', 'failed_jobs'}
meta = json.load(sys.stdin)
models = {}
for name, model in meta['models'].items():
    if model['table'] in meta['tables'] and name not in ('Permission',):
        models.setdefault(model['table'], model)


def kind(name, pg, cast):
    if cast in ('encrypted',):
        return 'e'
    if cast.startswith('encrypted:') or 'EncryptedArray' in cast:
        return 'x'
    if cast in ('array', 'json') or 'Schemaless' in cast or pg in ('json', 'jsonb'):
        return 'j'
    if cast == 'boolean' or pg == 'boolean':
        return 'b'
    if pg.startswith('timestamp'):
        return 't' if 'datetime' in cast or name in ('created_at', 'updated_at', 'deleted_at') else 'r'
    if pg == 'date':
        return 'd'
    if cast in ('integer', 'int') or pg in ('bigint', 'integer', 'smallint'):
        return 'i'
    if cast == 'float' or pg == 'numeric':
        return 'f'
    return 's'


def default(raw, k):
    if raw is None or 'nextval' in raw or k in 'tr':
        return None
    value = re.sub(r"^'(.*)'::[a-z ]+$", r'\1', raw, flags=re.S)
    if k == 'b':
        return value == 'true'
    return int(value) if k == 'i' else float(value) if k == 'f' else value


tables = {}
for table, t in sorted(meta['tables'].items()):
    if table in SKIP:
        continue
    model = models.get(table, {'casts': {}, 'hidden': [], 'attributes': {}, 'soft': False})
    casts = model['casts'] if isinstance(model['casts'], dict) else {}
    attributes = model['attributes'] if isinstance(model['attributes'], dict) else {}
    columns = [['service_mount', 'b', False, False, False]] if table in ('local_file_volumes', 'local_persistent_volumes') else []
    for name, pg, nullable, raw in t['columns']:
        k = kind(name, pg, casts.get(name, ''))
        value = default(raw, k)
        if value is None and name in attributes and k not in 'tr':
            value = attributes[name]
        columns.append([name, k, nullable, value, name in model['hidden']])
    entry = {'cols': columns}
    if model['soft'] and any(c[0] == 'deleted_at' for c in columns):
        entry['soft'] = True
    unique, index = [], []
    for definition in t.get('indexes', []):
        match = re.search(r'USING btree \(([^()]+)\)( WHERE (.*))?$', definition)
        if not match or match.group(1) == 'id':
            continue
        cols = re.sub(r' (DESC|ASC)( NULLS \w+)?', '', match.group(1)).replace('"', '')
        where = re.sub(r"::[a-z ]+", '', match.group(3) or '')
        (unique if 'UNIQUE' in definition else index).append([cols, where] if where else [cols])
    if unique:
        entry['unique'] = unique
    if index:
        entry['index'] = index
    fks = [re.match(r'FOREIGN KEY \((\w+)\) REFERENCES (\w+)\((\w+)\)(?: ON DELETE (CASCADE|SET NULL))?', f) for f in t.get('fks', [])]
    fks = [[m[1], m[2], m[4] or ''] for m in fks if m and m[3] == 'id' and m[4]]
    if fks:
        entry['fks'] = sorted(fks)
    tables[table] = entry

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../internal/store/schema.json')
with open(path, 'w') as out:
    out.write('{\n' + ',\n'.join(f' {json.dumps(n)}: {{"cols": [\n  ' + ',\n  '.join(json.dumps(c) for c in t['cols']) + ']' +
              ''.join(f', "{k}": {json.dumps(t[k])}' for k in ('soft', 'unique', 'index', 'fks') if k in t) + '}' for n, t in tables.items()) + '\n}\n')
