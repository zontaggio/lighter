#!/usr/bin/env python3
"""Moves a used official Coolify to this program and compares what both answer.

  SLOT=7 bench/baseline/run.sh up; SLOT=7 bench/import.py; SLOT=7 bench/baseline/run.sh down

Makes one of each resource in the official Coolify, dumps its Postgres, imports the dump, and sends the same GET requests
to both, as a token that sees secrets and as one that does not. Prints each difference; the exit code tells if there is one.
"""

from concurrent.futures import ThreadPoolExecutor
import json, os, re, subprocess, sys, tempfile, time, urllib.error, urllib.request

SLOT, ROOT = os.environ.get('SLOT', ''), os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD, NEW = f'http://127.0.0.1:{18000 + int(SLOT or 0)}', f'http://127.0.0.1:{18200 + int(SLOT or 0)}'
COOLIFY = f'coolify-baseline{SLOT}-coolify-1'
TOKENS = json.load(open(f'{ROOT}/bench/baseline/.tokens{SLOT}.json'))


def call(base, method, path, body=None, token='root'):
    url = path if path.startswith('/api/') else '/api/v1' + path
    request = urllib.request.Request(
        base + url,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            'Authorization': f'Bearer {TOKENS[token]}',
            'Accept': 'application/json',
            'Content-Type': 'application/json',
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            status, text = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, text = error.code, error.read()
    try:
        return status, json.loads(text.decode().replace(base.replace('/', '\\/'), '').replace(base, ''))
    except ValueError:
        return status, text.decode(errors='replace')


def make(path, body):
    status, answer = call(OLD, 'POST', path, body)
    if status not in (200, 201):
        sys.exit(f'POST {path}: {status}')
    return answer


def seed():
    if sql("select id from applications where name='git'"):
        return
    server = next(s for s in call(OLD, 'GET', '/servers')[1] if s['name'] == 'localhost')['uuid']
    project = make('/projects', {'name': 'Move', 'description': 'öffentlich "quoted"'})['uuid']
    make(f'/projects/{project}/environments', {'name': 'staging'})
    place = {'project_uuid': project, 'server_uuid': server, 'environment_name': 'production'}
    apps = [make('/applications/dockerimage', {**place, 'name': 'image', 'docker_registry_image_name': 'nginx', 'docker_registry_image_tag': 'alpine', 'ports_exposes': '80', 'domains': 'https://move.example.com'}),
            make('/applications/public', {**place, 'name': 'git', 'git_repository': 'https://github.com/coollabsio/coolify-examples', 'git_branch': 'main', 'build_pack': 'dockerfile', 'ports_exposes': '3000'}),
            make('/applications/dockerfile', {**place, 'name': 'file', 'dockerfile': 'RlJPTSBuZ2lueDphbHBpbmUK', 'ports_exposes': '80'})]
    engines = 'postgresql mysql mariadb mongodb redis keydb dragonfly clickhouse'.split()
    databases = [make(f'/databases/{e}', {**place, 'name': e}) for e in engines]
    services = [make('/services', {**place, 'type': t, 'name': t}) for t in ('umami', 'filebrowser')]
    for kind, rows in (('applications', apps), ('databases', databases), ('services', services)):
        for row in rows:
            base = f'/{kind}/{row["uuid"]}'
            make(f'{base}/envs', {'key': 'SECRET', 'value': 'it\'s $HOME "x" ünï', 'is_literal': True})
            make(f'{base}/envs', {'key': 'LINES', 'value': 'a\nb\\n', 'is_multiline': True})
            make(f'{base}/tags', {'tag_name': 'moved'})
            if kind != 'databases':
                make(f'{base}/scheduled-tasks', {'name': 'task', 'command': 'echo "a\'b"', 'frequency': '0 3 * * *'})
    for row in databases[:3]:
        make(f'/databases/{row["uuid"]}/backups', {'frequency': 'daily', 'enabled': True})


def sql(query):
    return subprocess.check_output(
        ['docker', 'exec', f'coolify-baseline{SLOT}-postgres-1', 'psql', '-AtU', 'coolify', '-c', query], text=True
    ).splitlines()


def routes():
    names = [t for t in schema if any(c[0] == 'uuid' for c in schema[t]['cols'])]
    data = sql(' union all '.join(f"select '{t}',string_agg(uuid::text,',' order by id) from {t}" for t in names))
    ids = {t: v.split(',') for t, v in (line.split('|', 1) for line in data) if v}
    ids['databases'] = [u for t, uu in ids.items() if t.startswith('standalone_') and t != 'standalone_dockers' for u in uu]
    ids['destinations'] = ids['standalone_dockers'] + ids['swarm_dockers']
    ids['deployments'] = sql('select deployment_uuid from application_deployment_queues order by id')
    ids['deployments/applications'] = ids['applications']

    def one(t):
        return ids[t][0]

    params = dict(
        environment_name_or_uuid='production',
        server_uuid=one('servers'),
        id='0',
        pull_request_id='7',
        owner='example',
        repo='demo',
        task_uuid=one('scheduled_tasks'),
        app_uuid=one('service_applications'),
        database_uuid=one('service_databases'),
    )
    specs = set(re.findall(r"^  '?(/[^'\n]+)'?:\n    get:", open(f'{ROOT}/upstream/openapi.yaml').read(), re.M))
    for indent, path in re.findall(r"^( *)Route::get\('(/[^']+)'", open(f'{ROOT}/upstream/routes/api.php').read(), re.M):
        specs.add(path if indent else '/api' + path)
    tasks = dict(
        line.split('|')
        for line in sql(
            'select coalesce(a.uuid,s.uuid), t.uuid from scheduled_tasks t left join applications a on a.id=t.application_id left join services s on s.id=t.service_id'
        )
    )
    backups = dict(line.split('|') for line in sql('select database_type,uuid from scheduled_database_backups'))
    activity = dict(
        line.split('|')
        for line in sql(
            "select properties->>'type_uuid',id from activity_log where properties->>'operation'='database_import'"
        )
    )
    params['storage_uuid'] = sql("select uuid from local_persistent_volumes where name='test'")[0]
    params['github_app_id'] = sql("select id from github_apps where name='test-github'")[0]
    paths = set()
    for route in specs:
        for kind in ['applications', 'services', 'databases'] if '{resource_type}' in route else ['']:
            path = route.replace('{resource_type}', kind)
            table = path.split('/{uuid}')[0][1:].replace('-', '_')
            table = {
                'security/keys': 'private_keys',
                'cloud_tokens': 'cloud_provider_tokens',
                'security/integration_tokens': 'integration_tokens',
            }.get(table, table)
            for uuid in ids[table] if '{uuid}' in path else ['']:
                values = dict(params, uuid=uuid, task_uuid=tasks.get(uuid, params['task_uuid']))
                values['activity_id'] = activity.get(values['database_uuid'] if table == 'services' else uuid, '0')
                if '{scheduled_backup_uuid}' in path:
                    for backup in backups.values():
                        paths.add(path.format(**dict(values, scheduled_backup_uuid=backup)))
                else:
                    paths.add(path.format(**values))
    print(f'{len(specs)} GET templates, {len(paths)} paths.')
    return sorted(paths, key=lambda p: (p != '/audit-events', p))


schema = json.load(open(f'{ROOT}/internal/store/schema.json'))


def encrypted(cols):
    php = r"""require "vendor/autoload.php";$a=require "bootstrap/app.php";$a->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
    foreach(json_decode(stream_get_contents(STDIN)) as [$table,$key]) {
      $out=[];
      foreach(DB::table($table)->whereNotNull($key)->orderBy('id')->pluck($key,'id') as $id=>$v){
        try{$p=Crypt::decryptString($v);}catch(Illuminate\Contracts\Encryption\DecryptException $e){if($v!==''&&!json_validate($v))exit(1);$p=$v;}
        if($table==='environment_variables'&&$key==='value'){$p=decrypt($v);if($p===null)continue;}
        $out[]=hash_hmac('sha256',$id.':'.$p,config('app.key'));
      }
      echo json_encode($out)."\n";
    }"""
    old = subprocess.check_output(
        ['docker', 'exec', '-i', COOLIFY, 'php', '-r', php], input=json.dumps(cols).encode()
    )
    return [json.loads(line) for line in old.splitlines()]


absent = object()


def differences(a, b, at=''):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(a.keys() | b.keys()):
            yield from differences(a.get(k, absent), b.get(k, absent), f'{at}.{k}')
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from differences(x, y, f'{at}[{i}]')
    elif type(a) != type(b) or a != b:
        yield f'{at}: {type(a).__name__ if a is not absent else "absent"} | {type(b).__name__ if b is not absent else "absent"}'


# Supervisors may still be starting when the API first reports ready.
def workers(running):
    services = ['/run/service/scheduler-worker', '/run/service/horizon']
    docker = ['docker', 'exec', '-u', 'root', COOLIFY]
    if not running:
        subprocess.run(docker + ['/command/s6-svwait', '-u', '-t', '60000', *services], check=True)
    for service in services:
        subprocess.run(docker + ['/command/s6-svc', '-u' if running else '-d', service], check=True)
    if not running:
        subprocess.run(docker + ['/command/s6-svwait', '-D', '-t', '90000', *services], check=True)


def main():
    fields = [(t, c[0], c[1]) for t, v in schema.items() for c in v['cols'] if c[1] in ('e', 'x')]
    host = ['docker', 'exec', '-i', f'coolify-baseline{SLOT}-host-1']
    key = subprocess.check_output(host + ['cut', '-d', ' ', '-f1,2', '/etc/ssh/ssh_host_ed25519_key.pub'], text=True).strip()
    registry = 'mkdir -p /root/.docker; test -f /root/.docker/config.json || cat > /root/.docker/config.json'
    subprocess.run(host + ['sh', '-c', registry],
                   input=b'{"credHelpers":{"example.invalid":"example"}}', check=True)
    seed()
    with open(f'{ROOT}/bench/import-seed.php') as script:
        command = ['docker', 'exec', '-i', '-e', 'HOST_KEY=' + key,
                   '-e', 'ENCRYPTED_COLUMNS=' + json.dumps(fields), COOLIFY, 'php']
        subprocess.run(command, stdin=script, check=True, stdout=subprocess.DEVNULL)
    paths = routes()
    cols = [(t, k) for t, k, _ in fields]
    expected = encrypted(cols)
    env = {
        **os.environ,
        **{k: v for k, v in re.findall(r'^(APP_KEY)=(.*)$', open(f'{ROOT}/bench/baseline/.env').read(), re.M)},
        'LISTEN': NEW.removeprefix('http://'),
        'API_RATE_LIMIT': '1000000',
        'API_FAILED_REQUEST_RATE_LIMIT': '0',
    }
    with tempfile.TemporaryDirectory() as directory:
        env['DATA_DIR'] = directory
        binary = f'{directory}/lighter'
        subprocess.run(['go', 'build', '-o', binary, '.'], cwd=ROOT, check=True)
        dump = subprocess.run(
            ['docker', 'exec', f'coolify-baseline{SLOT}-postgres-1', 'pg_dump', '--data-only', '-U', 'coolify', 'coolify'],
            check=True,
            capture_output=True,
        ).stdout

        def reject(data, error):
            result = subprocess.run([binary, 'import'], input=data, env=env, capture_output=True)
            if not result.returncode or error not in result.stderr:
                sys.exit('Expected import refusal: ' + error.decode())

        target = f'{directory}/lighter.db'
        reject(dump[:len(dump)//2], b'dump')
        reject(dump.replace(b'2026_12_05_095534_', b'2030_12_05_095534_'), b'migrations')
        if os.path.exists(target):
            sys.exit('Failed import created a database')
        with open(target, 'wb') as f:
            f.write(b'broken')
        reject(dump, b'already exists')
        if open(target,'rb').read() != b'broken':
            sys.exit('Damaged database was overwritten')
        os.remove(target)
        subprocess.run([binary, 'import'], input=dump, env=env, check=True, stdout=subprocess.DEVNULL)
        before = open(target, 'rb').read()
        reject(dump, b'already exists')
        if open(target,'rb').read() != before:
            sys.exit('Existing database was overwritten')
        print('Four invalid imports refused without changing the target.')

        subprocess.run(['go', 'build', '-o', binary, './bench/importcheck'], cwd=ROOT, check=True)
        server = subprocess.Popen([binary], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None)
        try:
            server.stdin.write(json.dumps(cols).encode() + b'\n')
            server.stdin.close()
            server.stdin = None
            if len(cols) != len(expected):
                sys.exit('Incomplete encryption check')
            for pair, want in zip(cols, expected):
                if not want:
                    sys.exit(f'Missing encrypted fixture in {pair}')
                if json.loads(server.stdout.readline()) != want:
                    sys.exit(f'Encrypted values differ in {pair}')
            print(f'{len(cols)} encrypted columns match ({sum(map(len, expected))} values).')
            for _ in range(100):
                try:
                    urllib.request.urlopen(NEW + '/api/health', timeout=1)
                    break
                except OSError:
                    time.sleep(0.05)

            def compare(pair):
                path, token = pair
                old, new = call(OLD, 'GET', path, token=token), call(NEW, 'GET', path, token=token)
                found = [f'status: {old[0]} | {new[0]}'] if old[0] != new[0] else list(differences(old[1], new[1]))
                if found:
                    print(f'GET {path} as {token}: {len(found)} differences\n  ' + '\n  '.join(found[:35]))
                return bool(found)

            requests = [(p, t) for p in paths for t in ('root', 'read')]
            bad = sum(map(compare, requests[:2]))
            with ThreadPoolExecutor(5) as pool:
                bad += sum(pool.map(compare, requests[2:]))
            print(f'{len(paths) * 2 - bad} of {len(paths) * 2} answers are equal.')
        finally:
            server.terminate()
            server.wait()
    sys.exit(bad > 0)


if __name__ == '__main__':
    try:
        workers(False)
        main()
    finally:
        workers(True)
