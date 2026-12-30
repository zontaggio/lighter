#!/usr/bin/env python3
"""Moves a used official Coolify to this program and compares what both answer.

  SLOT=7 bench/baseline/run.sh up; SLOT=7 bench/import.py; SLOT=7 bench/baseline/run.sh down

Makes one of each resource in the official Coolify, dumps its Postgres, imports the dump, and sends the same GET requests
to both, as a token that sees secrets and as one that does not. Prints each difference; the exit code tells if there is one.
"""
import json, os, re, subprocess, sys, tempfile, time, urllib.error, urllib.request

SLOT, ROOT = os.environ.get('SLOT', ''), os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD, NEW = f'http://127.0.0.1:{18000 + int(SLOT or 0)}', f'http://127.0.0.1:{18200 + int(SLOT or 0)}'
TOKENS = json.load(open(f'{ROOT}/bench/baseline/.tokens{SLOT}.json'))


def call(base, method, path, body=None, token='root'):
    request = urllib.request.Request(f'{base}/api/v1{path}', method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={'Authorization': f'Bearer {TOKENS[token]}', 'Accept': 'application/json', 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            status, text = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, text = error.code, error.read()
    try:
        return status, json.loads(text.replace(base.encode(), b''))
    except ValueError:
        return status, text.decode(errors='replace')


def make(path, body):
    status, answer = call(OLD, 'POST', path, body)
    if status not in (200, 201):
        sys.exit(f'POST {path}: {status} {answer}')
    return answer


def seed():
    server = next(s for s in call(OLD, 'GET', '/servers')[1] if s['name'] == 'localhost')['uuid']
    project = make('/projects', {'name': 'Move', 'description': 'öffentlich "quoted"'})['uuid']
    make(f'/projects/{project}/environments', {'name': 'staging'})
    place = {'project_uuid': project, 'server_uuid': server, 'environment_name': 'production'}
    paths = ['/servers', f'/servers/{server}', f'/servers/{server}/resources', f'/servers/{server}/domains', '/projects', f'/projects/{project}', f'/projects/{project}/environments',
             f'/projects/{project}/production', '/resources', '/applications', '/databases', '/services', '/deployments', '/security/keys', '/teams', '/teams/current', '/teams/current/members', '/tags',
             '/github-apps', '/cloud-tokens', '/s3-storages', '/settings', '/notifications', '/version', f'/servers/{server}/destinations', '/destinations', '/audit-events', '/vulnerabilities']
    apps = [make('/applications/dockerimage', {**place, 'name': 'image', 'docker_registry_image_name': 'nginx', 'docker_registry_image_tag': 'alpine', 'ports_exposes': '80', 'domains': 'https://move.example.com'}),
            make('/applications/public', {**place, 'name': 'git', 'git_repository': 'https://github.com/coollabsio/coolify-examples', 'git_branch': 'main', 'build_pack': 'dockerfile', 'ports_exposes': '3000'}),
            make('/applications/dockerfile', {**place, 'name': 'file', 'dockerfile': 'RlJPTSBuZ2lueDphbHBpbmUK', 'ports_exposes': '80'})]
    engines = 'postgresql mysql mariadb mongodb redis keydb dragonfly clickhouse'.split()
    databases = [make(f'/databases/{e}', {**place, 'name': e}) for e in engines]
    services = [make('/services', {**place, 'type': t, 'name': t}) for t in ('umami', 'filebrowser')]
    for kind, rows in (('applications', apps), ('databases', databases), ('services', services)):
        for row in rows:
            base = f'/{kind}/{row["uuid"]}'
            make(f'{base}/envs', {'key': 'SECRET', 'value': "it's $HOME \"x\" ünï", 'is_literal': True})
            make(f'{base}/envs', {'key': 'LINES', 'value': 'a\nb\\n', 'is_multiline': True})
            make(f'{base}/tags', {'tag_name': 'moved'})
            if kind != 'databases':
                make(f'{base}/scheduled-tasks', {'name': 'task', 'command': 'echo "a\'b"', 'frequency': '0 3 * * *'})
                paths.append(f'{base}/scheduled-tasks')
            paths += [base, f'{base}/envs', f'{base}/tags', f'{base}/storages']
    for row in databases[:3]:
        make(f'/databases/{row["uuid"]}/backups', {'frequency': 'daily', 'enabled': True})
        paths.append(f'/databases/{row["uuid"]}/backups')
    return paths


def differences(a, b, at=''):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(a.keys() | b.keys()):
            yield from differences(a.get(k, '(absent)'), b.get(k, '(absent)'), f'{at}.{k}')
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from differences(x, y, f'{at}[{i}]')
    elif a != b:
        yield f'{at}: {json.dumps(a)[:150]} | {json.dumps(b)[:150]}'


def main():
    paths = seed()
    env = {**os.environ, **{k: v for k, v in re.findall(r'^(APP_KEY)=(.*)$', open(f'{ROOT}/bench/baseline/.env').read(), re.M)}, 'LISTEN': NEW.removeprefix('http://'),
           'API_RATE_LIMIT': '1000000', 'API_FAILED_REQUEST_RATE_LIMIT': '0'}
    with tempfile.TemporaryDirectory() as directory:
        env['DATA_DIR'] = directory
        binary = f'{directory}/jangada'
        subprocess.run(['go', 'build', '-o', binary, '.'], cwd=ROOT, check=True)
        dump = subprocess.run(['docker', 'exec', f'coolify-baseline{SLOT}-postgres-1', 'pg_dump', '--data-only', '-U', 'coolify', 'coolify'], check=True, capture_output=True).stdout
        subprocess.run([binary, 'import'], input=dump, env=env, check=True, stdout=subprocess.DEVNULL)
        server = subprocess.Popen([binary], env=env, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                try:
                    urllib.request.urlopen(NEW + '/api/health', timeout=1)
                    break
                except OSError:
                    time.sleep(.05)
            bad = 0
            for path in paths:
                for token in ('root', 'read'):
                    old, new = call(OLD, 'GET', path, token=token), call(NEW, 'GET', path, token=token)
                    found = [f'status: {old[0]} | {new[0]}'] if old[0] != new[0] else list(differences(old[1], new[1]))
                    bad += bool(found)
                    if found:
                        print(f'GET {path} as {token}: {len(found)} differences', *found[:8], sep='\n  ')
            print(f'{len(paths) * 2 - bad} of {len(paths) * 2} answers are equal.')
        finally:
            server.terminate()
            log = server.communicate()[1].decode()
            if 'ERROR' in log:
                print(log[-3000:])
    sys.exit(bad > 0)


main()
