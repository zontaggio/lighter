#!/usr/bin/env python3
"""Same scenarios for official Coolify and for the fork. Uses only HTTP and the Docker API.

  bench.py <base-url> <compose-project> <out.json> [--skip-deploy]

Needs the tokens and the browser session that `bench/e2e.sh <url> <net> --project=setup` leaves in upstream/e2e/.auth,
and API_RATE_LIMIT raised on the instance. Deletes everything that it seeds.
"""
import http.client, json, os, socket, statistics, subprocess, sys, time, urllib.request, urllib.error

BASE, PROJECT, OUT = sys.argv[1].rstrip('/'), sys.argv[2], sys.argv[3]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = os.path.join(ROOT, 'upstream/e2e/.auth')
TOKEN = json.load(open(f'{AUTH}/state.json'))['tokens']['root']
COOKIE = '; '.join(f"{c['name']}={c['value']}" for c in json.load(open(f'{AUTH}/owner.json'))['cookies'])
PROJECTS, APPS, ENVS, IMAGE = 20, 100, 5, 'nginx:alpine'


def api(method, path, body=None, ok=(200, 201)):
    request = urllib.request.Request(f'{BASE}/api/v1/{path}', method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={'Authorization': f'Bearer {TOKEN}', 'Accept': 'application/json', 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            status, text = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, text = error.code, error.read()
    if status not in ok:
        raise SystemExit(f'{method} {path}: {status} {text[:300]}')
    return json.loads(text)


class Docker(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(SOCK)


SOCK = subprocess.check_output(['docker', 'context', 'inspect', '-f', '{{.Endpoints.docker.Host}}'], text=True).strip().removeprefix('unix://')


def docker(path):
    connection = Docker('localhost')
    connection.request('GET', path)
    return json.loads(connection.getresponse().read())


def containers():
    """The product's own containers. `host` stands in for the managed server, so it does not count."""
    found = docker('/containers/json?filters=' + urllib.request.quote(json.dumps({'label': [f'com.docker.compose.project={PROJECT}']})))
    return {c['Labels']['com.docker.compose.service']: c['Id'] for c in found if c['Labels']['com.docker.compose.service'] != 'host'}


def usage():
    result = {}
    for name, cid in containers().items():
        s = docker(f'/containers/{cid}/stats?stream=false&one-shot=true')
        memory = s['memory_stats']
        result[name] = {'mem_mib': (memory['usage'] - memory['stats'].get('inactive_file', 0)) / 2**20, 'cpu_s': s['cpu_stats']['cpu_usage']['total_usage'] / 1e9}
    return result


def memory():
    now = {k: round(v['mem_mib'], 1) for k, v in usage().items()}
    return {**now, 'total': round(sum(now.values()), 1)}


def oha(path, connections, seconds, headers):
    args = ['oha', '--no-tui', '--output-format', 'json', '-z', f'{seconds}s', '-c', str(connections), '--redirect', '0']
    for header in headers:
        args += ['-H', header]
    raw = json.loads(subprocess.check_output([*args, BASE + path]))
    p = raw['latencyPercentiles']
    return {'rps': round(raw['summary']['requestsPerSec'], 1), 'p50_ms': round(p['p50'] * 1e3, 2), 'p95_ms': round(p['p95'] * 1e3, 2), 'p99_ms': round(p['p99'] * 1e3, 2),
            'status': raw['statusCodeDistribution'], 'bytes': raw['summary']['sizePerRequest']}


def wait_health():
    while True:
        try:
            with urllib.request.urlopen(BASE + '/api/health', timeout=2) as response:
                if response.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.02)


def seed():
    server = next(s for s in api('GET', 'servers') if s['name'] == 'localhost')
    projects, apps = [], []
    start = time.time()
    for i in range(PROJECTS):
        projects.append(api('POST', 'projects', {'name': f'bench-{i}', 'description': 'benchmark'})['uuid'])
    for i in range(APPS):
        app = api('POST', 'applications/dockerimage', {'project_uuid': projects[i % PROJECTS], 'server_uuid': server['uuid'], 'environment_name': 'production', 'name': f'bench-app-{i}',
                                                       'docker_registry_image_name': 'nginx', 'docker_registry_image_tag': 'alpine', 'ports_exposes': '80'})['uuid']
        apps.append(app)
        for j in range(ENVS):
            api('POST', f'applications/{app}/envs', {'key': f'BENCH_{j}', 'value': f'value-{i}-{j}'})
    return projects, apps, round((time.time() - start) * 1e3 / (PROJECTS + APPS * (1 + ENVS)), 2)


def deploy(app):
    start = time.time()
    uuid = api('POST', f'deploy?uuid={app}&force=true')['deployments'][0]['deployment_uuid']
    while True:
        status = api('GET', f'deployments/{uuid}')['status']
        if status in ('finished', 'failed', 'cancelled-by-user'):
            return round(time.time() - start, 2), status
        time.sleep(0.05)


def main():
    out = {'base': BASE, 'date': time.strftime('%Y-%m-%d %H:%M'), 'containers': sorted(containers()), 'seed': {'projects': PROJECTS, 'apps': APPS, 'envs_per_app': ENVS}}
    projects, apps, out['write_ms_mean'] = seed()
    try:
        starts = []
        for _ in range(3):
            for cid in containers().values():
                subprocess.run(['docker', 'stop', '-t', '10', cid], check=True, stdout=subprocess.DEVNULL)
            start = time.time()
            subprocess.run(['docker', 'start', *containers_all()], check=True, stdout=subprocess.DEVNULL)
            wait_health()
            starts.append(round(time.time() - start, 2))
        out['startup_s'] = {'runs': starts, 'median': statistics.median(starts)}
        time.sleep(60)
        before, start = usage(), time.time()
        out['memory_idle_mib'] = memory()
        time.sleep(120)
        after, elapsed = usage(), time.time() - start
        idle = {k: round((after[k]['cpu_s'] - before[k]['cpu_s']) / elapsed * 100, 3) for k in after}
        out['cpu_idle_percent_of_core'] = {**idle, 'total': round(sum(idle.values()), 3)}

        bearer, session = [f'Authorization: Bearer {TOKEN}', 'Accept: application/json'], [f'Cookie: {COOKIE}']
        scenarios = {'api_version': ('/api/v1/version', bearer), 'api_projects': ('/api/v1/projects', bearer), 'api_project': (f'/api/v1/projects/{projects[0]}', bearer),
                     'api_applications_100': ('/api/v1/applications', bearer), 'api_application': (f'/api/v1/applications/{apps[0]}', bearer), 'api_envs': (f'/api/v1/applications/{apps[0]}/envs', bearer),
                     'api_servers': ('/api/v1/servers', bearer), 'ui_login': ('/login', []), 'ui_dashboard': ('/', session), 'ui_project': (f'/project/{projects[0]}', session)}
        out['http'] = {}
        for name, (path, headers) in scenarios.items():
            oha(path, 4, 2, headers)
            out['http'][name] = {'c1': oha(path, 1, 5, headers), 'c20': oha(path, 20, 8, headers)}
            print(name, out['http'][name], flush=True)
        out['memory_after_load_mib'] = memory()
        if '--skip-deploy' not in sys.argv:
            deploy(apps[0])
            runs = [deploy(apps[0]) for _ in range(5)]
            out['deploy'] = {'runs': runs, 'median_s': statistics.median(r[0] for r in runs)}
    finally:
        for app in apps:
            api('DELETE', f'applications/{app}', ok=(200, 404))
        for _ in range(120):
            projects = [p for p in projects if 'message' in api('DELETE', f'projects/{p}', ok=(200, 400, 404, 409, 422)) and api_exists(p)]
            if not projects:
                break
            time.sleep(1)
        out['cleanup_left'] = len(projects)
        json.dump(out, open(OUT, 'w'), indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != 'http'}, indent=1))


def containers_all():
    found = docker('/containers/json?all=true&filters=' + urllib.request.quote(json.dumps({'label': [f'com.docker.compose.project={PROJECT}']})))
    order = {'postgres': 0, 'redis': 0}
    return [c['Id'] for c in sorted(found, key=lambda c: order.get(c['Labels']['com.docker.compose.service'], 1)) if c['Labels']['com.docker.compose.service'] != 'host']


def api_exists(uuid):
    try:
        api('GET', f'projects/{uuid}')
        return True
    except SystemExit:
        return False


main()
