"""Only an actual complete suite can stand in for a branch build."""
import json
import os
import re
import subprocess

def api(path):
    raw = subprocess.check_output(['gh', 'api', path], timeout=30)
    return json.loads(raw)

def green(repo, sha, current, program, get=api):
    root = f'repos/{repo}/actions'
    runs = get(f'{root}/runs?head_sha={sha}&per_page=100')['workflow_runs']
    for run in runs:
        # Never import outputs or execute code from the previous run.
        if (run['head_sha'] != sha or str(run['id']) == current
                or run['repository']['full_name'] != repo
                or (run.get('head_repository') or {}).get('full_name') != repo):
            continue
        if run['path'] == '.github/workflows/release.yml' and program:
            if run['event'] != 'push' or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', run['head_branch'] or ''):
                continue
            required = {'build / proved', 'build / again', 'build / compare', 'attest', 'draft', 'faults / checked'}
        elif run['path'] == '.github/workflows/proved.yml':
            if run['event'] not in ('push', 'workflow_dispatch') or run['head_branch'] != 'main':
                continue
            required = {'proved', 'faults / checked'}
        else:
            continue
        if run['status'] != 'completed' or run['conclusion'] != 'success':
            return None
        # A skipped job can leave a green run. Never chain skips.
        jobs = get(f"{root}/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")['jobs']
        passed = {job['name'] for job in jobs if job['conclusion'] == 'success'}
        if required <= passed:
            return run['id']
    return None

if __name__ == '__main__':
    env = os.environ
    source = green(env['GITHUB_REPOSITORY'], env['GITHUB_SHA'], env['GITHUB_RUN_ID'],
                   os.path.isfile('.github/workflows/release.yml'))
    if source:
        print(f'All checks passed in run {source}')
        with open(env['GITHUB_OUTPUT'], 'a') as out:
            print(f'green={source}', file=out)
