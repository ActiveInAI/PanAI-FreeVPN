#!/usr/bin/env python3
"""Remove only location routes/exemptions; never restore an old symlink backup.

Default is a read-only plan. Run on each node with --apply only after pausing
A2's monitor as described in RUNBOOK. No nginx or Xray restart is performed.
"""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def strip_locations(text):
    # These deployed blocks have two-space indentation and no nested blocks.
    pattern = r'(?m)^  location [^\n]*?/loc/[^\n]*? \{\n(?:(?!^  \}).*\n)*^  \}\n?'
    result = re.sub(pattern, '', text)
    active = '\n'.join(l for l in result.splitlines() if not l.lstrip().startswith('#'))
    if '/loc/' in active:
        raise ValueError('unrecognized location block; refusing partial removal')
    return result


def strip_exemption(text):
    result = re.sub(r'(?m)^map \$uri \$panai_loc \{\n[^}]*^\}\n?', '', text)
    result = result.replace('"$panai_ua_ok$panai_internal$panai_loc"',
                            '"$panai_ua_ok$panai_internal"')
    # Only change the deny key inside the subscription allow map.
    pattern = r'(map "\$panai_ua_ok\$panai_internal" \$panai_sub_allow \{)([^}]*)(\})'
    result = re.sub(pattern, lambda m: m[1] + m[2].replace('"000" 0;', '"00" 0;') + m[3], result)
    active = '\n'.join(l for l in result.splitlines() if not l.lstrip().startswith('#'))
    if 'panai_loc' in active or '/loc/' in active:
        raise ValueError('unrecognized exemption; refusing partial removal')
    return result


def plan(root):
    names = ('panai-sub.conf', 'panai-sub-guard.conf')
    paths = [(root/n).resolve(strict=True) for n in names]
    allowed = {root.resolve(), (root.parent/'sites-available').resolve()}
    if any(p.parent not in allowed or not p.is_file() for p in paths):
        raise ValueError('unexpected canonical nginx configuration path')
    original = [p.read_bytes() for p in paths]
    planned = [strip_locations(original[0].decode()).encode(),
               strip_exemption(original[1].decode()).encode()]
    return paths, original, planned


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    paths, original, planned = plan(Path('/etc/nginx/conf.d'))
    changed = [i for i in range(2) if original[i] != planned[i]]
    print('Files needing change:', len(changed))
    if not args.apply or not changed:
        return
    # Refuse if the monitor is still scheduled or A2 has taken over.
    probe = "import pathlib,subprocess; r=subprocess.run(['crontab','-l'],capture_output=True,text=True,check=True); assert not pathlib.Path('/root/a1-standby/ACTIVE').exists(); assert not any('panai-monitor.py' in s for s in r.stdout.splitlines() if s.strip() and not s.lstrip().startswith('#'))"
    import shlex
    subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
                    'root@104.194.83.102', 'python3 -c '+shlex.quote(probe)],
                   check=True, capture_output=True, timeout=20)
    subprocess.run(['nginx', '-t'], check=True, capture_output=True, timeout=20)
    backup = Path(tempfile.mkdtemp(prefix='panai-loc-rollback-', dir='/root'))
    for i, p in enumerate(paths):
        shutil.copy2(p, backup/str(i))
    if [p.read_bytes() for p in paths] != original:
        raise RuntimeError('configuration changed after planning')
    try:
        for i in changed:
            paths[i].write_bytes(planned[i])
        subprocess.run(['nginx', '-t'], check=True, capture_output=True, timeout=20)
        subprocess.run(['systemctl', 'reload', 'nginx'], check=True, capture_output=True, timeout=30)
    except BaseException:
        for i in changed:
            shutil.copy2(backup/str(i), paths[i])
        subprocess.run(['nginx', '-t'], check=True, capture_output=True, timeout=20)
        subprocess.run(['systemctl', 'reload', 'nginx'], check=True, capture_output=True, timeout=30)
        raise RuntimeError('rollback failed; original files restored and reloaded')
    print('Reloaded; independent recovery copies:', backup)


if __name__ == '__main__':
    main()
