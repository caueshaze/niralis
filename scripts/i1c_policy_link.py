#!/usr/bin/env python3
"""Link the pinned openSUSE policy offline; NEVER load/install/change host policy."""
import argparse
import bz2
import difflib
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

RPM_SHA = '42f559878f38ebd0d49a412d0c0ef005584041a79c4738a568d8dcaae3123902'
BASE_SHA = '5b2e067306cd5ebf92fc2285398bc260b9bfba572ebc430bc93f17448e2f1427'
REPO = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('Unexpected policy structure: ' + old)
    return text.replace(old, new)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rpm', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--experiment-base-exception', action='store_true')
    args = parser.parse_args()
    rpm = args.rpm.resolve()
    if digest(rpm.read_bytes()) != RPM_SHA:
        raise ValueError('RPM differs from reviewed openSUSE 20261127-1.1 artifact')
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    results = []

    def run(name, cmd, cwd, expected=0):
        start = time.monotonic()
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=60)
        (out / (name + '.stdout')).write_bytes(p.stdout)
        (out / (name + '.stderr')).write_bytes(p.stderr)
        results.append(dict(name=name, command=list(map(str, cmd)), exit=p.returncode,
                            seconds=round(time.monotonic()-start, 4), expected=expected))
        (out/'results.json').write_text(json.dumps(results, indent=2)+'\n')
        if expected == 1 and b'neverallow check failed' not in p.stderr:
            raise RuntimeError(f'{name}: failure was not a neverallow assertion')
        if p.returncode != expected:
            raise RuntimeError(f'{name}: exit {p.returncode}, expected {expected}; see {out}')
        return p.stdout.decode()

    with tempfile.TemporaryDirectory(prefix='niralis-i1c-policy-') as temporary:
        work = Path(temporary)
        run('signature', ['rpmkeys', '--checksig', str(rpm)], work)
        version = run('devel-version', ['rpm', '-q', 'selinux-policy-devel'], work).strip()
        if version != 'selinux-policy-devel-20261127-1.1.noarch':
            raise ValueError('Unexpected devel version')
        run('devel-integrity', ['rpm', '-V', 'selinux-policy-devel'], work)
        # Only the hash-pinned package is extracted. No rpm installation scripts run.
        archive = subprocess.run(['rpm2cpio', str(rpm)], check=True, capture_output=True).stdout
        subprocess.run(['cpio', '-id', '--quiet', '--no-preserve-owner'], cwd=work,
                       input=archive, capture_output=True, check=True)
        modules = sorted((work/'etc/selinux/targeted/active/modules/100').glob('*/cil'))
        if len(modules) != 441:
            raise ValueError('Unexpected base module inventory')
        base = ''.join(bz2.decompress(p.read_bytes()).decode() for p in modules)
        if digest(base.encode()) != BASE_SHA:
            raise ValueError('Unexpected linked input base')
        (out/'inputs.json').write_text(json.dumps(dict(rpm_sha256=RPM_SHA, base_sha256=BASE_SHA,
            modules={p.parent.name:digest(p.read_bytes()) for p in modules}), indent=2)+'\n')
        for name in ['niralis', 'niralis_i1c_probe']:
            for suffix in ['te', 'fc']:
                shutil.copyfile(REPO/'selinux'/f'{name}.{suffix}', work/f'{name}.{suffix}')
        run('build-modules', ['make', '-f', '/usr/share/selinux/devel/Makefile',
                             'niralis.pp', 'niralis_i1c_probe.pp'], work)
        niralis = run('niralis-cil', ['/usr/libexec/selinux/hll/pp', 'niralis.pp'], work)
        probe = run('probe-cil', ['/usr/libexec/selinux/hll/pp', 'niralis_i1c_probe.pp'], work)
        run('build-linker', ['cc', '-Wall', '-Wextra', '-Werror',
                            str(REPO/'scripts/i1c_policy_compile.c'), '-lsepol', '-o', 'compile'], work)
        (work/'baseline.cil').write_text(base+niralis+probe)
        run('baseline-link', ['./compile', 'baseline.cil', 'baseline.policy'], work, expected=1)
        if not args.experiment_base_exception:
            print('BASE_REVIEW_REQUIRED: neverallow conflicts logged; no exception applied.')
            return 3
        changed = replace_once(base, '(typeattributeset base_typeattr_6 (not (domain unlabeled_t ) ))',
            '(typeattributeset base_typeattr_6 (not (domain unlabeled_t niralis_i1c_transient_domain ) ))')
        changed = replace_once(changed, '(typeattributeset base_typeattr_3 (not (domain ) ))',
            '(typeattributeset base_typeattr_3 (not (domain niralis_i1c_transient_domain ) ))')
        (out/'base-exception.patch').write_text(''.join(difflib.unified_diff(
            base.splitlines(True), changed.splitlines(True),
            fromfile='opensuse-20261127/base.cil', tofile='experiment/base.cil')))
        probe = replace_once(probe, '(read write create getattr connect getopt setopt shutdown)',
                              '(read create getattr connect getopt setopt shutdown)')
        overlay = (REPO/'selinux/i1c-offline/boundary.cil').read_text()
        candidate = changed+niralis+probe+overlay
        (work/'candidate.cil').write_text(candidate)
        (out/'boundary.cil').write_text(overlay)
        run('candidate-link', ['./compile', 'candidate.cil', 'candidate.policy'], work)
        for kind in ['probe', 'owner']:
            run(kind+'-allows', ['sesearch', '-A', '-s', 'niralis_i1c_'+kind+'_t', 'candidate.policy'], work)
        for name, rule in [('fork', '(allow niralis_i1c_probe_t self (process (fork)))'),
                           ('socket-write', '(allow niralis_i1c_probe_t self (unix_stream_socket (write)))'),
                           ('ptrace', '(allow niralis_t niralis_i1c_probe_t (process (ptrace)))')]:
            (work/'negative.cil').write_text(candidate+'\n'+rule+'\n')
            run('reject-'+name, ['./compile', 'negative.cil', 'negative.policy'], work, expected=1)
        (out/'candidate.sha256').write_text(digest((work/'candidate.policy').read_bytes())+'\n')
        print('OFFLINE_EXPERIMENT_PASS; base exception unapproved; runtime permissions incomplete.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
