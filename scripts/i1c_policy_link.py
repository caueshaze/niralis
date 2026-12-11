#!/usr/bin/env python3
"""Link the pinned openSUSE policy offline; NEVER load/install/change host policy."""
import argparse
import bz2
import difflib
import hashlib
import json
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from i1c_policy_classification import apply_classification_exception, validate_membership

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
    parser.add_argument('--classification-exception', action='store_true',
                        help='Apply approved I1.C candidate exception offline only')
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
        if not args.classification_exception:
            print('CLASSIFICATION_REQUIRED: no exception selected; baseline conflicts logged.')
            return 3
        overlay = (REPO/'selinux/i1c-offline/boundary.cil').read_text()
        changed = apply_classification_exception(base, overlay)
        (out/'base-exception.patch').write_text(''.join(difflib.unified_diff(
            base.splitlines(True), changed.splitlines(True),
            fromfile='opensuse-20261127/base.cil', tofile='experiment/base.cil')))
        overlay = (REPO/'selinux/i1c-offline/boundary.cil').read_text()
        runtime = (REPO/'selinux/i1c-offline/runtime.cil').read_text()
        sockets = re.findall(r'^\(class ([a-z0-9_]+_socket) ', base, re.M)
        if len(sockets) < 30:
            raise ValueError('Unexpected socket class inventory')
        assertions = []
        for socket in sockets:
            assertions.append(f'(neverallow niralis_i1c_probe_t niralis_i1c_all_types ({socket} (write append)))')
            if socket != 'unix_stream_socket':
                for carrier in ('probe', 'owner'):
                    assertions.append(f'(neverallow niralis_i1c_{carrier}_t niralis_i1c_all_types ({socket} (create)))')
        assertions = '\n'.join(assertions)+'\n'
        (out/'socket-assertions.cil').write_text(assertions)
        candidate = changed+niralis+probe+overlay+runtime+assertions
        (out/'runtime.cil').write_text(runtime)
        validate_membership(candidate)
        (work/'candidate.cil').write_text(candidate)
        (out/'boundary.cil').write_text(overlay)
        run('candidate-link', ['./compile', 'candidate.cil', 'candidate.policy'], work)
        for kind in ['probe', 'owner']:
            run(kind+'-allows', ['sesearch', '-A', '-s', 'niralis_i1c_'+kind+'_t', 'candidate.policy'], work)
        required = [
            ('owner-entry', 'niralis_t', 'niralis_i1c_owner_t', 'process', 'transition'),
            ('bootstrap-entry', 'niralis_t', 'niralis_i1c_supervisor_t', 'process2', 'nnp_transition'),
            ('bootstrap-noatsecure', 'niralis_t', 'niralis_i1c_supervisor_t', 'process', 'noatsecure'),
            ('bootstrap-siginh', 'niralis_t', 'niralis_i1c_supervisor_t', 'process', 'siginh'),
            ('bootstrap-rlimitinh', 'niralis_t', 'niralis_i1c_supervisor_t', 'process', 'rlimitinh'),
            ('bootstrap-map', 'niralis_i1c_supervisor_t', 'niralis_i1c_supervisor_exec_t', 'file', 'map'),
            ('bootstrap-read', 'niralis_i1c_supervisor_t', 'niralis_i1c_supervisor_exec_t', 'file', 'read'),
            ('bootstrap-execute', 'niralis_i1c_supervisor_t', 'niralis_i1c_supervisor_exec_t', 'file', 'execute'),
            ('bootstrap-root-search', 'niralis_i1c_supervisor_t', 'root_t', 'dir', 'search'),
            ('bootstrap-etc-getattr', 'niralis_i1c_supervisor_t', 'etc_t', 'file', 'getattr'),
            ('bootstrap-etc-read', 'niralis_i1c_supervisor_t', 'etc_t', 'file', 'read'),
            ('bootstrap-etc-open', 'niralis_i1c_supervisor_t', 'etc_t', 'file', 'open'),
            ('bootstrap-etc-map', 'niralis_i1c_supervisor_t', 'etc_t', 'file', 'map'),
            ('bootstrap-getsched', 'niralis_i1c_supervisor_t', 'niralis_i1c_supervisor_t', 'process', 'getsched'),
            ('daemon-supervisor-dir-read', 'niralis_t', 'niralis_i1c_supervisor_t', 'dir', 'read'),
            ('daemon-supervisor-dir-open', 'niralis_t', 'niralis_i1c_supervisor_t', 'dir', 'open'),
            ('daemon-supervisor-lnk-read', 'niralis_t', 'niralis_i1c_supervisor_t', 'lnk_file', 'read'),
            ('init-supervisor-search', 'init_t', 'niralis_i1c_supervisor_t', 'dir', 'search'),
            ('init-supervisor-signal', 'init_t', 'niralis_i1c_supervisor_t', 'process', 'signal'),
            ('init-supervisor-file-read', 'init_t', 'niralis_i1c_supervisor_t', 'file', 'read'),
            ('init-supervisor-file-open', 'init_t', 'niralis_i1c_supervisor_t', 'file', 'open'),
            ('init-supervisor-file-getattr', 'init_t', 'niralis_i1c_supervisor_t', 'file', 'getattr'),
            ('init-supervisor-file-ioctl', 'init_t', 'niralis_i1c_supervisor_t', 'file', 'ioctl'),
            ('bootstrap-parent-sendto', 'niralis_t', 'niralis_t', 'unix_dgram_socket', 'sendto'),
            ('bootstrap-child-sendto', 'niralis_i1c_supervisor_t', 'niralis_t', 'unix_dgram_socket', 'sendto'),
            ('possession-entry', 'niralis_i1c_supervisor_t', 'niralis_i1c_probe_t', 'process', 'dyntransition'),
            ('capture-read', 'niralis_i1c_owner_t', 'bin_t', 'file', 'read'),
            ('capture-lease', 'niralis_i1c_owner_t', 'bin_t', 'file', 'lock'),
            ('capture-measure', 'niralis_i1c_owner_t', 'bin_t', 'file', 'ioctl'),
            ('rendezvous', 'niralis_i1c_probe_t', 'niralis_i1c_owner_t', 'unix_stream_socket', 'connectto'),
            ('owner-send', 'niralis_i1c_owner_t', 'niralis_i1c_owner_t', 'unix_stream_socket', 'write'),
            ('receive-fd', 'niralis_i1c_probe_t', 'niralis_i1c_owner_t', 'fd', 'use'),
            ('confirm-write', 'niralis_i1c_probe_t', 'niralis_i1c_confirmation_t', 'fifo_file', 'write'),
            ('confirm-read', 'niralis_i1c_owner_t', 'niralis_i1c_confirmation_t', 'fifo_file', 'read'),
            ('supervisor-probe-map', 'niralis_i1c_supervisor_t', 'niralis_exec_t', 'file', 'map'),
            ('supervisor-probe-read', 'niralis_i1c_supervisor_t', 'niralis_exec_t', 'file', 'read'),
            ('supervisor-probe-execute', 'niralis_i1c_supervisor_t', 'niralis_exec_t', 'file', 'execute'),
            ('supervisor-memfd-write', 'niralis_i1c_supervisor_t', 'tmpfs_t', 'file', 'write'),
            ('supervisor-init-fd-use', 'niralis_i1c_supervisor_t', 'init_t', 'fd', 'use'),
            ('supervisor-userbus-read', 'niralis_i1c_supervisor_t', 'init_t', 'unix_stream_socket', 'read'),
            ('supervisor-userbus-write', 'niralis_i1c_supervisor_t', 'init_t', 'unix_stream_socket', 'write'),
            ('supervisor-socket-bind', 'niralis_i1c_supervisor_t', 'niralis_i1c_supervisor_t', 'unix_stream_socket', 'bind'),
            ('supervisor-run-search', 'niralis_i1c_supervisor_t', 'var_run_t', 'dir', 'search'),
            ('supervisor-selinuxfs-getattr', 'niralis_i1c_supervisor_t', 'security_t', 'filesystem', 'getattr'),
            ('supervisor-proc-filesystems-read', 'niralis_i1c_supervisor_t', 'proc_t', 'file', 'read'),
            ('supervisor-selinux-config-search', 'niralis_i1c_supervisor_t', 'selinux_config_t', 'dir', 'search'),
            ('supervisor-var-search', 'niralis_i1c_supervisor_t', 'var_t', 'dir', 'search'),
            ('probe-var-search', 'niralis_i1c_probe_t', 'var_t', 'dir', 'search'),
            ('probe-root-search', 'niralis_i1c_probe_t', 'root_t', 'dir', 'search'),
            ('supervisor-run-link-read', 'niralis_i1c_supervisor_t', 'var_run_t', 'lnk_file', 'read'),
            ('probe-run-link-read', 'niralis_i1c_probe_t', 'var_run_t', 'lnk_file', 'read'),
            ('probe-run-search', 'niralis_i1c_probe_t', 'var_run_t', 'dir', 'search'),
            ('final-entry-noatsecure', 'niralis_i1c_probe_t', 'unconfined_t', 'process', 'noatsecure'),
            ('final-entry-siginh', 'niralis_i1c_probe_t', 'unconfined_t', 'process', 'siginh'),
            ('final-entry-rlimitinh', 'niralis_i1c_probe_t', 'unconfined_t', 'process', 'rlimitinh'),
            ('final-fd-use', 'unconfined_t', 'niralis_i1c_probe_t', 'fd', 'use'),
            ('probe-etc-getattr', 'niralis_i1c_probe_t', 'etc_t', 'file', 'getattr'),
            ('probe-etc-read', 'niralis_i1c_probe_t', 'etc_t', 'file', 'read'),
            ('probe-etc-open', 'niralis_i1c_probe_t', 'etc_t', 'file', 'open'),
            ('probe-etc-map', 'niralis_i1c_probe_t', 'etc_t', 'file', 'map'),
            ('probe-selinuxfs-getattr', 'niralis_i1c_probe_t', 'security_t', 'filesystem', 'getattr'),
            ('probe-proc-filesystems-read', 'niralis_i1c_probe_t', 'proc_t', 'file', 'read'),
            ('probe-selinux-config-search', 'niralis_i1c_probe_t', 'selinux_config_t', 'dir', 'search'),
            ('daemon-probe-ioctl', 'niralis_t', 'niralis_i1c_probe_t', 'file', 'ioctl'),
            ('init-probe-ioctl', 'init_t', 'niralis_i1c_probe_t', 'file', 'ioctl'),
            ('daemon-compute-av', 'niralis_t', 'security_t', 'security', 'compute_av'),
            ('probe-owner-fifo-write', 'niralis_i1c_probe_t', 'niralis_i1c_owner_t', 'fifo_file', 'write'),
            ('probe-owner-fifo-getattr', 'niralis_i1c_probe_t', 'niralis_i1c_owner_t', 'fifo_file', 'getattr'),
            ('owner-self-fifo-read', 'niralis_i1c_owner_t', 'niralis_i1c_owner_t', 'fifo_file', 'read'),
            ('owner-entry-noatsecure', 'niralis_t', 'niralis_i1c_owner_t', 'process', 'noatsecure'),
            ('owner-entry-siginh', 'niralis_t', 'niralis_i1c_owner_t', 'process', 'siginh'),
            ('owner-entry-rlimitinh', 'niralis_t', 'niralis_i1c_owner_t', 'process', 'rlimitinh'),
            ('owner-etc-getattr', 'niralis_i1c_owner_t', 'etc_t', 'file', 'getattr'),
            ('owner-etc-read', 'niralis_i1c_owner_t', 'etc_t', 'file', 'read'),
            ('owner-etc-open', 'niralis_i1c_owner_t', 'etc_t', 'file', 'open'),
            ('owner-etc-map', 'niralis_i1c_owner_t', 'etc_t', 'file', 'map'),
            ('owner-getsched', 'niralis_i1c_owner_t', 'niralis_i1c_owner_t', 'process', 'getsched'),
            ('daemon-policy-dir-search', 'niralis_t', 'semanage_store_t', 'dir', 'search'),
            ('daemon-policy-file-getattr', 'niralis_t', 'semanage_store_t', 'file', 'getattr'),
            ('daemon-policy-file-open', 'niralis_t', 'semanage_store_t', 'file', 'open'),
            ('daemon-policy-file-read', 'niralis_t', 'semanage_store_t', 'file', 'read'),
            ('owner-policy-dir-search', 'niralis_i1c_owner_t', 'semanage_store_t', 'dir', 'search'),
            ('owner-policy-file-getattr', 'niralis_i1c_owner_t', 'semanage_store_t', 'file', 'getattr'),
            ('owner-policy-file-open', 'niralis_i1c_owner_t', 'semanage_store_t', 'file', 'open'),
            ('owner-policy-file-read', 'niralis_i1c_owner_t', 'semanage_store_t', 'file', 'read'),
            ('owner-selinux-config-search', 'niralis_i1c_owner_t', 'selinux_config_t', 'dir', 'search'),
            ('final-transition', 'niralis_i1c_probe_t', 'unconfined_t', 'process', 'transition'),
            ('final-nnp', 'niralis_i1c_probe_t', 'unconfined_t', 'process2', 'nnp_transition'),
        ]
        for name, source, target, cls, permission in required:
            grants = run('require-'+name, ['sesearch', '-A', '-s', source, '-t', target,
                          '-c', cls, '-p', permission, 'candidate.policy'], work)
            if not grants.strip():
                raise ValueError('Missing runtime permission: '+name)
        for rule in ['(policycap nnp_nosuid_transition)', '(roletype unconfined_r unconfined_t)',
                     '(roleallow system_r unconfined_r)']:
            if rule not in candidate:
                raise ValueError('Missing final transition prerequisite: '+rule)
        for name, rule in [('fork', '(allow niralis_i1c_probe_t self (process (fork)))'),
                           ('socket-write', '(allow niralis_i1c_probe_t self (unix_stream_socket (write)))'),
                           ('ptrace', '(allow niralis_t niralis_i1c_probe_t (process (ptrace)))'),
                           ('owner-fork', '(allow niralis_i1c_owner_t self (process (fork)))'),
                           ('owner-export', '(allow niralis_t niralis_i1c_owner_t (fd (use)))'),
                           ('owner-connect', '(allow niralis_i1c_owner_t niralis_t (unix_stream_socket (connectto)))'),
                           ('other-client', '(allow niralis_t niralis_i1c_owner_t (unix_stream_socket (connectto)))'),
                           ('probe-escape', '(allow niralis_i1c_probe_t niralis_t (process (transition)))'),
                           ('owner-policy-change', '(allow niralis_i1c_owner_t security_t (security (setenforce)))')]:
            (work/'negative.cil').write_text(candidate+'\n'+rule+'\n')
            run('reject-'+name, ['./compile', 'negative.cil', 'negative.policy'], work, expected=1)
        (out/'candidate.sha256').write_text(digest((work/'candidate.policy').read_bytes())+'\n')
        source_paths = [REPO/'scripts/i1c_policy_link.py', REPO/'scripts/i1c_policy_classification.py',
                        REPO/'scripts/i1c_policy_compile.c', REPO/'selinux/niralis.te',
                        REPO/'selinux/niralis.fc', REPO/'selinux/niralis_i1c_probe.te',
                        REPO/'selinux/niralis_i1c_probe.fc', REPO/'selinux/i1c-offline/boundary.cil',
                        REPO/'selinux/i1c-offline/runtime.cil', REPO/'selinux/i1c-offline/runtime.fc']
        (out/'sources.json').write_text(json.dumps({str(p.relative_to(REPO)):digest(p.read_bytes())
                                                   for p in source_paths}, indent=2)+'\n')
        run('toolchain', ['rpm', '-q', 'libsepol2', 'libsepol-devel', 'checkpolicy', 'setools-console'], work)
        shutil.copyfile(work/'candidate.policy', out/'candidate.policy')
        shutil.copyfile(work/'candidate.cil', out/'candidate.cil')
        print('OFFLINE_CANDIDATE_PASS; runtime grants/assertions linked; operational gates remain closed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
