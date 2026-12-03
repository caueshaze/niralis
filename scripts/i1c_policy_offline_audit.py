#!/usr/bin/env python3
"""Conservative inspection of a *linked* reference policy, never authority.

The search includes conditional and attribute-derived rules; a returned allow
is a potential grant, not proof that a particular subject is currently able to
use it. An empty result is not a deployment attestation. No policy is loaded.
"""
import argparse
import subprocess
import sys


def search(binary, policy, *args):
    result = subprocess.run([binary, '-A', *args, policy], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode:
        raise RuntimeError(f"sesearch failed ({result.returncode}): {result.stderr.strip()}")
    return [line for line in result.stdout.splitlines() if line.strip()]


def audit(binary, policy, cgroup_type):
    queries = [
        ('probe self: fork', ['-s', 'niralis_i1c_probe_t', '-t', 'niralis_i1c_probe_t', '-c', 'process', '-p', 'fork']),
        ('probe self: dyntransition', ['-s', 'niralis_i1c_probe_t', '-t', 'niralis_i1c_probe_t', '-c', 'process', '-p', 'dyntransition']),
        ('intervention: any domain ptraces probe', ['-t', 'niralis_i1c_probe_t', '-c', 'process', '-p', 'ptrace']),
        ('fd possession: any domain uses probe-owned fd', ['-t', 'niralis_i1c_probe_t', '-c', 'fd', '-p', 'use']),
        ('fd transfer: probe stream connections', ['-s', 'niralis_i1c_probe_t', '-c', 'unix_stream_socket', '-p', 'connectto']),
    ]
    if cgroup_type:
        queries.extend([
            ('migration: cgroup directory write', ['-t', cgroup_type, '-c', 'dir', '-p', 'write']),
            ('migration: cgroup file write', ['-t', cgroup_type, '-c', 'file', '-p', 'write']),
        ])
    for label, args in queries:
        rules = search(binary, policy, *args)
        print(f'[{label}] {len(rules)} potential grant(s)')
        for rule in rules:
            print(rule)
    if not cgroup_type:
        print('[migration] INDETERMINATE: cgroup file type not supplied and verified')
    print('INDETERMINATE: offline queries cannot attest live policy, all channels, '
          'process identities, cgroup membership, or reference disposal.')
    return 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--sesearch', required=True)
    parser.add_argument('--policy', required=True)
    parser.add_argument('--cgroup-type', help='type independently verified for the target cgroup filesystem')
    args = parser.parse_args()
    try:
        return audit(args.sesearch, args.policy, args.cgroup_type)
    except (OSError, RuntimeError) as error:
        print(f'INDETERMINATE: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
