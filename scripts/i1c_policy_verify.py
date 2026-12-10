#!/usr/bin/env python3
"""Verify sources x linked artifact x versioned candidate hash agreement.

The pinned full link (scripts/i1c_policy_link.py, in an environment with
selinux-policy-devel of the pinned version) remains the release procedure.
This guard runs anywhere the linked artifact directory is present: it checks
that every source recorded in sources.json is unchanged, that the artifact
embeds the versioned runtime.cil, that the stored artifact hash matches the
versioned hash, and that recompiling the candidate with the current
runtime.cil reproduces the versioned hash. Changing runtime.cil (or any
recorded source) without relinking and promoting the new hash fails here.

Exit codes: 0 = PASS, 1 = FAIL (divergence), 2 = INDETERMINATE (artifact or
compiler unavailable; use --require-artifact to turn absence into FAIL).
Never loads, installs or modifies any policy.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
VERSIONED_HASH = REPO / 'selinux/i1c-offline/candidate.sha256'
VERSIONED_RUNTIME = REPO / 'selinux/i1c-offline/runtime.cil'
HASH_RE = re.compile(r'^[0-9a-f]{64}$')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-dir', type=Path,
                        default=REPO / 'target/i1c-offline/artifact')
    parser.add_argument('--no-compile', action='store_true',
                        help='Skip the recompilation check (fast mode)')
    parser.add_argument('--require-artifact', action='store_true',
                        help='Treat a missing artifact directory as FAIL')
    args = parser.parse_args()
    failures = []
    indeterminate = False

    def check(label, ok, detail=''):
        print(f"{'PASS' if ok else 'FAIL'}: {label}" + (f' ({detail})' if detail else ''))
        if not ok:
            failures.append(label)

    versioned = VERSIONED_HASH.read_text().strip()
    check('versioned candidate.sha256 is one lowercase sha256 line',
          bool(HASH_RE.match(versioned)) and VERSIONED_HASH.read_text() == versioned + '\n',
          versioned[:16] + '...')

    art = args.artifact_dir
    needed = ['candidate.policy', 'candidate.cil', 'candidate.sha256',
              'runtime.cil', 'sources.json']
    missing = [n for n in needed if not (art / n).is_file()]
    if missing:
        if args.require_artifact:
            check('artifact present', False, f'missing {missing} in {art}')
        else:
            print(f'INDETERMINATE: artifact incomplete in {art} (missing {missing}); '
                  'run the pinned linker to produce it')
            indeterminate = True
        return 1 if failures else 2

    check('artifact candidate.sha256 == versioned hash',
          (art / 'candidate.sha256').read_text().strip() == versioned)
    check('sha256(artifact candidate.policy) == versioned hash',
          digest((art / 'candidate.policy').read_bytes()) == versioned)

    sources = json.loads((art / 'sources.json').read_text())
    stale = [rel for rel, exp in sources.items()
             if not (REPO / rel).is_file() or digest((REPO / rel).read_bytes()) != exp]
    check('all sources.json entries match current versioned sources',
          not stale, ('stale: ' + ', '.join(stale)) if stale else f'{len(sources)} sources')

    versioned_runtime = VERSIONED_RUNTIME.read_bytes()
    check('artifact runtime.cil == versioned runtime.cil',
          (art / 'runtime.cil').read_bytes() == versioned_runtime)
    candidate_text = (art / 'candidate.cil').read_text()
    check('candidate.cil embeds versioned runtime.cil exactly once',
          candidate_text.count(versioned_runtime.decode()) == 1)
    # Substitution base for the recompilation check: the artifact runtime
    # block must occur exactly once. Divergence from the versioned runtime
    # is caught by the recompiled-hash check below.
    check('candidate.cil embeds artifact runtime.cil exactly once',
          candidate_text.count((art / 'runtime.cil').read_text()) == 1)

    if not args.no_compile:
        cc = shutil.which('cc')
        header = Path('/usr/include/sepol/cil/cil.h')
        if not cc or not header.is_file():
            print('INDETERMINATE: cc/libsepol headers unavailable; '
                  'skipped recompilation check')
            indeterminate = True
        else:
            artifact_runtime = (art / 'runtime.cil').read_text()
            if candidate_text.count(artifact_runtime) != 1:
                check('artifact runtime occurs once in candidate.cil', False,
                      f'count={candidate_text.count(artifact_runtime)}')
            else:
                with tempfile.TemporaryDirectory(prefix='niralis-i1c-verify-') as td:
                    work = Path(td)
                    subprocess.run([cc, '-Wall', '-Wextra', '-Werror',
                                    str(REPO / 'scripts/i1c_policy_compile.c'),
                                    '-lsepol', '-o', str(work / 'compile')],
                                   check=True, capture_output=True, timeout=60)
                    (work / 'candidate.cil').write_text(
                        candidate_text.replace(artifact_runtime,
                                               versioned_runtime.decode()))
                    p = subprocess.run([str(work / 'compile'), str(work / 'candidate.cil'),
                                        str(work / 'candidate.policy')],
                                       capture_output=True, timeout=120)
                    if p.returncode != 0:
                        check('recompiled candidate links', False,
                              p.stderr.decode(errors='replace')[:200])
                    else:
                        produced = digest((work / 'candidate.policy').read_bytes())
                        check('recompiled candidate with current runtime.cil '
                              'reproduces versioned hash', produced == versioned,
                              produced[:16] + '...')

    if failures:
        print(f'FAIL: {len(failures)} divergence(s): {failures}')
        return 1
    if indeterminate:
        print('INDETERMINATE: no divergence in available checks, '
              'but artifact/toolchain coverage incomplete')
        return 2
    print('PASS: sources, linked artifact and versioned hash agree')
    return 0


if __name__ == '__main__':
    sys.exit(main())
