"""Approved classification exception, selected by expression/use, never symbol name.

The caller must independently pin/authenticate the complete base artifact. This
transform does not establish runtime confinement or approve a new policy version.
"""
import re

TRANSIENT_ATTRIBUTE = 'niralis_i1c_transient_domain'
TRANSIENT_TYPES = frozenset(('niralis_i1c_probe_t', 'niralis_i1c_supervisor_t',
                             'niralis_i1c_owner_t'))


def tokens(line):
    return re.findall(r'[^\s()]+|[()]', line.split(';', 1)[0])


def validate_membership(overlay):
    sets = [tokens(line) for line in overlay.splitlines()
            if tokens(line)[:3] == ['(', 'typeattributeset', TRANSIENT_ATTRIBUTE]]
    if len(sets) != 1:
        raise ValueError('Transient membership must have exactly one definition')
    definition = sets[0]
    if (definition[:4] != ['(', 'typeattributeset', TRANSIENT_ATTRIBUTE, '(']
            or definition[-2:] != [')', ')']
            or len(definition[4:-2]) != len(TRANSIENT_TYPES)
            or frozenset(definition[4:-2]) != TRANSIENT_TYPES):
        raise ValueError('Unexpected transient type membership')


def apply_classification_exception(base, overlay):
    validate_membership(overlay)
    lines = base.splitlines(keepends=True)
    edits = {}
    for excluded, uses in [(frozenset(('domain',)), 1),
                            (frozenset(('domain', 'unlabeled_t')), 3)]:
        matches = []
        for index, line in enumerate(lines):
            t = tokens(line)
            if (t[:2] == ['(', 'typeattributeset'] and t[3:6] == ['(', 'not', '(']
                    and t[-3:] == [')', ')', ')'] and frozenset(t[6:-3]) == excluded
                    and len(t[6:-3]) == len(excluded)):
                matches.append((index, t[2]))
        if len(matches) != 1:
            raise ValueError('Missing/ambiguous process classification complement')
        index, symbol = matches[0]
        references = []
        declarations = 0
        for line in lines:
            t = tokens(line)
            if symbol not in t:
                continue
            if t == ['(', 'typeattribute', symbol, ')']:
                declarations += 1
            elif line == lines[index]:
                continue
            elif (t[:2] == ['(', 'neverallow'] and symbol in t[2:4]
                  and t[4:6] == ['(', 'process']):
                references.append(t)
            else:
                raise ValueError('Classification symbol used outside process assertions')
        if declarations != 1 or len(references) != uses:
            raise ValueError('Unexpected process assertion structure')
        if excluded == frozenset(('domain',)) and references[0] != [
                '(', 'neverallow', 'domain', symbol, '(', 'process', '(',
                'transition', 'dyntransition', ')', ')', ')']:
            raise ValueError('Unexpected transition assertion')
        members = ' '.join(sorted(excluded))
        edits[index] = (f'(typeattributeset {symbol} (not ({members} '
                        f'{TRANSIENT_ATTRIBUTE})))\n')
    return ''.join(edits.get(i, line) for i, line in enumerate(lines))
