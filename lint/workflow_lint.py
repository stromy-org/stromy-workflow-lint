#!/usr/bin/env python3
"""Run pinned offline workflow analyzers with exact finding holds.

A hold is valid while its finding matches the exact held source, diagnostic, count and
tool versions. Its `expires` is a REVIEW date: once it has passed the hold is reported
in `reviews_due` and annotated, and the verdict does not change. The clock reminds;
only a change to the held code, or a decision that removes the hold, turns the lint red.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml
from workflow_yaml import UniqueLoader

ROOT = Path(__file__).resolve().parents[1]
CI_INPUTS = ('.github/workflows/**', '.github/actions/**', 'scripts/ci/workflow-lint-baseline.json',
             'scripts/workflow_lint.py', 'scripts/workflow_yaml.py', 'scripts/action_pins.py',
             'scripts/ci/install-workflow-lint.sh')
VERSIONS = {'actionlint': '1.7.12', 'zizmor': '1.30.1', 'shellcheck': '0.11.0'}
BUNDLE_FILES = {'workflow_lint.py': 'scripts/workflow_lint.py',
                'workflow_yaml.py': 'scripts/workflow_yaml.py',
                'install-workflow-lint.sh': 'scripts/ci/install-workflow-lint.sh'}
BUNDLE_MANIFEST = 'workflow-lint-bundle.json'


def bundle_source(source_sha, *, root=ROOT):
    if not isinstance(source_sha, str) or not re.fullmatch(r'[a-f0-9]{40}', source_sha):
        raise ValueError('bundle source must be an immutable commit')
    result = {}
    for name, path in BUNDLE_FILES.items():
        proof = subprocess.run(['git', '-C', str(root), 'show', source_sha + ':' + path],
                               capture_output=True, timeout=10, check=False)
        if proof.returncode or not proof.stdout or len(proof.stdout) > 512_000:
            raise ValueError('canonical bundle source unavailable: ' + path)
        result[name] = proof.stdout
    return result


def check_bundle(path, *, canonical=None):
    manifest_path = path / BUNDLE_MANIFEST
    if manifest_path.is_symlink() or manifest_path.stat().st_size > 16_000:
        raise ValueError('bundle manifest escapes bounds')
    data = json.loads(manifest_path.read_text())
    if (not isinstance(data, dict) or set(data) != {'schema_version', 'source_sha', 'files'}
            or data['schema_version'] != 1 or not isinstance(data['source_sha'], str)
            or not re.fullmatch(r'[a-f0-9]{40}', data['source_sha'])
            or not isinstance(data['files'], dict) or set(data['files']) != set(BUNDLE_FILES)):
        raise ValueError('bundle closure unavailable')
    expected = bundle_source(data['source_sha']) if canonical else None
    for name, digest_value in data['files'].items():
        file = path / name
        if (file.is_symlink() or file.stat().st_size > 512_000
                or not re.fullmatch(r'[a-f0-9]{64}', str(digest_value))):
            raise ValueError('bundle file escapes bounds')
        raw = file.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest_value or expected and raw != expected[name]:
            raise ValueError('bundle source drift: ' + name)
    return data['source_sha']


def emit_bundle(path, source_sha):
    content = bundle_source(source_sha)
    if path.is_symlink():
        raise ValueError('bundle destination is a symlink')
    path.mkdir(parents=True, exist_ok=True)
    if (path / BUNDLE_MANIFEST).is_symlink():
        raise ValueError('bundle manifest destination is a symlink')
    for name, raw in content.items():
        target = path / name
        if target.is_symlink():
            raise ValueError('bundle destination file is a symlink')
        target.write_bytes(raw)
    (path / 'install-workflow-lint.sh').chmod(0o755)
    data = {'schema_version': 1, 'source_sha': source_sha,
            'files': {name: hashlib.sha256(raw).hexdigest() for name, raw in content.items()}}
    (path / BUNDLE_MANIFEST).write_text(json.dumps(data, indent=2) + '\n')
    check_bundle(path, canonical=True)


def digest(value):
    def normalize(item):
        if isinstance(item, dict):
            pairs = [[normalize(key), normalize(child)] for key, child in item.items()]
            return {'mapping': sorted(pairs, key=lambda pair: json.dumps(pair[0], sort_keys=True))}
        if isinstance(item, (list, tuple)):
            return [normalize(child) for child in item]
        if item is None or isinstance(item, (str, int, float, bool)):
            return item
        raise TypeError('source scalar type unavailable')

    raw = json.dumps(normalize(value), sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def source(root, name):
    path = root / name
    if (not name.startswith(('.github/workflows/', '.github/actions/'))
            or path.is_symlink() or not path.resolve().is_relative_to(root.resolve())):
        raise ValueError('finding source escapes native callable inputs')
    if path.stat().st_size > 512_000:
        raise ValueError('native callable source exceeds bound')
    return yaml.load(path.read_text(), Loader=UniqueLoader)


def ref_free(node):
    """Drop remote `uses:` refs so an action bump does not re-key unrelated holds.

    The action identity stays; only `@<ref>` goes. Local and docker refs are kept.
    """
    if isinstance(node, dict):
        return {key: (value.rsplit('@', 1)[0] if key == 'uses' and isinstance(value, str)
                      and '@' in value and not value.startswith(('./', 'docker://'))
                      else ref_free(value)) for key, value in node.items()}
    if isinstance(node, list):
        return [ref_free(child) for child in node]
    return node


#: Audits whose subject is the pinned ref or its version comment, so a bump is a
#: new review. Every other audit judges the step, trigger or permissions, and its
#: hold survives a Dependabot bump. Re-classify when VERSIONS['zizmor'] moves.
REF_JUDGING_RULES = frozenset({
    'unpinned-uses', 'impostor-commit', 'ref-confusion', 'known-vulnerable-actions',
    'stale-action-refs', 'ref-version-mismatch', 'forbidden-uses', 'unpinned-images'})
USES_LINE = re.compile(r'''(?m)^(\s*(?:-\s+)?uses:\s*['"]?)([^\s'"#]+?)@[^\s'"#]+(['"]?)[ \t]*(?:#[^\n]*)?$''')


def ref_free_text(text):
    """Drop `@<ref>` and its `# version` comment from quoted `uses:` source lines."""
    def strip(match):
        if match.group(2).startswith(('./', 'docker://')):
            return match.group(0)
        return match.group(1) + match.group(2) + match.group(3)
    return USES_LINE.sub(strip, text)


BARE_USES = re.compile(r'[^\s@#\'"]+@[^\s#\'"]+')


def ref_free_uses(location, text):
    """Like ref_free_text, plus the bare `owner/repo@ref` zizmor quotes for some `uses:` keys.

    A job-level reusable-workflow call and a `github-app` step quote the value
    alone, with no `uses:` prefix for USES_LINE to match.
    """
    if location['symbolic']['route']['route'][-1:] == [{'Key': 'uses'}] and BARE_USES.fullmatch(text):
        return ref_free({'uses': text})['uses']
    return ref_free_text(text)


def step_identity(siblings, index):
    """A list item's stable key: its unique step `id`, else its unique `name`.

    Keying by position re-keyed every hold below an inserted step (2026-10-14:
    eight satellites re-keyed by hand after one template step was added). An
    item with neither, or a name its siblings share, keeps its position.
    """
    item = siblings[index]
    if isinstance(item, dict):
        for field in ('id', 'name'):
            value = item.get(field)
            if isinstance(value, str) and value and sum(
                    isinstance(other, dict) and other.get(field) == value for other in siblings) == 1:
                return {'Step': {field: value}}
    return None


def z_finding(root, item, *, legacy=None):
    if not isinstance(item, dict) or item.get('ignored') is not False:
        raise ValueError('zizmor finding unavailable or ignored')
    locs = item['locations']
    if not isinstance(locs, list) or not locs:
        raise ValueError('zizmor finding location unavailable')
    primary = locs[0]['symbolic']
    name = primary['key']['Local']['verbatim_path']
    route = primary['route']['route']
    value = source(root, name)
    enclosing_step = None
    stable = []
    for part in route:
        if set(part) == {'Key'}:
            key = part['Key']
            # PyYAML's YAML 1.1 loader represents the Actions `on` key as True.
            value = value[key if key in value else True if key == 'on' else key]
            stable.append(part)
        elif set(part) == {'Index'} and type(part['Index']) is int:
            stable.append(step_identity(value, part['Index']) or part)
            value = value[part['Index']]
            enclosing_step = value
        else:
            raise ValueError('unknown zizmor route component')
    fragment = enclosing_step if enclosing_step is not None else value
    raw_diagnostic = [(loc['symbolic']['annotation'], loc['concrete']['feature']) for loc in locs]
    # A ref-judging audit is re-reviewed on every bump. Any other audit judges the
    # step, trigger or permissions, so its fragment AND the source text zizmor
    # quotes for each location (secondary ones included) drop `uses:` refs. A
    # job-level reusable-workflow `uses:` has no enclosing step: its fragment is
    # the bare value, so it is stripped as that key's value.
    judges_ref = item['ident'] in REF_JUDGING_RULES
    on_uses = bool(route) and route[-1] == {'Key': 'uses'}
    subject = ref_free({'uses': fragment})['uses'] if on_uses and isinstance(fragment, str) else ref_free(fragment)
    finding = {'tool': 'zizmor', 'rule': item['ident'], 'path': name,
               'route': stable, 'severity': item['determinations']['severity'],
               'fragment_sha256': digest(fragment if judges_ref else subject),
               'diagnostic_sha256': digest(raw_diagnostic if judges_ref else
                                           [(note, ref_free_uses(loc, text))
                                            for loc, (note, text) in zip(locs, raw_diagnostic, strict=True)])}
    if legacy is not None:
        # Holds keyed by an earlier scheme still match until re-keyed: positional
        # routes, ref-bearing fragments, ref-bearing quoted source, and the
        # line-only ref stripping that left a bare `owner/repo@ref` value keyed.
        raw = {**finding, 'diagnostic_sha256': digest(raw_diagnostic), 'fragment_sha256': digest(fragment)}
        located = {**raw, 'fragment_sha256': digest(fragment if on_uses else ref_free(fragment))}
        lined = {**finding, 'fragment_sha256': digest(fragment if judges_ref else ref_free(fragment)),
                 'diagnostic_sha256': digest(raw_diagnostic if judges_ref else
                                             [(note, ref_free_text(text)) for note, text in raw_diagnostic])}
        forms = [digest({**form, 'route': each}) for form in (lined, located, raw) for each in (stable, route)]
        legacy[digest(finding)] = [form for form in dict.fromkeys(forms) if form != digest(finding)]
    return finding


def admitted_channel_finding(root, item, policy_root, *, mismatch=None):
    """Recognize only zizmor's finding on the protected private CI channel.

    The caller opts in from the pinned private reusable workflow. Public bundle
    callers never opt in, and an unadmitted channel remains a hard NOT-RUN.
    """
    if not isinstance(item, dict) or item.get('ident') != 'unpinned-uses':
        return False
    if item.get('ignored') is not False:
        raise ValueError('zizmor finding unavailable or ignored')
    locations = item.get('locations')
    if not isinstance(locations, list):
        raise ValueError('channel finding locations unavailable')
    try:
        uses = [loc for loc in locations if isinstance(loc, dict)
                and isinstance(loc.get('symbolic'), dict) and loc['symbolic'].get('kind') == 'Primary'
                and loc['symbolic'].get('route', {}).get('route', [])[-1:] == [{'Key': 'uses'}]]
        if len(uses) != 1:
            return False
        location = uses[0]
        name = location['symbolic']['key']['Local']['verbatim_path']
        route = location['symbolic']['route']['route']
        value = source(root, name)
        for part in route:
            if set(part) == {'Key'} and isinstance(value, dict):
                key = part['Key']
                value = value[key if key in value else True if key == 'on' else key]
            elif set(part) == {'Index'} and isinstance(value, list) and type(part['Index']) is int:
                value = value[part['Index']]
            else:
                raise ValueError('channel finding route unavailable')
        if not isinstance(value, str) or location['concrete']['feature'] != value:
            raise ValueError('channel finding source mismatch')
    except (AttributeError, IndexError, KeyError, TypeError) as exc:
        raise ValueError('channel finding location unavailable') from exc
    try:
        from action_pins import channel_admission, classify, is_channel_call
    except ImportError as exc:
        raise ValueError('private CI channel policy unavailable') from exc

    ref = classify(value)
    if ref.ref == 'ci-canary':
        # ORG-PLAN-557 C11: the consumer and the resolved ci-canary SHA come from
        # the calling run (GITHUB_REPOSITORY; CI_CANARY_SHA = the callable's own
        # job_workflow_sha), the records from the pinned policy mount.
        import rollout_lanes

        edge = {'source': ref.repository, 'kind': ref.kind, 'ref': ref.ref, 'action_path': ref.path,
                'consumer': os.environ.get('GITHUB_REPOSITORY')}
        checked = os.environ.get('CI_CANARY_SHA', '')
        policy_root = Path(policy_root)
        if rollout_lanes.canary_channel_edge(edge, root=policy_root, canary_sha=checked):
            return True
        if mismatch is not None and re.fullmatch(r'[0-9a-f]{40}', checked):
            recorded = rollout_lanes.record_current_sha(policy_root, ref.repository)
            if recorded and recorded != checked and rollout_lanes.canary_channel_edge(
                    edge, root=policy_root, canary_sha=recorded):
                mismatch.append((checked, recorded))
        return False
    if not is_channel_call(ref.repository, ref.kind, ref.path, ref.ref):
        return False
    if not channel_admission(policy_root, ref.repository):
        raise ValueError('private CI channel admission unavailable')
    return True


def a_finding(root, item, *, legacy=None):
    if item['kind'] != 'shellcheck':
        # Native syntax, expression and actionlint semantic errors have no holds.
        raise ValueError('unwaivable actionlint finding: ' + item['message'])
    name = item['filepath']
    path = root / name
    source(root, name)
    document = yaml.compose(path.read_text())
    matches = []

    def visit(node, route=(), stable=()):
        if isinstance(node, yaml.MappingNode):
            if any(key.value == 'run' and key.start_mark.line == item['line'] - 1 for key, _ in node.value):
                matches.append((route, stable, yaml.serialize(node)))
            for key, value in node.value:
                visit(value, route + (key.value,), stable + (key.value,))
        elif isinstance(node, yaml.SequenceNode):
            siblings = [{key.value: value.value for key, value in child.value
                         if isinstance(value, yaml.ScalarNode) and key.value in {'id', 'name'}}
                        if isinstance(child, yaml.MappingNode) else None for child in node.value]
            for index, value in enumerate(node.value):
                visit(value, route + (index,), stable + (step_identity(siblings, index) or index,))

    visit(document)
    if len(matches) != 1:
        raise ValueError('ambiguous actionlint step location')
    route, stable, text = matches[0]
    code = re.search(r'\bSC\d+\b', item['message'])
    if code is None:
        raise ValueError('shellcheck rule unavailable')
    finding = {'tool': 'actionlint', 'rule': code.group(), 'path': name,
               'route': list(stable), 'severity': 'reported',
               'fragment_sha256': digest(text), 'diagnostic_sha256': digest(item['message'])}
    if legacy is not None and list(route) != list(stable):
        legacy[digest(finding)] = [digest({**finding, 'route': list(route)})]
    return finding


def assess(findings, baseline, *, now=None, aliases=None):
    return match(findings, baseline, now=now, aliases=aliases)[0]


def match(findings, baseline, *, now=None, aliases=None):
    """Counts plus each hold's unmatched remainder, keyed by its finding digest."""
    now = now or datetime.now(UTC)
    if (not isinstance(baseline, dict) or set(baseline) != {'schema_version', 'versions', 'holds'}
            or baseline['schema_version'] != 1 or baseline['versions'] != VERSIONS
            or not isinstance(baseline['holds'], list)):
        raise ValueError('lint baseline schema/version unavailable')
    expected = Counter()
    for hold in baseline['holds']:
        if set(hold) != {'finding', 'count', 'owner', 'backlog_ref', 'reason', 'expires'}:
            raise ValueError('invalid lint hold fields')
        finding = hold['finding']
        if (not isinstance(finding, dict) or set(finding) != {'tool', 'rule', 'path', 'route', 'severity', 'fragment_sha256', 'diagnostic_sha256'}
                or finding['tool'] not in {'actionlint', 'zizmor'} or not isinstance(finding['route'], list)
                or not re.fullmatch(r'[0-9a-f]{64}', str(finding['fragment_sha256']))
                or not re.fullmatch(r'[0-9a-f]{64}', str(finding['diagnostic_sha256']))
                or type(hold['count']) is not int or not 1 <= hold['count'] <= 10
                or any(not isinstance(hold[key], str) or not hold[key].strip() for key in ('owner', 'reason', 'backlog_ref'))
                or '*' in str(finding['path']) or '*' in str(finding['rule'])):
            raise ValueError('lint hold is not a scoped finding')
        # The review date is validated as written, never as a fuse: a date that has passed
        # is a reminder (reviews_due), because a verdict that flips with the calendar reddens
        # an unchanged repository and holds every unrelated merge in it. The 31-day bound
        # can only refuse a hand edit; the passage of time moves a date nearer, never past it.
        expires = datetime.fromisoformat(hold['expires'])
        if expires.tzinfo is None or expires > now.replace(microsecond=0) + timedelta(days=31):
            raise ValueError('lint hold review date has no timezone or exceeds 31 days')
        key = digest(finding)
        if key in expected:
            raise ValueError('duplicate lint hold')
        expected[key] = hold['count']
    remaining, new, held = Counter(expected), 0, 0
    for finding in findings:
        key = digest(finding)
        for candidate in (key, *(aliases or {}).get(key, ())):
            if candidate is not None and remaining[candidate] > 0:
                remaining[candidate] -= 1
                held += 1
                break
        else:
            new += 1
    return {'new': new, 'stale': sum(remaining.values()), 'held': held}, remaining


def reviews_due(baseline, *, now=None):
    """Holds whose review date has passed, oldest first. A reminder, never a verdict.

    Call it on a baseline `match()` has validated. The review lane
    (scripts/lint_hold_renewal.py) routes these to their owner; this checker only names them."""
    now = now or datetime.now(UTC)
    due = [{'tool': hold['finding']['tool'], 'rule': hold['finding']['rule'], 'path': hold['finding']['path'],
            'severity': hold['finding']['severity'], 'backlog_ref': hold['backlog_ref'],
            'review_by': hold['expires']}
           for hold in baseline['holds'] if datetime.fromisoformat(hold['expires']) <= now]
    return sorted(due, key=lambda row: (datetime.fromisoformat(row['review_by']), row['path'], row['rule']))


def alias_collisions(findings, baseline, aliases):
    """Holds more than one distinct finding could claim, exactly or through an alias.

    A prune trusts each match; a hold two different findings can reach is not
    an exact identity, so it is never pruned or decremented on that guess.
    """
    held = {digest(hold['finding']) for hold in baseline['holds']}
    claims = {}
    for finding in findings:
        key = digest(finding)
        for candidate in (key, *aliases.get(key, ())):
            if candidate in held:
                claims.setdefault(candidate, set()).add(key)
    return sorted(key for key, owners in claims.items() if len(owners) > 1)


def prune(baseline, remaining):
    """Drop holds whose findings all vanished; decrement partly matched ones. Removal only."""
    removed, decremented, kept = [], [], []
    for hold in baseline['holds']:
        gone = remaining[digest(hold['finding'])]
        if gone == hold['count']:
            removed.append(hold['finding'])
            continue
        if gone:
            decremented.append({'finding': hold['finding'], 'from': hold['count'], 'to': hold['count'] - gone})
            hold['count'] -= gone
        kept.append(hold)
    baseline['holds'] = kept
    return {'removed': removed, 'decremented': decremented}


def write_atomic(path, data):
    """Replace a baseline in one rename from a same-directory temporary file."""
    if path.is_symlink():
        raise ValueError('lint baseline is a symlink')
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.', suffix='.tmp')
    try:
        with os.fdopen(fd, 'w') as handle:
            handle.write(json.dumps(data, indent=2) + '\n')
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def rekey(findings, baseline, aliases):
    """Rewrite holds still keyed by a legacy form (position-keyed route,
    ref-bearing fragment or ref-bearing quoted source); nothing else changes."""
    current = {old: finding for finding in findings
               for old in aliases.get(digest(finding), ()) if old != digest(finding)}
    changed = 0
    for hold in baseline['holds']:
        replacement = current.get(digest(hold['finding']))
        if replacement is not None:
            hold['finding'] = dict(sorted(copy.deepcopy(replacement).items()))
            changed += 1
    return changed


def run(command, *, root, seconds=60):
    completed = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=seconds, check=False)
    if len(completed.stdout.encode()) > 8 * 1024 * 1024:
        raise ValueError('lint output exceeds bound')
    return completed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--channel-policy-root', type=Path,
                        help='trusted live control-plane records for the private ci-stable callable')
    parser.add_argument('--refusal-output', type=Path, help='private callable refusal artifact')
    parser.add_argument('--source-sha', help='require the lint root to match this reviewed commit')
    parser.add_argument('--rekey-baseline', action='store_true',
                        help='rewrite holds keyed by a legacy form (step position, ref-bearing fragment), then assess')
    parser.add_argument('--prune-stale', action='store_true',
                        help='only when no finding is new: drop holds whose findings vanished and decrement '
                             'partly matched ones, atomically; never adds or changes a hold')
    args = parser.parse_args(argv)
    result = {'status': 'NOT-RUN', 'coverage': 'offline-native-workflows-and-actions', 'reason': '', 'findings': []}
    try:
        local_bundle = Path(__file__).resolve().parent
        if (local_bundle / BUNDLE_MANIFEST).exists():
            check_bundle(local_bundle)
            if args.channel_policy_root:
                raise ValueError('public lint bundle cannot admit the private CI channel')
        workflows = sorted(args.root.glob('.github/workflows/*.y*ml'))
        if args.source_sha:
            proof = run(['git', 'rev-parse', 'HEAD'], root=args.root, seconds=10)
            if (not re.fullmatch(r'[0-9a-f]{40}', args.source_sha)
                    or proof.returncode or proof.stdout.strip() != args.source_sha):
                raise ValueError('native lint source differs from reviewed commit')
            result['source_sha'] = args.source_sha
        actions = sorted(args.root.glob('.github/actions/**/action.y*ml'))
        if not workflows:
            raise ValueError('no native workflows; render before linting')
        files = [str(path.relative_to(args.root)) for path in workflows + actions]
        for name in files:
            source(args.root, name)
        for tool, version in VERSIONS.items():
            proof = run([tool, '-version' if tool == 'actionlint' else '--version'], root=args.root, seconds=10)
            if proof.returncode or not re.search(r'(?<![\d.])v?' + re.escape(version) + r'(?![\d.])', proof.stdout):
                raise ValueError(tool + ' pinned version unavailable')
        a = run(['actionlint', '-oneline', '-format', '{{json .}}', *files[:len(workflows)]], root=args.root)
        z = run(['zizmor', '--offline', '--no-config', '--no-ignores', '--strict-collection',
                 '--format=json', *files], root=args.root)
        if a.returncode not in {0, 1} or z.returncode not in {0, 11, 12, 13, 14}:
            raise ValueError('lint tool failed collection/execution')
        a_items, z_items = json.loads(a.stdout), json.loads(z.stdout)
        if not isinstance(a_items, list) or not isinstance(z_items, list):
            raise TypeError('lint output shape unavailable')
        aliases = {}
        admitted = 0
        retained = []
        mismatches = []
        other_findings = []
        for item in z_items:
            finding = z_finding(args.root, item, legacy=aliases)
            mismatch = []
            if args.channel_policy_root and admitted_channel_finding(
                    args.root, item, args.channel_policy_root, mismatch=mismatch if args.refusal_output else None):
                admitted += 1
            else:
                retained.append(finding)
                if mismatch:
                    mismatches.extend(mismatch)
                else:
                    other_findings.append(finding)
        findings = ([a_finding(args.root, item, legacy=aliases) for item in a_items]
                    + retained)
        if args.channel_policy_root:
            result['channel_admitted'] = admitted
        if a.returncode == 1 and not a_items or z.returncode != 0 and not z_items:
            raise ValueError('failed lint tool supplied no findings')
        baseline = args.baseline or args.root / 'scripts/ci/workflow-lint-baseline.json'
        data = json.loads(baseline.read_text())
        if args.prune_stale:
            counts, _ = match(findings, data, aliases=aliases)  # validate before any change
            collided = alias_collisions(findings, data, aliases)
            if collided:
                raise ValueError('alias collision: %d hold(s) reachable by more than one finding' % len(collided))
            if counts['new']:
                # A new or changed finding needs review; nothing is removed beside it.
                result['pruned'] = {'written': False, 'reason': '%d new finding(s) need review' % counts['new']}
            else:
                pending = copy.deepcopy(data)
                if args.rekey_baseline:
                    result['rekeyed'] = rekey(findings, pending, aliases)
                _, remaining = match(findings, pending, aliases=aliases)
                result['pruned'] = {'written': False, **prune(pending, remaining)}
                if pending != data:
                    write_atomic(baseline, pending)
                    result['pruned']['written'] = True
                data = pending
        elif args.rekey_baseline:
            assess(findings, data, aliases=aliases)  # validate before writing
            result['rekeyed'] = rekey(findings, data, aliases)
            write_atomic(baseline, data)
        counts = assess(findings, data, aliases=aliases)
        result.update(status='FINDING' if counts['new'] or counts['stale'] else 'PASS', findings=findings, counts=counts, files=len(files))
        result['reviews_due'] = reviews_due(data)
        for row in result['reviews_due'][:20]:
            print('::warning file=%s::Accepted lint finding %s %s is past its review date (%s, %s). '
                  'The held code is unchanged, so this run is not affected.'
                  % (row['path'], row['tool'], row['rule'], row['review_by'][:10], row['backlog_ref']))
        if (result['status'] == 'FINDING' and args.refusal_output and len(set(mismatches)) == 1
                and not args.prune_stale and not args.rekey_baseline):
            # The same baseline must pass with only the SHA-refused findings removed.
            others = findings[:len(a_items)] + other_findings
            remaining = assess(others, data, aliases=aliases)
            if remaining['new'] == remaining['stale'] == 0:
                checked, recorded = mismatches[0]
                evidence = {'schema': 1, 'check': 'workflow_lint.admitted_channel_finding',
                            'repo': os.environ['GITHUB_REPOSITORY'], 'code_sha': os.environ['GITHUB_SHA'],
                            'run': int(os.environ['GITHUB_RUN_ID']), 'attempt': int(os.environ['GITHUB_RUN_ATTEMPT']),
                            'job': os.environ.get('SUITE_EVIDENCE_JOB') or 'checks',
                            'checked_sha': checked, 'recorded_sha': recorded}
                with args.refusal_output.open('x') as handle:
                    json.dump(evidence, handle)
                with open(os.environ['GITHUB_OUTPUT'], 'a') as outputs:
                    print(f'refusal={args.refusal_output}', file=outputs)
        if result['status'] == 'FINDING':
            print('Lint findings changed; review the exact holds and native source.')
            for finding in findings:
                print(finding['tool'] + ': ' + finding['path'] + ': ' + finding['rule'])
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired, yaml.YAMLError) as exc:
        result['reason'] = str(exc)[:300]
    if args.report:
        args.report.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'findings'}))
    return 0 if result['status'] == 'PASS' else 1 if result['status'] == 'FINDING' else 3


if __name__ == '__main__':
    raise SystemExit(main())
