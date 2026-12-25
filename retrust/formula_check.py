"""Independent deployment check over every indexed vendor/model and seven scenarios."""
import argparse
import collections
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sys

from . import cli, identity, index, score, weakness

SCENARIOS = {
    'reachable': dict(network_exposure='it_ot', interface='exposed', prerequisites='satisfiable', consequence='control', remediation='affected'),
    'on_the_internet': dict(network_exposure='internet_ot', interface='exposed', prerequisites='satisfiable', consequence='control', remediation='affected'),
    'vendor_access': dict(network_exposure='remote_vendor', interface='exposed', prerequisites='satisfiable', consequence='control', remediation='affected'),
    'minor_impact': dict(network_exposure='internet_ot', interface='exposed', prerequisites='satisfiable', consequence='minor', remediation='affected'),
    'verified_blocked': dict(network_exposure='ot_only', interface='blocked', prerequisites='satisfiable', consequence='safety', remediation='affected'),
    'unknown': dict(network_exposure=None, interface='unknown', prerequisites='unknown', consequence=None, remediation='unknown'),
    'unverified_fix': dict(network_exposure='it_ot', interface='exposed', prerequisites='satisfiable', consequence='safety', remediation='not_affected'),
}


# A version beyond any range this corpus publishes as "<x".
LATE_FIRMWARE = '99999'


# RT7 service-life threat floors, restated here rather than imported so a
# change to exposure.THREAT_FLOORS has to be made twice to pass.
FLOORS = {'wormable': .50, 'remote': .30, 'local': .15, 'physical': .05}
# RT9, restated for the same reason: a route in from outside raises only these.
ROUTES = {'it_ot': {'wormable': .60, 'remote': .40}, 'remote_vendor': {'wormable': .70, 'remote': .45},
          'internet_ot': {'wormable': .90, 'remote': .60}}


def floor(vector, network=None):
    """Access-profile floor read straight from the vector string, not via cvss.parse."""
    metrics = {}
    for part in (vector or '').strip().split('/'):
        key, _, value = part.partition(':')
        if value and not key.strip().upper().startswith('CVSS'):
            metrics[key.strip()] = value.strip().upper()
    av = metrics.get('AV')
    if av in ('L', 'P'):
        return FLOORS['local' if av == 'L' else 'physical']
    if av not in ('N', 'A'):
        return ROUTES.get(network, FLOORS)['wormable']  # unreadable vector: never lowers risk
    unauthenticated = metrics.get('PR', metrics.get('Au')) == 'N'
    hands_off = metrics.get('UI') not in ('R', 'A')
    profile = 'wormable' if av == 'N' and unauthenticated and hands_off else 'remote'
    return ROUTES[network][profile] if network in ROUTES and av == 'N' else FLOORS[profile]


def composite(assessment, weights, exposures):
    """S = prod(pillar ** normalised weight) for each exposure endpoint."""
    keys = {p.name: p.key for p in score.PILLARS}
    pillars = {keys[p.name]: p for p in assessment.pillars if p.name in keys}
    total = sum(weights[k] for k in keys.values())

    def level(key, exposure):
        if key == 'exposure':
            return exposure
        pillar = pillars.get(key)
        return pillar.score if pillar is not None and pillar.coverage > 0 else score.MISSING_PILLAR
    return [math.exp(math.fsum(weights[k] / total * math.log(max(1.0, level(k, exposure)))
                               for k in keys.values())) for exposure in exposures]


def validate_evidence_free(assessment, weights):
    """No risk evidence: VERIFY across exposure 1-100, low end as the headline.

    Two different products arrive here. One was identified and simply has no
    affected vulnerability on record -- often a vendor's fixed release -- and
    its range is real arithmetic to check. The other could not be identified at
    all, and carries no number to check: the range it used to carry came from
    the defaults alone, so it was the same figure for every unknown product and
    said nothing about any of them.
    """
    assert assessment.verdict == 'VERIFY' and assessment.provisional, ('verdict', assessment.verdict)
    assert assessment.evidence_free, 'evidence-free range not flagged'
    if not assessment.resolved:
        assert assessment.score is None and assessment.score_min is None \
            and assessment.score_max is None, ('unidentified yet scored', assessment.score)
        return
    assert assessment.score is not None, 'identified product left unscored'
    raw = composite(assessment, weights, (score.FLOOR, 100.0))
    for got, want in zip((assessment.score_min, assessment.score_max), raw):
        assert math.isclose(got, round(want, 1), abs_tol=1e-8), ('score', got, want)
    assert assessment.score == assessment.score_min


def validate_cleared(assessment, options, weights, bands, bundle_open=False):
    """Firmware outside every published range: exposure 100, scored, never floored."""
    assert assessment.exposure_min == assessment.exposure_max == 100, ('exposure', assessment.exposure_min)
    assert not assessment.evidence_free and assessment.cleared_count, 'cleared firmware not flagged'
    assert not assessment.gates, ('gated', assessment.gates)
    want = composite(assessment, weights, (100.0,))[0]
    if options.get('network_exposure') == 'internet_ot':
        want = min(want, bands[0][0] - .1)
    high = want = round(want, 1)
    if options.get('network_exposure') is None:
        want = round(min(want, bands[0][0] - .1), 1)
    assert assessment.score == assessment.score_min == want and assessment.score_max == high, ('score', assessment.score, want)
    assert assessment.provisional == (options.get('network_exposure') is None or bundle_open), 'provisional'
    expected = 'VERIFY' if assessment.provisional else next(label for threshold, label in bands if want >= threshold)
    assert assessment.verdict == expected, ('verdict', assessment.verdict, expected)


def validate(assessment, findings, options, weights, bands):
    """Calculate expected factors, exposure, geometric score and verdict independently."""
    if assessment.score is None:
        assert assessment.verdict == 'AVOID' and assessment.gates, ('unscored', assessment.verdict)
        return
    cleared = [f for f in findings if getattr(f, 'outside_range', False)]
    findings = [f for f in findings if not getattr(f, 'outside_range', False)]
    first = [f for f in findings if not f.third_party]
    own_record = first or [f for f in cleared if not f.third_party]
    # Once the vendor has advisories of its own, a component bundle never
    # becomes the measured set: it holds the verdict at VERIFY instead.
    bundle_open = bool(findings and not first and own_record)
    base = [] if bundle_open else first or findings
    internet = options.get('network_exposure') == 'internet_ot'
    network_unknown = options.get('network_exposure') is None
    if not base and cleared:
        validate_cleared(assessment, options, weights, bands, bundle_open)
        return
    if not base:
        validate_evidence_free(assessment, weights)
        return
    risks = {}
    exposed_critical = [False, False]       # [established, possible]
    for f in base:
        signal = [v for v in (1.0 if f.in_kev or f.ransomware else 0.0 if f.kev_available else None, f.lev, f.epss) if v is not None]
        low = max(signal, default=0.0)
        complete = f.kev_available and f.epss is not None
        threat = (low, low if low == 1 or complete else 1.0)
        if low < 1:
            minimum = floor(f.vector, options.get('network_exposure'))
            worst = floor(f.vector, 'internet_ot') if options.get('network_exposure') is None else minimum
            threat = (max(threat[0], minimum), max(threat[1], worst))
        wormable = floor(f.vector) == FLOORS['wormable']
        severity = 1.0 if f.cvss is None else min(1.0, max(0.0, f.cvss / 10))
        attack = (0.0, 0.0) if options['interface'] == 'blocked' else (0.0, 1.0) if options['interface'] == 'unknown' else (1.0, 1.0)
        h = {'control': .8, 'minor': .2, 'safety': 1.0}.get(options['consequence'])
        harm = (0.0, 1.0) if h is None else (h, h)
        applicable = (1.0, 1.0) if options['remediation'] == 'affected' or f.decided else (0.0, 1.0)
        if (internet or network_unknown) and wormable and severity >= .9:
            for side in (0, 1):
                exposed_critical[side] |= attack[side] * applicable[side] == 1
        z = [math.prod(values[side] for values in (threat, (severity, severity), attack, harm, applicable))
             for side in (0, 1)]
        previous = risks.setdefault(f.cve, [0.0, 0.0])
        previous[:] = [max(previous[i], z[i]) for i in (0, 1)]
    exposures = []
    for side in (1, 0):
        values = sorted((v[side] for v in risks.values()), reverse=True)
        r = min(1.0, sum(w * v for w, v in zip((1.0, .2, .1), values)))
        exposures.append(100.0 * (1.0 - r))
    for got, want in zip((assessment.exposure_min, assessment.exposure_max), exposures):
        assert math.isclose(got, want, abs_tol=1e-8), ('exposure', got, want)
    assert len(assessment.paths) == len(risks), 'duplicate or missing CVE group'
    for path in assessment.paths:
        expected = risks[path['cves'][0]]
        for got, want in zip((path['z_min'], path['z_max']), expected):
            assert math.isclose(got, want, abs_tol=1e-8), ('path', got, want)
    raw = composite(assessment, weights, exposures)
    unfixable = {f.cve for group in weakness.classify(base) if group.name in weakness.UNMITIGABLE for f in base if f.cve in group.cves and not f.fixed}
    prefer = bands[0][0]
    if unfixable or internet:
        raw = [min(value, prefer - .1) for value in raw]
    if network_unknown:         # the low end is the worst answer, the high end is not
        raw[0] = min(raw[0], prefer - .1)
        exposed_critical[0] = False
    # The low end answers for a flaw that may be open, the high end only for one that is.
    raw = [min(value, bands[1][0] - .1) if critical else value
           for value, critical in zip(raw, reversed(exposed_critical))]
    for got, want in zip((assessment.score_min, assessment.score_max), raw):
        assert math.isclose(got, round(want, 1), abs_tol=1e-8), ('score', got, want)
    assert assessment.score == assessment.score_min
    expected = 'AVOID' if assessment.gates else 'VERIFY' if assessment.provisional else next(label for threshold, label in bands if round(raw[0], 1) >= threshold)
    assert assessment.verdict == expected, ('verdict', assessment.verdict, expected)


def run(db='data/retrust.db', data_dir='data'):
    connection = index.connect_readonly(db)
    context = cli._context(data_dir)
    counts = collections.Counter()
    failures = []
    try:
        rows = connection.execute('SELECT MIN(vendor) vendor, MIN(name) name FROM product GROUP BY vendor_key, name_key ORDER BY vendor_key, name_key').fetchall()
        for row in rows:
            counts['products_checked'] += 1
            try:
                a, resolution, findings = cli._assess(connection, row['vendor'], row['name'], None, None, context=context, **SCENARIOS['reachable'])
                if not resolution.resolved:
                    assert not a.resolved, 'unresolved product reported as resolved'
                    validate_evidence_free(a, context['weights'])
                    counts['unresolved_products'] += 1
                    continue
                counts['resolved_products'] += 1
                validate(a, findings, SCENARIOS['reachable'], context['weights'], context['bands'])
                counts['assessments_checked'] += 1
                if a.score is None: counts['unscored_assessments'] += 1
                if a.evidence_free: counts['evidence_free_assessments'] += 1
                # A firmware past every "<x" range: exercises the cleared path,
                # where the published ranges rule out every recorded CVE.
                v, _, _ = cli._assess(connection, row['vendor'], row['name'], LATE_FIRMWARE, None,
                                      context=context, **SCENARIOS['reachable'])
                if v.inputs:
                    validate(v, v.inputs[0], SCENARIOS['reachable'], context['weights'], context['bands'])
                    counts['assessments_checked'] += 1
                    if v.cleared_count: counts['cleared_firmware_assessments'] += 1
                if not a.inputs: continue
                fs, advisories, certificates, gates, vendor_key = a.inputs
                for name, options in list(SCENARIOS.items())[1:]:
                    result = score.assess(a.product, fs, advisories, certificates=certificates, screening_gates=gates,
                                          vendor_key=vendor_key, weights=context['weights'], bands=context['bands'], **options)
                    validate(result, fs, options, context['weights'], context['bands'])
                    counts['assessments_checked'] += 1
                    if result.score is None: counts['unscored_assessments'] += 1
            except Exception as error:
                counts['failures'] += 1
                if len(failures) < 30: failures.append(dict(vendor=row['vendor'], product=row['name'], error=repr(error)))
            if counts['products_checked'] % 2000 == 0:
                print(f"Formula check: {counts['products_checked']}/{len(rows)} products; {counts['failures']} failures", flush=True)
        assert counts['products_checked'] > 0, 'empty product index'
        return dict(passed=not counts['failures'], model_version=score.SCORING_VERSION,
                    source_build=identity.build_fingerprint(), data_fingerprint=identity.data_fingerprint(connection, data_dir),
                    checked_at=datetime.now(timezone.utc).isoformat(), counts=dict(counts), failures=failures,
                    scope='Every indexed vendor/model; reachable, on the Internet, open to vendor access, minor impact, verified blocked, unknown and unverified-fix scenarios, plus a late firmware that clears every published range. Evidence-free products are checked as full-range VERIFY; unidentified ones are checked to carry no score at all. Arithmetic consistency, not predictive accuracy.')
    finally:
        connection.close()
        context['screening'].close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', default='data/retrust.db')
    parser.add_argument('--data', default='data')
    parser.add_argument('--output', default='data/formula-validation.json')
    args = parser.parse_args()
    result = run(args.db, args.data)
    Path(args.output).write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2), flush=True)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
