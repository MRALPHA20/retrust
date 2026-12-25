"""Network context is a main input; verified paths determine reachability."""

from html.parser import HTMLParser
import pytest
from retrust import exposure, report, score, serve
from retrust.match import Finding

VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


def finding(**kwargs):
    values = dict(cve='CVE-2026-0001', advisory_id='A', cvss=7, cwe='CWE-125',
                  epss=.12, lev=.6, in_kev=False, ransomware=False,
                  version_range='<2.0', decided=True, remediation='vendor_fix', vector=VECTOR)
    values.update(kwargs)
    return Finding(**values)


def test_topology_is_not_a_fractional_discount():
    values = {network: score.assess('PLC', [finding(lev=.01)], network_exposure=network,
                                    consequence='control', interface='exposed').score
              for network in score.NETWORK_EXPOSURES}
    # Isolation earns nothing; a route in only ever costs, and more the more open it is.
    assert values['isolated'] == values['ot_only'] > values['it_ot'] \
        > values['remote_vendor'] > values['internet_ot']
    assert 'network_exposure' not in score.DEFAULT_WEIGHTS


def test_unknown_context_requires_verification_even_with_resolved_factors():
    result = score.assess('PLC', [finding()], consequence='control', interface='exposed')
    assert result.verdict == 'VERIFY'
    # Matched on meaning, not wording: the item must point the reader at the
    # question that closes it, whatever that question is currently called.
    question = 'Network exposure'
    assert any(question in item for item in result.verification)


def test_only_confirmed_access_changes_a():
    f = finding()
    assert exposure.reach_bounds(f, 'unknown', 'isolated').values() == [0, 1]
    assert exposure.reach_bounds(f, 'exposed', 'isolated').values() == [1, 1]
    assert exposure.reach_bounds(f, 'blocked', 'internet_ot').values() == [0, 0]


def test_topology_alone_cannot_complete_an_assessment():
    for network in score.NETWORK_EXPOSURES:
        result = score.assess('PLC', [finding()], network_exposure=network)
        assert result.verdict == 'VERIFY'
        assert result.score_min < result.score_max


def test_network_exposure_rejects_unknown_values():
    with pytest.raises(ValueError, match='network exposure'):
        score.assess('PLC', [finding()], network_exposure='public')


class Fields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.details = 0
        self.hidden_fields = []
        self.fields = []

    def handle_starttag(self, tag, attrs):
        if tag == 'details':
            self.details += 1
        if tag == 'select':
            name = dict(attrs).get('name')
            self.fields.append(name)
            if self.details:
                self.hidden_fields.append(name)

    def handle_endtag(self, tag):
        if tag == 'details':
            self.details -= 1


@pytest.mark.parametrize('network', list(score.NETWORK_EXPOSURES))
def test_network_and_reachability_are_main_form_inputs(network):
    form = serve._score_form('', '', '', network_exposure=network)
    fields = Fields()
    fields.feed(form)
    # The connection is always in view. The other questions share one fold,
    # whose title counts the ones still unanswered.
    assert 'network_exposure' in fields.fields and 'network_exposure' not in fields.hidden_fields
    for name in ('interface', 'prerequisites', 'consequence', 'remediation'):
        assert name in fields.hidden_fields
    assert '4 more questions that can change the score' in form
    assert '<details open><summary>3 more questions' in serve._score_form(
        '', '', '', network_exposure=network, interface='exposed')
    assert f'value="{network}" selected' in form
    # The form must tell a buyer which network answer counts, and which way.
    assert 'Internet-facing equipment scores lowest' in form
    assert 'Unknown assumes the worst' in form


def test_report_does_not_claim_topology_is_a_numeric_input():
    result = score.assess('PLC', [finding()], network_exposure='ot_only')
    markup = report._pillar_table(result, score.DEFAULT_WEIGHTS)
    assert score.NETWORK_EXPOSURES['ot_only'][0] in markup
    assert 'Context only' in markup
    assert report.FEEDS_EXPOSURE == {'Exploitation'}


def test_verified_block_narrows_the_range_without_changing_firmware_status():
    f = finding(decided=False)
    result = score.assess('PLC', [f], network_exposure='ot_only', interface='blocked')
    assert result.exposure_min == result.exposure_max == 100
    assert result.paths[0]['inputs'][0]['factors']['U'] == [0, 1]
    # The block resolved every z, so this verdict is banded -- and a banded
    # verdict that rests on a dropdown must say so on its face, naming the
    # assertion and what the evidence said alone.
    assert result.verdict not in ("VERIFY", "NOT ASSESSED")
    assert result.assertions == [
        f'attack reachability: {exposure.INTERFACES["blocked"][0]}']
    strong = next(n for n in result.notes if 'rests on operator assertions' in n)
    assert 'On the published evidence alone' in strong


def test_an_assertion_banded_verdict_names_its_assertions():
    """The RT3 clamp is gone by design; attribution is what replaced it.

    Measured before the clamp was removed: favourable declarations promoted
    96% of VERIFY products straight to PREFER. The verdict may band on an
    operator's answers -- the spec says a verified block is A=0 -- but the
    dependency must be visible in the assessment itself, with the
    evidence-only range beside it, so no reviewer has to diff two runs to
    discover a dropdown decided the band.
    """
    f = finding(decided=False)
    banded = score.assess('PLC', [f], network_exposure='it_ot', interface='blocked')
    assert banded.assertions and any('rests on' in n for n in banded.notes)
    # Evidence-only assessments carry no assertion attribution.
    alone = score.assess('PLC', [f], network_exposure='it_ot')
    assert alone.verdict == 'VERIFY' and alone.assertions == []
    # VERIFY with declarations keeps the soft note, not the strong one.
    partial = score.assess('PLC', [f], consequence='control')
    assert partial.verdict == 'VERIFY'
    assert any('operator-reported' in n for n in partial.notes)
    assert not any('rests on operator assertions' in n for n in partial.notes)


ANSWERS = dict(interface='exposed', prerequisites='satisfiable', remediation='affected')


def _on(network, findings, **answers):
    return score.assess('PLC', findings, network_exposure=network, **dict(ANSWERS, **answers))


@pytest.mark.parametrize('vector,floor', [
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', .90),
    ('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', .60),
    ('CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', .30),
    ('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', .15),
    ('CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', .05),
    ('', .90)])
def test_an_internet_route_raises_only_flaws_it_can_carry(vector, floor):
    f = finding(vector=vector, epss=.01, lev=.01)
    assert exposure.threat_floor(f, 'internet_ot') == floor
    for network in (None, 'isolated', 'ot_only', 'it_ot', 'remote_vendor'):
        assert exposure.threat_floor(f, network) <= floor


@pytest.mark.parametrize('consequence', list(score.CONSEQUENCES))
def test_critical_flaw_on_the_internet_is_avoid_whatever_the_consequence(consequence):
    """RT8 read CONDITIONAL or PREFER here, identical to an isolated network."""
    result = _on('internet_ot', [finding(cvss=9.8)], consequence=consequence)
    assert result.verdict == 'AVOID' and result.score == result.score_max < 60


def test_a_small_flaw_on_the_internet_is_never_preferred():
    f = finding(cvss=3.1, epss=.01, lev=.01, vector='CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N')
    assert _on('isolated', [f], consequence='minor').verdict == 'PREFER'
    result = _on('internet_ot', [f], consequence='minor')
    assert result.verdict == 'CONDITIONAL' and result.score < 80
    assert any('directly reachable from the Internet' in note for note in result.notes)
    assert any('Direct Internet' in item for item in result.assertions)


def test_an_unproven_critical_flaw_leaves_the_range_open():
    """The low end answers for a flaw that may be open; the high end only for one that is."""
    result = _on('internet_ot', [finding(cvss=9.8, decided=False)], consequence='minor',
                 interface='unknown', remediation='unknown')
    assert result.verdict == 'VERIFY'
    assert result.score_min < 60 < result.score_max


def test_a_verified_block_lifts_the_internet_hold_but_not_the_cap():
    result = _on('internet_ot', [finding(cvss=9.8)], consequence='control', interface='blocked')
    assert result.verdict == 'CONDITIONAL' and result.score == 79.9


def test_reweighting_cannot_lift_the_internet_cap():
    from retrust import sensitivity
    result = sensitivity.stability([finding(cvss=9.8)], samples=50, network_exposure='internet_ot',
                                   consequence='minor', **ANSWERS)
    assert set(result.verdicts) == {'AVOID'} and result.score_max < 60


@pytest.mark.parametrize('network,wormable,remote', [('it_ot', .60, .40), ('remote_vendor', .70, .45)])
def test_a_guarded_route_in_costs_less_than_the_internet_and_never_caps(network, wormable, remote):
    login = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'
    local = 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'
    floors = [exposure.threat_floor(finding(vector=v, epss=.01, lev=.01), network)
              for v in (VECTOR, login, local)]
    assert floors == [wormable, remote, .15]
    small = finding(cvss=2.0, epss=.01, lev=.01)
    result = _on(network, [small], consequence='minor')
    assert result.verdict == 'PREFER' and result.score_cap is None
    assert any('network exposure' in item for item in result.assertions)


def test_a_blank_network_never_reads_better_than_the_worst_answer():
    """Blank scored like an isolated network, so saying nothing beat saying Internet."""
    for f in (finding(lev=.01, epss=.01, cvss=9.8), finding(lev=.01, epss=.01, cvss=5.0),
              finding(lev=.01, epss=.01, cvss=2.0, vector='CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N')):
        blank = _on(None, [f], consequence='minor')
        answers = [_on(network, [f], consequence='minor') for network in score.NETWORK_EXPOSURES]
        assert blank.verdict == 'VERIFY'
        assert blank.score_min == min(a.score for a in answers)
        assert blank.score_max == max(a.score for a in answers)
        # The missing answer is asked for once, as the network question.
        assert blank.verification == [exposure.NETWORK_QUESTION]
        assert not any('you said' in note for note in blank.notes)


@pytest.mark.parametrize('findings,consequence,expected', [
    ([finding(cvss=3.1, lev=.01, epss=.001)], 'minor', 'the direct Internet connection holds the result below PREFER'),
    ([finding(cvss=9.8)], 'minor', 'the direct Internet connection holds the result at AVOID'),
])
def test_the_score_limit_names_the_internet_not_a_credential(findings, consequence, expected):
    result = _on('internet_ot', findings, consequence=consequence)
    markup = report._calculation_summary(result)
    assert expected in markup and 'credential' not in markup
