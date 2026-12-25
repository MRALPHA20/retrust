"""A local web interface, for the people who actually sign purchase orders.

The terminal suits an engineer and a pipeline. It does not suit the person in
procurement who has a shortlist to settle and no reason to learn a shell, and
that person is the one the tool exists for. This serves the same assessments as
pages, in the same control-room language as the printed report.

It is deliberately small and deliberately local. One standard-library HTTP
server, bound to the loopback address unless somebody insists otherwise, GET
requests only, without sessions. A bounded memory cache shares public alternatives
and history pages; assessments are never cached. Nothing is written to disk and
nothing is executed: every request turns into the same function call the command
line would have made, and the result is rendered with report.py.

The security posture is the point rather than an afterthought, because a tool
that screens sanctions lists has no business opening an unauthenticated port on
a plant network by accident. See SAFETY below for what is enforced.
"""

import html
import http.server
import json
from pathlib import Path
import os
import re
import socket
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
import urllib.parse
from datetime import date

from . import alternatives, batch, lev, questions, report, score, search, sensitivity, ssvc, timeline, webviews
from . import plan as planner
from . import webui, supplychain, identity, webcache
from .webui import page as _page
from . import index as index_module
from .index import normalize_name
from .match import _vendor_key

# Bound to loopback by default. Serving to anything else is opt-in, announced,
# and still read-only -- but it is the user's decision, not a default.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

# Caps on what one request may ask for, so a hand-written URL cannot turn into a
# scoring run over the whole corpus.
SITE_PANEL = "Your site"


from .identity import build_fingerprint


BUILD = build_fingerprint()
CONTEXT_FIELDS = ('network_exposure', 'assessment_type', 'consequence', 'interface',
                  'prerequisites', 'remediation')
COMPARISON_FIELDS = batch.QUERY_FIELDS + CONTEXT_FIELDS

MAX_CANDIDATES = 12
MAX_QUERY = 200
MAX_RESULTS = 25
MAX_SUGGESTIONS = 8
MAX_PLAN_LINES = 40
MAX_PLAN_TEXT = 8000

SAFETY = """\
GET only; no request body is ever read.
No path is used as a filename, so no file outside the index can be reached.
Nothing is written and no subprocess is run.
Every value reaching a page goes through html.escape.
Bound to 127.0.0.1 unless --host says otherwise, and that is printed when it is.
On a loopback bind, the Host header must name this machine to prevent
  DNS-rebinding pages from reading the local index.
No response is cached (Cache-Control: no-store) and none may be framed.
One script, allowed by its hash, suggests product names while they are typed;
  it only asks this server and every page works without it.
One cookie, set only by the Light and Dark switch, remembers that choice.
A connection that stalls is dropped after 10 seconds and releases its worker.
Request workers own independent read-only advisory and screening connections.
Active and queued work is bounded; excess requests receive 503 with a retry hint.
"""

# The names a loopback-bound server may be addressed by. Anything else in the
# Host header is a browser that resolved somebody else's domain to this
# machine -- the DNS-rebinding trick -- and it is refused.
LOOPBACK_NAMES = {"127.0.0.1", "localhost", "::1"}


def _esc(text):
    return html.escape(str(text or ""), quote=True)


def _search_hits(connection, query):
    """Prefer complete matches and actually search the order-number index."""
    numbers = search.order_numbers(connection, query, limit=MAX_RESULTS)
    products = search.products(connection, query, limit=MAX_RESULTS)
    # Buyers often type the manufacturer and model in the same box. Vendor
    # identity has its own normalization; it need not occur in the model name.
    words = query.split()
    for end in range(min(4, len(words) - 1), 0, -1):
        vendor_key = _vendor_key(connection, ' '.join(words[:end]))
        if vendor_key:
            products = search.products(connection, ' '.join(words[end:]),
                                       vendor=vendor_key, limit=MAX_RESULTS)
            break
    found = numbers + products
    strong = [hit for hit in found if hit.method in ('exact', 'prefix', 'tokens')]
    # Partial token matches are a fallback, not filler beside an exact result.
    found = strong or found
    unique = {}
    for hit in found:
        unique.setdefault((hit.vendor, hit.name), hit)
    return list(unique.values())[:MAX_RESULTS]


def _full_name(hit):
    """Some notices already put the vendor in the product name."""
    return hit.name if hit.name.casefold().startswith(hit.vendor.casefold()) else f'{hit.vendor} {hit.name}'


def _suggestions(connection, query, vendor='', kind='open'):
    """What the reader may be typing: the manufacturer first, then its products."""
    query = ' '.join(query.split())
    if len(query) < 2:
        return []
    # A few notices list several manufacturers in the one field.
    found = [hit for hit in search.vendors(connection, query, limit=MAX_RESULTS) if ';' not in hit.vendor]
    makers = [hit for hit in found if hit.method in ('exact', 'prefix')]
    makers = (makers or found)[:MAX_SUGGESTIONS] if kind == 'vendor' else makers[:2]
    products = []
    if kind == 'product' and _vendor_key(connection, vendor):
        makers, products = [], search.products(connection, query, vendor=vendor, limit=MAX_RESULTS)
    elif kind != 'vendor':
        products = _search_hits(connection, query)
        words = query.split()
        # "hik ds" names a manufacturer that is only half typed.
        for end in range(min(4, len(words) - 1), 0, -1):
            named = [hit for hit in search.vendors(connection, ' '.join(words[:end]), limit=3)
                     if hit.method in ('exact', 'prefix')]
            scoped = [hit for maker in named for hit in search.products(
                connection, ' '.join(words[end:]), vendor=maker.vendor, limit=MAX_RESULTS)]
            if scoped:
                products = scoped
                break
        products = products + [hit for maker in makers for hit in search.models(connection, maker.vendor, MAX_RESULTS)]
    # Names with a word that starts the way it is being typed come first.
    typed = [re.compile(r'(?<![A-Za-z0-9])' + re.escape(word), re.I) for word in query.split()]
    products.sort(key=lambda hit: (not all(word.search(_full_name(hit)) for word in typed), -hit.advisories))
    rows = [] if kind == 'product' else [
        dict(vendor=hit.vendor, product='', title=hit.vendor, href='/vendor?' + urllib.parse.urlencode(dict(name=hit.vendor)),
             note=f'Manufacturer, {report.plural(hit.products, "product entry", "product entries")}') for hit in makers]
    if kind == 'name':
        rows = []
    titles = {row['title'].casefold() for row in rows}
    for hit in products:
        title = _full_name(hit)
        # Some notices put the affected versions in the name.
        if title.casefold() in titles or re.search('[<>|]', title):
            continue
        titles.add(title.casefold())
        rows.append(dict(vendor=hit.vendor, product=hit.name, title=title,
                         href='/score?' + urllib.parse.urlencode(dict(vendor=hit.vendor, product=hit.name)),
                         note=report.plural(hit.advisories, 'security notice')
                         + (f', order number {hit.order_numbers[0]}' if hit.order_numbers else '')))
    return rows[:MAX_SUGGESTIONS]


def _search_page(connection, stats, query):
    """A starting point for a buyer, backed by the actual local index."""
    form = (
        '<form class="search-form" method="get" action="/">'
        '<label for="q">Product name or order number</label><div class="search-line">'
        + webui.product_box('q', 'q', query, MAX_QUERY, 'open', rest=' required') +
        '<button type="submit">Search</button></div>'
        + ('' if query else '<p class="helper">For example '
           + ', '.join(f'<a href="/?q={urllib.parse.quote(q)}">{_esc(q)}</a>'
                       for q in ('S7-1500', 'Moxa EDS-405A', 'Modicon M340')) + '.</p>')
        + '</form>')
    if not query:
        body = (
            '<h1>Check industrial equipment before you buy it</h1>'
            '<p class="lead">Find a product to see its known security flaws, which of them have a fix, '
            'and whether it is a good choice for your site.</p>' + form +
            '<h2>How it works</h2><ol class="steps">'
            '<li>Search for the product and open it.</li>'
            '<li>Enter the firmware version and how the equipment will be connected.</li>'
            '<li>Read the result, then print the questions to send your supplier.</li></ol>'
            '<p>Buying more than one? <a href="/compare">Compare products</a> side by side, or '
            '<a href="/plan">plan a whole purchase</a> to see which firmware to order for each.</p>'
            f'<p class="helper">Built from public security notices: {stats["products"]:,} product entries '
            f'under {stats["vendors"]:,} vendor spellings, {stats["advisories"]:,} notices and '
            f'{stats["cves"]:,} vulnerabilities.</p>')
        return _page("ReTrust", body)

    hits = _search_hits(connection, query)
    def assessment_link(hit):
        fields = dict(vendor=hit.vendor, product=hit.name)
        if any(index_module.normalize_order_number(number) == index_module.normalize_order_number(query)
               for number in hit.order_numbers):
            fields['order_number'] = query
        return _esc('/score?' + urllib.parse.urlencode(fields))

    rows = "".join(
        f'<a class="hit" href="{assessment_link(h)}"><b>{_esc(_full_name(h))}</b>'
        f'<span class="w">{report.plural(h.advisories, "security notice")}'
        + (f' · order number {_esc(h.order_numbers[0])}' if h.order_numbers else '')
        + '</span></a>' for h in hits)
    title = 'Search results'
    count = (f'<p class="helper">Showing the first {MAX_RESULTS}. Add more of the name to narrow it down.</p>'
             if len(hits) == MAX_RESULTS else '')
    if not hits:
        vendors = search.vendors(connection, query, limit=8)
        rows = "".join(
            f'<a class="hit" href="/vendor?name={urllib.parse.quote(v.vendor)}">'
            f'<b>{_esc(v.vendor)}</b><span class="w">{v.products:,} product entries</span></a>'
            for v in vendors)
        title = 'Manufacturers with that name' if rows else 'No matching product'
        if not rows:
            count = ('<p>Try a shorter model name, the manufacturer, or the order number on the quotation. '
                     'A product that is missing here is not proven safe.</p>'
                     '<p><a href="/score">Enter the product details by hand</a></p>')
    return _page(f"Search: {query}", '<h1>Find your product</h1>' + form
                 + f'<h2>{title}</h2>' + (f'<div class="rows">{rows}</div>' if rows else '') + count)


def _demo_page():
    stages = (
        ('Find the exact hardware', 'Search by the order number on a quotation.',
         '/?q=6ES7518-4AX00-1AB0', 'Find a Siemens controller'),
        ('Read a result', 'See the verdict, what still needs checking and how the score changes with your answers.',
         '/score?vendor=Siemens&product=SIMATIC%20IPC477E%20Pro', 'Check the Siemens SIMATIC IPC477E Pro'),
        ('Compare a shortlist', 'Three products side by side. They are different kinds of equipment, to show the page.',
         '/compare?c=ABB%7CAC%20800M&c=Moxa%7CEDS-405A&c=Siemens%7CSIMATIC%20HMI%20MTP1000%20Unified%20Comfort%20Panel%7C20.0',
         'Open the example comparison'),
        ('Ask the supplier', 'Security questions to copy into the quotation request.',
         '/annex?vendor=Moxa&product=EDS-405A', 'See the supplier questions'),
        ('Plan the whole plant', 'Seven products on one list: the firmware to order for each, and the flaws they share.',
         '/plan?example=1', 'Open the example plant'),
    )
    steps = ''.join(f'<li><b>{title}.</b> {description}<br><a href="{_esc(url)}">{action}</a></li>'
                    for title, description, url, action in stages)
    return _page('Demo', '<h1>Guided demo</h1><p class="lead">Five steps, for a first look or a live '
                 'presentation. Come back to this page after each one.</p>'
                 f'<ol class="steps">{steps}</ol>', active='/about')


# What each owner-supplied fact means when nobody answered it. Only answers
# that differ from these are forwarded, so a caller that never asks about plant
# context keeps the simpler call it always had.
UNDECLARED = {"consequence": None, "interface": "unknown",
              "assessment_type": "purchase", "remediation": "unknown",
              "prerequisites": "unknown"}


def _answered(fields):
    """The fields somebody filled in, for links that keep them."""
    return {key: value for key, value in fields.items() if value and value != UNDECLARED.get(key)}


def _run_assessment(assess, vendor, product, version=None, order_number=None,
                    network_exposure=None, owner=None):
    options = {key: value for key, value in (owner or {}).items()
               if key in UNDECLARED and value != UNDECLARED[key]}
    if network_exposure:
        options["network_exposure"] = network_exposure
    if order_number:
        return assess(vendor, product, version or None, order_number=order_number,
                      **options)
    return assess(vendor, product, version or None, **options)


def _owner_from(params_first):
    """The owner-supplied facts in a request, each validated against its table."""
    def pick(name, table, default):
        value = params_first(name)
        return value if value in table else default
    return dict(
        consequence=pick("consequence", score.CONSEQUENCES, None),
        interface=pick("interface", score.INTERFACES, "unknown"),
        assessment_type=pick("assessment_type", score.ASSESSMENT_TYPES, "purchase"),
        remediation=pick("remediation", score.REMEDIATIONS, "unknown"),
        prerequisites=pick("prerequisites", score.PREREQUISITES, "unknown"),
    )


# The form's labels, one definition for the form and for the panel that reports
# what each answer did, so the two can never name the same field differently.
FIELD_LABELS = {
    'version': 'Firmware version',
    'network_exposure': 'Network exposure',
    'interface': 'Attack reachability (A)',
    'prerequisites': 'Exploitation prerequisites',
    'consequence': 'Credible operational impact (H)',
    'remediation': 'Is the firmware you are getting already fixed?',
    'assessment_type': 'Assessment purpose',
}
ANSWER_TABLES = {
    'network_exposure': score.NETWORK_EXPOSURES, 'interface': score.INTERFACES,
    'prerequisites': score.PREREQUISITES, 'consequence': score.CONSEQUENCES,
    'remediation': score.REMEDIATIONS, 'assessment_type': score.ASSESSMENT_TYPES,
}
IDENTITY_FIELDS = ('vendor', 'product', 'order_number')

# The answer that equals what the conservative end of the range already
# assumes. Giving it cannot lower the low end, and the high end only comes
# down once every other open factor is answered too -- which is why a buyer
# could make four edits in a row and see nothing move.
CONSERVATIVE = {'consequence': ('safety',), 'interface': ('exposed',),
                'prerequisites': ('satisfiable',),
                'remediation': ('affected', 'available')}

# Phrases in an assessment's verification list, and the form field that
# closes each. The checklist words some questions differently from the form.
OPEN_QUESTIONS = (
    ('"Network exposure"', 'network_exposure'),
    ('"Attack reachability (A)"', 'interface'),
    ('"Exploitation prerequisites"', 'prerequisites'),
    ('"Credible operational impact (H)"', 'consequence'),
    ('"Is the firmware you are getting already fixed?"', 'remediation'),
    ('exact firmware version', 'version'),
    ('Re-check the version', 'version'),
    ('Resolve the conflict', 'version'),
)
DATA_GAPS = ('Exploitation data is missing', 'CVSS base score is missing',
             'Review the attack requirements')


def _previous_from(params_first):
    """The answers the last page was showing, carried in the edit form."""
    if params_first('was') != '1':
        return None
    network = params_first('was_network_exposure')
    return dict(
        {key: params_first('was_' + key) for key in IDENTITY_FIELDS},
        version=params_first('was_version'),
        network_exposure=network if network in score.NETWORK_EXPOSURES else None,
        **_owner_from(lambda name: params_first('was_' + name)))


def _answer_text(field, value):
    if field == 'version':
        return value or 'not specified'
    entry = ANSWER_TABLES[field].get(value)
    if entry is None:
        return 'Unknown'
    return entry[0] if isinstance(entry, tuple) else entry


def _shown(assessment):
    """The headline a reader compares between two updates."""
    label = report.score_label(assessment, unit='/100', note='', missing='', blocked='(Blocked)')
    return f'{assessment.verdict} {label}'.strip()


def _assess_state(assess, state):
    owner = {key: state[key] for key in UNDECLARED}
    return _run_assessment(assess, state['vendor'], state['product'], state['version'],
                           state['order_number'], state['network_exposure'], owner)[0]


def _why_unmoved(field, value, state, result):
    """Why one answer, applied on its own, left the headline where it was."""
    if field == 'assessment_type':
        return 'Recorded for traceability only; it never changes the calculation.'
    if field == 'network_exposure':
        if value == score.exposure_model.INTERNET:
            return ('A direct Internet route raises the threat on flaws that can be attacked over'
                    ' the network, and rules out PREFER. Neither changed the low end of this'
                    ' result, which was already set by something worse.')
        if value in score.exposure_model.ROUTE_FLOORS:
            return ('This route in raises the threat on flaws that can be attacked over the network.'
                    ' It did not change the low end of this result, because the flaws that set it are'
                    ' not reached that way or already count for more.')
        return ('Deployment context: recorded with the result but not scored, because a'
                ' network zone alone does not rule out an attack path. Only a route in from'
                ' outside moves the score, and only down.')
    if getattr(result, 'cleared_count', 0):
        # Ahead of every per-answer reason: the published ranges, not any
        # answer, already rule out each recorded flaw for this firmware.
        return ('The firmware you gave is outside every published affected range, so'
                ' none of the recorded flaws applies and exposure is already 100/100.'
                ' No answer has anything left to change.')
    if field == 'remediation' and value in ('applied', 'not_affected'):
        if not state['version']:
            return ('A fixed or not-affected claim counts only for a named firmware. Add'
                    ' the firmware version so the claim can be checked against the'
                    ' published affected ranges.')
        return ('The firmware you gave is inside a published affected range, which'
                ' contradicts this answer. See what to check next.')
    if field == 'remediation' and value in ('mitigated', 'planned', 'unknown'):
        return ('Treated as Unknown: an unverified mitigation or a planned fix does not'
                ' settle whether the firmware is affected.')
    # Ahead of the per-answer reasons: with exposure already at 100 there is no
    # range left to narrow, so "the high end comes down later" would be false.
    if result.exposure_min is not None and result.exposure_min >= 100 - 1e-9:
        return ('Exposure is already at its best (100/100): another answer, such as'
                ' verified-blocked reachability, already rules these flaws out, so this'
                ' one has nothing left to change.')
    if value in CONSERVATIVE.get(field, ()):
        return ('Confirms the worst case for this factor, which the low end already'
                ' assumed, so it cannot go lower. The high end comes down once the other'
                ' open answers are given.')
    if field == 'prerequisites' and value == 'unsatisfiable':
        return ('Did not apply: these weaknesses need no extra conditions, or their'
                ' requirements are unknown, so ruling conditions out removes nothing.'
                ' See the assessment notes.')
    # Below FLOOR every exposure enters the composite as FLOOR, so a change down
    # there is real but cannot show.
    if result.exposure_min is not None and result.exposure_min < score.FLOOR:
        return ('Exposure stays at its floor: enough severe flaws remain applicable that'
                ' this answer alone cannot lift it.')
    if any(note.startswith(('Capped below PREFER', 'Held at AVOID')) and 'Internet' in note
           for note in result.notes):
        return ('Exposure did change, but the direct Internet connection limits the score.'
                ' Remove that connection and the other answers can move it again.')
    if any(note.startswith('Capped below PREFER') for note in result.notes):
        return ('Exposure did change, but the score is capped just below PREFER by a'
                ' hardcoded-credential flaw with no vendor fix, and no answer can lift'
                ' that cap. See the assessment notes.')
    return 'Other open answers still set both ends of the range.'


def _still_open(assessment):
    """Form fields still holding a provisional range open, and any data gaps."""
    fields, gaps = [], False
    for item in assessment.verification:
        gaps = gaps or any(phrase in item for phrase in DATA_GAPS)
        for phrase, field in OPEN_QUESTIONS:
            if phrase in item and field not in fields:
                fields.append(field)
    return [f for f in FIELD_LABELS if f in fields], gaps


def _edit_effects(assess, previous, state, current):
    """Say what the last update changed, and why an answer moved nothing.

    The range is an interval over every unanswered factor, so most single
    answers leave the headline exactly where it was until the last open factor
    closes. Without this, an unchanged number reads as a form that ignored the
    edit. Each changed answer is re-scored on its own against the previous
    answers, so the panel reports what that answer did, not what it might do.
    """
    if previous is None or any(previous[k] != state[k] for k in IDENTITY_FIELDS):
        return ''
    changed = [field for field in FIELD_LABELS if previous[field] != state[field]]
    if not changed:
        return ''
    before = _assess_state(assess, previous)
    moved_overall = _shown(before) != _shown(current)
    lead = (f'Result: {_esc(_shown(before))} &rarr; <b>{_esc(_shown(current))}</b>.'
            if moved_overall else
            f'The result is unchanged at <b>{_esc(_shown(current))}</b>.')
    frozen = None
    if not current.resolved:
        frozen = ('The product was not identified, so no answer has anything to act on.'
                  ' Identify it by order number or exact model name.')
    elif current.evidence_free:
        frozen = ('No recorded vulnerability applies to this product, so no answer has'
                  ' anything to act on and the range stays the full range.')
    elif current.score is None:
        frozen = 'The product is blocked because of its maker, whatever is answered.'
    items = ''
    for field in changed:
        old, new = previous[field], state[field]
        if frozen:
            effect = ''
        else:
            trial = current if len(changed) == 1 else _assess_state(
                assess, dict(previous, **{field: new}))
            if _shown(trial) != _shown(before):
                effect = ('Moved the result.' if len(changed) == 1 else
                          f'On its own, moves the result to {_esc(_shown(trial))}.')
            elif current.gates:
                effect = 'Still blocked.'
            else:
                effect = 'No visible effect. ' + _why_unmoved(field, new, state, trial)
        items += (f'<li><b>{FIELD_LABELS[field]}</b>: {_esc(_answer_text(field, old))}'
                  f' &rarr; {_esc(_answer_text(field, new))}. {effect}</li>')
    tail = ''
    if current.gates and not frozen:
        # An answer that changes nothing reads as a broken form unless the page
        # says, where the edit is reported, what would lift the block.
        # A scored blocker is always a firmware one (screening blockers are
        # never scored), and check_gates honours the firmware answers -- so
        # those two answers can lift it, and saying "no answer can" was false.
        tail += (f'<p class="notice"><b>Blocked:</b> {_esc(report.why_blocked(current)[0])}. Answers about your'
                 ' network and its impact do not change that. Only a firmware answer can lift it: a version'
                 ' that is not affected, or a fix that is confirmed on a named version.</p>')
    if frozen:
        tail = f'<p class="helper">{frozen}</p>'
    elif current.provisional:
        fields, gaps = _still_open(current)
        if fields:
            tail += ('<p class="helper">The range stays open until these are answered: '
                     + ', '.join(FIELD_LABELS[f] for f in fields) + '.'
                     + (' Some checks are data gaps that no answer can close; see what'
                        ' to check next.' if gaps else '') + '</p>')
        elif gaps:
            tail += ('<p class="helper">Only data gaps hold the range open, and no answer'
                     ' can close them; see what to check next.</p>')
    return ('<section class="panel edit-effects" aria-live="polite">'
            '<h2>Since your last update</h2>'
            f'<p>{lead}</p><ul>{items}</ul>{tail}</section>')


def _score_page(connection, assess, context, vendor, product, version, order_number="",
                submitted=False, network_exposure=None, owner=None, previous=None):
    """A verdict first, with editable inputs and the evidence below it."""
    if network_exposure not in score.NETWORK_EXPOSURES:
        network_exposure = None
    owner = owner or {}
    recognised = None
    # A full title copied from a search result is a product identifier, not a part
    # number. Recognise an exact title or an explicitly named vendor/model;
    # suggestions never become matches. Never override conflicting fields.
    if order_number and not (vendor or product):
        recognised = search.product_query(connection, order_number)
        if recognised:
            vendor, product, order_number = recognised.vendor, recognised.name, ""
    # Everything the page was assessed with, defaults filled in, so the next
    # update can be compared against exactly this.
    state = dict(vendor=vendor, product=product, order_number=order_number,
                 version=version, network_exposure=network_exposure,
                 **{key: owner.get(key, default) for key, default in UNDECLARED.items()})
    form = _score_form(vendor, product, version, order_number, network_exposure,
                       owner.get("consequence"), owner.get("interface", "unknown"),
                       owner.get("assessment_type", "purchase"),
                       owner.get("remediation", "unknown"),
                       prerequisites=owner.get("prerequisites", "unknown"),
                       carried=state if (vendor or product or order_number) else None)
    if not (vendor or product or order_number):
        notice = ('<p class="notice" role="alert">Enter a manufacturer order number, '
                  'or a vendor and product, before assessing.</p>' if submitted else '')
        return _page('Check a product', '<h1>Check a product</h1><p class="lead">'
                     'Enter the order number, or the vendor and model. '
                     'Leave anything you are not sure about as Unknown.</p>'
                     + notice + form)
    assessment, resolution, findings = _run_assessment(
        assess, vendor, product, version, order_number, network_exposure, owner)
    parameters = urllib.parse.urlencode(dict(
        vendor=vendor, product=product, version=version,
        order_number=order_number, network_exposure=network_exposure or "",
        **{key: value or "" for key, value in owner.items()}))
    named = resolution.matches[0] if resolution.resolved else None
    body = '<p class="back"><a href="/">Check another product</a></p>' if named is None else webui.product_tabs(
        '/score', _answered(dict(state, vendor=vendor or named.vendor, product=product or named.name)))
    # Nothing was assessed when the product is unknown, so the page leads with the
    # way to find it. A supplier restriction still counts and stays in front.
    body += f'<h1>{_esc(assessment.product) if named or assessment.gates else "Product not found"}</h1>'
    if recognised:
        body += ('<p class="notice">Product name recognised. Assessing '
                 + _esc(recognised.vendor) + ' / ' + _esc(recognised.name) + '.</p>')
    body += _edit_effects(assess, previous, state, assessment)
    if named:
        # Compare starts from what this page was given, so an order number stays one.
        candidate = dict(state, vendor=vendor or ('' if order_number else named.vendor),
                         product=product or ('' if order_number else named.name))
        candidate_query = urllib.parse.urlencode(
            {f'{key}_0': candidate[key] or '' for key in COMPARISON_FIELDS})
        tools = _site_form(state) + (
            '<div class="actions">'
            f'<a class="button secondary" href="/compare?{_esc(candidate_query)}">Compare with another product</a>'
            f'<a class="button secondary" href="/export.html?{_esc(parameters)}">Download report</a>'
            f'<a href="/export.json?{_esc(parameters)}">Download data (JSON)</a></div>')
        body += report.body([(assessment, resolution, findings)], weights=context['weights'],
                            tools=tools, compact=True)
    else:
        block = report.body([(assessment, resolution, findings)], weights=context['weights'], compact=True)
        body += block if assessment.gates else f'<p>{_esc(resolution.reason)}.</p>'
        # Recovery for every way a lookup can fail, not just a bad model name.
        # An order number is matched exactly, so one that found nothing used to
        # end here with no suggestions at all -- and a product name pasted into
        # that box is the commonest way to get here.
        suggestions = search.suggest(connection, vendor=vendor, product=product,
                                     order_number=order_number)
        if suggestions['mistyped_order_number']:
            # Only invite a choice when there is something to choose. A name the
            # corpus does not know reaches here too, and "choose one below"
            # followed by "nothing close was found" contradicts itself.
            body += ('<p class="notice" role="alert">That product name could not '
                     'be identified. '
                     + ('Choose a matching product below, or refine it'
                        if suggestions['products'] else 'Refine it')
                     + ' under &ldquo;Use vendor and model instead&rdquo;.</p>')
        elif order_number and not (vendor or product):
            body += ('<p class="notice" role="alert">No security notice '
                     'names that order number. Check the digits, or search by '
                     'vendor and model instead.</p>')
        def recovery_link(hit):
            # Correct only the failed identity. Keep the owner's firmware and
            # network answers so choosing a suggestion cannot reset the risk.
            query = urllib.parse.urlencode(dict(
                vendor=hit.vendor, product=hit.name, version=version or '',
                network_exposure=network_exposure or '',
                **{key: value or '' for key, value in owner.items()}))
            return (f'<a class="hit" href="/score?{_esc(query)}">'
                    f'{_esc(hit.vendor)} / {_esc(hit.name)}</a>')
        rows = ''.join(recovery_link(h) for h in suggestions['products'][:8])
        if rows:
            body += f'<h2>Did you mean</h2><div class="rows">{rows}</div>'
        # A misspelled manufacturer never had a route back either.
        vendor_rows = ''.join(
            f'<a class="hit" href="/?q={urllib.parse.quote(h.vendor)}">'
            f'{_esc(h.vendor)} <span class="meta">{h.products:,} product entries</span></a>'
            for h in suggestions['vendors'][:5])
        if vendor_rows:
            body += (f'<h2>Did you mean this manufacturer?</h2>'
                     f'<div class="rows">{vendor_rows}</div>')
        if not rows and not vendor_rows:
            body += ('<p class="helper">Nothing close was found. Try a shorter '
                     'model name, the manufacturer on its own, or '
                     '<a href="/">search again</a>.</p>')
        body += '<h2>Correct the details</h2>' + form
        if not assessment.gates:
            body += f'<details class="working"><summary>What the report says about this search</summary>{block}</details>'
    return _page(assessment.product, body, active='/')


def _field(id_, name, label, value='', placeholder='', required=False, suggest='', vendor_box=''):
    if suggest:
        return f'<div><label for="{id_}">{label}</label>' + webui.product_box(
            id_, name, value, MAX_QUERY, suggest, vendor_box,
            f' placeholder="{_esc(placeholder)}"' + (' required' if required else '')) + '</div>'
    return (f'<div><label for="{id_}">{label}</label><input type="text" id="{id_}" '
            f'name="{name}" value="{_esc(value)}" placeholder="{_esc(placeholder)}" '
            f'maxlength="{MAX_QUERY}"' + (' required' if required else '') + '></div>')


def _lookup_form(route, action, vendor, product, version=None, product_optional=False, extra=''):
    """A consistent entry point for the evidence pages."""
    fields = (_field('v', 'vendor', 'Manufacturer', vendor, 'e.g. ABB', required=True, suggest='vendor')
              + _field('p', 'product', 'Product' + (' (optional)' if product_optional else ''),
                       product, 'e.g. SIMATIC IPC477E Pro', required=not product_optional,
                       suggest='product', vendor_box='v'))
    if version is not None:
        fields += _field('f', 'version', 'Firmware version (optional)', version, 'e.g. 3.1.6')
    helper = ('<p class="helper">Leave the product blank to see the manufacturer’s full history.</p>'
              if product_optional else '')
    return (f'<form class="lookup-form" method="get" action="{route}">'
            f'<div class="fields">{fields}</div>{helper}{extra}'
            f'<div class="actions"><button type="submit">{action}</button>'
            '<a href="/">Search for the product instead</a></div></form>')


def _lookup_controls(form, populated, label='Change product'):
    return (f'<details class="lookup-edit"><summary>{label}</summary>{form}</details>'
            if populated else form)


def _lookup_example(route, vendor='Siemens', product='SIMATIC IPC477E Pro'):
    query = urllib.parse.urlencode(dict(vendor=vendor, product=product))
    return (f'<p class="helper">Try an example: <a href="{route}?{_esc(query)}">'
            f'{_esc(vendor)} · {_esc(product)}</a>. Examples use the loaded public evidence.</p>')


def _lookup_error():
    return ('<p class="notice" role="alert">Enter both the manufacturer and product/model. '
            'If you are unsure, <a href="/">search for the product</a> first.</p>')





def _choice(name, label, table, chosen, blank=None, helper=''):
    """One labelled dropdown over an exposure table.

    Options and their wording come from the table that scores them, so the form
    can never offer a choice the model does not know, or describe it differently.
    """
    options = ''
    if blank:
        options += f'<option value="">{blank}</option>'
    for key, entry in table.items():
        text = entry[0] if isinstance(entry, tuple) else entry
        selected = ' selected' if key == chosen else ''
        options += f'<option value="{key}"{selected}>{_esc(text)}</option>'
    return (f'<div><label for="{name}">{label}</label>'
            f'<select id="{name}" name="{name}">{options}</select>'
            + (f'<p class="helper">{helper}</p>' if helper else '') + '</div>')


def _site_fields(network_exposure=None, consequence=None, interface='unknown',
                 assessment_type='purchase', remediation='unknown', suffix='',
                 prerequisites='unknown'):
    """The facts only the asset owner has: the connection first, the rest in a fold.

    Nothing here is verified, and leaving one unanswered keeps it unresolved
    rather than guessing either way. The purpose is recorded in the report but
    never scored, so it rides along instead of taking up a question.
    """
    network = _choice('network_exposure' + suffix, FIELD_LABELS['network_exposure'],
                      score.NETWORK_EXPOSURES, network_exposure, blank='Unknown',
                      helper='Internet-facing equipment scores lowest. Unknown assumes the worst.')
    left = sum((consequence is None, interface == 'unknown', remediation == 'unknown',
                prerequisites == 'unknown'))
    title = f'{report.plural(left, "more question")} that can change the score' if left else 'Your other answers'
    more = (f'<details{" open" if left < 4 else ""}><summary>{title}</summary>'
            '<div class="fields">'
            + _choice('interface' + suffix, FIELD_LABELS['interface'],
                      score.INTERFACES, interface,
                      helper='Can an attacker reach the vulnerable service? Choose blocked only when every network, local and physical path has been checked.')
            + _choice('prerequisites' + suffix, FIELD_LABELS['prerequisites'],
                      score.PREREQUISITES, prerequisites,
                      helper='Can an attacker meet the other conditions, such as a login or physical access?')
            + _choice('consequence' + suffix, FIELD_LABELS['consequence'],
                      score.CONSEQUENCES, consequence, blank='Unknown',
                      helper='The worst realistic result if the equipment is attacked.')
            + _choice('remediation' + suffix, FIELD_LABELS['remediation'],
                      score.REMEDIATIONS, remediation,
                      helper='&ldquo;Installed&rdquo; and &ldquo;not affected&rdquo; count only when the firmware version is given.')
            + '</div></details>')
    if assessment_type != 'purchase':
        more += (f'<input type="hidden" name="assessment_type{suffix}" value="{_esc(assessment_type)}">')
    return network, more


def _carried(state):
    """The answers this page was assessed with ride along unseen, so the update
    can report what changed without the server keeping any session."""
    return '<input type="hidden" name="was" value="1">' + ''.join(
        f'<input type="hidden" name="was_{key}" value="{_esc(value or "")}">'
        for key, value in state.items())


def _site_form(state):
    """The questions about one identified product, on its result page."""
    network, more = _site_fields(**{key: state[key] for key in ('network_exposure', *UNDECLARED)})
    version = _field('f', 'version', 'Firmware version', state['version'], 'e.g. 3.1.6')
    if not state['version']:
        version = version[:-len('</div>')] + '<p class="helper">Left empty, every known flaw counts.</p></div>'
    return (f'<form class="form-panel" method="get" action="/score"><h2>{SITE_PANEL}</h2>' + _carried(state)
            + ''.join(f'<input type="hidden" name="{key}" value="{_esc(state[key])}">'
                      for key in IDENTITY_FIELDS if state[key])
            + f'<div class="fields">{version}{network}</div>{more}'
            '<button type="submit">Update result</button></form>')


def _score_form(vendor, product, version, order_number='', network_exposure=None,
                consequence=None, interface='unknown',
                assessment_type='purchase', remediation='unknown',
                prerequisites='unknown', carried=None):
    """Every detail by hand, for a product the search did not find."""
    using_model = ' open' if (vendor or product) and not order_number else ''
    network, more = _site_fields(network_exposure, consequence, interface, assessment_type,
                                 remediation, prerequisites=prerequisites)
    return ('<form class="form-panel" method="get" action="/score">' + (_carried(carried) if carried else '')
            + _field('o', 'order_number', 'Order number or full product name', order_number,
                     'e.g. 6ES7518-4AX00-1AB0', suggest='name')
            + f'<details{using_model}><summary>Use vendor and model instead</summary>'
            '<p class="helper">If you also enter an order number, they must agree.</p>'
            '<div class="fields">' + _field('v', 'vendor', 'Vendor', vendor, 'e.g. Siemens', suggest='vendor')
            + _field('p', 'product', 'Product', product, 'e.g. SIMATIC S7-1500', suggest='product',
                     vendor_box='v') + '</div></details>'
            '<div class="fields">' + _field('f', 'version', 'Firmware version (optional)', version, 'e.g. 3.1.6')
            + network + f'</div>{more}<button type="submit">Check this product</button></form>')


def _candidate_rows(params):
    """Accept structured form fields and retain existing shareable ?c= links."""
    if any(key.startswith(tuple(f'{field}_' for field in COMPARISON_FIELDS)) for key in params):
        rows = []
        for i in range(MAX_CANDIDATES):
            parts = [(params.get(f'{field}_{i}') or [''])[0][:MAX_QUERY].strip()
                     for field in COMPARISON_FIELDS]
            if any(parts[:4]):
                rows.append(parts)
        return rows
    return [[p[:MAX_QUERY].strip() for p in value[:MAX_QUERY * 4 + 3].split('|', 3)]
            for value in params.get('c', [])[:MAX_CANDIDATES] if value.strip()]


def _comparison_rows(candidates):
    return [(list(c) + [''] * len(COMPARISON_FIELDS))[:len(COMPARISON_FIELDS)]
            for c in candidates][:MAX_CANDIDATES]


def _candidate_context(row):
    fields = dict(zip(COMPARISON_FIELDS, row))
    network = fields.get('network_exposure')
    network = network if network in score.NETWORK_EXPOSURES else None
    owner = _owner_from(lambda key: fields.get(key))
    return network, owner


def _valid_comparison(rows):
    return bool(rows) and all(row[0] or row[1] or row[3] for row in rows)


def _comparison_parameters(rows):
    return urllib.parse.urlencode({f'{field}_{i}': value
                                   for i, row in enumerate(rows)
                                   for field, value in zip(COMPARISON_FIELDS, row)})


def _comparison_results(assess, context, rows):
    """Keep the exact input and robustness attached to each ranked assessment."""
    entries = []
    for row in rows:
        vendor, product, version, order_number = row[:4]
        network, owner = _candidate_context(row)
        block = _run_assessment(assess, vendor, product, version, order_number, network, owner)
        query = dict(zip(batch.QUERY_FIELDS, (vendor, product, version, order_number)))
        assessment = block[0]
        stability = (sensitivity.stability(*assessment.inputs, samples=300,
                     bands=context.get('bands'), network_exposure=network, **owner)
                     if assessment.inputs else None)
        entries.append((block, query, stability))
    # The same ranking the CLI uses, from the same map. This was a seventh copy.
    entries.sort(key=lambda entry: (
        score.VERDICT_RANK.get(entry[0][0].verdict, len(score.VERDICT_RANK)),
        -(entry[0][0].score or 0)))
    return entries


def _comparison_warning(rows):
    return ('<p class="notice">Some candidates have firmware specified and others do not. '
            'Add a version for each to compare on equal terms.</p>'
            if any(row[2] for row in rows) and not all(row[2] for row in rows) else '')


def _compare_page(assess, context, candidates, submitted=False):
    """A shortlist with separate input fields and ranked, explainable results."""
    filled = _comparison_rows(candidates)
    boxes = ''
    for i in range(min(MAX_CANDIDATES, max(2, len(filled) + 1))):
        row = filled[i] if i < len(filled) else [''] * len(COMPARISON_FIELDS)
        vendor, product, version, order_number = row[:4]
        network, owner = _candidate_context(row)
        connection, more = _site_fields(network, suffix=f'_{i}', **owner)
        boxes += (f'<fieldset><legend>Product {i + 1}</legend><div class="fields">'
                  + _field(f'cv{i}', f'vendor_{i}', 'Vendor', vendor, 'e.g. Moxa', suggest='vendor')
                  + _field(f'cp{i}', f'product_{i}', 'Product', product, 'e.g. EDS-405A', suggest='product',
                           vendor_box=f'cv{i}')
                  + _field(f'co{i}', f'order_number_{i}', 'Or its order number', order_number,
                           'e.g. 6ES7518-4AX00-1AB0')
                  + _field(f'cf{i}', f'version_{i}', 'Firmware version (optional)', version, 'e.g. 3.0')
                  + connection + f'</div>{more}</fieldset>')
    form = ('<form method="get" action="/compare">' + boxes
            + f'<button type="submit">Compare</button><p class="helper">Another empty row appears after '
            f'you compare, up to {MAX_CANDIDATES} products.</p></form>')
    heading = ('<h1>Compare products</h1><p class="lead">See them side by side, best result first. '
               'A higher score is better. An engineer still has to confirm that each one can do the job.</p>')
    if not _valid_comparison(filled):
        notice = ('<p class="notice" role="alert">Enter an order number, vendor or product in each '
                  'used candidate row before comparing. Firmware alone does not identify '
                  'a product.</p>' if submitted else '')
        example = ('<p class="helper"><a href="/compare?c=ABB%7CAC%20800M&amp;c=Moxa%7CEDS-405A">'
                   'See an example comparison</a>, of two different kinds of equipment.</p>')
        return _page('Procurement comparison', heading + notice + form + example)
    entries = _comparison_results(assess, context, filled)
    blocks = [block for block, _, _ in entries]
    stabilities = {id(block[0]): stability for block, _, stability in entries if stability}
    parameters = _comparison_parameters(filled)
    downloads = '<div class="actions">' + ''.join(
        f'<a class="{style}" href="/compare.{extension}?{_esc(parameters)}">Download {label}</a>'
        for extension, label, style in (('html', 'report', 'button secondary'),
                                        ('csv', 'spreadsheet (CSV)', ''), ('json', 'data (JSON)', ''))) + '</div>'
    return _page('Procurement comparison', heading + _comparison_warning(filled)
                 + report.body(blocks, stabilities=stabilities, weights=context['weights'], compact=True)
                 + downloads + '<h2>Change or add products</h2>' + form)


def _alternatives_page(connection, assess, vendor, product, version, candidate_pages=None, data_dir="data",
                       order_number=None, network_exposure=None, owner=None):
    """Same-family candidates, with the same caveat the terminal prints.

    The product asked about keeps every answer. A candidate gets only the two
    that describe the place it would go, the connection and the impact:
    reachability, prerequisites and firmware status were checked on one product
    and say nothing about another.
    """
    owner = owner or {}
    place = {key: value for key, value in (('network_exposure', network_exposure),
                                           ('consequence', owner.get('consequence'))) if value}
    form = _lookup_form('/alternatives', 'Find alternatives', vendor, product, version)
    heading = ('<h1>Alternatives</h1><p class="lead">Related products from the same manufacturer. '
               'This is not a recommendation to substitute: ask an engineer whether they can do the same job.</p>')
    if not (vendor and product):
        return _page('Alternatives', heading + (_lookup_error() if vendor or product else '')
                     + form + _lookup_example('/alternatives', 'Siemens', 'SIMATIC S7-1500'))

    subject, resolution, _ = _run_assessment(assess, vendor, product, version, order_number,
                                             network_exposure, owner)
    named = resolution.matches[0] if resolution.matches else None
    family_vendor = named.vendor if named else vendor
    family_name = named.name if named else product
    if not resolution.resolved:
        return _page('Alternatives', heading + form
                     + f'<p class="notice">{_esc(resolution.reason)}. '
                     '<a href="/">Search for the exact model</a> and try again.</p>')
    body = webui.TABS + heading
    blocked = report.why_blocked(subject)[0]
    shown = (f'blocked. {blocked}' if blocked else
             "no score" if subject.score is None else f"{report.score_label(subject)}/100")
    body += (f'<div class="tw"><p><b>{_esc(subject.product)}</b>: '
             f'{_esc(subject.verdict)}, {_esc(shown) if blocked else shown}.</p></div>')

    excluded = {normalize_name(m.name) for m in resolution.matches}
    def candidate_list():
        return alternatives.find(
            connection, family_vendor, family_name,
            lambda v, p: assess(v, p, **place), limit=8, exclude=excluded)
    # Somebody's answers never enter the shared cache.
    if candidate_pages is None or place:
        options, skipped = candidate_list()
    else:
        # Candidate assessments deliberately have no selected firmware or
        # owner assertions. Share their public snapshot across firmware-specific
        # pages; the subject assessment above always uses this request's version.
        snapshot = identity.data_fingerprint(connection, data_dir)
        key = (snapshot, date.today().isoformat(), 'alternative-candidates',
               family_vendor, family_name, tuple(sorted(excluded)))
        def encoded_candidates():
            from dataclasses import asdict
            options, skipped = candidate_list()
            return json.dumps({'options': [asdict(option) for option in options],
                               'skipped': skipped})
        data = json.loads(candidate_pages.get(key, encoded_candidates))
        options = [alternatives.Option(**option) for option in data['options']]
        skipped = data['skipped']
    if version:
        body += (f'<p class="notice">Your original product uses firmware {_esc(version)}. '
                 'Alternatives have no firmware specified. Check each version before comparing scores.</p>')
    if place:
        given = ' and '.join({'network_exposure': 'network exposure', 'consequence': 'operational impact'}[key]
                             for key in place)
        body += (f'<p class="notice">Your answer{"s" if len(place) > 1 else ""} for {given} '
                 f'{"are" if len(place) > 1 else "is"} used for every product here. '
                 'Answers you checked on one product are not carried to another.</p>')

    if options:
        if any(o.provisional for o in options):
            body += ('<p class="notice">VERIFY candidates need technical checks. Their score ranges are provisional; '
                     'they are not recommendations or proof that they are safer.</p>')
        rows = "".join(
            f'<tr><td><a href="/score?vendor='
            f'{urllib.parse.quote(family_vendor)}&amp;product='
            f'{urllib.parse.quote(o.name)}'
            f'{"".join(f"&amp;{key}={urllib.parse.quote(value)}" for key, value in place.items())}">'
            f'{_esc(o.product)}</a></td>'
            f'<td style="color:{report.VERDICT_COLOR.get(o.verdict, report.INERT)};'
            f'font-weight:700">{_esc(o.verdict)}</td>'
            f'<td class="n">{report.score_label(o)}</td><td class="n">{o.cves}</td></tr>'
            for o in options)
        body += ('<div class="tw" tabindex="0" role="region" aria-label="Alternative products; scroll sideways for more columns">'
                 '<p class="table-scroll-hint">Scroll sideways to see all columns →</p>'
                 '<table><thead><tr><th>Product</th>'
                 '<th>Verdict</th><th class="n">Score / 100</th><th class="n">Known vulnerabilities</th></tr></thead>'
                 f'<tbody>{rows}</tbody></table></div>')
        if subject.score is not None and not blocked and not subject.provisional and not any(o.provisional for o in options):
            better = sum(1 for o in options if o.score > subject.score)
            body += (f'<p>{better} of {len(options)} scored above '
                     f'{_esc(subject.product)} ({subject.score}/100).</p>')
    else:
        body += ('<p class="empty">No related product met the requirements for this list. '
                 'Ask your supplier for other candidates and assess them individually.</p>')
    for reason, count in (skipped or {}).items():
        if count:
            label = {'gated': 'have purchase blockers', 'unassessable': 'need further verification or could not receive a favourable assessment',
                     'no evidence': 'have no published vulnerability evidence to compare'}.get(reason, 'could not be included')
            body += f'<p class="helper">{count} related product(s) are not shown because they {label}.</p>'
    body += ('<details><summary>What this list can and cannot compare</summary>'
             f'<p>{_esc(alternatives.CAVEAT)}</p></details>')
    return _page(f"Alternatives: {subject.product}", body,
                 f"{len(options)} candidate(s)")


def _timeline_page(connection, vendor, product):
    """The advisory record drawn as a shape, exactly as the terminal draws it."""
    form = _lookup_form('/timeline', 'Show advisory history', vendor, product, product_optional=True)
    heading = ('<h1>Past security notices</h1><p class="lead">When notices were published, and whether '
               'they offered a fix. More notices can mean better reporting, and a quiet year does not '
               'prove that equipment is secure.</p>')
    if not vendor:
        return _page('Timeline', heading + ('<p class="notice" role="alert">Enter the manufacturer to show its history.</p>' if product else '')
                     + form + _lookup_example('/timeline'))

    from . import match
    if product:
        resolution = match.resolve(connection, vendor=vendor, product=product)
        if not resolution.resolved:
            return _page('Timeline', heading + form +
                         f'<p class="empty">{_esc(resolution.reason)}. <a href="/">Search for the exact model</a>.</p>')
        subject = f'{vendor} {product}'.strip()
        line = timeline.build(connection, [(m.advisory_id, m.product_id)
                                           for m in resolution.matches])
    else:
        key = _vendor_key(connection, vendor)
        if key is None:
            return _page("Timeline", heading + form +
                         f'<p class="empty">vendor {_esc(vendor)} does not '
                         'appear in the available data. Check the spelling or <a href="/">search for a product</a>.</p>')
        subject, line = vendor, timeline.for_vendor(connection, key)
    body = webui.TABS + heading if product else heading + _lookup_controls(form, True, 'Change manufacturer')
    if product:
        body += (f'<p class="helper">History combines {resolution.product_count} matched product name(s). '
                 'Use the exact model to narrow the selection.</p>')
    body += webviews.advisory_history(subject, line)
    if product:
        maker = urllib.parse.quote(resolution.matches[0].vendor)
        body += (f'<p>See also <a href="/timeline?vendor={maker}">all notices from this manufacturer</a> and '
                 f'<a href="/vendor?name={maker}">its supplier checks and certificates</a>.</p>')
    return _page(f"Timeline: {subject}", body)


def _annex_data(connection, assess, dossier, context, vendor, product, version):
    assessment, resolution, findings = assess(vendor, product, version or None)
    profile = None
    if resolution.matches:
        profile = dossier.build(connection, resolution.matches[0].vendor,
                                screening=context['screening'], certificates=context['certificates'])
    return assessment, resolution, questions.build(assessment, findings, profile)


def _annex_text(connection, assess, dossier, context, vendor, product, version):
    """The message as a text file to keep or attach.

    A download, not a page: a browser shows bare text in its own colors, which
    came out black beside a white site.
    """
    if not (vendor or product):
        return PlainText("Give vendor and product: /annex.txt?vendor=...&product=...")
    assessment, _, items = _annex_data(connection, assess, dossier, context, vendor, product, version)
    # The mark at the start keeps product names readable in older editors.
    return Download('\ufeff' + questions.format_message(assessment.product, items).replace('\n', '\r\n'),
                    _file_name(assessment.product) + '-questions.txt', 'text/plain')


def _annex_page(connection, assess, dossier, context, vendor, product, version):
    """The supplier questions, as a message a buyer pastes into a mail."""
    form = _lookup_form('/annex', 'Prepare supplier questions', vendor, product, version)
    heading = ('<h1>Supplier questions</h1><p class="lead">Send this message to the seller before '
               'you buy. The questions come from the known flaws of this product.</p>')
    if not (vendor and product):
        return _page('Supplier questions', heading + (_lookup_error() if vendor or product else '')
                     + form + _lookup_example('/annex', 'Moxa', 'EDS-405A'))

    assessment, resolution, items = _annex_data(connection, assess, dossier, context, vendor, product, version)
    text_query = (f"vendor={urllib.parse.quote(vendor)}"
                  f"&amp;product={urllib.parse.quote(product)}"
                  + (f"&amp;version={urllib.parse.quote(version)}" if version
                     else ""))
    body = (webui.TABS if resolution.resolved else '') + heading
    if not resolution.resolved:
        body += form + ('<p class="notice"><b>Product not matched.</b> These are starting questions '
                 'to confirm its identity and security information. They are not findings about this product.</p>')
    body += (webviews.supplier_questions(assessment.product, items)
             + f'<div class="actions"><a class="button" href="/annex.txt?{text_query}">Download as a text file</a></div>'
             '<p class="helper">ReTrust does not send anything to the seller.</p>')
    return _page(f'Supplier questions: {assessment.product}', body)


def _select(name, label, options, chosen):
    """One labelled dropdown, in the same legend style as the text inputs."""
    rendered = "".join(
        f'<option value="{_esc(option)}"'
        + (" selected" if option == chosen else "")
        + f">{_esc(options[option] if isinstance(options, dict) else option)}</option>"
        for option in options)
    return (f'<label for="{name}" style="margin-top:.8rem">{_esc(label)}</label>'
            f'<select id="{name}" name="{name}">{rendered}</select>')


def _ssvc_page(connection, assess, vendor, product, version,
               exposure, automatable, impact):
    """CERT/CC's deployer tree, with the three plant facts asked out loud."""
    settings = ('<details class="form-options"><summary>Review the technical team’s settings</summary>'
        + _select("exposure", "How accessible is the system? (describes your plant)",
                  webviews.ACCESS_LABELS, exposure)
        + _select("automatable", "Could an attacker carry out the attack automatically?",
                  {"yes": "Yes", "no": "No"}, automatable)
        + _select("impact", "Potential effect on people and operations", webviews.IMPACT_LABELS, impact)
        + '<p class="helper">Ask your technical and operations teams to confirm these settings. '
          'The choices apply to every vulnerability in this assessment.</p>'
        + '</details><p class="helper">The selected access, automation and impact settings are assumptions. '
          'Review them with your technical team before using the suggested timing.</p>')
    form = _lookup_form('/ssvc', 'Show response priorities', vendor, product, version, extra=settings)
    heading = ('<h1>What should be fixed first?</h1><p class="lead">Get suggested timing '
               'for reviewing and fixing known security weaknesses. Your technical and operations '
               'teams should confirm the settings and agree on safe maintenance steps.</p>')
    if exposure not in ssvc.EXPOSURE or automatable not in ssvc.AUTOMATABLE or impact not in ssvc.HUMAN_IMPACT:
        return _page("SSVC", heading + '<p class="notice" role="alert">Choose one of the listed '
                     'access, automation and impact options, then try again.</p>' + form)
    if not (vendor and product):
        return _page('SSVC', heading + (_lookup_error() if vendor or product else '')
                     + form + _lookup_example('/ssvc'))
    assessment, resolution, findings = assess(vendor, product, version or None)
    if not resolution.resolved:
        return _page("SSVC", heading + form +
                     f'<p class="empty">{_esc(resolution.reason)}</p>')
    decisions = ssvc.assess(findings, exposure, automatable, impact)
    return _page(f"SSVC: {assessment.product}",
                 heading + _lookup_controls(form, True, 'Change product or response settings') + webviews.response_priority(
                     assessment.product, decisions, exposure, automatable, impact,
                     undecided=sum(1 for f in findings if not f.decided),
                     kev_loaded=any(p['source'] == 'CISA KEV' for p in index_module.provenance(connection))))


def _lev_page(connection, assess, vendor, product):
    """NIST CSWP 41 estimates, or the honest abstention when history is absent."""
    form = _lookup_form('/lev', 'Check exploitation history', vendor, product)
    heading = ('<h1>Past exploitation estimate</h1><p class="lead">Could these known security '
               'weaknesses have been used in attacks already? Compare a historical model estimate '
               'with confirmed public records.</p>')
    if not (vendor and product):
        return _page('LEV', heading + (_lookup_error() if vendor or product else '')
                     + form + _lookup_example('/lev', 'Schneider Electric', 'Modicon M340 PLC modules'))
    if not index_module.has_epss_history(connection):
        return _page("LEV", heading + form +
                     '<p class="empty">Historical attack estimates are not available in this workspace. '
                     'Ask the workspace owner to refresh the historical data. This is missing data, not a zero risk result.</p>')
    assessment, resolution, findings = assess(vendor, product)
    if not resolution.resolved:
        return _page("LEV", heading + form +
                     f'<p class="empty">{_esc(resolution.reason)}. Check the name or '
                     '<a href="/">search for the product</a>.</p>')
    cves = sorted({f.cve for f in findings})
    history = index_module.epss_history(connection, cves)
    signals = {f.cve: f for f in findings}
    corpus_share = index_module.lev_corpus_share(connection, lev.WORTH_LOOKING)
    estimates = [lev.estimate(c, history.get(c, []), in_kev=signals[c].in_kev,
                              current_epss=signals[c].epss) for c in cves]
    return _page(f"LEV: {assessment.product}",
                 heading + _lookup_controls(form, True) + webviews.exploitation(
                     assessment.product, estimates,
                     corpus_share=corpus_share,
                     kev_loaded=any(p['source'] == 'CISA KEV' for p in index_module.provenance(connection))))


def _vendor_page(connection, dossier, context, name):
    form = ('<form class="lookup-form" method="get" action="/vendor">'
            + _field('n', 'name', 'Manufacturer', name, 'e.g. ABB, Siemens or Moxa', required=True, suggest='vendor')
            + '<button type="submit">View manufacturer profile</button></form>')
    heading = ('<h1>Vendor profile</h1><p class="lead">Check a manufacturer’s published '
               'security notices, supplier restrictions and certification records. '
               'Use this to prepare questions; the notice count is not a safety ranking.</p>')
    if not name:
        return _page('Vendor', heading + form
                     + '<p class="helper">Try an example: <a href="/vendor?name=ABB">ABB</a>, '
                     '<a href="/vendor?name=Siemens">Siemens</a> or <a href="/vendor?name=Moxa">Moxa</a>.</p>')
    profile = dossier.build(connection, name, screening=context["screening"],
                            certificates=context["certificates"])
    body = heading + _lookup_controls(form, True, 'Change manufacturer') + webviews.vendor_profile(profile)
    if not profile.known:
        body += '<p><a href="/">Search for the manufacturer</a>, or ask the supplier for its published security notices.</p>'
    if profile.known:
        body += (f'<p class="empty"><a href="/?q={urllib.parse.quote(name)}">'
                 "Search this vendor's products</a> &middot; "
                 f'<a href="/timeline?vendor={urllib.parse.quote(name)}">'
                 "Past notices</a></p>")
    return _page(f"Vendor: {name}", body)


def _about_page(stats, provenance, host, port):
    deployment = ('This is a hosted workspace. Queries are processed on this server and '
                  'requests pass through the hosting provider. For confidential procurement '
                  'inputs, run ReTrust locally with <code>retrust serve</code>.'
                  if os.environ.get('RETRUST_HOSTED') == '1' else
                  f'Serving on {_esc(host)}:{port}. Stop it with Ctrl-C.')
    stat_names = {'advisories': 'Published security notices', 'products': 'Product entries in advisories',
                  'vendors': 'Manufacturers', 'cves': 'Distinct vulnerability IDs',
                  'order_numbers': 'Manufacturer part numbers', 'cves_in_kev': 'Vulnerabilities here with confirmed CISA exploitation records',
                  'kev_catalogue': 'Entries in the full CISA exploitation catalogue', 'epss_scores': '30-day attack estimates available'}
    rows = "".join(f"<tr><td>{_esc(stat_names.get(k, k.replace('_', ' ')))}</td>"
                   f"<td class=\"n\">{v:,}</td></tr>"
                   for k, v in stats.items())
    sources = "".join(
        f"<tr><td>{_esc(p['source'])}</td><td>{_esc(p['detail'])}</td>"
        f"<td class=\"n\">{_esc(p['captured'])}</td></tr>" for p in provenance)
    return _page("About", f"""<h1>How it works</h1>
<p class="lead">ReTrust reads public security notices about industrial equipment and turns them
into a buying recommendation. New here? <a href="/demo">Take the guided demo</a>.</p>
<h2>What the result means</h2>
<dl class="term-list">
<dt>PREFER</dt><dd>A good candidate. Finish the supplier checks before you approve the purchase.</dd>
<dt>CONDITIONAL</dt><dd>Possible, once your technical team has reviewed the listed risks.</dd>
<dt>AVOID</dt><dd>Advised against, either because the score is under 60 or because the product is blocked.</dd>
<dt>Blocked</dt><dd>One fact stops the purchase whatever the score would be, so the reason is shown in place of the
number. For example, attackers already use one of its flaws, or its maker is on a restricted list.</dd>
<dt>VERIFY</dt><dd>Something still has to be checked first. The score is shown as a range until it is.</dd>
</dl>
<h2>How the score is worked out</h2>
<ol class="steps">
<li><b>Find the exact product.</b> The order number is the surest way, and the firmware version decides which
flaws apply. If the product cannot be matched, there is no score.</li>
<li><b>Look for purchase blockers.</b> A flaw in the firmware that is known to be used in attacks, or a supplier on a
restricted list, means AVOID whatever the score. Flaws reported only in bundled software are listed for review instead.</li>
<li><b>Combine four things:</b> exposure safety (60%), available fixes (20%), the vendor&rsquo;s security
practices (15%) and certification evidence (5%).</li>
<li><b>Count how it is connected.</b> A direct Internet connection lowers the score, rules out PREFER, and means AVOID
while a critical flaw needing no login is open. Vendor remote access and a link to the office network lower it by less.
An isolated network earns no credit, because that alone does not show an attacker cannot get in. Whether a flaw can be reached is
read from its own CVSS attack vector and conditions, narrowed only by what you have verified.</li>
</ol>
<details class="vector"><summary>Scoring formula and its limits</summary>
<p><code>S = E^0.60 × P^0.20 × V^0.15 × C^0.05</code>, using scores from 1 to 100.
E is exposure safety, P is available fixes, V is vendor practices, and C is certification evidence.
These are the default weights; individual reports show the weights actually used.</p>
<p><code>Z = T × I × A × H × U; R = min(1, Z1 + 0.20Z2 + 0.10Z3); E = 100(1 − R)</code>.
The highest-risk review unit counts fully; only the next two add weight. T uses the maximum of KEV, LEV and EPSS,
floored for the equipment's service life by how the flaw is reached (wormable .50, other network .30, local .15,
physical .05). On equipment directly on the Internet the floor for a flaw with a Network attack vector is .90
when wormable and .60 otherwise; with vendor remote access .70 and .45; with an IT–OT connection .60 and .40. I is the CVSS base score divided by 10.
A is 1 for a feasible attack path, 0 for a verified block, or an unresolved range.
H is the credible operational consequence; U records whether the selected firmware remains affected.
Network topology is never a discount. Missing inputs produce VERIFY and a provisional range.
Repeated advisories for a CVE count once; distinct CVEs are not proof of independent paths.</p>
<p>If patch, vendor or certification evidence is missing, that part keeps its weight and counts
as a neutral 50, so missing evidence never raises the score.
Each measured pillar participates in the weighted product. Purchase blockers still override the score.
An 80/100 score does not mean the product is 80% secure or predict the chance of a compromise.</p></details>
<p><a href="/formula-check.json">Download the all-product deployment formula check</a>.
It records the checked product count, input scenarios, code build and data fingerprint.
A failed check blocks deployment; missing or outdated checks are identified in the download.</p>
<h2>For security teams</h2>
<ul class="steps"><li><a href="/ssvc">Response priority</a>: which flaws to fix first on equipment you already have.</li>
<li><a href="/lev">Past exploitation estimate</a>: how likely it is that known flaws were already used in attacks.</li>
<li><a href="/vendor">Vendor profile</a>: one manufacturer&rsquo;s notices, supplier checks and certificates.</li></ul>
<h2>Terms and data</h2>
<details><summary>Common terms in plain language</summary>
<dl class="term-list"><dt>Vulnerability / CVE</dt><dd>A known security weakness. A CVE number is its reference ID.</dd>
<dt>Severity / CVSS</dt><dd>How serious the weakness could be, rated out of 10. It does not say how likely an attack is.</dd>
<dt>EPSS</dt><dd>A model estimate of exploitation in the next 30 days, shown as a percentage.</dd>
<dt>CISA KEV</dt><dd>A public list of vulnerabilities confirmed to have been exploited. A missing entry does not prove no attack happened.</dd>
<dt>LEV</dt><dd>A model estimate of earlier exploitation, built from historical EPSS scores. It does not show whether your own equipment was attacked.</dd>
<dt>Firmware</dt><dd>The software running inside the equipment. Its version helps determine which vulnerabilities apply.</dd></dl></details>
<details><summary>The data behind the results, and where it came from</summary>
<div class="tw"><table><thead><tr><th>Holds</th><th class="n">Count</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<div class="tw"><table><thead><tr><th>Source</th><th>What was loaded</th><th class="n">Fetched on</th>
</tr></thead><tbody>{sources}</tbody></table></div>
<p class="empty">Certification evidence comes from the ISASecure certified-component,
-process and -system directories, the Common Criteria certified-products list, and a
small curated layer for IEC 62443 certificates issued outside those directories
(each curated entry names its source and says to verify with the certifying body).
Supplier screening uses the trade.gov Consolidated Screening List and the
companies named on the FCC Covered List (names as of {supplychain.COVERED_LIST_AS_OF}, built into ReTrust).
The FCC has also listed whole kinds of foreign-made equipment, such as drones,
routers and, since July 2026, power inverters with remote communication and mobile robots.
Those entries name no company, so ReTrust cannot check them: if you buy this kind of
equipment, read <a href="https://www.fcc.gov/supplychain/coveredlist">the FCC list</a> itself.</p></details>
<h2>What this website does and does not do</h2>
<p>The website displays assessments and downloads. It does not scan devices,
apply patches or change equipment.</p>
<details><summary>Technical server safety details</summary><pre style="white-space:pre-wrap">{_esc(SAFETY)}</pre></details>
<p class="empty">{deployment}</p>""")


class PlainText(str):
    """A page that is text, not markup. _send switches the content type on it."""


class Data(str):
    """JSON for the one script on these pages, not a page and not a file."""


class Download(str):
    """Generated in memory with a fixed filename; no server-side file writes."""

    def __new__(cls, text, filename, content_type):
        value = super().__new__(cls, text)
        value.filename, value.content_type = filename, content_type
        return value


def _own_address(address):
    """A page of this site to return to, never another site and never a header."""
    if re.fullmatch(r'/(?![/\\])[\x21-\x7e]*', address) and '\\' not in address \
            and not address.startswith('/theme'):
        return address
    return '/'


def _file_name(product):
    """A name that says which product the file is about, safe on any system.

    Every download used to be called retrust-assessment, so the second product
    saved to the same folder looked like another copy of the first.
    """
    plain = unicodedata.normalize('NFKD', re.sub('[™℠®©]', '', product or '')).encode('ascii', 'ignore').decode().lower()
    words = re.sub(r'[^a-z0-9.]+', '-', plain).strip('-.')[:80].rstrip('-.')
    return f'retrust-{words or "assessment"}'


class InvalidPlan(ValueError):
    """A plan download needs a list that can be read."""


class InvalidComparison(ValueError):
    """A comparison download needs at least one identifiable candidate."""


def _plan_rows(text):
    """Purchase lines from the form, or a message saying what to change."""
    if len(text) > MAX_PLAN_TEXT:
        return [], f'This page takes up to {MAX_PLAN_TEXT:,} characters. Use retrust plan for a longer list.'
    try:
        rows = batch.parse_pasted(text)
        for row in rows:
            planner.quantity(row.get('quantity'), 'Your list, quantity')
    except (SystemExit, ValueError) as error:
        return [], str(error)
    if len(rows) > MAX_PLAN_LINES:
        return [], (f'This page takes up to {MAX_PLAN_LINES} lines and your list has {len(rows)}. '
                    'Use retrust plan for a longer list.')
    return rows, '' if rows else 'Enter at least one product or order number.'


def _build_plan(connection, assess, rows):
    def one(row):
        owner = {key: row.get(key) or default for key, default in UNDECLARED.items()}
        fields = [(row.get(key) or '')[:MAX_QUERY] for key in batch.QUERY_FIELDS]
        return _run_assessment(assess, *fields, row.get('network_exposure'), owner)
    return planner.build(connection, rows, one)


def _plan_page(connection, assess, text, submitted, example):
    if example:
        text, submitted = planner.EXAMPLE, True
    rows, error = _plan_rows(text) if submitted else ([], '')
    form = (
        '<form class="form-panel" method="get" action="/plan">'
        '<label for="list">Purchase list, one product per line</label>'
        f'<textarea id="list" name="list" rows="9" spellcheck="false" maxlength="{MAX_PLAN_TEXT}" '
        f'placeholder="{_esc(",".join(batch.PASTED_COLUMNS))}">{_esc(text)}</textarea>'
        '<p class="helper">Paste rows from a spreadsheet, or type them with commas, in this order: '
        + ', '.join(name.replace('_', ' ') for name in batch.PASTED_COLUMNS)
        + '. Leave out what you do not know, but give an order number or a product.</p>'
        '<details><summary>Other columns</summary><p>Add a header row to use another order or to add columns. '
        'A network_exposure column marks equipment that is on the internet (internet_ot).</p></details>'
        '<button type="submit">Plan this purchase</button></form>')
    title = '<h1>Plan a purchase</h1>'
    if not rows:
        return _page('Purchase plan', title
                     + '<p class="lead">Paste the products on your order. You get the firmware to ask for on '
                     'each line, and the flaws that more than one of them share.</p>'
                     + (f'<p class="notice" role="alert">{_esc(error)}</p>' if error else '') + form
                     + '<p class="helper"><a href="/plan?example=1">Try the example plant</a>: seven products from '
                     'five vendors, 49 devices.</p>', active='/plan')
    result = _build_plan(connection, assess, rows)
    query = _esc(urllib.parse.urlencode({'list': text}))
    return _page('Purchase plan', f'<style>{planner.CSS}</style>' + title + planner.render_body(result)
                 + f'<div class="actions"><a class="button secondary" href="/plan.html?{query}">Download report</a>'
                 f'<a href="/plan.json?{query}">Download data (JSON)</a></div>'
                 + f'<details><summary>Edit this list</summary>{form}</details>', active='/plan')


def _export_plan(connection, assess, context, provenance, path, text):
    rows, error = _plan_rows(text)
    if not rows:
        raise InvalidPlan(error)
    result = _build_plan(connection, assess, rows)
    if path.endswith('.html'):
        return Download(report.render_plan(
            planner.render_body(result), planner.CSS, provenance=provenance,
            weights=context['weights'], config_source=context.get('config_source', '')),
            'retrust-plan.html', 'text/html')
    return Download(batch.dumps({**planner.to_dict(result), 'provenance': provenance}),
                    'retrust-plan.json', 'application/json')


def _export_comparison(assess, context, provenance, path, candidates):
    rows = _comparison_rows(candidates)
    if not _valid_comparison(rows):
        raise InvalidComparison('Enter an order number, vendor or product for each used candidate. '
                                'Return to Compare candidates to complete the shortlist.')
    entries = _comparison_results(assess, context, rows)
    blocks = [block for block, _, _ in entries]
    stabilities = {id(block[0]): stability for block, _, stability in entries if stability}
    queries = [query for _, query, _ in entries]
    if path.endswith('.html'):
        return Download(report.render(blocks, title='ReTrust procurement comparison',
                        stabilities=stabilities, provenance=provenance, weights=context['weights'],
                        config_source=context.get('config_source', ''), queries=queries),
                        'retrust-comparison.html', 'text/html')
    if path.endswith('.csv'):
        records = [batch.to_record(block[0], block[1], stability, query)
                   for block, query, stability in entries]
        # Excel reads a CSV as the local code page unless it opens with this mark,
        # and turned names such as CompactLogix(R) into two wrong characters.
        return Download('\ufeff' + batch.dumps_csv(records, include_queries=True),
                        'retrust-comparison.csv', 'text/csv')
    records = [batch.to_detail(*block, stability=stability, query=query)
               for block, query, stability in entries]
    payload = batch.envelope(records, {
        'provenance': provenance, 'weights': context['weights'],
        'bands': context.get('bands'), 'config_source': context.get('config_source', ''),
        'generated': date.today().isoformat(), 'requested_stability_samples': 300,
        'warnings': (['Some candidates have firmware specified and others do not. '
                      'Add a version for each to compare on equal terms.']
                     if _comparison_warning(rows) else [])})
    return Download(batch.dumps(payload), 'retrust-comparison.json', 'application/json')


def _export(assess, context, provenance, path, vendor, product, version, order_number,
            network_exposure=None, owner=None):
    if network_exposure not in score.NETWORK_EXPOSURES:
        network_exposure = None
    block = _run_assessment(assess, vendor, product, version, order_number,
                            network_exposure, owner)
    filename = _file_name(block[0].product)
    if path.endswith('.json'):
        query = dict(vendor=vendor, product=product, version=version,
                     order_number=order_number, network_exposure=network_exposure)
        payload = batch.envelope([batch.to_detail(*block, query=query)], {
            'provenance': provenance, 'weights': context['weights'],
            'config_source': context.get('config_source', ''),
            'generated': date.today().isoformat()})
        return Download(batch.dumps(payload), filename + '.json', 'application/json')
    return Download(report.render([block], title='ReTrust procurement assessment',
                    provenance=provenance, weights=context['weights'],
                    config_source=context.get('config_source', '')),
                    filename + '.html', 'text/html')


def build_concurrent_handler(database, assessor, context, dossier, stats, provenance, host, port):
    """Create request-owned readers inside the worker that uses them.

    Shared settings and certificate records are read-only. Both advisory and
    screening SQLite connections are opened and closed by their request thread.
    """
    public_pages = webcache.PublicPages()

    def handle(request, address, server):
        reader = index_module.connect_readonly(database)
        screening = supplychain.load(context.get('data_dir', 'data'), read_only=True)
        request_context = dict(context, screening=screening)
        try:
            def assess(vendor, product, version=None, order_number=None, **options):
                return assessor(reader, vendor, product, version, order_number,
                                context=request_context, **options)
            handler = build_handler(reader, assess, request_context, dossier,
                                    stats, provenance, host, port, public_pages)
            handler(request, address, server)
        finally:
            screening.close()
            reader.close()
    handle.concurrent_safe = True
    return handle


LINGER_SECONDS = .1
# Refused sockets drained at once. Beyond this, a flood of refusals is closed
# straight away as it was before: losing some 503s beats stalling the accepts.
LINGERING = 16


def _linger(request):
    """Half-close and read what the client sent before the socket is closed.

    Closing with unread request bytes makes TCP answer with a reset, and the
    client then reports "connection aborted" instead of reading the 503 and
    its Retry-After (Windows did so on most overloaded requests). A client
    that closes promptly costs nothing, a silent one at most LINGER_SECONDS.
    Socket timeouts rather than select(), which refuses descriptors >= 1024.
    """
    request.shutdown(socket.SHUT_WR)
    deadline = time.monotonic() + LINGER_SECONDS
    drained = 0
    while drained < 65536:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        request.settimeout(remaining)
        chunk = request.recv(4096)          # socket.timeout is an OSError
        if not chunk:
            return
        drained += len(chunk)


class ConcurrentHTTPServer(http.server.HTTPServer):
    """A fixed worker pool and a bounded queue, including stalled clients."""
    request_queue_size = 64
    allow_reuse_address = True

    def __init__(self, address, handler, workers=8):
        if not 1 <= workers <= 32:
            raise ValueError('Web workers must be between 1 and 32')
        super().__init__(address, handler)
        self.workers = workers
        # Two request handlers remain available for health probes and prompt
        # busy responses while all calculation slots are occupied.
        self._pool = ThreadPoolExecutor(max_workers=workers + 2, thread_name_prefix='retrust-web')
        self._calculations = threading.BoundedSemaphore(workers)
        self._slots = threading.BoundedSemaphore(workers * 2)
        self._lingering = threading.BoundedSemaphore(LINGERING)

    def process_request(self, request, address):
        if not self._slots.acquire(blocking=False):
            # Refuse excess work explicitly instead of growing the queue until
            # the proxy times out or the process runs out of memory.
            body = b'The server is busy. Please try again shortly.\n'
            headers = ('HTTP/1.0 503 Service Unavailable\r\n'
                       'Content-Type: text/plain; charset=utf-8\r\n'
                       f'Content-Length: {len(body)}\r\n'
                       'Retry-After: 2\r\nCache-Control: no-store\r\n'
                       'X-Content-Type-Options: nosniff\r\n'
                       'Connection: close\r\n\r\n').encode('ascii')
            try:
                request.settimeout(1)
                request.sendall(headers + body)
            except OSError:
                self.shutdown_request(request)
                return
            # Drained off the accepting thread, which must never wait on a
            # client: 40 silent refusals held a health probe for 4.3 s.
            if self._lingering.acquire(blocking=False):
                threading.Thread(target=self._linger_and_close, args=(request,),
                                 name='retrust-linger', daemon=True).start()
            else:
                self.shutdown_request(request)
            return
        try:
            self._pool.submit(self._run_request, request, address)
        except BaseException:
            self._slots.release()
            self.shutdown_request(request)
            raise

    def _linger_and_close(self, request):
        try:
            _linger(request)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)
            self._lingering.release()

    def _run_request(self, request, address):
        try:
            self.finish_request(request, address)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass  # a client leaving is not an application failure
        except Exception:
            self.handle_error(request, address)
        finally:
            self.shutdown_request(request)
            self._slots.release()

    def server_close(self):
        super().server_close()
        pool = getattr(self, '_pool', None)
        if pool is not None:
            pool.shutdown(wait=True)


def build_handler(connection, assess, context, dossier, stats, provenance,
                  host, port, public_pages=None):
    """The request handler, closed over everything a page needs.

    Routing is an explicit dict rather than anything derived from the path, so a
    request can only ever reach a function named here. A path is never joined to
    a filename, which is the whole class of traversal bug this avoids by not
    having the code that would contain it.
    """
    # Enforced only on a loopback bind: served wider, the names clients use
    # cannot be known here, and that exposure was the user's explicit choice.
    guard_host = host in LOOPBACK_NAMES or host.strip("[]") in LOOPBACK_NAMES

    def host_allowed(header):
        if not guard_host or not (header or "").strip():
            return True               # an absent Host cannot carry a rebind
        try:
            name = urllib.parse.urlsplit(f"//{header.strip()}").hostname or ""
        except ValueError:
            return False
        return name in LOOPBACK_NAMES

    def page_for(path, params):
        """Dispatch one request. The table below is the entire routing surface.

        A dict keyed on the exact path, looked up once, so a request can only
        ever reach a function named here and an unknown path is a plain miss
        (None, which the caller turns into a 404). This used to be a 57-line
        if-chain under a comment claiming it was a dict -- same behaviour, but
        the claim a reader was relying on, that the routes are enumerable in one
        place, could only be checked by reading all 57 lines.

        Values are thunks rather than calls, so only the matched route runs; the
        arguments of the other seventeen are never evaluated.
        """
        def first(key):
            return (params.get(key) or [""])[0][:MAX_QUERY].strip()

        def health():
            connection.execute("SELECT 1 FROM advisory LIMIT 1").fetchone()
            return PlainText("ok\n")

        def export():
            return _export(assess, context, provenance, path,
                           first("vendor"), first("product"), first("version"),
                           first("order_number"), first("network_exposure"),
                           _owner_from(first))

        def export_comparison():
            return _export_comparison(assess, context, provenance, path,
                                      _candidate_rows(params))

        # Longer than one field may be: it is the whole list. Refused past its own cap.
        plan_text = (params.get("list") or [""])[0]

        def export_plan():
            return _export_plan(connection, assess, context, provenance, path, plan_text)

        def score_page():
            return _score_page(connection, assess, context, first("vendor"),
                               first("product"), first("version"), first("order_number"),
                               submitted=any(key in params for key in
                                             ("vendor", "product", "version", "order_number")),
                               network_exposure=first("network_exposure"),
                               owner=_owner_from(first), previous=_previous_from(first))

        def compare_page():
            return _compare_page(assess, context, _candidate_rows(params),
                                 submitted=any(key == "c" or key.startswith(
                                     ("vendor_", "product_", "version_", "order_number_"))
                                     for key in params))

        def public_page(route, fields, render):
            if public_pages is None:
                return render()
            # Only public product lookups are shared. Owner answers never
            # enter this cache, and a data or calendar change gets a new key.
            snapshot = identity.data_fingerprint(connection, context.get('data_dir', 'data'))
            return public_pages.get((snapshot, date.today().isoformat(), route, *fields), render)

        def alternatives_page():
            fields = first("vendor"), first("product"), first("version")
            answers = dict(order_number=first("order_number"), network_exposure=first("network_exposure"),
                           owner=_owner_from(first))
            def render():
                return _alternatives_page(connection, assess, *fields, candidate_pages=public_pages,
                                          data_dir=context.get('data_dir', 'data'), **answers)
            if _answered(dict(answers["owner"], order_number=answers["order_number"],
                              network_exposure=answers["network_exposure"])):
                return render()
            return public_page("/alternatives", fields, render)

        def formula_validation():
            target = Path(context.get('data_dir', 'data')) / 'formula-validation.json'
            if not target.exists():
                result = {'passed': False, 'available': False, 'reason': 'No deployment formula check is available for this snapshot.'}
            else:
                result = json.loads(target.read_text())
                current = (result.get('source_build') == BUILD
                           and result.get('data_fingerprint') == identity.data_fingerprint(
                               connection, context.get('data_dir', 'data')))
                result = dict(result, current=current, passed=bool(result.get('passed') and current))
            return Download(json.dumps(result, indent=2), 'retrust-formula-validation.json', 'application/json')

        routes = {
            "/": lambda: _search_page(connection, stats, first("q")),
            "/healthz": health,
            "/suggest": lambda: Data(json.dumps(_suggestions(connection, first("q"), first("vendor"), first("kind")))),
            "/formula-check.json": formula_validation,
            "/robots.txt": lambda: PlainText("User-agent: *\nDisallow: /\n"),
            "/demo": _demo_page,
            "/about": lambda: _about_page(stats, provenance, host, port),
            "/score": score_page,
            "/export.html": export,
            "/export.json": export,
            "/compare": compare_page,
            "/compare.html": export_comparison,
            "/compare.json": export_comparison,
            "/compare.csv": export_comparison,
            "/plan": lambda: _plan_page(connection, assess, plan_text, "list" in params,
                                        bool(first("example"))),
            "/plan.html": export_plan,
            "/plan.json": export_plan,
            "/alternatives": alternatives_page,
            "/timeline": lambda: _timeline_page(
                connection, first("vendor"), first("product")),
            "/annex": lambda: _annex_page(
                connection, assess, dossier, context,
                first("vendor"), first("product"), first("version")),
            "/annex.txt": lambda: _annex_text(
                connection, assess, dossier, context,
                first("vendor"), first("product"), first("version")),
            "/ssvc": lambda: _ssvc_page(
                connection, assess, first("vendor"), first("product"), first("version"),
                first("exposure") or "controlled", first("automatable") or "yes",
                first("impact") or "medium"),
            "/lev": lambda: public_page(
                "/lev", (first("vendor"), first("product")),
                lambda: _lev_page(connection, assess, first("vendor"), first("product"))),
            "/vendor": lambda: _vendor_page(connection, dossier, context, first("name")),
        }
        route = routes.get(path)
        rendered = route() if route else None
        if type(rendered) is str and webui.TABS in rendered:
            fields = dict({key: first(key) for key in (*IDENTITY_FIELDS, 'version', 'network_exposure')},
                          **_owner_from(first))
            rendered = rendered.replace(webui.TABS, webui.product_tabs(path, _answered(fields)))
        if type(rendered) is str:
            rendered = rendered.replace(webui.DATA_DATE, webui.data_date(provenance))
        return rendered

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "ReTrust"
        sys_version = ""                  # the Python version is nobody's business

        # Drop incomplete requests so stalled clients release their worker.
        timeout = 10

        def do_GET(self):
            if not host_allowed(self.headers.get("Host")):
                self._send(403, _page(
                    "Refused", "<h1>Wrong name for this server</h1>"
                    "<p>The request addressed this server by a name that is "
                    "not local. That is what a DNS-rebinding page looks like, "
                    "so it was refused.</p>"))
                return
            parsed = urllib.parse.urlparse(self.path)
            capacity = getattr(self.server, '_calculations', None)
            if parsed.path == '/healthz' or capacity is None:
                self._dispatch_get(parsed)
                return
            if not capacity.acquire(timeout=.05):
                self._send(503, PlainText("The server is busy. Please try again shortly.\n"))
                return
            try:
                self._dispatch_get(parsed)
            finally:
                capacity.release()

        def _dispatch_get(self, parsed):
            params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            if parsed.path == '/theme':
                self._choose_theme(params)
                return
            try:
                page = page_for(parsed.path, params)
            except InvalidComparison as error:
                self._send(400, _page("Procurement comparison", '<h1>Complete the shortlist</h1>'
                                      f'<p role="alert">{_esc(error)}</p>'
                                      '<a href="/compare">Go back to the list</a>'))
                return
            except InvalidPlan as error:
                self._send(400, _page('Purchase plan', '<h1>Check the purchase list</h1>'
                                      f'<p role="alert">{_esc(error)}</p>'
                                      '<a href="/plan">Edit the list</a>', active='/plan'))
                return
            except Exception as error:
                # A malformed query is the user's typo, not a crash. The message
                # is escaped like everything else and the server stays up.
                self._send(500, _page("Error", "<h1>That did not work</h1>"
                                      f"<p>{_esc(error)}</p>"))
                return
            if page is None:
                self._send(404, _page("Not found", "<h1>No such page</h1>"
                                      '<p><a href="/">Start again</a>.</p>'))
                return
            self._send(200, page)

        def _choose_theme(self, params):
            """Remember light or dark in the reader's browser and go back to their page."""
            chosen = 'dark' if params.get('to', [''])[0] == 'dark' else 'light'
            self.send_response(303)
            self.send_header('Location', _own_address(params.get('back', [''])[0]))
            self._keep_theme(chosen + webui.JUST_SWITCHED)
            self.send_header('Content-Length', '0')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()

        def _keep_theme(self, value):
            secure = '; Secure' if self.headers.get('X-Forwarded-Proto', '').lower() == 'https' else ''
            self.send_header('Set-Cookie', f'{webui.THEME_COOKIE}={value}; Path=/; Max-Age=31536000; '
                                           f'SameSite=Lax; HttpOnly{secure}')

        def _send(self, status, markup):
            theme = webui.chosen_theme(self.headers.get('Cookie'))
            # The page shown right after the switch fades to its colors, once.
            switched = type(markup) is str and webui.theme_cookie(self.headers.get('Cookie')) != theme
            if type(markup) is str:
                markup = webui.themed(markup, theme, self.path, switched)
            elif isinstance(markup, Download) and markup.content_type == 'text/html':
                markup = Download(markup.replace('<html lang="en">', f'<html lang="en" data-theme="{theme}">', 1),
                                  markup.filename, markup.content_type)
            payload = markup.encode("utf-8")
            kind = (markup.content_type if isinstance(markup, Download) else
                    "application/json" if isinstance(markup, Data) else
                    "text/plain" if isinstance(markup, PlainText) else "text/html")
            self.send_response(status)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            if switched:
                self._keep_theme(theme)
            revision = os.environ.get('RENDER_GIT_COMMIT', '')
            if 7 <= len(revision) <= 40 and all(char in '0123456789abcdef' for char in revision):
                self.send_header('X-ReTrust-Revision', revision)
            if isinstance(markup, Download):
                self.send_header("Content-Disposition", f'attachment; filename="{markup.filename}"')
            # The pages are self-contained, so the strictest policy that still
            # works is the correct one: nothing may be fetched or executed.
            self.send_header("Content-Security-Policy",
                             webui.content_policy(markup))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            # Behind the hosting proxy only: HSTS on a plain-HTTP localhost
            # response would poison the developer's browser for localhost.
            if self.headers.get("X-Forwarded-Proto", "").lower() == "https":
                self.send_header("Strict-Transport-Security",
                                 "max-age=31536000; includeSubDomains")
            # Verdicts and sanctions screening have no business sitting in a
            # browser cache after the tab closes.
            self.send_header("Cache-Control", "no-store")
            if status == 503:
                self.send_header("Retry-After", "2")
            # Which code is serving this, independent of the data it serves.
            self.send_header("X-ReTrust-Build", BUILD)
            self.send_header("X-ReTrust-Workers", str(getattr(self.server, 'workers', 1)))
            self.end_headers()
            if not getattr(self, "_head_only", False):
                self.wfile.write(payload)

        def do_HEAD(self):
            """Answer HEAD the way GET would, minus the body.

            Browsers and link checkers send it, and a 501 from a tool whose whole
            point is not surprising you is a poor first impression.
            """
            self._head_only = True
            try:
                self.do_GET()
            finally:
                self._head_only = False

        def log_message(self, fmt, *args):
            pass                          # a request log on stdout helps nobody here

    return Handler


def serve(handler, host=DEFAULT_HOST, port=DEFAULT_PORT, forever=True, workers=8):
    """Use concurrent readers for the application; retain injected serial handlers.

    Existing callers that close over their own SQLite connection stay on its
    owner thread. The CLI uses build_concurrent_handler, which owns no shared
    database connection and is safe for the bounded worker pool.
    """
    httpd = (ConcurrentHTTPServer((host, port), handler, workers)
             if getattr(handler, 'concurrent_safe', False)
             else http.server.HTTPServer((host, port), handler))
    if not forever:
        return httpd
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return httpd
