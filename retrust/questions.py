"""The buyer's next concrete act: the security annex of the RFQ.

A verdict ends the assessment and starts a negotiation. What the buyer sends
next is a request for quotation, and its security annex is where the evidence
earns its keep: a vendor asked "is the product secure?" can answer with
marketing, while a vendor asked which firmware version fixes a named CVE and
when it shipped must answer with a fact or a visible refusal. This module
writes that annex from the findings ReTrust already holds.

Two refusals shape it. No question is generated that the evidence does not
support -- padding teaches the vendor that the whole list is boilerplate, so
every question cites the CVEs, advisories or facts that prompted it. And an
empty advisory history is never dressed up as reassurance: it yields the
standing diligence questions plus one asking the vendor to account for the
silence, because absence of data is not evidence of safety."""

import textwrap
from dataclasses import dataclass, field

from . import cvss
# The EPSS above which a mitigation-only remedy is worth pressing on: the
# "worth a human going to look" threshold, imported so the two cannot drift.
from .lev import WORTH_LOOKING as PRESSING_EPSS

# A vendor must answer this line by line, so the questions and the ids cited
# per question are both capped: an annex nobody reads to the end asks nothing.
MAX_QUESTIONS = 12
MAX_CITED = 6

CLOSING = (
    "These are questions, not accusations. A long list does not make a"
    " manufacturer worse: one that reports its own flaws openly has more"
    " notices. Judge the answers, not the number of questions.")


@dataclass
class Question:
    """One numbered ask, with the evidence that makes it answerable."""

    text: str
    why: str
    evidence: list = field(default_factory=list)   # CVE / advisory ids, facts
    ids: list = field(default_factory=list)        # every CVE / notice, uncut


def build(assessment, findings, profile=None):
    """The annex for one assessment, most pressing first.

    The order matters because of the cap: confirmed exploitation leads, the
    standing diligence block closes, and any cut falls in the middle.
    """
    findings = list(findings)
    cited = set()
    questions = _kev(assessment, findings, cited)
    questions += _unfixed(findings, cited)
    questions += _mitigated(findings, cited)
    questions += _undecided(assessment, findings)
    questions += _wormable(findings)
    questions += _certification(profile)
    questions += _feed(profile)
    # findings_count as well as the list: a caller summarising a batch may
    # pass no Finding objects for a product it still knows has history.
    if not findings and not assessment.findings_count:
        if not getattr(assessment, "resolved", True):
            # The resolver abstained, so "no advisory names it" was never
            # established -- the honest ask is for the identifiers that would
            # let anyone look it up at all.
            questions.append(Question(
                text="What are the exact catalogue name and order number of the"
                     " product you are quoting for? Please also list every"
                     " security notice published for it so far.",
                why="ReTrust could not match this product to its records, so"
                    " its history was not checked at all. That is different"
                    " from a clean history.",
                evidence=["product not matched to any record"]))
        elif getattr(assessment, "cleared_count", 0):
            # Advisories do name it; the firmware given is outside all of
            # their ranges. The open question is whether the unit ships on it.
            cleared = assessment.cleared_count
            questions.append(Question(
                text="Which exact firmware will the delivered unit have? Please"
                     " confirm that the manufacturer lists it as fixed or not"
                     " affected in every security notice for this product.",
                why=f"The firmware you gave is outside the affected versions of"
                    f" all {_flaws(cleared)} recorded for {assessment.product}."
                    " That only helps if the unit really arrives with that"
                    " firmware.",
                evidence=["firmware outside the affected versions of"
                          f" {_flaws(cleared)}"]))
        else:
            questions.append(Question(
                text="Which security notices have been published for this product"
                     " line so far, and where can we read them?",
                why=f"No notice in ReTrust's records names {assessment.product}."
                    " That is not evidence of safety. Nobody may have published"
                    " about it, or flaws may be reported privately. Only the"
                    " manufacturer can say which.",
                evidence=["no notices on record"]))
    always = _always()
    # The standing block survives the cap whatever the generators produced.
    return questions[:MAX_QUESTIONS - len(always)] + always


def _kev(assessment, findings, cited):
    """Confirmed exploitation without a vendor fix: the sharpest demand first.

    Ransomware-flagged CVEs get a question of their own rather than a mention,
    because whoever forwards this annex upward needs that line separable.
    """
    exposed = [f for f in findings if f.in_kev and f.remediation != "vendor_fix"]
    ransomware = sorted({f.cve for f in exposed if f.ransomware})
    plain = sorted({f.cve for f in exposed if not f.ransomware})
    cited.update(ransomware + plain)
    checkable = (" A version number and a date can be checked. \"Fixed in a"
                 " recent release\" can't.")
    questions = []
    if ransomware:
        questions.append(Question(
            text="Which firmware version fixes each of the flaws listed, and on"
                 " what date was it released? They have been used in ransomware"
                 " attacks, so please also say whether the fix was tested"
                 " against those attacks.",
            why="The US agency CISA lists these flaws as used in real ransomware"
                " attacks (its KEV list), and the notice names no fix from the"
                " manufacturer." + checkable,
            evidence=_cite(ransomware) + _gate_facts(assessment, "ransomware"),
            ids=ransomware))
    if plain:
        questions.append(Question(
            text="Which firmware version fixes each of the flaws listed, and on"
                 " what date was it released?",
            why="The US agency CISA lists these flaws as used in real attacks"
                " (its KEV list), and the notice names no fix from the"
                " manufacturer." + checkable,
            evidence=_cite(plain) + _gate_facts(assessment, "exploited"),
            ids=plain))
    return questions


def _unfixed(findings, cited):
    """No fix, or nothing stated at all: the roadmap question."""
    # A KEV-listed CVE without a fix already drew the sharper demand above;
    # repeating it here would dilute both questions.
    open_ended = [f for f in findings
                  if f.remediation in ("none_available", "unknown")
                  and f.cve not in cited]
    if not open_ended:
        return []
    # EPSS descending, so the elision drops the least likely, never the worst.
    # An unmeasured EPSS sorts after a measured zero: unmeasured is not "safe".
    open_ended.sort(key=lambda f: (-(f.epss or 0.0), f.epss is None, f.cve))
    cited.update(f.cve for f in open_ended)
    return [Question(
        text="When will each of the flaws listed be fixed? Please give the"
             " firmware version, its release date, and what we should do to"
             " stay protected until then.",
        why="The published notices give no fix for these, or don't say. The"
            " ones most likely to be attacked come first (by EPSS, a public"
            " estimate).",
        evidence=_cite([f.cve for f in open_ended]),
        ids=_unique(f.cve for f in open_ended))]


def _mitigated(findings, cited):
    """A workaround is a standing task for the buyer's staff, not a fix."""
    stopgap = [f for f in findings
               if f.remediation in ("mitigation", "workaround")
               and (f.epss or 0.0) > PRESSING_EPSS and f.cve not in cited]
    if not stopgap:
        return []
    stopgap.sort(key=lambda f: (-(f.epss or 0.0), f.cve))
    cited.update(f.cve for f in stopgap)
    return [Question(
        text="Is a permanent fix planned for each of the flaws listed? Until"
             " then, please confirm that the published workaround survives a"
             " firmware update.",
        why="A workaround is the only published answer to these flaws, and each"
            f" has more than a {PRESSING_EPSS:.0%} chance of being attacked in"
            " the next 30 days (by EPSS, a public estimate). A routine update"
            " can undo a workaround without anyone noticing.",
        evidence=_cite([f.cve for f in stopgap]),
        ids=_unique(f.cve for f in stopgap))]


def _undecided(assessment, findings):
    """Version ranges nobody could decide are the vendor's to settle."""
    unsettled = [f for f in findings if not f.decided]
    if not unsettled:
        return []
    # The assessment's own figure where it has one, so the annex and the score
    # report quote a single number; the local count covers callers without it.
    count = assessment.undecided_count or len(unsettled)
    return [Question(
        text="Which firmware version are you quoting for, and is it affected by"
             " the security notices listed? Please answer for each notice.",
        why=f"ReTrust could not tell whether {_flaws(count)} still"
            f" {'applies' if count == 1 else 'apply'}. Either no firmware"
            " version was given, or the notice describes the versions in a way"
            " it can't read. It counts them as open until the manufacturer"
            " confirms.",
        evidence=_cite(sorted({f.advisory_id for f in unsettled})),
        ids=sorted({f.advisory_id for f in unsettled}))]


def _wormable(findings):
    """Network-reachable, unauthenticated, no user needed: ask about defaults."""
    # Deliberately not deduped against `cited`: what ships by default is a
    # different ask that the same vector evidence legitimately supports.
    spreading = sorted({f.cve for f in findings
                        if (vector := cvss.parse(f.vector)) and vector.wormable})
    if not spreading:
        return []
    return [Question(
        text="Which network services are switched on by default, and which"
             " protective settings does your manual require, not just"
             " recommend? The flaws listed can be attacked over the network.",
        why="Attackers can use these flaws over the network without a password"
            " and without anyone clicking anything, so an attack can spread by"
            " itself. The factory settings decide how exposed you are on the"
            " first day.",
        evidence=_cite(spreading), ids=spreading)]


def _certification(profile):
    """Ask about certification only when the profile could not show one.

    "Not checked" and "nothing found" get different reasons: a cache nobody
    loaded is not evidence the vendor lacks certification.
    """
    if profile is None or profile.certificates:
        return []
    if profile.certificates is None:
        why = ("No certificate list was loaded, so ReTrust could not check this"
               " either way. Only the manufacturer can answer.")
        fact = "certification not checked locally"
    else:
        why = ("No ISASecure or Common Criteria entry names this manufacturer."
               " Most industrial products are never submitted, so this is"
               " something to ask, not a mark against them.")
        fact = "no ISASecure or Common Criteria entry found"
    return [Question(
        text="Is this product, or the way it is developed, certified to IEC"
             " 62443-4-1 or Common Criteria? Please say who certified it and"
             " when it was last audited.",
        why=why, evidence=[fact])]


def _feed(profile):
    """No CSAF feed of the vendor's own: ask how customers hear of new flaws."""
    if profile is None or profile.csaf_feed:
        return []
    return [Question(
        text="How are customers notified of new security flaws in this product?"
             " Do you publish notices in a machine-readable format such as"
             " CSAF?",
        why="ReTrust knows of no such feed from this manufacturer. Without one,"
            " someone at the plant has to keep looking for new notices by"
            " hand.",
        evidence=["no self-published CSAF feed known to ReTrust"])]


def _always():
    """The standing diligence block, asked whatever the evidence says.

    These need no advisory to justify them: they are the artefacts a working
    product-security programme produces anyway, and their absence is an answer.
    """
    return [
        Question(
            text="Please send the list of software components (SBOM, in"
                 " CycloneDX format) for the exact firmware you are quoting"
                 " for.",
            why="With this list you can check new flaws in the parts yourself,"
                " without waiting for the manufacturer. A promise to send it"
                " later doesn't help you."),
        Question(
            text="Until what date will this product and its firmware get"
                 " security fixes, and what is its end-of-life date?",
            why="Industrial equipment often stays in use longer than its"
                " support lasts. You can hold a supplier to a date in the"
                " contract, but not to a web page that can change."),
        Question(
            text="Who is the security contact (PSIRT) for this product, and how"
                 " do you handle reports of new flaws?",
            why="When someone finds the next flaw, a clear contact and process"
                " mean you hear about it early."),
    ]


def _gate_facts(assessment, word):
    """The matching hard gate, so annex and verdict visibly share evidence."""
    return [f"gate: {gate['gate']} ({gate['source']})"
            for gate in assessment.gates if word in gate.get("gate", "").lower()][:1]


def _flaws(count):
    return f"{count} known flaw{'' if count == 1 else 's'}"


def _unique(ids):
    return list(dict.fromkeys(ids))


def _cite(ids, cap=MAX_CITED):
    """Dedupe in the caller's order and elide the tail, saying how much."""
    out = _unique(ids)
    if len(out) > cap:
        return out[:cap] + [f"and {len(out) - cap} more"]
    return out


def format_report(product, questions):
    """The annex as pasteable ASCII: numbered asks, each with its why."""
    # Corpus product names reach 330 characters; the annex header must not.
    shown = product if len(product) <= 58 else product[:55] + "..."
    lines = [f"RFQ SECURITY ANNEX   {shown}", ""]
    for number, question in enumerate(questions, 1):
        lines += _wrap(question.text, f"{number:>2}. ")
        lines += _wrap(f"why: {question.why}", "    ")
        if question.evidence:
            lines += _wrap("evidence: " + ", ".join(question.evidence), "    ")
        lines.append("")
    lines += _wrap(CLOSING, "", "")
    return "\n".join(lines)


def format_message(product, questions):
    """The questions as a message to the seller, ready to paste into a mail.

    Only what the seller needs: the reasons are for the buyer and stay out.
    A question cites a few numbers; the seller can only answer for every one if
    all of them are there, so a cut list is given in full at the end.
    """
    lines = [f"Subject: Security questions about {product}", "", "Hello,", "",
             f"We are considering buying {product}. Before we decide, please"
             " answer these questions in writing.", ""]
    full = []
    for number, question in enumerate(questions, 1):
        lines.append(f"{number}. {question.text}")
        if question.ids:
            named = ", ".join(question.ids[:MAX_CITED])
            left = len(question.ids) - MAX_CITED
            if left > 0:
                named += f", and {left} more (full list at the end)"
                full.append(f"Question {number}: {', '.join(question.ids)}")
            lines.append(f"   Listed: {named}")
        lines.append("")
    lines += ["Thank you."]
    if full:
        lines += ["", "", "Full lists", ""] + "\n\n".join(full).split("\n")
    return "\n".join(lines) + "\n"


def _wrap(text, first="", rest="    "):
    """Fold to an 80-column terminal, continuations hanging under the prose."""
    return textwrap.wrap(text, 78, initial_indent=first, subsequent_indent=rest)
