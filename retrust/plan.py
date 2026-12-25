"""Plan a purchase: the firmware to order, and the flaws the products share.

Every other view here looks at one product. A plant is not bought one product
at a time, and two questions only exist for the list as a whole:

1. Which firmware should the order demand? An advisory says which versions are
   affected. Read together, every advisory for a device implies one more fact:
   the lowest version above which none of them applies. That is the line a
   purchase order needs, and nobody publishes it.

2. What could one flaw reach? Two vendors can ship the same TLS library or
   TCP/IP stack. A shortlist that looks diversified can still fail together.

Everything is derived from published ranges, so the limits are theirs. A
version "no published advisory applies to" is not a version without flaws, and
a CVE two devices share is a shared weakness, not proof that one attack path
reaches both. Versions are only ever compared within one product: a firmware
number from a switch says nothing about a controller's.
"""

import functools
import html
import re
import textwrap
from dataclasses import dataclass, field

from . import report
from . import version as versions

MAX_ITEMS = 200
MAX_QUANTITY = 1_000_000

# The list behind "Try the example plant"; examples/plant.csv is the same text.
EXAMPLE = """\
quantity,vendor,product,firmware,order_number,zone,network_exposure
4,Siemens,,3.0.1,6ES7518-4AX00-1AB0,Mixing line,
12,Schneider Electric,Modicon M340,,,Packing line,
14,Siemens,,4.1.3,6GK5308-2FL10-2AA3,Plant backbone,
6,Mitsubishi Electric,CC-Link IE TSN Industrial Managed Switch,,,Mixing line,
2,Siemens,,,6GK5615-0AA00-2AA2,Remote site link,internet_ot
3,Hitachi Energy,RTU500 series CMU Firmware,,,Substation,
8,Moxa,EDS-405A,,,Packing line,
"""

# Words that describe what a product is rather than which one it is. "EDS-405A
# series" and "EDS-405A" are one device; "S7-1500 CPU 1518" is not "S7-1500".
_GENERIC = {
    "all", "and", "controller", "controllers", "cpu", "cpus", "device",
    "devices", "family", "firmware", "incl", "module", "modules", "plc",
    "plcs", "processor", "processors", "series", "siplus", "switch",
    "switches", "variant", "variants", "version", "versions"}

# Why a CVE is still open at the recommended firmware, worst first.
OPEN_REASONS = {
    "every version": "published as affecting every version",
    "no fix": "with no fixed version published",
    "unread": "whose affected versions need a person to read them",
    "older release": "published against an older release; ask for confirmation",
}

# "Version 12.0" ending a product name states a release branch, not a device.
_BRANCH = re.compile(
    r"[\s,_-]+(?:versions?|ver\.?|v|release)\s*(\d[\w.]*)$", re.I)

# A range written in part numbers ("6GK5224-0BA00-2AA3") parses as a version.
_LONG_SUFFIX = 4


@dataclass
class Target:
    """The firmware one product should be bought at."""

    product: str
    firmware: str = ""          # the vendor's own spelling of the version
    above: bool = False         # True: the version must be later than this one
    clears: set = field(default_factory=set)
    open: dict = field(default_factory=dict)        # cve -> OPEN_REASONS key
    parsed: tuple = None        # `firmware` as something comparable

    @property
    def phrase(self):
        if not self.firmware:
            return ""
        return (f"later than {self.firmware}" if self.above
                else f"{self.firmware} or later")


@dataclass
class Item:
    """One line of the purchase list, and what the evidence says about it."""

    label: str
    query: dict
    quantity: int
    zone: str
    vendor: str = ""
    resolved: bool = False
    reason: str = ""
    verdict: str = ""
    assessment: object = None
    findings: dict = field(default_factory=dict)    # cve -> worst Finding
    targets: list = field(default_factory=list)     # one per model that matched
    open_after: set = field(default_factory=set)
    blocked: list = field(default_factory=list)

    @property
    def target(self):
        """The single firmware to demand, or None when it depends on the model."""
        return self.targets[0] if len(self.targets) == 1 else None

    @property
    def meets_target(self):
        """Is the firmware on the quote already at the target? None if unknown."""
        if not (self.target and self.target.firmware and self.query.get("version")):
            return None
        offered = versions.parse_version(self.query["version"])
        wanted = self.target.parsed
        if offered is None or wanted is None:
            return None
        return versions.compare(offered, wanted) >= (1 if self.target.above else 0)


@dataclass
class Exposure:
    """A set of purchase lines that share the same published flaws."""

    items: tuple                # indexes into Plan.items
    cves: list                  # worst first
    units: int
    known_exploited: int
    vendors: int
    zones: list


@dataclass
class Plan:
    items: list
    before: list                # Exposure, widest first, at the quoted firmware
    after: list                 # the same, once every target is met

    @property
    def units(self):
        return sum(item.quantity for item in self.items)

    def reach(self, exposures):
        """Units inside the widest shared weakness, as (units, share)."""
        widest = max((e.units for e in exposures), default=0)
        return widest, (widest / self.units if self.units else 0.0)


def quantity(value, source="quantity"):
    """A positive whole number of units; blank means one."""
    text = str(value if value is not None else "").strip().replace(",", "")
    if not text:
        return 1
    if re.fullmatch(r"\d{1,7}(?:\.0+)?", text) and 0 < int(float(text)) <= MAX_QUANTITY:
        return int(float(text))
    raise ValueError(f"{source}: {text[:40]!r} is not a whole number of units "
                     f"between 1 and {MAX_QUANTITY:,}")


def _product_key(name):
    """One key per device, ignoring words that do not tell two devices apart."""
    text = re.sub(r"\([^)]*\)", " ", name or "").lower()
    words = [w for w in re.findall(r"[a-z0-9]+", text) if w not in _GENERIC]
    return "".join(words) or re.sub(r"\W+", "", (name or "").lower())


_MONTH = re.compile(r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b", re.I)


def _spelling(range_text, bound):
    """The version as the vendor wrote it, so the order quotes their release."""
    text = re.sub(r"^vers:[^/]*/", "", (range_text or "").strip(), flags=re.I)
    for token in re.split(r"[|,;]|<=|>=|<|>|=", text):
        token = token.strip(" _")
        if not token or versions.parse_version(token) != bound:
            continue
        readable = re.sub(r"_+", " ", token)
        # "firmware 05", "ROX 2.6.2": keep the version and drop the words before
        # it. If that is no longer the same version it was never one -- "MS 4.1
        # 14142" and "shipped December 2023" both parse -- and an order must not
        # demand something the supplier cannot look up.
        shown = re.sub(r"^(?:[A-Za-z]{2,}\s+)+(?=[Vv]?\d)", "", readable)
        if (versions.parse_version(shown) == bound and not _MONTH.search(readable)
                or re.fullmatch(r"\d{4} R\d+", readable)):
            return shown
        return None
    return versions.format_version(bound)


def _part_number(bound):
    """True when a parsed "version" is really a catalogue number."""
    return any(len(suffix) > _LONG_SUFFIX for _, _, suffix in bound[0])


def _windows(range_text):
    """The intervals of a readable range, "all", or None when it is not one."""
    normalized = versions._normalize(range_text)
    if normalized is None:
        return None
    if normalized[0] == "all":
        return "all"
    if any(_part_number(bound) for _, bound in normalized[1]):
        return None
    return versions._intervals(normalized[1])


_ORDER = functools.cmp_to_key(
    lambda a, b: versions.compare(a[0], b[0]) or (a[1] > b[1]) - (a[1] < b[1]))


def firmware_target(product, rows):
    """The lowest firmware from which none of `rows` applies any more.

    `rows` holds (range, cve, fixable, unaffected) for one product. `unaffected`
    is the list of exact versions the same advisory names without listing the
    CVE against them, which is how CSAF writes a fixed release.

    Positions are (version, above): `above` means "just after this version",
    the only thing "<= 3.8" says about where the fix is. The answer has to hold
    for every later version too, because an order says "3.0.3 or later" and a
    newer branch may be affected again.
    """
    target = Target(product=product)
    readable = []
    for range_text, cve, fixable, unaffected in rows:
        windows = _windows(range_text)
        if windows == "all":
            _mark(target.open, cve, "every version")
        elif windows is None:
            _mark(target.open, cve, "unread")
        else:
            readable.append((range_text, windows, cve, fixable, tuple(unaffected)))

    positions = sorted({(bound, above) for _, windows, *_ in readable
                        for window in windows for _, bound in window
                        for above in (False, True)}, key=_ORDER)
    cleared_at = {}
    candidates = []
    for range_text, windows, cve, fixable, unaffected in readable:
        if range_text not in cleared_at:
            clear = None
            for position in reversed(positions):
                if versions.affects_position(windows, position):
                    break
                clear = position
            cleared_at[range_text] = clear
        clear = cleared_at[range_text]
        if clear is None:
            _mark(target.open, cve, "every version")
            continue
        bound, above = clear
        text = _spelling(range_text, bound)
        if above:
            # "<= 3.8" does not say 3.9 is fixed. A release the advisory names
            # as not affected does; failing that, the vendor has to have said
            # a fix exists, or there is nothing to put in the order.
            named = sorted(((parsed, raw) for raw in unaffected
                            if (parsed := versions.parse_version(raw)) is not None
                            and versions.compare(parsed, bound) > 0),
                           key=lambda pair: _ORDER((pair[0], False)))
            if named:
                bound, above = named[0][0], False
                text = _spelling(named[0][1], bound)
            elif not fixable:
                _mark(target.open, cve, "no fix")
                continue
        if text is None:
            _mark(target.open, cve, "unread")
            continue
        candidates.append(((bound, above), text, cve))

    target.clears = {cve for _, _, cve in candidates} - set(target.open)
    needed = [c for c in candidates if c[2] in target.clears]
    if needed:
        (bound, above), text, _ = max(needed, key=lambda c: _ORDER(c[0]))
        target.firmware, target.above, target.parsed = text, above, bound
    return target


def _mark(reasons, cve, reason):
    """Keep the worst reason a CVE stays open for."""
    order = list(OPEN_REASONS)
    if cve not in reasons or order.index(reason) < order.index(reasons[cve]):
        reasons[cve] = reason


def targets(connection, resolution, asked=None):
    """The firmware target of what was asked for, or one per product it matched.

    When one of the matched products is the one asked for, there is one target
    and it covers every match. "SIMATIC Logon" also matches "SIMATIC Logon V2.0",
    whose fix is newer; the assessment counts both, so an order for the older of
    the two would arrive with flaws the plan said were gone.
    """
    groups = {}
    for match in resolution.matches:
        rows = connection.execute(
            "SELECT cve, remediation, fix_text FROM affected"
            " WHERE advisory_id = ? AND product_id = ?",
            (match.advisory_id, match.product_id)).fetchall()
        # Keyed on the catalogue number when the buyer gave one: vendors reword
        # the product name between advisories, and the number did not change.
        key = ("order number" if resolution.method == "order_number"
               else _product_key(match.name))
        groups.setdefault(key, []).append((match, rows))

    out, listed_by = [], {}
    for key, members in groups.items():
        unaffected = {}
        for match, rows in members:
            if not rows and match.version_range:
                unaffected.setdefault(match.advisory_id, []).append(match.version_range)
        listed = [(match.version_range, row["cve"],
                   row["remediation"] == "vendor_fix" or bool(row["fix_text"]),
                   unaffected.get(match.advisory_id, ()))
                  for match, rows in members for row in rows]
        if listed:
            name = min((match.name for match, _ in members), key=len)
            out.append(firmware_target(name, listed))
            listed_by[key] = (name, listed)
    out = _fold_branches(out)
    named = _product_key(asked) if asked else None
    if named in listed_by and len(listed_by) > 1:
        whole = firmware_target(listed_by[named][0],
                                [row for _, rows in listed_by.values() for row in rows])
        for target in out:
            for cve, reason in target.open.items():
                if reason == "older release" and whole.open.get(cve) == "every version":
                    whole.open[cve] = reason
        return [whole]
    out.sort(key=lambda t: (-len(t.clears) - len(t.open), t.product))
    return out


def _fold_branches(found):
    """Read "X Version 12.0, every version" as release 12.0 of X.

    Some advisories put the affected release in the product name. As a product
    of its own it has no way out; as a branch of X, any later firmware of X is
    one. Folded only when X's own target is past that branch.
    """
    base = {_product_key(t.product): t for t in found if not _BRANCH.search(t.product)}
    kept = []
    for target in found:
        branch = _BRANCH.search(target.product)
        parent = base.get(_product_key(target.product[:branch.start()])) if branch else None
        named = versions.parse_version(branch.group(1)) if parent else None
        if (named and parent.parsed and not target.clears
                and set(target.open.values()) == {"every version"}
                and _release(parent.parsed, len(named[0])) > _release(named, len(named[0]))):
            # Likely cleared, but the assessment reads this advisory as every
            # version, and the plan must not promise what it does not show.
            for cve in target.open:
                parent.clears.discard(cve)
                _mark(parent.open, cve, "older release")
        else:
            kept.append(target)
    return kept


def _release(parsed, depth):
    return [number for _, number, _ in parsed[0]][:depth]


def _severity(finding):
    return (bool(finding.in_kev), finding.epss or 0.0, finding.cvss or 0.0)


def _exposures(items, open_cves):
    """Group shared CVEs by exactly which lines they reach.

    One row per set of lines, not per CVE: two devices built on one Linux image
    share four hundred CVEs, and four hundred identical rows say nothing.
    """
    reached = {}
    worst = {}
    for position, cves in enumerate(open_cves):
        for cve in cves:
            reached.setdefault(cve, []).append(position)
            finding = items[position].findings[cve]
            if cve not in worst or _severity(finding) > _severity(worst[cve]):
                worst[cve] = finding
    grouped = {}
    for cve, positions in reached.items():
        if len(positions) > 1:
            grouped.setdefault(tuple(positions), []).append(cve)
    out = []
    for positions, cves in grouped.items():
        cves.sort(key=lambda cve: (_severity(worst[cve]), cve), reverse=True)
        members = [items[p] for p in positions]
        out.append(Exposure(
            items=positions, cves=cves,
            units=sum(item.quantity for item in members),
            known_exploited=sum(1 for cve in cves if worst[cve].in_kev),
            vendors=len({item.vendor for item in members}),
            zones=sorted({item.zone for item in members if item.zone})))
    out.sort(key=lambda e: (-e.units, -e.vendors, -e.known_exploited, -len(e.cves)))
    return out


def build(connection, rows, assess):
    """Assess every line, then the list as a whole.

    `assess(row)` returns the (assessment, resolution, findings) triple the
    other commands use, so a verdict here is the verdict they would print.
    """
    if len(rows) > MAX_ITEMS:
        raise ValueError(f"a plan holds up to {MAX_ITEMS} lines; this list has {len(rows)}")
    items = []
    for row in rows:
        assessment, resolution, findings = assess(row)
        label = " ".join(filter(None, [row.get("vendor"), row.get("product")]))
        item = Item(
            label=label or row.get("order_number") or "Unnamed line",
            query={key: row.get(key) for key in
                   ("vendor", "product", "version", "order_number")},
            quantity=quantity(row.get("quantity")), zone=(row.get("zone") or "").strip(),
            assessment=assessment, verdict=assessment.verdict,
            resolved=resolution.resolved, reason=resolution.reason,
            blocked=[gate["gate"] for gate in assessment.gates])
        item.vendor = (row.get("vendor") or "").strip().lower()
        if resolution.resolved:
            first = resolution.matches[0]
            item.vendor = first.vendor.strip().lower()
            if not row.get("product"):
                name = re.sub(r"\s*\([^)]*\)\s*$", "", first.name)
                if not name.lower().startswith(first.vendor.lower()):
                    name = f"{first.vendor} {name}"
                number = row.get("order_number") or ""
                item.label = f"{name} {number}".strip()
            for finding in findings:
                if getattr(finding, "outside_range", False):
                    continue        # the record of a flaw this firmware does not have
                held = item.findings.get(finding.cve)
                if held is None or _severity(finding) > _severity(held):
                    item.findings[finding.cve] = finding
            item.targets = targets(connection, resolution, row.get("product"))
            item.open_after = _open_after(item)
        items.append(item)
    return Plan(items=items,
                before=_exposures(items, [set(i.findings) for i in items]),
                after=_exposures(items, [i.open_after for i in items]))


def _open_after(item):
    """The CVEs still in scope once the line is bought at its target firmware."""
    if item.meets_target:
        return set(item.findings)       # already read at the firmware quoted
    still_open, clears = set(), set()
    for target in item.targets:
        still_open |= set(target.open)
        clears |= target.clears
    # A flaw no target accounts for is open, not forgotten.
    return {cve for cve in item.findings if cve in still_open or cve not in clears}


# --- the order itself -------------------------------------------------------

BLANK = "[number]"


def clauses(plan):
    """Order wording per line, as (item, [text, ...]) pairs.

    Drafting input for whoever writes the contract. Periods are left as blanks:
    how many days a supplier gets is the buyer's decision, not evidence.
    """
    out = []
    for item in plan.items:
        name = item.label
        if not item.resolved:
            out.append((item, [
                f"The supplier shall state the exact manufacturer, model, order number and "
                f"firmware version of the {name} offered, and list every published security "
                "advisory that applies to it."]))
            continue
        lines = []
        target = item.target
        if target and target.firmware:
            # Name what the buyer was quoted; the older history adds nothing.
            sample = _named(target.clears & set(item.findings) or target.clears, item)
            lines.append(
                f"The supplier shall deliver the {name} with firmware {target.phrase}, and "
                "confirm in writing the version installed on delivery and that it is not "
                f"affected by {sample}.")
        elif len(item.targets) > 1 and not target:
            lines.append(
                f"The supplier shall state the exact order number and firmware version of the "
                f"{name} offered. The published fixes differ between models of this product.")
        if stuck := [cve for cve in item.open_after]:
            lines.append(
                f"For {_named(stuck, item)}, the supplier shall state in writing whether the "
                f"{name} as delivered is affected, the protective measures that apply until a "
                "fix is released, and the planned release date.")
        lines.append(
            f"The supplier shall notify the buyer within {BLANK} days of any new security "
            f"advisory that affects the {name}, and provide security updates for at least "
            f"{BLANK} years from delivery.")
        out.append((item, lines))
    return out


def _named(cves, item, cap=3):
    ranked = sorted(cves, key=lambda cve: (
        _severity(item.findings[cve]) if cve in item.findings else (False, 0, 0), cve),
        reverse=True)
    text = ", ".join(ranked[:cap])
    if len(ranked) > cap:
        text += f" and {len(ranked) - cap} more listed in the attached assessment"
    return text


# --- presentation -----------------------------------------------------------

def firmware_text(item):
    """One short cell: what to demand, or why there is nothing to demand."""
    if not item.resolved:
        return "Product not identified"
    target = item.target
    if target is None:
        return (f"Depends on the model ({len(item.targets)} matched)" if item.targets
                else "No published flaw")
    if not target.firmware:
        return "No version clears it"
    if item.meets_target:
        return f"Already met ({target.phrase})"
    return target.phrase[0].upper() + target.phrase[1:]


def to_dict(plan):
    """The plan as plain data. CVE lists are complete here, unlike the pages."""
    def exposure(entry):
        return {"lines": [position + 1 for position in entry.items],
                "units": entry.units, "vendors": entry.vendors, "zones": entry.zones,
                "known_exploited": entry.known_exploited, "cves": entry.cves}
    before, after = plan.reach(plan.before), plan.reach(plan.after)
    return {
        "schema_version": 1,
        "units": plan.units,
        "largest_shared_reach": {
            "quoted_firmware": {"units": before[0], "share": round(before[1], 4)},
            "target_firmware": {"units": after[0], "share": round(after[1], 4)}},
        "lines": [{
            "line": number, "label": item.label, "query": item.query,
            "quantity": item.quantity, "zone": item.zone or None,
            "verdict": item.verdict, "score": getattr(item.assessment, "score", None),
            "blockers": item.blocked, "reason": item.reason or None,
            "known_flaws": len(item.findings), "open_at_target": sorted(item.open_after),
            "meets_target": item.meets_target,
            "firmware": [{"product": t.product, "demand": t.phrase or None,
                          "clears": sorted(t.clears), "open": dict(sorted(t.open.items()))}
                         for t in item.targets],
            "order_clauses": lines}
            for number, (item, lines) in enumerate(clauses(plan), 1)],
        "shared_at_quoted_firmware": [exposure(e) for e in plan.before],
        "shared_at_target_firmware": [exposure(e) for e in plan.after]}


LIMITS = (
    "Firmware targets come from published affected ranges. They mean no indexed "
    "advisory applies from that version, not that the version has no flaws. "
    "A shared flaw means the same published weakness is in each product; it does "
    "not show that one attack path reaches them all.")


def _fold(text, first="  ", rest="     "):
    return textwrap.wrap(text, 78, initial_indent=first, subsequent_indent=rest)


def plural(count, noun):
    return f"{count:,} {noun}{'' if count == 1 else 's'}"


def summary(plan):
    """The two sentences a buyer needs, for the top of every rendering."""
    if not plan.before:
        return (f"No published flaw is shared between the {plural(len(plan.items), 'line')} "
                "on this list.")
    units, share = plan.reach(plan.before)
    after, after_share = plan.reach(plan.after)
    text = (f"One published flaw affects {units:,} of these {plural(plan.units, 'device')} "
            f"({share:.0%}).")
    if after < units:
        text += (f" With the firmware below, that falls to {after:,} ({after_share:.0%})."
                 if after else " With the firmware below, no two lines share a flaw.")
    else:
        text += " Newer firmware does not lower that number."
    return text


def format_report(plan, with_clauses=False):
    lines = [f"PURCHASE PLAN   {plural(len(plan.items), 'line')}, "
             f"{plural(plan.units, 'device')}", ""]
    lines += _fold(summary(plan), "  ", "  ")
    lines += ["", "FIRMWARE TO ORDER", ""]
    for number, item in enumerate(plan.items, 1):
        where = f"  [{item.zone}]" if item.zone else ""
        lines += _fold(f"{item.quantity:,} x {item.label}{where}", f" {number:>2}. ", "     ")
        lines.append(f"     Order:    {firmware_text(item)}")
        if not item.target:
            for target in item.targets[:3]:
                lines += _fold(f"{target.product}: {target.phrase or 'no version clears it'}",
                               "               ", "                 ")
        if item.resolved:
            lines.append(f"     Flaws:    {len(item.findings):,} known"
                         + (f" at {item.query['version']}" if item.query.get("version") else "")
                         + f", {len(item.open_after):,} left at that firmware")
            reasons = {}
            for target in item.targets:
                for cve, reason in target.open.items():
                    if cve in item.open_after:
                        reasons.setdefault(reason, set()).add(cve)
            for reason, text in OPEN_REASONS.items():
                if reason in reasons:
                    lines.append(f"               {len(reasons[reason]):,} {text}")
        else:
            lines += _fold(f"Why: {item.reason}", "     ", "          ")
        for blocker in item.blocked:
            lines.append(f"     Blocker:  {blocker}")
        lines.append("")
    lines += ["FLAWS THESE PRODUCTS SHARE", ""]
    lines += _shared_lines(plan, plan.before, "At the firmware quoted")
    lines += _shared_lines(plan, plan.after, "Once every firmware target is met")
    if with_clauses:
        lines += ["ORDER WORDING", ""]
        for number, (item, texts) in enumerate(clauses(plan), 1):
            for letter, text in zip("abcdef", texts):
                lines += _fold(text, f" {number}{letter}. ", "     ")
            lines.append("")
        lines += _fold("Drafting input for the person who writes the contract. "
                       "Fill in each [number] before use.", "  ", "  ")
        lines.append("")
    lines += _fold(LIMITS, "  ", "  ")
    return "\n".join(lines)


def _shared_lines(plan, exposures, title, cap=5):
    lines = [f"  {title}:"]
    if not exposures:
        return lines + ["     no flaw is shared between two lines", ""]
    for entry in exposures[:cap]:
        members = ", ".join(str(p + 1) for p in entry.items)
        text = (f"{entry.units:,} of {plan.units:,} devices (lines {members}): "
                f"{plural(len(entry.cves), 'shared flaw')}")
        if entry.vendors > 1:
            text += f" across {entry.vendors} vendors"
        if entry.known_exploited:
            text += f", {entry.known_exploited} known to be exploited"
        lines += _fold(f"{text}. Worst: {entry.cves[0]}", "   - ", "     ")
    if len(exposures) > cap:
        lines.append(f"     and {plural(len(exposures) - cap, 'smaller group')}")
    return lines + [""]


# --- the page ---------------------------------------------------------------

MAP_COLUMNS = 6

# Two cell colours; everything else on the page is the report's own table style.
CSS = """
.shared-open{color:var(--avoid)}.shared-cleared{color:var(--prefer)}
.plan-product{min-width:180px}
.plan-models{margin:4px 0 0;padding-left:18px}.plan-clauses li{margin:0 0 10px}
"""

_PAINT = {"AVOID": "avoid", "CONDITIONAL": "cond", "PREFER": "prefer", "VERIFY": "cond"}


def _esc(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def _table(label, head, rows):
    return (f'<div class="tw" tabindex="0" role="region" aria-label="{label}, scroll sideways for more">'
            f'<table><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>')


def _demand_cell(item):
    text = f"<b>{_esc(firmware_text(item))}</b>"
    if not item.resolved:
        return text + f"<br><small>{_esc(item.reason)}</small>"
    if not item.target and item.targets:
        models = [f"<li>{_esc(t.product)}: {_esc(t.phrase or 'no version clears it')}</li>" for t in item.targets]
        text += f'<ul class="plan-models">{"".join(models[:6])}</ul>'
        if models[6:]:
            text += (f"<details><summary>Show {len(models) - 6} more</summary>"
                     f'<ul class="plan-models">{"".join(models[6:])}</ul></details>')
    return text


def _open_text(item):
    reasons = {}
    for target in item.targets:
        for cve, reason in target.open.items():
            if cve in item.open_after:
                reasons.setdefault(reason, set()).add(cve)
    return "; ".join(f"{len(reasons[key]):,} {text}" for key, text in OPEN_REASONS.items()
                     if key in reasons)


def _firmware_table(plan):
    rows = []
    for number, item in enumerate(plan.items, 1):
        value = getattr(item.assessment, "score", None)
        # A VERIFY number is only the worst case, so it would read as a score it is not.
        shown = (" Blocked" if item.blocked else
                 "" if value is None or not item.resolved or item.verdict == "VERIFY"
                 else f" {value:.1f}")
        details = [f"now {item.query['version']}"] if item.query.get("version") else []
        details += [item.zone] if item.zone else []
        rows.append(
            f'<tr><td class="n">{number}</td><td class="plan-product"><b>{_esc(item.label)}</b>'
            + (f'<br><small>{_esc(", ".join(details))}</small>' if details else "")
            + f'</td><td class="n">{item.quantity:,}</td>'
            f'<td style="color:var(--{_PAINT.get(item.verdict, "soft")})">{_esc(item.verdict)}{shown}'
            + "".join(f"<br><small>{_esc(report.block_reason(blocker))}</small>" for blocker in item.blocked) + "</td>"
            f"<td>{_demand_cell(item)}</td>"
            + ('<td class="n">not known</td><td class="n">not known</td><td></td></tr>'
               if not item.resolved else
               f'<td class="n">{len(item.findings):,}</td><td class="n">{len(item.open_after):,}</td>'
               f"<td>{_esc(_open_text(item))}</td></tr>"))
    return ("<h2>Firmware to order</h2>"
            '<p class="tnote">The earliest version that fixes every known flaw a firmware update can fix. '
            "Later versions stay fixed too.</p>"
            + _table("Firmware to order",
                     '<th class="n">Line</th><th>Product</th><th class="n">Units</th><th>Verdict</th>'
                     '<th>Order firmware</th><th class="n">Flaws now</th><th class="n">Flaws left</th>'
                     "<th>Why some are left</th>", rows))


def _shared_table(plan):
    """Purchase lines down, shared weaknesses across."""
    columns = plan.before[:MAP_COLUMNS]
    if not columns:
        return ""
    head = "<th>Product</th>" + "".join(
        f"<th>{report.record_link(entry.cves[0])}<br><small>{plural(entry.units, 'device')}"
        + (f", {entry.vendors} vendors" if entry.vendors > 1 else "")
        + (", known to be exploited" if entry.known_exploited else "") + "</small>"
        + (f"<details><summary>Show {len(entry.cves) - 1:,} more</summary>"
           + "<br>".join(report.record_link(cve) for cve in entry.cves[1:]) + "</details>"
           if len(entry.cves) > 1 else "") + "</th>"
        for entry in columns)
    rows = []
    for position, item in enumerate(plan.items):
        if not any(position in entry.items for entry in columns):
            continue
        cells = []
        for entry in columns:
            if position not in entry.items:
                cells.append("<td></td>")
                continue
            left = sum(1 for cve in entry.cves if cve in item.open_after)
            cells.append('<td class="shared-cleared">cleared</td>' if not left else
                         f'<td class="shared-open">{left:,} still open</td>')
        rows.append(f'<tr><td class="plan-product"><b>{_esc(item.label)}</b><br><small>{plural(item.quantity, "device")}'
                    f"</small></td>{''.join(cells)}</tr>")
    hidden = len(plan.before) - len(columns)
    return ("<h2>Flaws your products share</h2>"
            '<p class="tnote">One column for each published flaw found in more than one line. '
            "“Cleared” means the firmware above removes it. Lines that share nothing are left out.</p>"
            + _table("Shared flaws", head, rows)
            + (f'<p class="tnote">{plural(hidden, "smaller group")} not shown here. '
               "The JSON download has them all.</p>" if hidden else ""))


def render_body(plan):
    """The plan as markup. The local site and the saved report share it."""
    wording = "".join(
        f'<h3>Line {number}: {_esc(item.label)}</h3><ul class="plan-clauses">'
        + "".join(f"<li>{_esc(text)}</li>" for text in texts) + "</ul>"
        for number, (item, texts) in enumerate(clauses(plan), 1))
    return (f'<p class="lead">{_esc(summary(plan))}</p>' + _firmware_table(plan) + _shared_table(plan)
            + "<details><summary>Wording for the order</summary>"
            '<p class="tnote">A draft for whoever writes the contract. '
            f"Fill in each {BLANK} first.</p>{wording}</details>"
            f'<p class="tnote">{_esc(LIMITS)}</p>')
