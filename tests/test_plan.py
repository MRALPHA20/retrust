"""The whole-purchase planner: firmware to demand, and what one flaw reaches."""

from html.parser import HTMLParser
from pathlib import Path
import json

import pytest

from retrust import batch, cli, index, plan, version

ROOT = Path(__file__).resolve().parent.parent


def target(*rows, product="PLC"):
    """rows: (range, cve[, fixable[, unaffected]])"""
    return plan.firmware_target(product, [
        (r[0], r[1], r[2] if len(r) > 2 else True, r[3] if len(r) > 3 else ()) for r in rows])


# --- the firmware to demand -------------------------------------------------

def test_the_target_is_the_highest_fix_across_every_advisory():
    result = target(("<2.0", "CVE-1"), ("<3.1.6", "CVE-2"), ("<1.5", "CVE-3"))
    assert result.phrase == "3.1.6 or later"
    assert result.clears == {"CVE-1", "CVE-2", "CVE-3"} and not result.open


def test_a_flaw_that_returns_in_a_newer_branch_moves_the_target_past_it():
    """"2.0 or later" would let the supplier ship 3.0, which is affected again."""
    result = target(("<2.0", "CVE-1"), (">=3.0|<3.4", "CVE-1"))
    assert result.phrase == "3.4 or later"


def test_an_inclusive_bound_never_invents_a_fixed_release():
    assert target(("<=3.8", "CVE-1")).phrase == "later than 3.8"
    # The advisory names the fixed release itself: quote that instead.
    assert target(("<=3.8", "CVE-1", True, ["3.9"])).phrase == "3.9 or later"
    # No fix on offer: there is nothing to put in an order.
    result = target(("<=3.8", "CVE-1", False))
    assert not result.phrase and result.open == {"CVE-1": "no fix"}


def test_every_version_and_unreadable_ranges_stay_open():
    result = target(("vers:all/*", "CVE-1"), ("see the vendor notice", "CVE-2"), ("<2.0", "CVE-3"))
    assert result.open == {"CVE-1": "every version", "CVE-2": "unread"}
    assert result.clears == {"CVE-3"} and result.phrase == "2.0 or later"


def test_a_cve_open_in_one_advisory_is_not_cleared_by_another():
    result = target(("<2.0", "CVE-1"), ("vers:all/*", "CVE-1"))
    assert "CVE-1" in result.open and "CVE-1" not in result.clears


@pytest.mark.parametrize("text,shown", [
    ("<V18_Update_5", "V18 Update 5"), ("<firmware_05", "05"), ("<SV3.70", "SV3.70"),
    ("<ROX_2.6.2", "2.6.2")])
def test_the_order_quotes_the_vendors_own_version(text, shown):
    result = target((text, "CVE-1"))
    assert result.firmware == shown
    assert version.parse_version(result.firmware) == result.parsed


@pytest.mark.parametrize("text", ["<shipped_December_2023", "<MS_4.1_14142", "<6GK5224-0BA00-2AA3"])
def test_text_a_supplier_cannot_look_up_is_never_demanded(text):
    result = target((text, "CVE-1"))
    assert not result.firmware and result.open == {"CVE-1": "unread"}


@pytest.mark.parametrize("windows,position,inside", [
    ([[("<=", "3.8")]], ("3.8", False), True), ([[("<=", "3.8")]], ("3.8", True), False),
    ([[("<", "3.8")]], ("3.8", False), False), ([[(">=", "2.0"), ("<", "3.0")]], ("2.0", True), True),
    ([[(">", "2.0")]], ("2.0", True), True)])
def test_positions_just_after_a_version(windows, position, inside):
    parsed = [[(op, version.parse_version(text)) for op, text in window] for window in windows]
    assert version.affects_position(parsed, (version.parse_version(position[0]), position[1])) is inside


# --- the list ---------------------------------------------------------------

@pytest.fixture
def database(tmp_path):
    """Two vendors shipping one library, and a third that shares nothing."""
    path = tmp_path / "plan.db"
    connection = index.connect(path)
    rows = [("A", "Alpha", "Router 1", "<4.0", "CVE-2026-0001"),
            ("A", "Alpha", "Router 1", "<4.0", "CVE-2026-0002"),
            ("B", "Beta", "Switch 9", "<=2.1", "CVE-2026-0001"),
            ("C", "Gamma", "PLC 5", "vers:all/*", "CVE-2026-0003"),
            ("D", "Delta", "HMI 7", "vers:all/*", "CVE-2026-0001")]
    with connection:
        for advisory in "ABCD":
            connection.execute("INSERT INTO advisory VALUES (?,?,?,?,?)",
                               (advisory, "Notice", "2026-01-01", "fixture", 0))
        for number, (advisory, vendor, name, text, cve) in enumerate(rows):
            connection.execute(
                "INSERT INTO product(advisory_id,product_id,vendor,vendor_key,name,name_key,version_range)"
                " VALUES (?,?,?,?,?,?,?)",
                (advisory, f"P{number}", vendor, vendor.lower(), name,
                 index.normalize_name(name), text))
            connection.execute(
                "INSERT INTO affected VALUES (?,?,?,?,?,?,?,?)",
                (advisory, f"P{number}", cve, 9.8, "CWE-787", "vendor_fix",
                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0))
    yield connection
    connection.close()


def build(connection, *rows):
    rows = [dict(dict.fromkeys(batch.QUERY_FIELDS), **row) for row in rows]
    context = cli._context()
    return plan.build(connection, rows, lambda row: cli._assess(
        connection, row["vendor"], row["product"], row["version"], row["order_number"],
        context=context))


ROUTER = dict(vendor="Alpha", product="Router 1", quantity="10", zone="Backbone")
SWITCH = dict(vendor="Beta", product="Switch 9", quantity="5")
PLC = dict(vendor="Gamma", product="PLC 5", quantity="85")
HMI = dict(vendor="Delta", product="HMI 7", quantity="2")


def test_one_flaw_across_two_vendors_is_counted_in_devices(database):
    result = build(database, ROUTER, SWITCH, PLC)
    assert result.units == 100 and result.reach(result.before) == (15, .15)
    shared = result.before[0]
    assert shared.items == (0, 1) and shared.vendors == 2 and shared.cves == ["CVE-2026-0001"]
    # Both have a way out, so meeting the demands removes the shared flaw.
    assert result.after == [] and result.reach(result.after) == (0, 0.0)
    assert "no two lines share a flaw" in plan.summary(result)


def test_a_line_with_no_way_out_keeps_the_flaw_open(database):
    result = build(database, ROUTER, HMI)
    assert result.items[1].open_after == {"CVE-2026-0001"}
    assert not result.items[1].target.firmware
    assert result.after == []       # one line alone is not shared
    assert plan.firmware_text(result.items[1]) == "No version clears it"


def test_firmware_already_at_the_target_is_not_demanded_again(database):
    met, short = (build(database, dict(ROUTER, version=v)).items[0] for v in ("4.0", "3.9"))
    assert met.meets_target and not met.findings and plan.firmware_text(met).startswith("Already met")
    assert short.meets_target is False and len(short.findings) == 2 and not short.open_after


def test_an_unidentified_line_is_never_counted_as_safe(database):
    result = build(database, ROUTER, dict(vendor="Nobody", product="Mystery box"))
    item = result.items[1]
    assert not item.resolved and plan.firmware_text(item) == "Product not identified"
    assert "Why:" in plan.format_report(result)
    assert "exact manufacturer, model" in plan.clauses(result)[1][1][0]


@pytest.mark.parametrize("value,expected", [(None, 1), ("", 1), ("12", 12), ("1,200", 1200), ("3.0", 3), (4, 4)])
def test_quantities_from_a_spreadsheet(value, expected):
    assert plan.quantity(value) == expected


@pytest.mark.parametrize("value", ["0", "-1", "two", "1.5", "99999999"])
def test_a_quantity_that_is_not_a_count_is_refused(value):
    with pytest.raises(ValueError, match="whole number"):
        plan.quantity(value)


def test_clauses_leave_periods_to_the_buyer_and_name_the_firmware(database):
    texts = plan.clauses(build(database, ROUTER))[0][1]
    assert "firmware 4.0 or later" in texts[0] and "CVE-2026-0001" in texts[0]
    assert plan.BLANK in texts[-1]


def test_every_rendering_agrees_and_escapes(database):
    result = build(database, dict(ROUTER, zone="<b>Hall</b>"), SWITCH)
    data = plan.to_dict(result)
    assert data["largest_shared_reach"]["quoted_firmware"] == {"units": 15, "share": 1.0}
    assert data["lines"][0]["firmware"][0]["demand"] == "4.0 or later"
    json.loads(batch.dumps(data))
    markup = plan.render_body(result)
    assert "<b>Hall</b>" not in markup and "&lt;b&gt;Hall" in markup
    assert "15 of these 15 devices" in markup and "cleared" in markup and plan.LIMITS in markup
    assert "15 of these 15 devices (100%)" in plan.format_report(result)


def test_the_page_markup_is_balanced(database):
    class Balance(HTMLParser):
        void = {"br", "meta", "input"}

        def __init__(self):
            super().__init__()
            self.stack = []

        def handle_starttag(self, tag, attrs):
            if tag not in self.void:
                self.stack.append(tag)

        def handle_endtag(self, tag):
            assert self.stack.pop() == tag

    checker = Balance()
    checker.feed(plan.render_body(build(database, ROUTER, SWITCH, PLC, HMI, dict(product="Mystery"))))
    assert not checker.stack


def test_a_list_too_long_to_read_is_refused(database):
    with pytest.raises(ValueError, match="up to"):
        plan.build(database, [ROUTER] * (plan.MAX_ITEMS + 1), None)


# --- getting a list in ------------------------------------------------------

def test_quantity_and_zone_columns_are_read_and_stay_out_of_batch_records(tmp_path):
    source = tmp_path / "list.csv"
    source.write_text("Qty,Manufacturer,Model,Area\n3,Alpha,Router 1,Hall 2\n5,,,\n")
    rows = batch.read_candidates(source)
    assert len(rows) == 1           # a quantity on its own is not a product
    assert rows[0]["quantity"] == "3" and rows[0]["zone"] == "Hall 2"
    assert not set(batch.PLAN_FIELDS) & set(batch.QUERY_FIELDS)


@pytest.mark.parametrize("text", [
    "3,Alpha,Router 1,2.0,,Hall", "3\tAlpha\tRouter 1\t2.0\t\tHall",
    "qty,vendor,model,fw,zone\n3,Alpha,Router 1,2.0,Hall"])
def test_pasted_rows_need_no_header(text):
    row, = batch.parse_pasted(text)
    assert (row["quantity"], row["vendor"], row["product"], row["version"], row["zone"]) \
        == ("3", "Alpha", "Router 1", "2.0", "Hall")


def test_the_example_plant_is_one_text():
    assert (ROOT / "examples" / "plant.csv").read_text(encoding="utf-8") == plan.EXAMPLE


def test_the_command_writes_every_format(database, tmp_path, capsys):
    source = tmp_path / "list.csv"
    source.write_text("quantity,vendor,product\n10,Alpha,Router 1\n5,Beta,Switch 9\n")
    out, page = tmp_path / "plan.json", tmp_path / "plan.html"
    db = database.execute("PRAGMA database_list").fetchone()["file"]
    assert cli.main(["--db", db, "plan", str(source), "--clauses",
                     "--json", str(out), "--html", str(page)]) in (0, None)
    printed = capsys.readouterr().out
    assert "FIRMWARE TO ORDER" in printed and "ORDER WORDING" in printed
    assert json.loads(out.read_text())["units"] == 15
    assert "Flaws your products share" in page.read_text() and "<script" not in page.read_text()
    source.write_text("quantity,vendor,product\nmany,Alpha,Router 1\n")
    with pytest.raises(SystemExit, match="whole number"):
        cli.main(["--db", db, "plan", str(source)])


def test_the_demand_covers_every_model_the_assessment_counts(tmp_path):
    """Buying at the target must leave nothing the plan said was cleared.

    A simulated delivery found this: "Logon" was given 1.6 while the assessment
    of the same request also counted "Logon V2.0", fixed in 2.0.3.
    """
    connection = index.connect(tmp_path / "models.db")
    with connection:
        for number, (name, text, cve) in enumerate((
                ("Logon", "<1.6", "CVE-2026-0001"), ("Logon V2.0", "<2.0.3", "CVE-2026-0002"))):
            connection.execute("INSERT INTO advisory VALUES (?,?,?,?,?)",
                               (f"A{number}", "Notice", "2026-01-01", "fixture", 0))
            connection.execute(
                "INSERT INTO product(advisory_id,product_id,vendor,vendor_key,name,name_key,version_range)"
                " VALUES (?,?,?,?,?,?,?)", (f"A{number}", "P", "Alpha", "alpha", name,
                                            index.normalize_name(name), text))
            connection.execute("INSERT INTO affected VALUES (?,?,?,?,?,?,?,?)",
                               (f"A{number}", "P", cve, 9.8, "CWE-787", "vendor_fix",
                                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0))
    line = dict(vendor="Alpha", product="Logon")
    ordered = build(connection, line).items[0]
    assert ordered.target.phrase == "2.0.3 or later" and not ordered.open_after
    delivered = build(connection, dict(line, version=ordered.target.firmware)).items[0]
    assert set(delivered.findings) <= ordered.open_after and delivered.meets_target
