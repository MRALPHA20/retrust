"""Search the corpus, and say what it does hold when a lookup fails.

Until this existed the only way in was to know a product's exact name: scoring
either resolved what you typed or said NOT ASSESSED. Searching vendors, product
names and order numbers turns that dead end into a shortlist.

Four tests are tried in order, strongest first: normalised exact match, prefix,
every word of the query present, then only some of them. Each hit reports the
test that found it, as match.py reports its method.
"""

import difflib
import re
from dataclasses import dataclass

from .index import normalize_name, normalize_order_number, normalize_vendor

METHODS = {1: "exact", 2: "prefix", 3: "tokens", 4: "substring"}

# Below this difflib ratio the nearest vendor stops being a near miss and
# becomes a different company: "Seimens" scores 0.86 against Siemens, while
# "Rockwel Automaton" scores 0.71 against ezautomation. Saying nothing at all
# is more use to a buyer than offering that.
SIMILAR_CUTOFF = 0.75


@dataclass
class Hit:
    """One thing found in the corpus, and the test that found it."""

    method: str
    vendor: str = ""
    name: str = ""                   # product name; empty on a vendor hit
    order_numbers: tuple = ()
    advisories: int = 0
    products: int = 0                # product entries; vendor hits only
    similarity: float | None = None  # difflib ratio, set only on "similar"


def _cap(limit):
    """SQLite reads a negative LIMIT as no limit at all, and difflib rejects 0."""
    return max(int(limit), 0)


def _ladder(column, query, normalise, split=True):
    """The ranking test and the narrowing clause for one column, as SQL.

    Returns (None, None, None) when normalisation leaves nothing usable: "-" and
    "%" both normalise to "", and an empty key would turn every LIKE into "match
    everything", the trap match.py documents at its rung 2. Only alphanumerics
    survive normalisation, so no wildcard ever reaches a pattern.
    """
    key = normalise(query or "")
    if not key:
        return None, None, None
    # One-character words narrow nothing, the judgement match.py makes as well.
    words = re.split(r"[^A-Za-z0-9]+", query) if split else []
    tokens = [word for raw in words if len(word := normalise(raw)) > 1] or [key]
    # A bare number is too promiscuous to widen a mixed query: "Foobar 9000"
    # must not suggest every 9000-series device on the strength of the digits
    # alone. Words carry the widening; numbers still narrow (rung 3) and rank,
    # and an all-number query keeps its numbers -- searching "9000" is legal.
    widening = [t for t in tokens if any(c.isalpha() for c in t)] or tokens
    rungs = [f"WHEN {column} = ? THEN 1", f"WHEN {column} LIKE ? THEN 2"]
    parameters = [key, key + "%"]
    if len(tokens) > 1:          # "every word appears" needs two words to mean it
        rungs.append("WHEN " + " AND ".join(f"{column} LIKE ?" for _ in tokens)
                     + " THEN 3")
        parameters += [f"%{token}%" for token in tokens]
    return ("CASE " + " ".join(rungs) + " ELSE 4 END",
            "(" + " OR ".join(f"{column} LIKE ?" for _ in widening) + ")",
            parameters + [f"%{token}%" for token in widening])


def _commonest(connection, table, group, value, keys):
    """The spelling most entries give, for each group about to be printed.

    MIN() would take the alphabetically first, labelling the key "rockwell" as
    "Rockwell" (5 of 1,011 entries) instead of "Rockwell Automation" (the other
    1,006). It misnames 21 vendor keys and 94 product names that way, and the
    printed string is what a buyer types back into `score`.

    Returns {group tuple: spelling}. Table and column names are this module's
    own literals, never a query.
    """
    keys = sorted(set(keys))
    if not keys:
        return {}
    columns = ", ".join(group)
    # Ascending, so the commonest spelling is written last and wins. A tie goes
    # to the alphabetically first, which keeps the label stable between runs.
    return {tuple(row)[:len(group)]: row[value] for row in connection.execute(
        f"SELECT {columns}, {value}, COUNT(*) entries FROM {table}"
        f" WHERE {group[-1]} IN ({','.join('?' * len(keys))}) AND {value} != ''"
        f" GROUP BY {columns}, {value} ORDER BY entries, {value} DESC", keys)}


def _labels(connection, rows):
    """The vendor and the product spellings to print, for rows grouped on both."""
    return (_commonest(connection, "product", ("vendor_key",), "vendor",
                       [row["vendor_key"] for row in rows]),
            _commonest(connection, "product", ("vendor_key", "name_key"), "name",
                       [row["name_key"] for row in rows]))


def vendors(connection, query, limit=20):
    """Vendors whose name matches, each with its weight in the corpus."""
    rank, narrow, parameters = _ladder("vendor_key", query, normalize_vendor)
    if not rank:
        return []
    rows = connection.execute(
        f"SELECT {rank} rung, vendor_key, COUNT(*) products,"
        " COUNT(DISTINCT advisory_id) advisories FROM product"
        f" WHERE {narrow} GROUP BY vendor_key"
        " ORDER BY rung, advisories DESC, products DESC LIMIT ?",
        parameters + [_cap(limit)]).fetchall()
    names = _commonest(connection, "product", ("vendor_key",), "vendor",
                       [row["vendor_key"] for row in rows])
    return [Hit(METHODS[row["rung"]], vendor=names.get((row["vendor_key"],), ""),
                products=row["products"], advisories=row["advisories"])
            for row in rows]


def products(connection, query, vendor=None, limit=20):
    """Products whose name matches, one row per distinct product.

    Many advisories name the same product, so entries are grouped by vendor and
    name, and the advisory count is how many of them named it.
    """
    rank, narrow, parameters = _ladder("name_key", query, normalize_name)
    if not rank:
        return []
    scope, scoped = "", []
    if vendor is not None:
        # "GmbH" is a stripped company suffix and normalises to nothing. Scoping
        # on that would return the entries carrying no vendor at all, and those
        # would read as an answer about the vendor that was asked for.
        if not (vendor_key := normalize_vendor(vendor)):
            return []
        scope, scoped = " AND vendor_key = ?", [vendor_key]
    rows = connection.execute(
        f"SELECT {rank} rung, vendor_key, name_key, MIN(name) name,"
        f" COUNT(DISTINCT advisory_id) advisories FROM product WHERE {narrow}{scope}"
        " GROUP BY vendor_key, name_key"
        " ORDER BY rung, advisories DESC, name LIMIT ?",
        parameters + scoped + [_cap(limit)]).fetchall()
    vendor_names, names = _labels(connection, rows)
    numbers = _numbers_for(connection, rows)
    # The widening rungs (3 tokens, 4 substring) match on name_key, which has
    # had its separators stripped -- so a short token can match ACROSS a word
    # boundary: "s7" inside "Windows 7" (name_key "windows7"), "mx" nowhere a
    # human would read it. A token is a real match only when it sits inside a
    # single word of the name, never spanning two; "logix" in "ControlLogix"
    # stays, "s7" in "windows7" goes. Only the display fallback is filtered --
    # resolve() runs its own anchored ladder and never sees this.
    word_tokens = _widening_tokens(query, normalize_name)
    return [hit for row in rows
            if (hit := Hit(METHODS[row["rung"]], advisories=row["advisories"],
                vendor=vendor_names.get((row["vendor_key"],), ""),
                name=names.get((row["vendor_key"], row["name_key"]), row["name"]),
                order_numbers=numbers.get((row["vendor_key"], row["name_key"]), ())))
            and _boundary_ok(row["rung"], word_tokens, hit.name)]


def models(connection, vendor, limit=20):
    """A manufacturer's products, the ones most notices name first."""
    vendor_key = normalize_vendor(vendor or "")
    if not vendor_key:
        return []
    rows = connection.execute(
        "SELECT vendor_key, name_key, MIN(name) name, COUNT(DISTINCT advisory_id) advisories"
        " FROM product WHERE vendor_key = ? AND name_key != '' GROUP BY name_key"
        " ORDER BY advisories DESC, name LIMIT ?", (vendor_key, _cap(limit))).fetchall()
    vendor_names, names = _labels(connection, rows)
    return [Hit("vendor", advisories=row["advisories"],
                vendor=vendor_names.get((row["vendor_key"],), ""),
                name=names.get((row["vendor_key"], row["name_key"]), row["name"])) for row in rows]


def _widening_tokens(query, normalise):
    """The alphanumeric word-tokens a widening rung searches on."""
    words = re.split(r"[^A-Za-z0-9]+", query or "")
    return [w for raw in words
            if len(w := normalise(raw)) > 1 and any(c.isalpha() for c in w)]


def _boundary_ok(rung, tokens, name):
    """Does the match respect word boundaries?

    Rungs 1-2 (exact, prefix) are anchored on the whole key and always pass.
    For the widening rungs a token counts only when it is a substring of one
    word-run of the name, never a coincidence spanning two: rung 3 (all words
    appear) keeps the all-token semantics, rung 4 (any) needs one real word.
    """
    if rung <= 2 or not tokens:
        return True
    runs = re.findall(r"[a-z0-9]+", (name or "").lower())
    hits = [t for t in tokens if any(t in run for run in runs)]
    return len(hits) == len(tokens) if rung == 3 else bool(hits)


def _numbers_for(connection, rows):
    """Order numbers for the shown products only, in one pass over the table.

    Nothing indexes order_number(product_rowid), so one query for the lot beats
    one per row (3 ms against 7 ms each). Grouping by number_key rather than
    spelling stops the six products printing one number two ways from reporting
    two; keying on vendor as well as name stops a name two vendors share from
    inheriting the other one's number.
    """
    groups = {(row["vendor_key"], row["name_key"]) for row in rows}
    if not groups:
        return {}
    names = sorted({name_key for _, name_key in groups})
    found = {}
    for row in connection.execute(
        "SELECT p.vendor_key, p.name_key, o.number_key FROM order_number o"
        " JOIN product p ON p.rowid_ = o.product_rowid"
        f" WHERE p.name_key IN ({','.join('?' * len(names))})", names):
        if (group := (row["vendor_key"], row["name_key"])) in groups:
            found.setdefault(group, set()).add(row["number_key"])
    spellings = _commonest(connection, "order_number", ("number_key",), "number",
                           [key for keys in found.values() for key in keys])
    return {group: tuple(spellings.get((key,), key) for key in sorted(keys))
            for group, keys in found.items()}


def order_numbers(connection, query, limit=20):
    """Which products an order number, or a fragment of one, belongs to.

    The whole query counts as one word: an order number has no others, so
    "every word appears" would only repeat the substring test. One number can
    belong to two vendors -- the reason match.py cross-checks the vendor at its
    order-number rung -- so every product carrying it is listed separately.
    """
    rank, narrow, parameters = _ladder(
        "o.number_key", query, normalize_order_number, split=False)
    if not rank:
        return []
    rows = connection.execute(
        f"SELECT {rank} rung, o.number_key, p.vendor_key, p.name_key, MIN(p.name) name,"
        " COUNT(DISTINCT p.advisory_id) advisories FROM order_number o"
        f" JOIN product p ON p.rowid_ = o.product_rowid WHERE {narrow}"
        " GROUP BY o.number_key, p.vendor_key, p.name_key"
        " ORDER BY rung, advisories DESC, o.number_key LIMIT ?",
        parameters + [_cap(limit)]).fetchall()
    vendor_names, names = _labels(connection, rows)
    spellings = _commonest(connection, "order_number", ("number_key",), "number",
                           [row["number_key"] for row in rows])
    return [Hit(METHODS[row["rung"]], advisories=row["advisories"],
                vendor=vendor_names.get((row["vendor_key"],), ""),
                name=names.get((row["vendor_key"], row["name_key"]), row["name"]),
                order_numbers=(spellings.get((row["number_key"],),
                                             row["number_key"]),))
            for row in rows]


# No order number in the corpus is longer than this, and exactly one of 9,674
# has four or more words. Text past either bound is a product name somebody
# typed into the part-number box -- the commonest way to reach a dead end,
# because an order number is matched exactly and never by name.
ORDER_NUMBER_MAX_CHARS = 40
ORDER_NUMBER_MAX_WORDS = 4


def looks_like_a_name(text):
    """Is this text too long or too wordy to be a manufacturer part number?"""
    text = (text or "").strip()
    return bool(text) and (len(text) > ORDER_NUMBER_MAX_CHARS
                           or len(text.split()) >= ORDER_NUMBER_MAX_WORDS)


def exact_product_title(connection, text, vendor_key=None):
    """Recognise a pasted title without turning a fuzzy suggestion into fact.

    Explore prints vendor plus product name, which can repeat the vendor when
    it is already in the advisory title. Accept either exact spelling. Check
    every possible suffix rather than a ranked shortlist, so another vendor's
    identical title can never be hidden by the search result limit.
    """
    key = normalize_name(text)
    if not key:
        return None
    # A genuine part number takes precedence, even if it is also a title.
    if connection.execute("SELECT 1 FROM order_number WHERE number_key = ? LIMIT 1",
                          (normalize_order_number(text),)).fetchone():
        return None
    scope = " AND vendor_key = ?" if vendor_key is not None else ""
    parameters = (key, key, vendor_key) if vendor_key is not None else (key, key)
    rows = connection.execute(
        "SELECT DISTINCT vendor_key, name_key, vendor, name FROM product WHERE name_key != ''"
        " AND (? = name_key OR ? LIKE '%' || name_key)" + scope, parameters).fetchall()
    vendors_by_key, names_by_key = _labels(connection, rows)
    exact = {}
    for row in rows:
        candidate_vendor, name_key = row['vendor_key'], row['name_key']
        vendor = vendors_by_key.get((candidate_vendor,), '')
        name = names_by_key.get((candidate_vendor, name_key), '')
        # Accept the vendor spelling on any advisory, then return the usual
        # corpus spelling. Rare aliases must not make a real title disappear.
        titles = {normalize_name(row['name']),
                  normalize_name(row['vendor'] + ' ' + row['name']),
                  normalize_name(vendor + ' ' + name)}
        if vendor and name and key in titles:
            exact[candidate_vendor, name_key] = Hit('exact', vendor=vendor, name=name)
    return next(iter(exact.values())) if len(exact) == 1 else None


def split_product_query(connection, text):
    """Read an explicitly named manufacturer followed by a model query.

    Match a published vendor spelling at a word boundary. Prefer its longest
    spelling and refuse ties across manufacturers; never infer a vendor from
    a fuzzy search result.
    """
    text = ' '.join((text or '').split())
    candidates = []
    for row in connection.execute("SELECT DISTINCT vendor, vendor_key FROM product WHERE vendor != ''"):
        vendor = ' '.join(row['vendor'].split())
        if text.casefold().startswith(vendor.casefold() + ' '):
            candidates.append((len(vendor), row['vendor_key'], row['vendor'], text[len(vendor):].strip()))
    if not candidates:
        return None
    longest = max(item[0] for item in candidates)
    candidates = [item for item in candidates if item[0] == longest]
    if len({item[1] for item in candidates}) != 1:
        return None
    _, _, vendor, model = candidates[0]
    return vendor, model


def product_query(connection, text):
    """Interpret a web product-or-part-number field without guessing identity."""
    if connection.execute("SELECT 1 FROM order_number WHERE number_key = ? LIMIT 1",
                          (normalize_order_number(text or ''),)).fetchone():
        return None
    exact = exact_product_title(connection, text)
    if exact:
        return exact
    supplied = split_product_query(connection, text)
    if supplied:
        from .match import resolve
        vendor, model = supplied
        resolution = resolve(connection, vendor=vendor, product=model)
        if resolution.resolved:
            return Hit('vendor_model', vendor=vendor, name=model)
    return None


def suggest(connection, vendor=None, product=None, limit=5, order_number=None):
    """The closest real things in the corpus, for a resolution that failed.

    Every failed lookup gets a way forward. An order number that matched
    nothing is searched again as a product name -- which costs one query and
    rescues the case where someone pasted a product title into the part-number
    box, where previously the tool answered "not enough data" and stopped.
    """
    vendor_key = normalize_vendor(vendor or "")
    known = bool(vendor_key) and connection.execute(
        "SELECT 1 FROM product WHERE vendor_key = ? LIMIT 1",
        (vendor_key,)).fetchone() is not None
    found = {"vendor": vendor, "product": product, "vendor_known": known,
             "order_number": order_number, "vendors": [], "products": [],
             "mistyped_order_number": False}
    # A vendor the corpus already knows is not what failed, so listing rival
    # manufacturers would answer a question nobody asked.
    if vendor and not known:
        found["vendors"] = (vendors(connection, vendor, limit=limit)
                            or _closest_vendors(connection, vendor_key, limit))
    if product:
        found["products"] = products(
            connection, product, vendor=vendor if known else None, limit=limit)
        if known and not found["products"]:
            found["products"] = _closest_products(connection, product, vendor_key, limit)
    if order_number and not found["products"]:
        # Read the unmatched order number as a name and search on that.
        supplied = split_product_query(connection, order_number)
        found["products"] = (products(connection, supplied[1], vendor=supplied[0], limit=limit)
                             if supplied else products(connection, order_number, limit=limit))
        found["mistyped_order_number"] = looks_like_a_name(order_number)
    return found


def _closest_vendors(connection, key, limit):
    """Edit distance over the vendor keys, for a vendor no LIKE test reached.

    Ratios round to a tenth before sorting, so corpus weight settles a near tie:
    "Seimens" puts Siemens (0.86, 1,041 advisories) above Simens (0.92, one).
    Six hundredths of a ratio is not evidence; an advisory count is.
    """
    if not (wanted := _cap(limit)):
        return []
    rows = {row["vendor_key"]: row for row in connection.execute(
        "SELECT vendor_key, COUNT(*) products, COUNT(DISTINCT advisory_id) advisories"
        " FROM product WHERE vendor_key != '' GROUP BY vendor_key")}
    close = difflib.get_close_matches(key, list(rows), n=wanted, cutoff=SIMILAR_CUTOFF)
    names = _commonest(connection, "product", ("vendor_key",), "vendor", close)
    hits = [Hit("similar", vendor=names.get((near,), ""),
                products=rows[near]["products"], advisories=rows[near]["advisories"],
                similarity=round(difflib.SequenceMatcher(None, key, near).ratio(), 2))
            for near in close]
    hits.sort(key=lambda hit: (-round(hit.similarity, 1), -hit.advisories))
    return hits


def _closest_products(connection, query, vendor_key, limit):
    """Edit distance over one vendor's product names, when no word test matched.

    The word tests recover a typo in a name of several words. They cannot help
    with "ConrolLogix" or "TwnCAT", where the misspelled word is all there is.
    Names are compared up to the length typed, so a long title does not count
    against somebody who typed its first word. Only ever a suggestion.
    """
    key = normalize_name(query)
    if len(key) < 4 or not (wanted := _cap(limit)):
        return []
    rows = connection.execute(
        "SELECT vendor_key, name_key, MIN(vendor) vendor, MIN(name) name,"
        " COUNT(DISTINCT advisory_id) advisories FROM product"
        " WHERE vendor_key = ? AND name_key != '' GROUP BY name_key", (vendor_key,)).fetchall()
    scored = []
    for row in rows:
        ratio = max(difflib.SequenceMatcher(None, key, row["name_key"][:len(key) + extra]).ratio()
                    for extra in (0, 1))
        if ratio >= SIMILAR_CUTOFF:
            scored.append((ratio, row))
    scored.sort(key=lambda pair: (-round(pair[0], 1), -pair[1]["advisories"], pair[1]["name"]))
    return [Hit("similar", vendor=row["vendor"], name=row["name"],
                advisories=row["advisories"], similarity=round(ratio, 2))
            for ratio, row in scored[:wanted]]


def _clip(text, width):
    """Truncate visibly, so a shortened name cannot be read as the whole one."""
    text = text or ""
    return text if len(text) <= width else text[:width - 3] + "..."


def _vendor(hit):
    """Three products in the corpus name no vendor; a blank column reads as a bug."""
    return hit.vendor or "(no vendor named)"


def _method(hit):
    return f"similar {hit.similarity:.2f}" if hit.similarity is not None else hit.method


def _advisories(count):
    return f"{count:,} advisory" if count == 1 else f"{count:,} advisories"


def _shown(hit):
    """The first order number, plus how many more there are.

    Clipped to 18 so " +17" still fits the 22 the formatters pad to.
    """
    if not hit.order_numbers:
        return "--"
    extra = len(hit.order_numbers) - 1
    return _clip(hit.order_numbers[0], 18) + (f" +{extra}" if extra else "")


def _heading(kind, query, hits, lead):
    """A heading for the hits, or the plain sentence when there are none."""
    if not hits:
        return f"No {kind} in the corpus matches {query!r}."
    plural = "" if len(hits) == 1 else "s"
    return (lead or f"{len(hits)} {kind}{plural} matching {query!r}, "
            "strongest match first:") + "\n"


def format_vendors(hits, query, lead=None):
    """Aligned table of vendors. `lead` lets a caller give its own heading."""
    lines = [_heading("vendor", query, hits, lead)]
    if hits:
        lines.append(f"{'VENDOR':<38}  {'PRODUCTS':>8}  {'ADVISORIES':>10}  MATCHED BY")
    lines += [f"{_clip(_vendor(hit), 38):<38}  {hit.products:>8,}  "
              f"{hit.advisories:>10,}  {_method(hit)}" for hit in hits]
    return "\n".join(lines)


def format_products(hits, query, lead=None):
    """Two lines per product, because one row of five columns would need 105."""
    lines = [_heading("product", query, hits, lead)]
    for hit in hits:
        # The name gets whatever the vendor leaves, so a short vendor name is
        # not paid for by clipping a product name that would have fitted.
        label = _clip(_vendor(hit), 24)
        lines.append(f"  {label} / {_clip(hit.name, 69 - len(label))}")
        lines.append(f"    {_method(hit):<12}  {_shown(hit):<22}  "
                     f"{_advisories(hit.advisories)}")
    return "\n".join(lines)


def format_order_numbers(hits, query):
    """Two lines per order number: the number, then the product it names."""
    lines = [_heading("order number", query, hits, None)]
    for hit in hits:
        lines.append(f"  {_shown(hit):<22}  {_method(hit):<12}  "
                     f"{_clip(_vendor(hit), 22)}")
        lines.append(f"    {_clip(hit.name, 52):<52}  {_advisories(hit.advisories)}")
    return "\n".join(lines)


def format_suggestions(suggestions):
    """What scoring prints under NOT ASSESSED, from one suggest() call.

    A failed lookup must never end in a full stop. Whatever was typed, this
    says what did not resolve and what to try instead.
    """
    vendor, product = suggestions["vendor"], suggestions["product"]
    number = suggestions.get("order_number")
    asked = " / ".join(filter(None, [vendor, product])) or number
    if not asked:
        return ("Nothing was given to look up. Enter a manufacturer order "
                "number, or a vendor and product name.")

    blocks = [f"Nothing in the corpus resolved {asked!r}."]
    if suggestions.get("mistyped_order_number"):
        blocks.append(
            "That looks like a product name rather than a manufacturer order\n"
            "number. Order numbers are short codes such as 6ES7518-4AX00-1AB0\n"
            "and are matched exactly. Try it as the product name instead.")
    elif number and not (vendor or product):
        blocks.append(
            "Order numbers are matched exactly, so a missing one means this\n"
            "corpus has no advisory naming it. Try the vendor and model name.")

    if vendor and not suggestions["vendor_known"]:
        blocks.append(format_vendors(suggestions["vendors"], vendor,
                                     lead="Closest vendors in the corpus:"))
    if product or suggestions["products"]:
        blocks.append(format_products(suggestions["products"],
                                      product or number,
                                      lead="Closest products in the corpus:"))
    return "\n\n".join(blocks)
