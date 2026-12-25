"""Supply-chain screening: sanctions, export restrictions, and covered lists.

This module decides whether a vendor is one a buyer is legally or contractually
barred from dealing with. Those are hard gates, so the matching rules here are
deliberately strict.

**Precision matters more here than anywhere else in ReTrust.** Wrongly telling a
buyer that a legitimate manufacturer appears on a sanctions list is far worse
than missing an entry: it is defamatory, and it destroys trust in every other
number the tool prints. So screening only ever matches on an exact normalised
name -- never a substring, never a fuzzy score -- and every hit carries the
source list and its URL so a human can check it before acting.

Two kinds of list:

  Screening lists   the US Consolidated Screening List: OFAC SDN, the BIS Entity
                    List, Denied Persons, Military End User, CMIC and others.
                    ~26,000 entities, refreshed from trade.gov.
  Covered lists     FCC Covered List and NDAA Section 889. No official
                    machine-readable form exists, so these are hand-curated here
                    with a citation on every entry.
"""

import csv
import hashlib
import json
import re
import sqlite3
import threading
import urllib.parse
import urllib.request
from pathlib import Path

CSL_URL = ("https://data.trade.gov/downloadable_consolidated_screening_list/"
           "v1/consolidated.csv")

# The list is ~17 MB today. Cap well above that, but not unbounded.
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024

# Only bare legal forms are stripped. Note what is absent: "electric",
# "technologies", "systems", "automation" and similar are load-bearing parts of
# a company's identity, not decoration.
#
# This is deliberately NOT index.normalize_vendor, which does strip those words
# so that "Mitsubishi Electric" and "Mitsubishi Electric Corporation" collapse
# for advisory matching. Applying that here matched "Schneider Electric" against
# "Schneider GMBH" -- an unrelated company on the BIS Entity List -- and would
# have told a buyer that Schneider Electric is export-restricted.
_LEGAL_FORM = re.compile(
    r"\b(incorporated|inc|corporation|corp|company|co|limited|ltd|llc|llp|plc|"
    r"gmbh|mbh|ag|a/s|as|sa|se|srl|s\.p\.a|spa|bv|nv|oy|ab|pty|pte|kk|kg|"
    r"holdings?|group)\b",
    re.I,
)


def screening_key(name):
    """Conservative key for sanctions matching: identity-preserving."""
    text = re.sub(r"[.,()'\"]", " ", (name or "").lower())
    text = _LEGAL_FORM.sub(" ", text)
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9 ]+", " ", text)).strip()

# Entities named in FCC Covered List / NDAA s.889 determinations. Kept short and
# cited rather than guessed at: these are legal determinations, and inferring
# affiliates without a source would be exactly the overreach this module avoids.
#
# Since December 2025 the FCC has also added whole kinds of equipment made
# outside the US (drones, consumer routers, and in July 2026 power inverters and
# some robots). Those entries name no company, so a check on the maker's name
# cannot apply them and must not pretend to.
COVERED_LIST_AS_OF = "December 2026"
_FCC = "https://www.fcc.gov/supplychain/coveredlist"

COVERED_LIST = [
    {"name": "Huawei Technologies Company", "basis": "FCC Covered List; NDAA s.889(a)(1)(A)",
     "source": _FCC, "aliases": ["Huawei", "Huawei Technologies"]},
    {"name": "ZTE Corporation", "basis": "FCC Covered List; NDAA s.889(a)(1)(A)",
     "source": _FCC, "aliases": ["ZTE"]},
    {"name": "Hytera Communications Corporation", "basis": "FCC Covered List; NDAA s.889(a)(1)(B)",
     "source": _FCC, "aliases": ["Hytera", "Hytera Communications"]},
    {"name": "Hangzhou Hikvision Digital Technology", "basis": "FCC Covered List; NDAA s.889(a)(1)(B)",
     "source": _FCC, "aliases": ["Hikvision", "Hangzhou Hikvision"]},
    {"name": "Dahua Technology", "basis": "FCC Covered List; NDAA s.889(a)(1)(B)",
     "source": _FCC, "aliases": ["Dahua", "Zhejiang Dahua Technology"]},
    {"name": "China Mobile International USA", "basis": "FCC Covered List", "source": _FCC},
    {"name": "China Telecom Americas", "basis": "FCC Covered List", "source": _FCC},
    {"name": "Pacific Network Corp", "basis": "FCC Covered List", "source": _FCC,
     "aliases": ["Pacific Networks"]},
    {"name": "ComNet (USA) LLC", "basis": "FCC Covered List (named with Pacific Networks)",
     "source": _FCC},
    {"name": "China Unicom Americas", "basis": "FCC Covered List", "source": _FCC},
    {"name": "Kaspersky Lab", "basis": "FCC Covered List (2024 addition)",
     "source": _FCC, "aliases": ["Kaspersky"]},
    {"name": "Digitalsystem Technology Inc.", "basis": "FCC Covered List (July 2026 addition)",
     "source": _FCC, "aliases": ["Digitalsystem Technology"]},
    {"name": "RETN US LLC", "basis": "FCC Covered List (RETN services, December 2026 addition)",
     "source": _FCC, "aliases": ["RETN"]},
]

# Lists whose presence should stop a procurement outright. The Consolidated
# Screening List also carries advisory entries (for example the Unverified List)
# that mean "do more diligence", not "do not buy", so they are reported without
# being treated as a gate.
# A hardware manufacturer is not a person, a ship or an aeroplane. The
# screening list contains 7,652 individuals, 1,540 vessels and 342 aircraft,
# and matching a vendor against any of them is meaningless. Screening "Baxter"
# against a vessel named BAXTER produced exactly that false accusation.
SCREENABLE_TYPES = {"entity", ""}

BLOCKING_SOURCES = (
    "Specially Designated Nationals",
    "Entity List",
    "Denied Persons List",
    "Military End User",
    "Non-SDN Chinese Military-Industrial Complex",
    "Sectoral Sanctions",
    "ITAR Debarred",
    "Nonproliferation Sanctions",
)


def refresh(data_dir="data", timeout=120):
    """Download the Consolidated Screening List and cache the parts we screen on."""
    directory = Path(data_dir)
    directory.mkdir(parents=True, exist_ok=True)

    request = urllib.request.Request(CSL_URL, headers={"User-Agent": "ReTrust/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            # A redirect must not move the fetch onto plain http: a sanctions
            # list read over a rewritable channel is worse than none.
            landed = getattr(response, "url", CSL_URL)
            if urllib.parse.urlsplit(landed).scheme != "https":
                raise ValueError(f"redirected to {landed}; refusing non-https")
            # The real list is ~17 MB; cap the read so a hostile or broken
            # endpoint cannot exhaust memory.
            raw = response.read(MAX_DOWNLOAD_BYTES + 1)
    except Exception as error:
        raise SystemExit(
            f"Could not fetch the Consolidated Screening List: {error}\n"
            "Screening will keep using the cached copy if you have one. "
            "Re-run `retrust refresh` when the network is available.")

    if len(raw) > MAX_DOWNLOAD_BYTES:
        raise SystemExit(
            f"Screening list exceeded {MAX_DOWNLOAD_BYTES // 1_000_000} MB; "
            "refusing it rather than trusting an unexpected response.")
    text = raw.decode("utf-8", errors="replace")

    entries = []
    for row in csv.DictReader(text.splitlines()):
        name = (row.get("name") or "").strip()
        if not name:
            continue
        entries.append({
            "name": name,
            "type": (row.get("type") or "").strip(),
            "source": (row.get("source") or "").strip(),
            "programs": (row.get("programs") or "").strip(),
            "country": (row.get("country") or "").strip(),
            "url": (row.get("source_list_url") or "").strip(),
            "alt_names": [a.strip() for a in (row.get("alt_names") or "").split(";") if a.strip()],
        })

    path = directory / "screening.json"
    if not entries:
        raise SystemExit(
            "The screening list came back empty. Keeping the existing cache: "
            "an empty list would silently pass every sanctioned vendor.")

    path.write_text(json.dumps(entries, indent=0), encoding="utf-8")
    # Build the derived index here, next to the list it comes from. Left to the
    # first reader, it is rebuilt by whoever happens to need it -- and a
    # read-only reader cannot write it at all, so the hosted web server paid
    # ~650 ms for it on every single request. Building it where the source is
    # written keeps the two in step by construction.
    _write_cache(directory / CACHE_NAME, build_index(directory), _stamp(path))
    return {"entities": len(entries), "cached_to": str(path)}


def build_index(data_dir="data"):
    """Build the exact-match index used for screening.

    Keyed on the identity-preserving name and each alias, so "Schneider
    Electric" cannot collide with an unrelated "Schneider GMBH".
    """
    index = {}

    for entry in COVERED_LIST:
        record = {
            "name": entry["name"], "source": entry["basis"],
            "url": entry["source"], "blocking": True, "kind": "covered_list",
        }
        for name in [entry["name"], *entry.get("aliases", [])]:
            if key := screening_key(name):
                index.setdefault(key, []).append(record)

    path = Path(data_dir) / "screening.json"
    if path.exists():
        for entry in json.loads(path.read_text(encoding="utf-8")):
            if (entry.get("type") or "").strip().lower() not in SCREENABLE_TYPES:
                continue                       # a person, vessel or aircraft
            listed = any(s in entry["source"] for s in BLOCKING_SOURCES)

            for name in [entry["name"], *entry.get("alt_names", [])]:
                key = screening_key(name)
                if not key or (len(key) < 4 and " " not in key):
                    continue

                # Two rules, both learned from real false positives against the
                # 883 vendors in the advisory corpus:
                #
                #   A single-word name is not enough to accuse a company of
                #   being sanctioned -- "NAVIS" and "INEA" collide with
                #   unrelated manufacturers.
                #
                #   Nor is an alias: "Prima Systems" is an alias of "Scientific
                #   Production Enterprise Prima LLC" and collides with an
                #   unrelated vendor of the same name.
                #
                # Both still get reported, as advisory hits a buyer should
                # check. Only a distinctive legal name stops a purchase.
                distinctive = " " in key
                is_alias = name != entry["name"]
                # A record the list left untyped says nothing about whether the
                # thing named is even a company. Screening it is right; blocking
                # a purchase on it is not. This is what stopped PLANET
                # Technology, a Taiwanese switch maker, being hard-gated by an
                # untyped "Planet Technology" on the Entity List. Vendors that
                # genuinely belong on a gate -- Dahua, Hikvision -- are on the
                # curated covered list as well, so nothing real is lost.
                typed = (entry.get("type") or "").strip().lower() == "entity"
                index.setdefault(key, []).append({
                    "name": entry["name"], "source": entry["source"],
                    "programs": entry.get("programs", ""),
                    "country": entry.get("country", ""),
                    "url": entry.get("url", ""),
                    "blocking": listed and distinctive and typed and not is_alias,
                    "matched_as": "alias" if is_alias else "name",
                    "kind": "screening_list",
                })

    return index


# The built index is ~32,000 keys parsed out of a 7.5 MB screening list. That
# cost 1.3 s and was paid on EVERY CLI invocation -- against an assessment that
# itself takes 3 ms, so 99.8% of a `retrust score` run was rebuilding a table
# that had not changed. It is now built once per refresh and cached beside the
# JSON, where a single-vendor lookup costs 0.4 ms.
CACHE_NAME = "screening-index.db"


def _stamp(path):
    """What makes a cache stale: the source file, or the names built in here.

    Without the second part an update that adds a covered name would keep
    answering from the cache an older version wrote.
    """
    built_in = hashlib.sha256(json.dumps(COVERED_LIST).encode()).hexdigest()[:12]
    try:
        info = path.stat()
    except OSError:
        return f"absent:{built_in}"
    return f"{info.st_size}:{info.st_mtime_ns}:{built_in}"


def _write_cache(path, index, stamp):
    """Build the cache atomically, or give up quietly and stay in memory.

    A read-only or full data directory is not an error worth failing a scan
    for -- the caller still has a correct index, just an uncached one.
    """
    temporary = path.with_suffix(".tmp")
    try:
        temporary.unlink(missing_ok=True)
        connection = sqlite3.connect(temporary)
        with connection:
            connection.execute("CREATE TABLE meta(stamp TEXT)")
            connection.execute(
                "CREATE TABLE screen(key TEXT PRIMARY KEY, hits TEXT) WITHOUT ROWID")
            connection.execute("INSERT INTO meta VALUES (?)", (stamp,))
            connection.executemany(
                "INSERT INTO screen VALUES (?,?)",
                ((key, json.dumps(hits, separators=(",", ":")))
                 for key, hits in index.items()))
        connection.close()
        temporary.replace(path)
    except (OSError, sqlite3.Error):
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


# A caller that cannot write the cache -- the web server opens the index
# read-only -- would otherwise rebuild it from the 7.5 MB list on every
# request, for the life of the process. The built table is a pure function of
# the source file and its stamp, so one copy per stamp is shared by every
# request and every worker thread. The build runs inside the lock on purpose:
# eight threads each building their own copy is slower than seven waiting for
# one, and it costs eight times the memory.
_REBUILT = {}
_REBUILT_LOCK = threading.Lock()


def _rebuilt(data_dir, stamp):
    """The in-memory index for this source, built at most once per stamp."""
    key = (str(Path(data_dir).resolve()), stamp)
    with _REBUILT_LOCK:
        if key not in _REBUILT:
            _REBUILT.clear()        # only the current source is worth holding
            _REBUILT[key] = build_index(data_dir)
        return _REBUILT[key]


class Index:
    """The screening index, read one vendor at a time from a cache.

    Exposes exactly the `.get(key, default)` that `screen` uses, so callers
    cannot tell it from the dict it replaces, and nothing is read until a
    vendor is actually screened.
    """

    def __init__(self, data_dir="data", read_only=False):
        self._dir = Path(data_dir)
        self._source = self._dir / "screening.json"
        self._cache = None
        self._memory = None
        self._opened = False
        self._read_only = read_only

    def close(self):
        """Release the request-owned SQLite reader in its creating thread."""
        if self._cache is not None:
            self._cache.close()
        self._cache = None
        self._memory = None
        self._opened = False

    def _open(self):
        """Attach to a fresh cache, rebuilding it if the source list moved on."""
        if self._opened:
            return
        self._opened = True
        stamp = _stamp(self._source)
        path = self._dir / CACHE_NAME
        try:
            connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
            if connection.execute("SELECT stamp FROM meta").fetchone()[0] == stamp:
                self._cache = connection
                return
            connection.close()
        except (sqlite3.Error, TypeError, IndexError):
            pass
        # Shared, so it is never mutated through here -- `get` only reads.
        self._memory = _rebuilt(self._dir, stamp)
        if not self._read_only:
            _write_cache(path, self._memory, stamp)

    def get(self, key, default=None):
        self._open()
        if self._memory is not None:
            return self._memory.get(key, default)
        row = self._cache.execute(
            "SELECT hits FROM screen WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def __bool__(self):
        # Always true: the curated covered list ships in this module, so an
        # index is never empty even with no screening.json downloaded. Answered
        # without opening anything, because `dossier.build` tests truthiness on
        # the common path where no vendor is ever screened.
        return True

    def __len__(self):
        self._open()
        if self._memory is not None:
            return len(self._memory)
        return self._cache.execute("SELECT count(*) FROM screen").fetchone()[0]

    @property
    def screening_list_loaded(self):
        """Did a real screening list load, or only the curated covered list?

        A clean result from the ten hand-curated covered-list entries must not
        pass for a sanctions screen. `dossier` used to answer this by scanning
        every record in the index; the source file either exists or it does
        not, so it is a stat call.
        """
        return self._source.exists()


def load(data_dir="data", read_only=False):
    """The screening index. Reads nothing until a vendor is screened."""
    return Index(data_dir, read_only=read_only)


def screen(index, vendor):
    """Exact-match a vendor against the screening index.

    Returns (blocking_hits, advisory_hits). Both are empty for the overwhelming
    majority of vendors, which is the correct and expected outcome. An advisory
    hit means "a listed entity shares this name, check it" -- not "do not buy".
    """
    if not vendor:
        return [], []
    hits = index.get(screening_key(vendor), [])
    return ([h for h in hits if h["blocking"]],
            [h for h in hits if not h["blocking"]])


def notes_for(index, vendor):
    """Advisory screening hits: worth a look, not worth blocking a purchase.

    These are name collisions we deliberately refuse to gate on -- a listed
    entity shares a name or an alias with this vendor. Saying nothing would
    hide a real signal; gating would repeat the false accusations this tiering
    exists to prevent. So we report them and let a human decide.
    """
    _, advisory = screen(index, vendor)
    return [
        f"A listed entity shares this name: {hit['name']!r} on {hit['source']}"
        f" (matched by {hit.get('matched_as', 'name')}). This is a name collision"
        " until you confirm otherwise -- check the source before acting."
        for hit in advisory
    ]


def gates_for(index, vendor):
    """Hard gates raised by screening, in the shape score.check_gates expects."""
    blocking, _ = screen(index, vendor)
    gates = []
    for hit in blocking:
        label = ("Named on a covered list" if hit["kind"] == "covered_list"
                 else "Sanctioned or export-restricted entity")
        gates.append({
            "gate": label,
            "detail": f"{vendor} matches {hit['name']!r} on {hit['source']}"
                      + (f" ({hit['programs']})" if hit.get("programs") else "")
                      + ". Confirm this is the same legal entity before acting: "
                        "company names are not unique, and ReTrust matches on "
                        "name alone.",
            "source": hit["url"] or hit["source"],
        })
    return gates
