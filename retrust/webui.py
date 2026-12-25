"""Shared presentation for the local browser. No remote assets.

One small script suggests products while a name is typed. Everything works
without it, and the browser is told its exact hash, so no other script runs.
"""

import base64
import hashlib
import html
import os
import re
import urllib.parse

from . import report


def esc(value):
    return html.escape(str(value or ""), quote=True)


SOURCE_URL = "https://github.com/MRALPHA20/retrust"


def source_note(hosted=None):
    """Where to read the source.

    While the repository was private the hosted site said so instead of
    linking, because publishing the path handed every visitor a 404 and made a
    deliberate choice look like a broken link. The repository is public now, so
    both deployments point at the same place and the distinction is gone. The
    `hosted` argument is kept so existing callers do not have to change.
    """
    return f'<a href="{SOURCE_URL}">Source code on GitHub</a>'


# The whole menu. Everything about one product lives on that product's page
# (PRODUCT_VIEWS), so this list stays short enough to fit any window without a
# scrollbar of its own: a menu that scrolls snaps back to its top on every
# page load, away from the link that was just pressed.
NAVIGATION = (("/", "Check", " a product"), ("/compare", "Compare", " products"),
              ("/plan", "Plan", " a purchase"), ("/about", "How it works", ""))

PRODUCT_VIEWS = (("/score", "Result"), ("/alternatives", "Alternatives"),
                 ("/annex", "Supplier questions"), ("/timeline", "Past notices"))

# Stands in for the product tabs until the request's answers are known, so a
# page shared between readers never holds one reader's answers.
TABS = "<!--product-tabs-->"
# Likewise for the age of the data, which only the request's index knows.
DATA_DATE = "<!--data-date-->"
# And for the reader's choice of colors, which a shared page cannot hold.
THEME = "<!--theme-->"
THEME_COOKIE = "retrust_theme"
# Added to that choice until the next page is shown, which then fades to it.
JUST_SWITCHED = "-now"


def chosen_theme(cookies):
    """White unless the reader pressed Dark, whatever their device prefers."""
    return theme_cookie(cookies).removesuffix(JUST_SWITCHED)


def theme_cookie(cookies):
    """The choice as it is kept, marked when the switch was pressed a moment ago."""
    chosen = re.search(rf"(?:^|;)\s*{THEME_COOKIE}=((?:light|dark)(?:{JUST_SWITCHED})?)\s*(?:;|$)", cookies or "")
    return chosen.group(1) if chosen else "light"


def _fade(theme):
    """Turn the page from the other colors to these, once, without any script."""
    white, dark = (dict(re.findall(r"(--[\w-]+):(#\w+)", block)) for block in
                   re.findall(r"^:root[^{]*\{([^}]*)\}", CSS, re.M)[:2])
    before = white if theme == "dark" else dark
    turn = "0deg" if theme == "dark" else "-180deg"
    return ("<style>" + "".join(f"@property {name}{{syntax:'<color>';inherits:true;initial-value:{color}}}"
                                for name, color in before.items())
            + "@media(prefers-reduced-motion:no-preference){"
            + ":root{animation:colors .5s ease-out}.theme{animation:turn .5s ease-out}}"
            + "@keyframes colors{from{" + ";".join(f"{name}:{color}" for name, color in before.items()) + "}}"
            + f"@keyframes turn{{from{{rotate:{turn}}}}}</style></head>")


def themed(markup, theme, address, switched=False):
    """Set the page's colors and offer the other ones, coming back to this page."""
    if switched:
        markup = markup.replace("</head>", _fade(theme), 1)
    if theme == "dark":
        markup = markup.replace('<html lang="en" data-theme="light">', '<html lang="en" data-theme="dark">', 1)
    back = esc(urllib.parse.quote(address, safe=""))
    other = "light" if theme == "dark" else "dark"
    name = f"Switch to {'white' if other == 'light' else other}"
    return markup.replace(THEME, f'<a class="theme" href="/theme?to={other}&amp;back={back}" '
                                 f'title="{name}" aria-label="{name}"></a>', 1)


def product_box(id_, name, value, limit, kind, vendor_box="", rest=""):
    """A text box that suggests names from the index while the reader types.

    The browser's own list of old entries is switched off, because it offers
    whatever was once typed on this machine and not products that exist.
    """
    return (f'<span class="suggest-box"><input type="text" id="{esc(id_)}" name="{esc(name)}" value="{esc(value)}" '
            f'maxlength="{limit}" autocomplete="off" autocapitalize="off" spellcheck="false" data-suggest="{kind}"'
            + (f' data-vendor="{esc(vendor_box)}"' if vendor_box else "") + rest + "></span>")


# Suggestions are written into the page as text, never as markup.
SCRIPT = """
for (const box of document.querySelectorAll('input[data-suggest]')) {
  const list = document.createElement('ul'), kind = box.dataset.suggest;
  const vendor = document.getElementById(box.dataset.vendor || '');
  let found = [], active = -1, timer, asked = 0;
  list.id = box.id + '-list'; list.className = 'suggest'; list.hidden = true;
  list.setAttribute('role', 'listbox'); list.setAttribute('aria-label', 'Suggestions');
  for (const [name, value] of [['role', 'combobox'], ['aria-autocomplete', 'list'],
    ['aria-controls', list.id], ['aria-expanded', 'false']]) box.setAttribute(name, value);
  box.after(list);
  const mark = next => {
    active = next;
    [...list.children].forEach((row, at) => {
      row.setAttribute('aria-selected', at === active);
      if (at === active) row.scrollIntoView({block: 'nearest'});
    });
    if (active < 0) box.removeAttribute('aria-activedescendant');
    else box.setAttribute('aria-activedescendant', list.children[active].id);
  };
  const show = open => { list.hidden = !open; box.setAttribute('aria-expanded', open); if (!open) mark(-1); };
  const close = () => { clearTimeout(timer); asked++; show(false); };
  const pick = item => {
    close();
    if (kind === 'open') { location.href = item.href; return; }
    if (vendor) vendor.value = item.vendor;
    box.value = kind === 'vendor' ? item.vendor : kind === 'product' ? item.product : item.title;
  };
  const ask = async () => {
    const mine = ++asked, query = new URLSearchParams({q: box.value, kind});
    if (vendor) query.set('vendor', vendor.value);
    try {
      const reply = await fetch('/suggest?' + query);
      const items = reply.ok ? await reply.json() : [];
      if (mine !== asked) return;
      found = items;
    } catch { return; }
    list.replaceChildren(...found.map((item, at) => {
      const row = document.createElement('li'), title = document.createElement('b'), note = document.createElement('span');
      row.id = list.id + at; row.setAttribute('role', 'option');
      title.textContent = item.title; note.textContent = item.note; row.append(title, note);
      row.addEventListener('mousedown', event => event.preventDefault());
      row.addEventListener('click', () => pick(item));
      return row;
    }));
    show(found.length > 0);
  };
  box.addEventListener('input', () => {
    clearTimeout(timer);
    if (box.value.trim().length < 2) close(); else timer = setTimeout(ask, 120);
  });
  box.addEventListener('blur', close);
  box.addEventListener('keydown', event => {
    if (list.hidden) return;
    const step = {ArrowDown: 1, ArrowUp: -1}[event.key];
    if (step) { event.preventDefault(); mark((active + step + found.length) % found.length); }
    else if (event.key === 'Escape') { event.preventDefault(); close(); }
    else if (event.key === 'Enter' && active >= 0) { event.preventDefault(); pick(found[active]); }
  });
}
"""
SCRIPT_HASH = "sha256-" + base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()


def content_policy(markup):
    """Nothing may be fetched or executed, except that one script asking this site."""
    script = (f"script-src '{SCRIPT_HASH}'; connect-src 'self'; "
              if f"<script>{SCRIPT}</script>" in markup else "")
    return ("default-src 'none'; style-src 'unsafe-inline'; " + script
            + "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


def data_date(provenance):
    """When the data was fetched and how recent its newest notice is.

    The footer used to print today's date, which read as the age of the data.
    """
    fetched = min((str(row["captured"]) for row in provenance if row.get("captured")), default="")
    newest = max((found.group(1) for row in provenance
                  if (found := re.search(r"newest published (\d{4}-\d{2}-\d{2})", row.get("detail") or ""))), default="")
    if not fetched:
        return ""
    return esc(f"Data fetched {fetched}" + (f", newest security notice {newest}" if newest else "")) + ". "


def product_tabs(active, fields):
    """The views of one product, carrying its firmware and site answers along."""
    query = esc(urllib.parse.urlencode({key: value for key, value in fields.items() if value}))
    return ('<p class="back"><a href="/">Check another product</a></p>'
            '<nav class="tabs" aria-label="About this product">' + "".join(
                f'<a href="{route}?{query}"' + (' aria-current="page"' if route == active else "")
                + f">{name}</a>" for route, name in PRODUCT_VIEWS) + "</nav>")


def page(title, body, subtitle="", active=None):
    hosted = os.environ.get('RETRUST_HOSTED') == '1'
    where = ('Hosted copy. Queries are processed on this server.' if hosted
             else 'Local copy. It runs on this computer.')
    if active is None:
        active = next((route for prefix, route in (
            ("Procurement comparison", "/compare"), ("Purchase plan", "/plan"),
            ("About", "/about"), ("Demo", "/about"), ("SSVC", "/about"), ("LEV", "/about"),
            ("Vendor", "/about")) if title.startswith(prefix)), "/")
    navigation = "".join(
        f'<a href="{route}"' + (' aria-current="page"' if route == active else '')
        + f'>{name}' + (f'<span>{rest}</span>' if rest else '') + '</a>'
        for route, name, rest in NAVIGATION)
    return (
        '<!doctype html><html lang="en" data-theme="light"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{esc(title if title == "ReTrust" else title + " · ReTrust")}</title><style>{report.CSS}{CSS}</style></head>'
        '<body class="app"><a class="skip" href="#main">Skip to content</a>'
        '<header class="side"><a class="brand" href="/">ReTrust</a>'
        f'<nav aria-label="Main">{navigation}</nav>{THEME}</header>'
        '<div class="workspace"><main id="main" class="wrap">' + body
        + f'</main><footer><p>{esc(subtitle) + ". " if subtitle else ""}{DATA_DATE}{where}</p>'
        f'<p>Decision support, not a certification. {source_note()}</p></footer></div>'
        + (f'<script>{SCRIPT}</script>' if ' data-suggest="' in body else '') + '</body></html>')


CSS = """
/* White by default. Dark only when the reader picks it in the menu. */
:root{font-size:16px;color-scheme:light;--field:#fff;--panel:#fff;--sunk:#f1f3f4;--rule:#d3d8da;--edge:#7d888f;
 --ink:#1b2125;--soft:#465058;--faint:#5b666e;--accent:#12588a;--on-accent:#fff;--hover:#0d446c;--mark:#e3edf4;
 --prefer:#1a6f43;--cond:#8a5800;--avoid:#a8281f}
:root[data-theme=dark]{color-scheme:dark;--field:#14181b;--panel:#1b2125;--sunk:#232a2f;--rule:#343d43;--edge:#77838b;
 --ink:#e6eaec;--soft:#b3bdc3;--faint:#9aa5ac;--accent:#86bce4;--on-accent:#0e1a23;--hover:#a8d0ee;--mark:#22323e;
 --prefer:#6cc797;--cond:#e2b05a;--avoid:#f08b82}
/* The menu keeps its place while the page beside it changes. */
@view-transition{navigation:auto}
::view-transition-group(*),::view-transition-old(*),::view-transition-new(*){animation-duration:.08s}
@media(prefers-reduced-motion:reduce){@view-transition{navigation:none}}
.app{line-height:1.55}
.app a{color:var(--accent);text-underline-offset:3px}.app a:hover{color:var(--hover)}
a:focus-visible,button:focus-visible,summary:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.skip{position:fixed;left:1rem;top:-6rem;z-index:10;background:var(--panel);padding:1rem}.skip:focus{top:1rem}
.side{position:fixed;inset:0 auto 0 0;width:216px;padding:26px 14px;background:var(--panel);border-right:1px solid var(--rule);z-index:2;view-transition-name:menu}
.app .brand{display:block;padding:0 12px;margin:0 0 22px;color:var(--ink);font-size:21px;font-weight:700;text-decoration:none}
.side nav a{display:block;padding:10px 12px;margin:2px 0;border-radius:5px;color:var(--ink);text-decoration:none}
.side nav a:hover{background:var(--sunk)}.side nav a[aria-current=page]{background:var(--mark);color:var(--accent);font-weight:600}
/* One small circle, half filled. The clear ring around it makes it easy to tap. */
.theme{position:absolute;right:20px;top:31px;width:20px;height:20px;border:2px solid var(--soft);border-radius:50%;background:linear-gradient(90deg,var(--soft) 50%,transparent 50%)}
:root[data-theme=dark] .theme{rotate:180deg}
.theme::after{content:"";position:absolute;inset:-14px}.theme:hover{border-color:var(--accent);background:linear-gradient(90deg,var(--accent) 50%,transparent 50%)}
.workspace{margin-left:216px;min-width:0}
.app .wrap{max-width:1040px;margin:0;padding:34px 44px 10px}
footer{max-width:1040px;margin:36px 0 0;padding:16px 44px 30px;border:0;font-size:14px;color:var(--faint)}footer p{margin:0 0 4px}
.app h1{font-size:29px;line-height:1.25;border:0;padding:0;margin:0 0 10px;overflow-wrap:anywhere}
.app h2{font-size:20px;border:0;padding:0;margin:32px 0 10px}.app h3{font-size:17px;margin:24px 0 8px}
.lead{max-width:65ch;margin:0 0 22px;color:var(--soft)}.helper,.empty{max-width:70ch;margin:6px 0 0;font-size:14.5px;color:var(--faint)}.empty{margin:12px 0}
.muted{color:var(--faint)}.tnote,.result-help,.score-scope,.reading-summary,.assumption-summary{max-width:70ch}.tnote{font-size:14.5px}
.back{margin:0 0 14px;font-size:14.5px}
.tabs{display:flex;flex-wrap:wrap;gap:0 24px;margin:0 0 26px;border-bottom:1px solid var(--rule)}
.app .tabs a{padding:9px 0;margin-bottom:-1px;border-bottom:3px solid transparent;color:var(--soft);text-decoration:none}
.app .tabs a:hover{color:var(--ink);border-color:var(--rule)}.app .tabs a[aria-current=page]{color:var(--ink);font-weight:600;border-color:var(--accent)}
form{margin:0 0 24px}label{display:block;margin:0 0 5px;font-weight:600;font-size:15px}
input[type=text],select,textarea{width:100%;min-height:44px;padding:9px 11px;font:1rem var(--sans);color:var(--ink);background:var(--panel);border:1px solid var(--edge);border-radius:4px}
textarea{font:14px/1.7 var(--mono);resize:vertical;white-space:pre;overflow-x:auto}::placeholder{color:var(--faint);opacity:1}
button,.app .button{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:9px 18px;border:1px solid var(--accent);border-radius:4px;background:var(--accent);color:var(--on-accent);font:600 1rem var(--sans);text-decoration:none;cursor:pointer}
button:hover,.app .button:hover{background:var(--hover);border-color:var(--hover);color:var(--on-accent)}
.app .button.secondary{background:transparent;color:var(--accent)}.app .button.secondary:hover{background:var(--mark);color:var(--hover)}
.actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:18px 0}
.search-line{display:flex;gap:10px;max-width:660px}.search-line input{min-width:0}
.suggest-box{display:block;position:relative;flex:1;min-width:0}
.suggest{position:absolute;z-index:3;inset:calc(100% + 4px) 0 auto;max-height:min(420px,60vh);overflow-y:auto;margin:0;padding:4px 0;list-style:none;background:var(--panel);border:1px solid var(--edge);border-radius:4px;box-shadow:0 6px 18px #0003}
.suggest li{padding:9px 12px;cursor:pointer;overflow-wrap:anywhere}.suggest li:hover,.suggest li[aria-selected=true]{background:var(--mark)}
.suggest b{display:block;font-weight:600}.suggest span{font-size:14px;color:var(--faint)}
.search-form .helper{margin-top:8px}
.steps{max-width:65ch;padding-left:22px}.steps li{margin:0 0 8px}
.rows{display:grid;gap:0;border-top:1px solid var(--rule)}.app .hit{display:block;padding:13px 8px;border-bottom:1px solid var(--rule);color:var(--ink);text-decoration:none}
.app .hit:hover{background:var(--panel)}.app .hit b,.app .hit strong{color:var(--accent)}.hit .w{display:block;margin-top:2px;font-size:14.5px;color:var(--faint)}
.panel,.form-panel{padding:20px 22px;margin:0 0 22px;background:var(--panel);border:1px solid var(--rule);border-radius:6px}.app .panel h2,.app .form-panel h2{margin-top:0}
.fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 20px;margin:0 0 16px}
fieldset{min-width:0;margin:0 0 18px;padding:16px 20px;background:var(--panel);border:1px solid var(--rule);border-radius:6px}legend{padding:0 6px;font-weight:600}
details{margin:16px 0;padding:0;border:0;background:transparent}summary{min-height:44px;padding:10px 0;color:var(--accent);cursor:pointer}summary:hover{color:var(--hover)}
.form-panel details,fieldset details,.caution details,.app th details,.app td details{margin:0 0 6px}.app .caution details{margin:0}
.notice,.gate,.caution,.note,.stability{padding:12px 16px;margin:14px 0;background:var(--panel);border:1px solid var(--rule);border-left:4px solid var(--cond);border-radius:4px;font-size:15px;color:var(--ink)}
.gate{border-left-color:var(--avoid)}.stability{border-left-color:var(--rule)}.notice p{margin:4px 0}.caution p{margin:6px 0}
.app .block{border:0;padding:0;margin:0}.app .verdict{display:block;margin:0 0 12px;padding:18px 22px;border:1px solid var(--rule);border-left:6px solid var(--vc);border-radius:6px}
.verdict .v{font-size:25px;margin-right:16px}.verdict .s{font:600 21px var(--sans);font-variant-numeric:tabular-nums}.verdict .n{display:block;margin-top:8px;font-size:15px}
.app .verdict .review-required{display:block;margin-top:6px;font:600 15px var(--sans)}
.verification li{margin:0 0 6px}
.working,.candidate{border-top:1px solid var(--rule)}
.app th{font:600 14px var(--sans);letter-spacing:0;text-transform:none;white-space:normal}.app td{font-size:15px}.app .meta,.app td.na{font:14px var(--sans);letter-spacing:0;text-transform:none}
.app table{border-radius:4px}.app td.n,.app th.n{font-family:var(--sans)}.app .bar{height:8px;border:0;border-radius:4px}.score-parts td{vertical-align:middle}.app .score-parts .bar i{background:var(--accent)}.score-parts td,.score-parts th{padding:9px 12px}.meter{width:34%}caption{padding:10px 12px;text-align:left;font-size:14.5px;color:var(--soft)}
pre{padding:16px;background:var(--panel);border:1px solid var(--rule);border-radius:4px;font:14px/1.7 var(--mono);overflow-wrap:anywhere}
.reading-facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px 24px;margin:20px 0;padding:16px 0;border-block:1px solid var(--rule)}
.reading-facts dt{font-size:14.5px;color:var(--soft)}.reading-facts dd{margin:2px 0 0;font-size:18px;font-weight:600;overflow-wrap:anywhere}
.term-list dt,.priority-list dt{margin-top:14px;font-weight:600}.term-list dd,.priority-list dd{max-width:70ch;margin:2px 0 0;color:var(--soft)}
.message{max-width:80ch;margin:6px 0 0;padding:16px 18px;font:1rem/1.6 var(--sans);white-space:pre-wrap;field-sizing:content}
.records{display:flex;flex-wrap:wrap;gap:4px 18px;margin:0;padding:0;list-style:none}.records li{padding:4px 0}
.supplier-questions{max-width:75ch;padding-left:24px}.supplier-questions>li{padding:12px 0;border-bottom:1px solid var(--rule)}.supplier-questions>li>p{margin:0}.supplier-questions details{margin:0}
.src,.sources,.subject{overflow-wrap:anywhere}
/* On a phone the menu is one row at the top, not a drawer to open. */
@media(max-width:760px){
 .side{position:relative;inset:auto;width:auto;padding:12px 14px 0;border-right:0;border-bottom:1px solid var(--rule)}.app .brand{display:inline-block;margin:0 0 4px;padding:0 4px;font-size:19px}
 .theme{right:20px;top:16px}
 .side nav{display:flex;justify-content:space-between;gap:2px}.side nav a{padding:10px 5px;margin:0;font-size:15px;border-radius:0;border-bottom:3px solid transparent}.side nav a span{display:none}
 .side nav a[aria-current=page]{background:none;border-color:var(--accent)}
 .workspace{margin:0}.app .wrap{padding:22px 18px 6px}footer{padding:14px 18px 26px}.app h1{font-size:25px}
 .fields,.reading-facts{grid-template-columns:1fr}.search-line{flex-direction:column}.panel,.form-panel,fieldset{padding:16px}.app .verdict{padding:15px 16px}.tabs{gap:0 18px}
}
/* Links in small type get a full-height touch target on small screens. */
@media(max-width:700px){
 .helper a,footer a,.empty a,.tnote a,.back a{display:inline-block;min-height:24px;line-height:24px}
}
@media print{.side,.tabs,.back,.actions,form,details:has(form),.skip{display:none!important}.workspace{margin:0}.app .wrap,footer{max-width:none;padding:0}
 .app{--field:#fff;--panel:#fff;--sunk:#eee;--rule:#aaa;--ink:#111;--soft:#444;--faint:#555;--accent:#111;--prefer:#176145;--cond:#805600;--avoid:#9a2424;background:#fff;color:#111}}
"""
