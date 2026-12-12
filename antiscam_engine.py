"""Scam-detection engine for CyberBot.

Pure logic: it imports no Discord code, opens no database and makes no network
requests, so it can be unit-tested and run from the command line:

    python antiscam_engine.py "free nitro for everyone https://dlscord-gift.xyz/claim"

It answers one question per message: "which scam signals are in here, and how
sure are we?" It never decides what happens to anyone. Scoring and punishment
live in antiscam_scoring.py and antiscam.py.

Confidence tiers
    confirmed  the link is on a malicious list, or the sender is blacklisted
    high       strong, multi-signal evidence (lookalike domain, credential request...)
    potential  worth a human look, never punished automatically
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

# ------------------------------------------------------------------------------
# Confidence tiers and categories
# ------------------------------------------------------------------------------
CONF_NONE = "none"
CONF_POTENTIAL = "potential"
CONF_HIGH = "high"
CONF_CONFIRMED = "confirmed"
CONF_ORDER = {CONF_NONE: 0, CONF_POTENTIAL: 1, CONF_HIGH: 2, CONF_CONFIRMED: 3}

CAT_MALICIOUS_LINK = "malicious_link"
CAT_BLACKLISTED_USER = "blacklisted_user"
CAT_SUSPICIOUS_LINK = "suspicious_link"
CAT_LOOKALIKE = "lookalike_domain"
CAT_SHORTENED = "shortened_url"
CAT_REDIRECT = "suspicious_redirect"
CAT_GIVEAWAY = "fake_giveaway"
CAT_NITRO = "free_nitro"
CAT_CRYPTO = "crypto_scam"
CAT_INVESTMENT = "investment_scam"
CAT_IMPERSONATION = "impersonation"
CAT_VERIFICATION = "account_verification"
CAT_CREDENTIALS = "credential_request"
CAT_QR = "qr_scam"
CAT_FILE = "malicious_file"
CAT_SOCIAL = "social_engineering"
CAT_REPEAT = "repeated_message"
CAT_DISTRIBUTION = "link_distribution"
CAT_BYPASS = "filter_bypass"
CAT_REPEAT_AD = "repeated_scam_ad"

CATEGORY_LABELS = {
    CAT_MALICIOUS_LINK: "Known malicious link",
    CAT_BLACKLISTED_USER: "Blacklisted user",
    CAT_SUSPICIOUS_LINK: "Suspicious link",
    CAT_LOOKALIKE: "Lookalike domain",
    CAT_SHORTENED: "Shortened URL",
    CAT_REDIRECT: "Suspicious redirect",
    CAT_GIVEAWAY: "Fake giveaway",
    CAT_NITRO: "Free Nitro scam",
    CAT_CRYPTO: "Crypto scam",
    CAT_INVESTMENT: "Investment scam",
    CAT_IMPERSONATION: "Impersonation",
    CAT_VERIFICATION: "Account verification scam",
    CAT_CREDENTIALS: "Credential request",
    CAT_QR: "QR code scam",
    CAT_FILE: "Dangerous file",
    CAT_SOCIAL: "Social engineering",
    CAT_REPEAT: "Repeated suspicious message",
    CAT_DISTRIBUTION: "Link distribution",
    CAT_BYPASS: "Filter bypass attempt",
    CAT_REPEAT_AD: "Repeated scam advertising",
}
ALL_CATEGORIES = tuple(CATEGORY_LABELS)

# A message that trips both of these is one scam, not two.
SUPPRESSES = {CAT_NITRO: {CAT_GIVEAWAY}}


@dataclass(frozen=True)
class Finding:
    category: str
    confidence: str
    reason: str
    detail: Tuple[Tuple[str, str], ...] = ()

    def detail_dict(self) -> dict:
        return dict(self.detail)


def _finding(category: str, confidence: str, reason: str, **detail) -> Finding:
    return Finding(category, confidence, reason, tuple(sorted((k, str(v)) for k, v in detail.items())))


@dataclass
class Analysis:
    findings: List[Finding] = field(default_factory=list)
    domains: Tuple[str, ...] = ()       # untrusted registrable domains found in the message
    obfuscated: bool = False
    quoted_sample: bool = False         # a defanged sample inside a warning, not a live link
    fingerprint: str = ""
    has_link: bool = False

    @property
    def top(self) -> str:
        best = CONF_NONE
        for f in self.findings:
            if CONF_ORDER[f.confidence] > CONF_ORDER[best]:
                best = f.confidence
        return best

    def categories(self) -> Tuple[str, ...]:
        return tuple(dict.fromkeys(f.category for f in self.findings))


# ------------------------------------------------------------------------------
# Reference data (kept short on purpose: lists go stale, patterns and logic do not)
# ------------------------------------------------------------------------------
BRANDS: Dict[str, Set[str]] = {
    "discord": {"discord.com", "discordapp.com", "discord.gg", "discord.gift", "discord.gifts", "discord.media",
                "discord.new", "discord.dev", "discordapp.net", "discordstatus.com", "dis.gd", "discord.co"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com", "steam.com", "valvesoftware.com"},
    "roblox": {"roblox.com", "rbxcdn.com"},
    "epicgames": {"epicgames.com", "unrealengine.com", "fortnite.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "binance": {"binance.com", "binance.us"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "google": {"google.com", "youtube.com", "youtu.be", "gmail.com", "goo.gle"},
    "microsoft": {"microsoft.com", "live.com", "xbox.com", "office.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "twitter": {"twitter.com", "x.com", "t.co"},
    "instagram": {"instagram.com"},
    "tiktok": {"tiktok.com"},
    "netflix": {"netflix.com"},
    "spotify": {"spotify.com"},
    "telegram": {"telegram.org", "t.me"},
    "whatsapp": {"whatsapp.com"},
    "facebook": {"facebook.com", "fb.com"},
    "twitch": {"twitch.tv"},
}
# Words a lookalike label is compared against (first entry is the main one).
BRAND_TOKENS: Dict[str, Tuple[str, ...]] = {
    "steam": ("steamcommunity", "steampowered", "steam"),
}

TRUSTED_EXTRA = {
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "wikipedia.org", "reddit.com", "redd.it",
    "imgur.com", "tenor.com", "giphy.com", "stackoverflow.com", "python.org", "pypi.org", "npmjs.com",
    "cloudflare.com", "wikimedia.org", "amazon.com", "twimg.com", "ytimg.com", "docs.python.org",
    "discordpy.readthedocs.io", "readthedocs.io", "mozilla.org", "anthropic.com", "claude.ai",
}
TRUSTED_DOMAINS: Set[str] = set().union(*BRANDS.values()) | TRUSTED_EXTRA

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly", "buff.ly", "t.ly",
    "tiny.cc", "rebrand.ly", "bit.do", "v.gd", "s.id", "soo.gd", "clck.ru", "shorte.st", "adf.ly", "lnkd.in",
    "tr.ee", "urlz.fr", "qr.ae", "l.ead.me", "snip.ly", "short.io", "linktr.ee.invalid",
}

# Sites where anyone can host a page: the registrable domain includes the user's label.
PUBLIC_SUFFIXES = {
    "github.io", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com", "web.app", "firebaseapp.com",
    "glitch.me", "repl.co", "replit.app", "blogspot.com", "weebly.com", "wixsite.com", "notion.site",
    "workers.dev", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "onrender.com", "fly.dev", "surge.sh",
    "000webhostapp.com", "myshopify.com", "carrd.co", "webflow.io", "framer.app", "gitbook.io", "my.canva.site",
}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne"}

RISKY_TLDS = {
    "xyz", "top", "click", "live", "site", "online", "icu", "buzz", "cfd", "sbs", "lol", "rest", "gq", "tk",
    "ml", "cf", "ga", "monster", "quest", "cyou", "cam", "bond", "vip", "link", "zip", "mov", "fit", "shop",
}
# Without "http(s)://" only these endings count as a domain ("main.py" or "notes.md" are files).
BARE_TLDS = {
    "com", "net", "org", "io", "gg", "gift", "gifts", "co", "me", "tv", "app", "dev", "info", "biz", "us", "uk",
    "de", "fr", "es", "it", "nl", "pl", "br", "in", "jp", "kr", "au", "ca", "eu", "ru", "ua", "tr", "ai", "ly",
    "to", "ws", "cc", "pro", "one", "club", "store", "tech", "cloud", "website", "space", "fun", "work", "life",
    "world", "today", "news", "media", "games", "game", "run", "page", "gle", "new", "link",
} | RISKY_TLDS - {"zip", "mov"}

SCAM_WORDS_STRONG = (
    "nitro", "claim", "verif", "login", "signin", "airdrop", "promo", "reward", "bonus", "giveaway", "wallet",
    "redeem", "support", "secur", "appeal", "unban", "prize", "partner", "giftcard",
)
SCAM_WORDS_WEAK = {"free", "gift", "gifts", "drop", "drops", "mod", "auth", "cash", "earn", "event", "staff", "account"}

DANGEROUS_EXT = {
    "exe", "scr", "bat", "cmd", "com", "msi", "jar", "vbs", "vbe", "jse", "wsf", "ps1", "lnk", "hta", "dll",
    "apk", "iso", "pif", "reg", "msix", "appx", "cpl", "application", "gadget",
}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "mp4", "mp3", "zip"}
ARCHIVE_EXT = {"zip", "rar", "7z", "tar", "gz"}

# ------------------------------------------------------------------------------
# Text normalisation
# ------------------------------------------------------------------------------
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­᠎⁢⁣"), None)
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j", "ԁ": "d",
    "ɡ": "g", "ӏ": "l", "һ": "h", "ν": "v", "ο": "o", "α": "a", "ρ": "p", "τ": "t", "υ": "u", "ɑ": "a", "ⅼ": "l",
    "ı": "i", "ĸ": "k", "ɩ": "i", "ᴅ": "d", "ƅ": "b", "ԛ": "q", "ԝ": "w", "ᴏ": "o", "ᴄ": "c", "ꜱ": "s",
})
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})

_DEFANG_BRACKET = re.compile(r"\s*[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]\s*", re.I)
_DEFANG_SCHEME = re.compile(r"\bh(?:xx|\*\*|\.\.)p(s?)(?=\s*(?:://|:\\\\|\[:\]))", re.I)
_DOT_WORD = re.compile(
    r"\b([a-z0-9-]{2,})\s+(?:dot|\(dot\))\s+(com|net|org|gg|gift|xyz|io|app|me|co|top|click|live|site|online|info|"
    r"shop|store|tv|ly|us|uk|de)\b", re.I)
_WARNING_RE = re.compile(
    r"\b(scam(?:s|mer|mers|med)?|phishing|fake|fraud|beware|warning|do ?n[o']?t click|don'?t click|never click|"
    r"stay safe|stay away|be careful|reported|report (?:it|this)|malicious|blacklist|spotted|avoid)\b", re.I)


def normalize_text(text: str) -> Tuple[str, bool, bool]:
    """Returns (clean text, was it obfuscated, was it defanged with brackets or hxxp)."""
    original = text or ""
    cleaned = unicodedata.normalize("NFKC", original)
    zero = any(ord(c) in _ZERO_WIDTH for c in cleaned)
    cleaned = cleaned.translate(_ZERO_WIDTH)
    defanged = bool(_DEFANG_BRACKET.search(cleaned) or _DEFANG_SCHEME.search(cleaned))
    cleaned = _DEFANG_SCHEME.sub(lambda m: "http" + m.group(1), cleaned)
    cleaned = _DEFANG_BRACKET.sub(".", cleaned)
    dotted = _DOT_WORD.sub(r"\1.\2", cleaned)
    defanged = defanged or dotted != cleaned
    return dotted, zero or defanged, defanged


def skeleton(label: str) -> str:
    """A comparison form where look-alike characters collapse: 'dІscоrd' and 'd1scord' both become 'discord'."""
    s = unicodedata.normalize("NFKC", label).lower().translate(_HOMOGLYPHS)
    s = s.replace("rn", "m").replace("vv", "w")
    s = s.translate(_LEET)
    return re.sub(r"[^a-z]", "", s).replace("l", "i")


# ------------------------------------------------------------------------------
# Links
# ------------------------------------------------------------------------------
_URL_RE = re.compile(
    r"(?:(?:https?|ftp)://)?"
    r"(?:[^\s/?#@<>\"']{1,64}@)?"
    r"(?:(?:[a-z0-9¡-￿](?:[a-z0-9¡-￿-]{0,61}[a-z0-9¡-￿])?\.)+"
    r"(?:[a-z¡-￿]{2,24}|xn--[a-z0-9-]{2,59})|\d{1,3}(?:\.\d{1,3}){3})"
    r"(?::\d{2,5})?(?:[/?#][^\s<>\"']*)?", re.I)
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
_MASKED_RE = re.compile(r"\[([^\]\n]{3,200})\]\(\s*<?(https?://[^)\s>]+)>?\s*\)", re.I)
_REDIRECT_PARAM = re.compile(
    r"(?:^|[?&])(?:url|u|redirect|redirect_uri|redir|next|goto|dest|destination|continue|return|returnurl|target|"
    r"link|to)=(?:https?:|//|[a-z0-9-]+\.[a-z]{2,}(?:/|$))", re.I)
_TRAILING = ".,;:!?)]}'\"*_~|>"


@dataclass(frozen=True)
class LinkInfo:
    raw: str
    host: str               # ascii (punycode) form
    unicode_host: str
    registrable: str
    labels_before: Tuple[str, ...]   # subdomain labels
    path: str
    query: str
    userinfo: str
    has_scheme: bool
    is_ip: bool


def registrable_domain(host: str) -> Tuple[str, Tuple[str, ...]]:
    """(registrable domain, subdomain labels). Small built-in suffix table, no external dependency."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host, ()
    last_two = ".".join(labels[-2:])
    if last_two in PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:]), tuple(labels[:-3])
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL and len(labels) >= 3:
        return ".".join(labels[-3:]), tuple(labels[:-3])
    return last_two, tuple(labels[:-2])


def _decode_host(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except (UnicodeError, ValueError):
        return host


def parse_link(raw: str) -> Optional[LinkInfo]:
    has_scheme = bool(_SCHEME_RE.match(raw))
    rest = _SCHEME_RE.sub("", raw, count=1)
    cut = re.search(r"[/?#]", rest)
    authority, tail = (rest[: cut.start()], rest[cut.start():]) if cut else (rest, "")
    userinfo, _, hostport = authority.rpartition("@")
    host = re.sub(r":\d+$", "", hostport).strip(".").lower()
    if not host or "." not in host:
        return None
    unicode_host = host
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))
    tld = host.rsplit(".", 1)[-1]
    if not is_ip and not has_scheme and tld not in BARE_TLDS and not tld.startswith("xn--"):
        return None
    if is_ip and not has_scheme:
        return None
    path, _, query = tail.partition("?")
    query = query.split("#", 1)[0]
    registrable, subs = (host, ()) if is_ip else registrable_domain(host)
    return LinkInfo(raw, host, _decode_host(host), registrable, subs, path.split("#", 1)[0], query,
                    userinfo, has_scheme, is_ip)


def extract_links(text: str) -> List[LinkInfo]:
    links, seen = [], set()
    for m in _URL_RE.finditer(text):
        if m.start() > 0 and text[m.start() - 1] == "@" and not _SCHEME_RE.match(m.group(0)):
            continue  # an e-mail address, not a link
        raw = m.group(0).rstrip(_TRAILING)
        info = parse_link(raw)
        if info is None or info.raw in seen:
            continue
        seen.add(info.raw)
        links.append(info)
        if len(links) >= 15:
            break
    return links


# ------------------------------------------------------------------------------
# Domain checks
# ------------------------------------------------------------------------------
Lookup = Callable[[str], Optional[str]]   # domain -> "malicious" | "suspicious" | "safe" | None


def lookup_chain(link: LinkInfo, lookup: Optional[Lookup]) -> Optional[str]:
    """Checks the full host, then each parent, then the registrable domain."""
    if lookup is None:
        return None
    parts = link.host.split(".")
    for i in range(len(parts) - 1):
        found = lookup(".".join(parts[i:]))
        if found:
            return found
    return None


def _transposed_or_off_by_one(a: str, b: str) -> bool:
    """True if a is b with one letter dropped, doubled or two neighbours swapped (not substituted)."""
    if a == b:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
    if abs(len(a) - len(b)) != 1:
        return False
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return any(longer[:i] + longer[i + 1:] == shorter for i in range(len(longer)))


def _has_scam_word(label_raw: str, extra: str) -> bool:
    if any(w in extra for w in SCAM_WORDS_STRONG):
        return True
    parts = set(re.split(r"[^a-z]+", label_raw.lower()))
    return bool(parts & SCAM_WORDS_WEAK)


def _mixed_script(label: str) -> bool:
    scripts = set()
    for ch in label:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split(" ")[0])
            except ValueError:
                pass
    return len(scripts & {"LATIN", "CYRILLIC", "GREEK"}) > 1


def check_lookalike(link: LinkInfo) -> Optional[Finding]:
    reg = link.registrable
    if link.is_ip or reg in TRUSTED_DOMAINS:
        return None
    sld = reg.split(".")[0]
    tld = reg.rsplit(".", 1)[-1]
    unicode_label = _decode_host(sld) if sld.startswith("xn--") else sld
    skel = skeleton(unicode_label)
    homoglyphs_used = not unicode_label.isascii() or _mixed_script(unicode_label)

    for brand, official in BRANDS.items():
        for token in BRAND_TOKENS.get(brand, (brand,)):
            if len(token) < 5:
                continue
            token = token.replace("l", "i")
            if skel == token:
                if unicode_label != token or homoglyphs_used or tld in RISKY_TLDS:
                    return _finding(CAT_LOOKALIKE, CONF_HIGH, f"Imitates {brand}: {link.unicode_host}",
                                    domain=reg, brand=brand)
                continue
            if token in skel:
                extra = skel.replace(token, "", 1)
                if _has_scam_word(unicode_label, extra) or (tld in RISKY_TLDS and extra):
                    return _finding(CAT_LOOKALIKE, CONF_HIGH, f"{brand} name combined with a lure word: {reg}",
                                    domain=reg, brand=brand)
                continue
            if len(token) >= 7 and _transposed_or_off_by_one(skel, token):
                return _finding(CAT_LOOKALIKE, CONF_HIGH, f"Looks like a typo of {brand}: {reg}",
                                domain=reg, brand=brand)
    # Brand used as a subdomain of an unrelated site, e.g. d1scord.gift-claim.com
    for label in link.labels_before:
        sub = skeleton(_decode_host(label) if label.startswith("xn--") else label)
        for brand in BRANDS:
            for token in BRAND_TOKENS.get(brand, (brand,)):
                token = token.replace("l", "i")
                if len(token) >= 5 and sub == token:
                    strong = tld in RISKY_TLDS or _has_scam_word(unicode_label, skel)
                    return _finding(CAT_LOOKALIKE, CONF_HIGH if strong else CONF_POTENTIAL,
                                    f"Uses the {brand} name as a subdomain of {reg}", domain=reg, brand=brand)
    # Official domain buried inside an unrelated host, e.g. discord.com.verify-user.xyz
    for brand, official in BRANDS.items():
        for domain in official:
            if "." in domain and link.host != domain and not link.host.endswith("." + domain) \
                    and re.search(r"(?:^|\.)" + re.escape(domain) + r"(?:\.|$)", link.host):
                return _finding(CAT_LOOKALIKE, CONF_HIGH, f"Contains {domain} but belongs to {reg}",
                                domain=reg, brand=brand)
    if _mixed_script(unicode_label):
        return _finding(CAT_LOOKALIKE, CONF_HIGH, f"Mixes alphabets to disguise the name: {link.unicode_host}", domain=reg)
    return None


def analyze_link(link: LinkInfo, lookup: Optional[Lookup]) -> Tuple[List[Finding], bool]:
    """Findings for one link, and whether the link counts as trusted."""
    found = lookup_chain(link, lookup)
    if found == "safe":
        return [], True
    if found == "malicious":
        return [_finding(CAT_MALICIOUS_LINK, CONF_CONFIRMED, f"On a malicious-domain list: {link.registrable}",
                         domain=link.registrable)], False
    findings: List[Finding] = []
    if found == "suspicious":
        findings.append(_finding(CAT_SUSPICIOUS_LINK, CONF_POTENTIAL, f"Flagged as suspicious: {link.registrable}",
                                 domain=link.registrable))
    trusted = link.registrable in TRUSTED_DOMAINS
    if trusted and not link.userinfo:
        return findings, True

    if link.userinfo and re.search(r"[a-z0-9-]+\.[a-z]{2,}", link.userinfo, re.I):
        findings.append(_finding(CAT_SUSPICIOUS_LINK, CONF_HIGH,
                                 f"Shows a fake address before the real host ({link.userinfo}@{link.host})",
                                 domain=link.registrable))
    look = check_lookalike(link)
    if look:
        findings.append(look)
    if link.registrable in SHORTENERS or link.host in SHORTENERS:
        findings.append(_finding(CAT_SHORTENED, CONF_POTENTIAL, f"URL shortener hides the destination: {link.host}",
                                 domain=link.registrable))
    if _REDIRECT_PARAM.search(unquote(link.query)):
        findings.append(_finding(CAT_REDIRECT, CONF_POTENTIAL, f"Redirects elsewhere through its address: {link.host}",
                                 domain=link.registrable))
    if link.is_ip:
        findings.append(_finding(CAT_SUSPICIOUS_LINK, CONF_POTENTIAL, f"Link points to a bare IP address: {link.host}",
                                 domain=link.host))
    ext = link.path.rsplit(".", 1)[-1].lower() if "." in link.path.rsplit("/", 1)[-1] else ""
    if ext in DANGEROUS_EXT:
        findings.append(_finding(CAT_FILE, CONF_POTENTIAL, f"Link downloads a .{ext} program: {link.host}",
                                 domain=link.registrable))
    return findings, False


def check_masked_links(text: str) -> List[Finding]:
    """[https://discord.com](https://evil.xyz): the text promises one site and the link goes to another."""
    out = []
    for m in _MASKED_RE.finditer(text):
        shown = extract_links(m.group(1))
        target = parse_link(re.sub(r"^<|>$", "", m.group(2)))
        if not shown or target is None:
            continue
        if all(s.registrable != target.registrable for s in shown):
            conf = CONF_HIGH if shown[0].registrable in TRUSTED_DOMAINS else CONF_POTENTIAL
            out.append(_finding(CAT_SUSPICIOUS_LINK, conf,
                                f"Link text says {shown[0].registrable} but goes to {target.registrable}",
                                domain=target.registrable))
    return out


# ------------------------------------------------------------------------------
# Message patterns (several independent signals must agree)
# ------------------------------------------------------------------------------
def _rx(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.I | re.S)


@dataclass(frozen=True)
class Rule:
    category: str
    groups: Dict[str, "re.Pattern[str]"]
    required: Tuple[str, ...]
    min_groups: int
    high_groups: int
    label: str
    needs_attachment_or_link: bool = False


_NEGATION = re.compile(r"\b(never|don'?t|do not|dont|shouldn'?t|should not|not to|stop|won'?t|will never|no one should)\b",
                       re.I)

RULES: Tuple[Rule, ...] = (
    Rule(CAT_NITRO, {
        "bait": _rx(r"\b(?:free\s+nitro|nitro\s+(?:gift|giveaway|for\s+free|drop|promo)|"
                    r"(?:claim|get|receive|redeem)\s+(?:your\s+|a\s+)?(?:free\s+)?(?:discord\s+)?nitro|"
                    r"\d+\s*months?\s+(?:of\s+)?(?:discord\s+)?nitro)\b"),
        "cta": _rx(r"\b(?:click|claim|redeem|scan|join|visit|go\s+to|check|link|dm\s+me|sign\s*(?:in|up)|login|"
                   r"verify|first\s+\d+|hurry|limited|expires?)\b"),
    }, ("bait",), 2, 2, "Offers free Nitro and pushes you to act"),
    Rule(CAT_GIVEAWAY, {
        "giveaway": _rx(r"\b(?:giveaway|give-away|giving\s+away|gifting|free\s+gifts?|you(?:'ve|\s+have)?\s+(?:been\s+selected|won)|"
                        r"congratulations|winner|raffle|airdrop)\b"),
        "reward": _rx(r"\b(?:nitro|steam\s+(?:gift|wallet|card)|gift\s*cards?|robux|v-?bucks|skins?|cs2|csgo|iphone|"
                      r"ps5|playstation|xbox|paypal|\$\s?\d{2,}|\d{2,}\s?(?:usd|eur|\$|€))\b|[$€]\s?\d{2,}"),
        "cta": _rx(r"\b(?:click|claim|redeem|dm\s+me|join|scan|sign\s*up|register|visit|go\s+to|check\s+(?:it\s+)?out|"
                   r"link\s+(?:in|below)|react)\b"),
        "urgency": _rx(r"\b(?:hurry|limited|expires?|only\s+today|last\s+chance|first\s+\d+|right\s+now|asap|"
                       r"ends?\s+(?:in|soon)|few\s+(?:left|spots))\b"),
    }, ("giveaway", "reward"), 3, 4, "Giveaway wording with a reward and a call to act"),
    Rule(CAT_CRYPTO, {
        "crypto": _rx(r"\b(?:crypto|bitcoin|btc|eth(?:ereum)?|usdt|binance|coinbase|metamask|trust\s?wallet|"
                      r"airdrop|presale|nft|mint|staking|token)\b"),
        "promise": _rx(r"\b(?:guaranteed|risk[- ]free|double\s+your|10x|100x|passive\s+income|"
                       r"\d{2,4}\s?%\s?(?:profit|returns?|roi|daily|weekly)|make\s+\$?\d+|earn\s+\$?\d+)\b"),
        "cta": _rx(r"\b(?:dm\s+me|message\s+me|contact|click|join|invest|deposit|connect\s+(?:your\s+)?wallet|claim)\b"),
    }, ("crypto", "promise"), 3, 3, "Crypto offer with guaranteed returns"),
    Rule(CAT_INVESTMENT, {
        "claim": _rx(r"\b(?:i|we)\s+(?:made|earned|turned|got|profited)\s+\$?[\d,]+\s?(?:k|usd|dollars)?"
                     r".{0,40}\b(?:days?|hours?|weeks?|trading|invest)"),
        "cta": _rx(r"\b(?:dm|message|text|contact)\s+me\s+(?:to|if|for)\b.{0,40}"
                   r"\b(?:invest|trade|learn|earn|make\s+money|profit|mentor)"),
        "terms": _rx(r"\b(?:trading|investment|forex)\s+(?:mentor|coach|expert|manager|signals?)\b|\bbinary\s+options\b"),
    }, (), 2, 3, "Investment pitch promising quick profit"),
    Rule(CAT_IMPERSONATION, {
        "claim": _rx(r"\b(?:i(?:\s+am|'m)|this\s+is|we\s+are|official)\b.{0,30}\b(?:discord|steam|roblox|epic\s+games|"
                     r"paypal|binance|coinbase|microsoft|apple|google|tiktok|instagram|youtube|twitter)\b.{0,20}\b"
                     r"(?:staff|support|employee|moderator|admin|team|representative|agent|security|trust\s*(?:&|and)\s*safety|"
                     r"helpdesk)\b|\b(?:discord|steam|roblox)\s+(?:staff|support|moderator|admin)\s+(?:here|member|speaking)\b"),
        "threat": _rx(r"\b(?:account|server|profile).{0,30}\b(?:reported|flagged|suspended|banned|disabled|terminated|"
                      r"deleted|compromised|violat\w+|restricted|limited)\b"),
        "action": _rx(r"\b(?:verify|confirm|appeal|restore|re-?activate|unlock|login|log\s+in|sign\s+in|click|scan|"
                      r"contact|dm|within\s+\d+\s*(?:hours?|hrs?|days?|minutes?))\b"),
    }, ("claim",), 1, 2, "Claims to be platform staff"),
    Rule(CAT_VERIFICATION, {
        "threat": _rx(r"\byour\s+(?:account|profile|server|access)\b.{0,40}\b(?:reported|flagged|suspended|banned|"
                      r"disabled|terminated|compromised|restricted|limited|at\s+risk|will\s+be\s+(?:deleted|removed))\b"),
        "action": _rx(r"\b(?:verify|verification|confirm|appeal|restore|re-?activate|unlock|log\s*in|sign\s*in|click|"
                      r"scan|within\s+\d+\s*(?:hours?|hrs?|days?|minutes?))\b"),
    }, ("threat", "action"), 2, 2, "Threatens your account unless you verify"),
    Rule(CAT_CREDENTIALS, {
        "ask": _rx(r"\b(?:send|give|tell|share|provide|enter|type|paste|dm|text|show)(?:\s+me)?(?:\s+(?:your|ur|the))?\s+"
                   r"(?:password|passcode|login|credentials?|token|2fa|two[- ]factor|verification\s+code|authenticator|"
                   r"otp|seed\s+phrase|recovery\s+phrase|private\s+key|backup\s+codes?|pin)\b|"
                   r"\bwhat(?:'s|\s+is)\s+your\s+(?:password|2fa|token|seed\s+phrase|verification\s+code)\b"),
    }, ("ask",), 1, 1, "Asks for a password, token or code"),
    Rule(CAT_QR, {
        "qr": _rx(r"\b(?:scan|use)\b.{0,25}\bqr(?:\s?code)?\b"),
        "context": _rx(r"\b(?:verify|verification|log\s*in|confirm|authenticate|account|discord|steam|nitro|claim|wallet)\b"),
    }, ("qr",), 2, 2, "Asks you to scan a QR code to verify an account", needs_attachment_or_link=True),
    Rule(CAT_SOCIAL, {
        "ask": _rx(r"\b(?:vote|help)\s+(?:for\s+)?(?:my|our)\s+(?:friend|brother|sister|cousin|team|son|daughter|kid)\b|"
                   r"\b(?:check|try|test|play|download|look\s+at)\s+(?:out\s+)?(?:my|our|this)\s+(?:new\s+)?"
                   r"(?:game|project|bot|app|skins?|mod|clip|video|photos?)\b"),
        "pretext": _rx(r"\b(?:accidentally|mistakenly)\s+(?:reported|banned|sent|deleted|blocked)\b|"
                       r"\bmy\s+(?:account|friend'?s?\s+account)\s+(?:got|was|has\s+been)\s+(?:hacked|banned|stolen)\b|"
                       r"\b(?:leaving|quitting|deleting)\s+(?:this\s+)?(?:server|discord)\b"),
    }, ("ask",), 1, 2, "Pushes a link with a personal pretext", needs_attachment_or_link=True),
)

_CTA_STRONG = {CAT_NITRO, CAT_GIVEAWAY}


def _negated(text: str, start: int) -> bool:
    return bool(_NEGATION.search(text[max(0, start - 45):start]))


def evaluate_rules(lower: str, has_link: bool, has_attachment: bool, downgrade: bool) -> List[Finding]:
    out: List[Finding] = []
    for rule in RULES:
        matched, first_start = [], None
        for name, rx in rule.groups.items():
            m = rx.search(lower)
            if m:
                if rule.category == CAT_CREDENTIALS and _negated(lower, m.start()):
                    continue
                matched.append(name)
                first_start = m.start() if first_start is None else min(first_start, m.start())
        if not matched or any(r not in matched for r in rule.required) or len(matched) < rule.min_groups:
            continue
        if rule.needs_attachment_or_link and not (has_link or has_attachment):
            continue
        high = len(matched) >= rule.high_groups or (has_link and rule.category in _CTA_STRONG)
        if rule.category == CAT_CREDENTIALS:
            high = True
        if downgrade and high and rule.category != CAT_CREDENTIALS:
            high = False
        out.append(_finding(rule.category, CONF_HIGH if high else CONF_POTENTIAL, rule.label,
                            signals="+".join(matched)))
    return out


# ------------------------------------------------------------------------------
# Your own words and lists (antiscam_custom.txt and ANTISCAM_* variables; see antiscam_custom.py)
# ------------------------------------------------------------------------------
_BASE = {
    "trusted": set(TRUSTED_DOMAINS), "shorteners": set(SHORTENERS), "risky": set(RISKY_TLDS), "bare": set(BARE_TLDS),
    "public": set(PUBLIC_SUFFIXES), "danger": set(DANGEROUS_EXT), "words": tuple(SCAM_WORDS_STRONG),
}
CUSTOM_PHRASES: List[Tuple[str, str, "re.Pattern[str]", str]] = []
CUSTOM_PROBLEMS: List[str] = []


def reload_custom(env=None, path=None) -> List[str]:
    """(Re)reads the custom lists. Safe to call again; always starts from the built-in defaults. Returns problems found."""
    global SCAM_WORDS_STRONG
    import antiscam_custom
    custom = antiscam_custom.load(set(ALL_CATEGORIES), env, path)
    for live, key in ((TRUSTED_DOMAINS, "trusted"), (SHORTENERS, "shorteners"), (RISKY_TLDS, "risky"),
                      (BARE_TLDS, "bare"), (PUBLIC_SUFFIXES, "public"), (DANGEROUS_EXT, "danger")):
        live.clear()
        live.update(_BASE[key])
    TRUSTED_DOMAINS.update(custom.lists["trusted_domains"])
    SHORTENERS.update(custom.lists["shorteners"])
    RISKY_TLDS.update(custom.lists["risky_tlds"])
    BARE_TLDS.update(custom.lists["risky_tlds"])
    PUBLIC_SUFFIXES.update(custom.lists["public_suffixes"])
    DANGEROUS_EXT.update(custom.lists["dangerous_extensions"])
    SCAM_WORDS_STRONG = tuple(_BASE["words"]) + tuple(w for w in custom.lists["scam_words"] if w not in _BASE["words"])
    CUSTOM_PHRASES.clear()
    for category, confidence, phrase in custom.phrases:
        pattern = r"(?<![a-z0-9])" + r"\s+".join(re.escape(w) for w in phrase.split(" ")) + r"(?![a-z0-9])"
        CUSTOM_PHRASES.append((category, confidence, re.compile(pattern, re.I), phrase))
    CUSTOM_PROBLEMS[:] = custom.problems
    for problem in custom.problems:
        print("⚠️ anti-scam custom list:", problem)
    return list(custom.problems)


def check_custom_phrases(lower: str) -> List[Finding]:
    out = []
    for category, confidence, rx, phrase in CUSTOM_PHRASES:
        m = rx.search(lower)
        if m and not _negated(lower, m.start()):
            out.append(_finding(category, CONF_HIGH if confidence == "high" else CONF_POTENTIAL,
                                f"Contains your custom phrase: {phrase}", phrase=phrase))
    return out


def check_attachments(attachments: Sequence[Tuple[str, str]], lower: str) -> List[Finding]:
    out = []
    for name, ctype in attachments:
        n = (name or "").lower()
        if "‮" in n:
            out.append(_finding(CAT_FILE, CONF_HIGH, "File name uses a right-to-left override to hide its real type",
                                file=name))
            continue
        parts = n.rsplit(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in DANGEROUS_EXT:
            double = len(parts) >= 3 and parts[-2] in DOC_EXT
            out.append(_finding(CAT_FILE, CONF_HIGH if double else CONF_POTENTIAL,
                                f"{'Disguised ' if double else ''}.{ext} program attached: {name}", file=name))
        elif ext in ARCHIVE_EXT and re.search(r"\b(?:password|pass|pw)\s*[:=]", lower) and \
                re.search(r"\b(?:download|install|run|open|extract|unzip|crack|cheat|hack|generator|setup|free)\b", lower):
            out.append(_finding(CAT_FILE, CONF_POTENTIAL, f"Password-protected archive with install instructions: {name}",
                                file=name))
    return out


# ------------------------------------------------------------------------------
# The main entry point
# ------------------------------------------------------------------------------
reload_custom()


_FP_DIGITS = re.compile(r"\d+")
_FP_URL = re.compile(r"https?://\S+", re.I)
_FP_JUNK = re.compile(r"[^a-z0-9 ]")


def make_fingerprint(lower: str, links: Sequence[LinkInfo]) -> str:
    text = _FP_URL.sub(" ", lower)
    text = _FP_JUNK.sub("", _FP_DIGITS.sub("0", text))
    text = " ".join(text.split()) + "|" + ",".join(sorted(l.registrable for l in links))
    return hashlib.blake2b(text.encode(), digest_size=8).hexdigest()


MIN_TEXT = 12


def analyze(text: str, attachments: Sequence[Tuple[str, str]] = (), lookup: Optional[Lookup] = None) -> Analysis:
    """Everything the engine can tell about one message. Safe to call on any text."""
    text = (text or "")[:4000]
    norm, obfuscated, defanged = normalize_text(text)
    lower = norm.lower()
    result = Analysis(obfuscated=obfuscated)
    if len(lower.strip()) < MIN_TEXT and not attachments:
        return result

    warning = bool(_WARNING_RE.search(lower))
    result.quoted_sample = defanged and warning
    links = [] if result.quoted_sample else extract_links(norm)
    findings: List[Finding] = []
    untrusted: List[LinkInfo] = []
    for link in links:
        link_findings, trusted = analyze_link(link, lookup)
        findings.extend(link_findings)
        if not trusted:
            untrusted.append(link)
    if not result.quoted_sample:
        findings.extend(check_masked_links(norm))
    result.has_link = bool(untrusted)
    result.domains = tuple(dict.fromkeys(l.registrable for l in untrusted))
    result.fingerprint = make_fingerprint(lower, untrusted)

    has_attachment = any((ctype or "").startswith("image/") for _name, ctype in attachments)
    findings.extend(check_attachments(attachments, lower))

    if not result.quoted_sample:
        pattern_findings = evaluate_rules(lower, result.has_link, has_attachment, downgrade=warning and not result.has_link)
        pattern_findings.extend(check_custom_phrases(lower))
        link_signals = any(f.category in (CAT_LOOKALIKE, CAT_SHORTENED, CAT_REDIRECT, CAT_SUSPICIOUS_LINK, CAT_MALICIOUS_LINK)
                           for f in findings)
        if warning and not result.has_link:
            pattern_findings = [f for f in pattern_findings if f.category == CAT_CREDENTIALS]
        for f in pattern_findings:
            if f.confidence == CONF_POTENTIAL and link_signals and f.category != CAT_QR:
                f = Finding(f.category, CONF_HIGH, f.reason, f.detail)
            findings.append(f)

    present = {f.category for f in findings}
    drop = set().union(*(SUPPRESSES[c] for c in present if c in SUPPRESSES)) if present & set(SUPPRESSES) else set()
    unique: Dict[Tuple[str, str], Finding] = {}
    for f in findings:
        if f.category in drop:
            continue
        key = (f.category, f.detail_dict().get("domain", f.detail_dict().get("file", "")))
        prev = unique.get(key)
        if prev is None or CONF_ORDER[f.confidence] > CONF_ORDER[prev.confidence]:
            unique[key] = f
    result.findings = sorted(unique.values(), key=lambda f: -CONF_ORDER[f.confidence])
    return result


# ------------------------------------------------------------------------------
# Behaviour over time (bounded memory, no database)
# ------------------------------------------------------------------------------
@dataclass
class _Seen:
    ts: float
    fingerprint: str
    channel_id: int
    domains: Tuple[str, ...]
    flagged: Tuple[str, ...]
    obfuscated: bool


GIVEAWAY_FAMILY = {CAT_GIVEAWAY, CAT_NITRO, CAT_CRYPTO, CAT_INVESTMENT}


class BehaviourTracker:
    """Remembers a few minutes of each user's recent messages to spot spam-like scam behaviour."""

    def __init__(self, max_users: int = 4000, per_user: int = 25, idle_seconds: int = 900):
        self.max_users, self.per_user, self.idle_seconds = max_users, per_user, idle_seconds
        self._users: Dict[Tuple[int, int], Deque[_Seen]] = {}

    def __len__(self) -> int:
        return len(self._users)

    def purge(self, now: float) -> None:
        stale = [k for k, q in self._users.items() if not q or now - q[-1].ts > self.idle_seconds]
        for key in stale:
            del self._users[key]

    def forget(self, guild_id: int, user_id: int) -> None:
        self._users.pop((guild_id, user_id), None)

    def observe(self, guild_id: int, user_id: int, *, now: float, analysis: Analysis, channel_id: int,
                mentions: int = 0, repeat_count: int = 3, repeat_window: int = 60,
                spread_channels: int = 3, spread_window: int = 120) -> List[Finding]:
        key = (guild_id, user_id)
        queue = self._users.get(key)
        if queue is None:
            if len(self._users) >= self.max_users:
                self.purge(now)
            if len(self._users) >= self.max_users:  # still full: drop the least recently active user
                oldest = min(self._users, key=lambda k: self._users[k][-1].ts if self._users[k] else 0)
                del self._users[oldest]
            queue = self._users[key] = deque(maxlen=self.per_user)
        while queue and now - queue[0].ts > 900:
            queue.popleft()

        flagged = tuple(c for c in analysis.categories())
        current = _Seen(now, analysis.fingerprint, channel_id, analysis.domains, flagged, analysis.obfuscated)
        out: List[Finding] = []
        suspicious = analysis.has_link or bool(flagged)

        if suspicious and analysis.fingerprint:
            same = [s for s in queue if s.fingerprint == analysis.fingerprint and now - s.ts <= repeat_window]
            if len(same) + 1 >= repeat_count:
                channels = {s.channel_id for s in same} | {channel_id}
                out.append(_finding(CAT_REPEAT, CONF_HIGH if len(channels) > 1 else CONF_POTENTIAL,
                                    f"Same message sent {len(same) + 1} times in {repeat_window}s", count=len(same) + 1))
        for domain in analysis.domains:
            channels = {s.channel_id for s in queue if domain in s.domains and now - s.ts <= spread_window}
            channels.add(channel_id)
            if len(channels) >= spread_channels:
                out.append(_finding(CAT_DISTRIBUTION, CONF_HIGH, f"{domain} posted in {len(channels)} channels in "
                                    f"{spread_window}s", domain=domain, channels=len(channels)))
                break
        if analysis.has_link and mentions >= 4:
            out.append(_finding(CAT_DISTRIBUTION, CONF_POTENTIAL, f"Link posted with {mentions} mentions",
                                mentions=mentions))
        if analysis.obfuscated and not analysis.quoted_sample and (analysis.has_link or flagged):
            recent = [s for s in queue if s.obfuscated and now - s.ts <= 600]
            bad = any(CONF_ORDER[f.confidence] >= CONF_ORDER[CONF_HIGH] for f in analysis.findings)
            if bad or recent:
                out.append(_finding(CAT_BYPASS, CONF_HIGH if bad else CONF_POTENTIAL,
                                    "Disguised the link to get past filters"))
        family = [c for c in flagged if c in GIVEAWAY_FAMILY]
        if family:
            earlier = [s for s in queue if now - s.ts <= 600 and any(c in GIVEAWAY_FAMILY for c in s.flagged)]
            if earlier:
                out.append(_finding(CAT_REPEAT_AD, CONF_HIGH, f"Advertising giveaway-style offers repeatedly "
                                    f"({len(earlier) + 1} in 10 minutes)", count=len(earlier) + 1))
        queue.append(current)
        return out


# ------------------------------------------------------------------------------
# Command line check: python antiscam_engine.py "message text"
# ------------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    sample = " ".join(sys.argv[1:]) or "free nitro for everyone! claim here https://dlscord-gift.xyz/claim"
    analysis = analyze(sample)
    print(f"Overall: {analysis.top}")
    for f in analysis.findings:
        print(f"  [{f.confidence:9}] {CATEGORY_LABELS[f.category]}: {f.reason}")
    if not analysis.findings:
        print("  nothing suspicious found")
