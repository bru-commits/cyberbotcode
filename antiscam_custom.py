"""Your own anti-scam words and lists, without touching the engine.

Two places are read, and both can be used together:

1. The file  antiscam_custom.txt  (next to bot.py; change the path with ANTISCAM_CUSTOM_FILE)
2. Environment variables / .env, comma-separated, e.g.  ANTISCAM_TRUSTED_DOMAINS=mysite.com,partner.org

Pure parsing only: no Discord, no database. The engine applies the result (antiscam_engine.reload_custom).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Tuple

DEFAULT_FILE = "antiscam_custom.txt"

LIST_SECTIONS = ("trusted_domains", "shorteners", "risky_tlds", "scam_words", "public_suffixes", "dangerous_extensions")
# env variable -> section.  ANTISCAM_PHRASES is shorthand for [phrases:social_engineering:potential].
ENV_NAMES = {f"ANTISCAM_{s.upper()}": s for s in LIST_SECTIONS}
ENV_PHRASES = "ANTISCAM_PHRASES"
MAX_ITEMS = 2000
MIN_PHRASE = 3
MAX_PHRASE = 80
_DOMAIN = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z0-9-]{2,}$")
_TLD = re.compile(r"^[a-z0-9-]{2,24}$")
_EXT = re.compile(r"^[a-z0-9]{1,10}$")


@dataclass
class Custom:
    lists: Dict[str, List[str]] = field(default_factory=lambda: {s: [] for s in LIST_SECTIONS})
    phrases: List[Tuple[str, str, str]] = field(default_factory=list)      # (category, confidence, phrase)
    problems: List[str] = field(default_factory=list)


def _split(line: str) -> List[str]:
    return [p.strip() for p in line.split(",") if p.strip()]


def _clean_domain(value: str) -> str:
    v = value.strip().lower()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("/")[0].split("?")[0].split(":")[0].strip(".")
    return v[4:] if v.startswith("www.") else v


def _add_item(custom: Custom, section: str, raw: str, where: str) -> None:
    value = raw.strip().lower()
    if section in ("trusted_domains", "shorteners", "public_suffixes"):
        value = _clean_domain(value)
        ok = bool(_DOMAIN.match(value))
    elif section == "risky_tlds":
        value = value.lstrip(".")
        ok = bool(_TLD.match(value))
    elif section == "dangerous_extensions":
        value = value.lstrip(".")
        ok = bool(_EXT.match(value))
    else:   # scam_words: fragments of a domain name such as "nitro" or "airdrop"
        ok = bool(re.match(r"^[a-z0-9]{3,20}$", value))
    if not ok:
        custom.problems.append(f"{where}: ignored '{raw.strip()}' (not a valid entry for {section})")
    elif len(custom.lists[section]) < MAX_ITEMS and value not in custom.lists[section]:
        custom.lists[section].append(value)


def _add_phrase(custom: Custom, category: str, confidence: str, raw: str, where: str, categories) -> None:
    phrase = re.sub(r"\s+", " ", raw.strip().lower())
    if category not in categories:
        custom.problems.append(f"{where}: unknown category '{category}'")
    elif confidence not in ("potential", "high"):
        custom.problems.append(f"{where}: confidence must be potential or high, not '{confidence}'")
    elif not (MIN_PHRASE <= len(phrase) <= MAX_PHRASE):
        custom.problems.append(f"{where}: ignored phrase '{raw.strip()}' (needs {MIN_PHRASE}-{MAX_PHRASE} characters)")
    elif len(custom.phrases) < MAX_ITEMS and (category, confidence, phrase) not in custom.phrases:
        custom.phrases.append((category, confidence, phrase))


def parse_file(text: str, custom: Custom, categories) -> None:
    section: Optional[str] = None
    phrase_target: Optional[Tuple[str, str]] = None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        where = f"{DEFAULT_FILE} line {number}"
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            section, phrase_target = None, None
            if name in LIST_SECTIONS:
                section = name
            elif name.startswith("phrases:"):
                parts = name.split(":")
                phrase_target = (parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "potential")
            else:
                custom.problems.append(f"{where}: unknown section [{name}]")
            continue
        if section:
            for item in _split(line):
                _add_item(custom, section, item, where)
        elif phrase_target:
            for item in _split(line):
                _add_phrase(custom, phrase_target[0], phrase_target[1], item, where, categories)
        else:
            custom.problems.append(f"{where}: put this under a [section] heading")


def load(categories, env: Optional[Mapping[str, str]] = None, path: Optional[str] = None) -> Custom:
    env = os.environ if env is None else env
    custom = Custom()
    path = path or (env.get("ANTISCAM_CUSTOM_FILE") or DEFAULT_FILE)
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as handle:
                parse_file(handle.read(2_000_000), custom, categories)
        except (OSError, UnicodeDecodeError) as exc:
            custom.problems.append(f"{path}: couldn't read it ({exc})")
    for name, section in ENV_NAMES.items():
        for item in _split(env.get(name) or ""):
            _add_item(custom, section, item, name)
    for item in _split(env.get(ENV_PHRASES) or ""):
        _add_phrase(custom, "social_engineering", "potential", item, ENV_PHRASES, categories)
    return custom
