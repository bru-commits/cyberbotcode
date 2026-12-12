"""Risk scoring and action planning for CyberBot's anti-scam system.

Pure logic like the engine: no Discord, no database. It holds the default
settings, validates anything an admin (or the dashboard) wants to change,
turns findings into points, decays and totals a user's score, and decides
which actions a detection is allowed to trigger.

Safety rules that no setting can switch off:
  * A "potential" detection never deletes, warns or times anyone out.
  * Risk points are an indicator for staff, never an automatic permanent ban.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import antiscam_engine as eng

# ------------------------------------------------------------------------------
# Defaults
# ------------------------------------------------------------------------------
ACTION_LOG = "log"
ACTION_DELETE = "delete"
ACTION_WARN = "warn"
ACTION_NOTIFY = "notify"
ACTION_TIMEOUT = "timeout"
ACTION_ESCALATE = "escalate"
ALL_ACTIONS = (ACTION_LOG, ACTION_DELETE, ACTION_WARN, ACTION_NOTIFY, ACTION_TIMEOUT, ACTION_ESCALATE)
# These may never be triggered by an uncertain ("potential") detection, whatever the settings say.
PUNISHING_ACTIONS = {ACTION_DELETE, ACTION_WARN, ACTION_TIMEOUT}

LEVELS = ("normal", "low", "elevated", "high", "critical")
LEVEL_LABELS = {"normal": "Normal", "low": "Low risk", "elevated": "Elevated risk", "high": "High risk",
                "critical": "Critical risk"}

REVIEW_PENDING = "pending"
REVIEW_CONFIRMED = "confirmed"
REVIEW_FALSE_POSITIVE = "false_positive"

DEFAULT_CONFIG: dict = {
    "points": {
        eng.CAT_MALICIOUS_LINK: 100,
        eng.CAT_BLACKLISTED_USER: 100,
        eng.CAT_SUSPICIOUS_LINK: 25,
        eng.CAT_LOOKALIKE: 60,
        eng.CAT_SHORTENED: 20,
        eng.CAT_REDIRECT: 15,
        eng.CAT_GIVEAWAY: 25,
        eng.CAT_NITRO: 35,
        eng.CAT_CRYPTO: 30,
        eng.CAT_INVESTMENT: 30,
        eng.CAT_IMPERSONATION: 35,
        eng.CAT_VERIFICATION: 30,
        eng.CAT_CREDENTIALS: 50,
        eng.CAT_QR: 40,
        eng.CAT_FILE: 40,
        eng.CAT_SOCIAL: 20,
        eng.CAT_REPEAT: 15,
        eng.CAT_DISTRIBUTION: 30,
        eng.CAT_BYPASS: 20,
        eng.CAT_REPEAT_AD: 30,
    },
    "potential_factor": 0.5,          # "potential" detections score this fraction of the full points
    "max_points_per_message": 100,    # one message can never add more than this
    "score_cap": 200,
    "decay_per_day": 10.0,            # points removed from every detection per day
    "category_cooldown_seconds": 30,  # the same category only scores once per user in this window
    "levels": {"low": 20, "elevated": 40, "high": 60, "critical": 80},
    "categories": {c: True for c in eng.ALL_CATEGORIES},
    "actions": {
        eng.CONF_CONFIRMED: [ACTION_LOG, ACTION_DELETE, ACTION_WARN, ACTION_NOTIFY],
        eng.CONF_HIGH: [ACTION_LOG, ACTION_DELETE, ACTION_NOTIFY],
        eng.CONF_POTENTIAL: [ACTION_LOG, ACTION_NOTIFY],
    },
    "timeout": {"enabled": False, "minutes": 60, "min_level": "high", "min_confidence": eng.CONF_HIGH},
    "escalate": {"enabled": True, "min_level": "high"},
    "behaviour": {"enabled": True, "repeat_count": 3, "repeat_window": 60, "spread_channels": 3, "spread_window": 120},
    "exempt_staff": True,
    "warn_text": "Your message was removed because it looks like a scam. If this was a mistake, tell a moderator.",
    "notify_rate_per_minute": 10,
}


def _num(value, default, low, high, as_int=True):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default, True
    if number != number or number in (float("inf"), float("-inf")):
        return default, True
    clamped = min(max(number, low), high)
    return (int(clamped) if as_int else clamped), clamped != number


def normalize_config(raw: Optional[dict]) -> Tuple[dict, List[str]]:
    """Merges untrusted settings onto the defaults. Returns (clean config, problems found).

    Unknown keys are dropped, numbers are clamped and lists are filtered, so this is the single
    gate every settings change (Discord panel or dashboard API) passes through.
    """
    raw = raw if isinstance(raw, dict) else {}
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    problems: List[str] = []

    def note(path, changed):
        if changed:
            problems.append(f"{path} was out of range and was adjusted")

    if isinstance(raw.get("points"), dict):
        for cat, value in raw["points"].items():
            if cat in cfg["points"]:
                cfg["points"][cat], changed = _num(value, cfg["points"][cat], 0, 200)
                note(f"points.{cat}", changed)
    for key, low, high, as_int in (
        ("potential_factor", 0, 1, False), ("max_points_per_message", 1, 500, True), ("score_cap", 20, 1000, True),
        ("decay_per_day", 0, 100, False), ("category_cooldown_seconds", 0, 3600, True),
        ("notify_rate_per_minute", 1, 60, True),
    ):
        if key in raw:
            cfg[key], changed = _num(raw[key], cfg[key], low, high, as_int)
            note(key, changed)

    if isinstance(raw.get("levels"), dict):
        merged = dict(cfg["levels"])
        for name in merged:
            if name in raw["levels"]:
                merged[name], changed = _num(raw["levels"][name], merged[name], 1, 1000)
                note(f"levels.{name}", changed)
        order = [merged[n] for n in ("low", "elevated", "high", "critical")]
        if order == sorted(order) and len(set(order)) == 4:
            cfg["levels"] = merged
        else:
            problems.append("levels must increase from low to critical; kept the previous values")

    if isinstance(raw.get("categories"), dict):
        for cat, value in raw["categories"].items():
            if cat in cfg["categories"] and isinstance(value, bool):
                cfg["categories"][cat] = value

    if isinstance(raw.get("actions"), dict):
        for tier in cfg["actions"]:
            value = raw["actions"].get(tier)
            if isinstance(value, (list, tuple)):
                kept = [a for a in dict.fromkeys(value) if a in ALL_ACTIONS]
                cfg["actions"][tier] = kept if ACTION_LOG in kept else [ACTION_LOG] + kept

    if isinstance(raw.get("timeout"), dict):
        t, src = cfg["timeout"], raw["timeout"]
        if isinstance(src.get("enabled"), bool):
            t["enabled"] = src["enabled"]
        if "minutes" in src:
            t["minutes"], changed = _num(src["minutes"], t["minutes"], 1, 40320)  # Discord allows up to 28 days
            note("timeout.minutes", changed)
        if src.get("min_level") in LEVELS[1:]:
            t["min_level"] = src["min_level"]
        if src.get("min_confidence") in (eng.CONF_HIGH, eng.CONF_CONFIRMED):
            t["min_confidence"] = src["min_confidence"]

    if isinstance(raw.get("escalate"), dict):
        e, src = cfg["escalate"], raw["escalate"]
        if isinstance(src.get("enabled"), bool):
            e["enabled"] = src["enabled"]
        if src.get("min_level") in LEVELS[1:]:
            e["min_level"] = src["min_level"]

    if isinstance(raw.get("behaviour"), dict):
        b, src = cfg["behaviour"], raw["behaviour"]
        if isinstance(src.get("enabled"), bool):
            b["enabled"] = src["enabled"]
        for key, low, high in (("repeat_count", 2, 20), ("repeat_window", 5, 600),
                               ("spread_channels", 2, 20), ("spread_window", 10, 900)):
            if key in src:
                b[key], changed = _num(src[key], b[key], low, high)
                note(f"behaviour.{key}", changed)

    if isinstance(raw.get("exempt_staff"), bool):
        cfg["exempt_staff"] = raw["exempt_staff"]
    if isinstance(raw.get("warn_text"), str):
        text = "".join(ch for ch in raw["warn_text"] if ch >= " " or ch == "\n").strip()
        cfg["warn_text"] = text[:300] or DEFAULT_CONFIG["warn_text"]
    return cfg, problems


# ------------------------------------------------------------------------------
# Points and levels
# ------------------------------------------------------------------------------
def points_for(cfg: dict, category: str, confidence: str) -> int:
    base = cfg["points"].get(category, 0)
    if confidence == eng.CONF_POTENTIAL:
        base = round(base * cfg["potential_factor"])
    return int(base)


def enabled_findings(cfg: dict, findings: Iterable[eng.Finding]) -> List[eng.Finding]:
    return [f for f in findings if cfg["categories"].get(f.category, True)]


def message_points(cfg: dict, findings: Sequence[eng.Finding]) -> int:
    total = sum(points_for(cfg, f.category, f.confidence) for f in findings)
    return min(total, cfg["max_points_per_message"])


def risk_level(cfg: dict, score: float) -> str:
    level = "normal"
    for name in ("low", "elevated", "high", "critical"):
        if score >= cfg["levels"][name]:
            level = name
    return level


def level_at_least(level: str, minimum: str) -> bool:
    return LEVELS.index(level) >= LEVELS.index(minimum)


# ------------------------------------------------------------------------------
# Score with decay
# ------------------------------------------------------------------------------
@dataclass(frozen=True)
class ScoreEvent:
    delta: int
    kind: str                  # detection | adjustment | reversal | reset
    created_at: float
    incident_id: Optional[int] = None


def compute_score(events: Sequence[ScoreEvent], now: float, decay_per_day: float, cap: int) -> int:
    """Total of the events since the last reset.

    Added points fade linearly (decay_per_day each). Removed points apply in full. A reversal cancels
    the detection it belongs to instead of subtracting, so a decayed detection can't push the score
    below what it should be. Events must be in the order they happened.
    """
    start = 0
    for i, event in enumerate(events):
        if event.kind == "reset":
            start = i + 1
    kept: List[ScoreEvent] = []
    for event in events[start:]:
        if event.kind == "reversal":
            # cancels what that incident added so far; a later detection event for it counts again
            kept = [e for e in kept if e.incident_id != event.incident_id or event.incident_id is None]
        else:
            kept.append(event)
    added = 0.0
    removed = 0
    for event in kept:
        if event.delta > 0:
            age_days = max(0.0, now - event.created_at) / 86400
            added += max(0.0, event.delta - decay_per_day * age_days)
        else:
            removed += event.delta
    return int(min(max(round(added + removed), 0), cap))


# ------------------------------------------------------------------------------
# Action planning
# ------------------------------------------------------------------------------
@dataclass
class ActionPlan:
    actions: List[str]
    timeout_minutes: int = 0


def plan_actions(cfg: dict, confidence: str, level: str) -> ActionPlan:
    """What a detection of this confidence, from a user at this risk level, is allowed to trigger."""
    if confidence == eng.CONF_NONE:
        return ActionPlan([])
    chosen = list(cfg["actions"].get(confidence, [ACTION_LOG]))
    t = cfg["timeout"]
    minutes = 0
    if (t["enabled"] and eng.CONF_ORDER[confidence] >= eng.CONF_ORDER[t["min_confidence"]]
            and level_at_least(level, t["min_level"])):
        chosen.append(ACTION_TIMEOUT)
        minutes = t["minutes"]
    e = cfg["escalate"]
    if e["enabled"] and level_at_least(level, e["min_level"]):
        chosen.append(ACTION_ESCALATE)
    if confidence == eng.CONF_POTENTIAL:
        chosen = [a for a in chosen if a not in PUNISHING_ACTIONS]
        minutes = 0
    if ACTION_LOG not in chosen:
        chosen.insert(0, ACTION_LOG)
    return ActionPlan(list(dict.fromkeys(chosen)), minutes)


def allocate_points(cfg: dict, findings: Sequence[eng.Finding]) -> List[Tuple[eng.Finding, int]]:
    """Gives each finding its points, never letting one message add more than the per-message cap."""
    budget = cfg["max_points_per_message"]
    wanted = sorted(((f, points_for(cfg, f.category, f.confidence)) for f in findings), key=lambda p: -p[1])
    result = []
    for finding, points in wanted:
        given = min(points, budget)
        budget -= given
        result.append((finding, given))
    return result
