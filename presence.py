"""Weighted-random presence rotation for CyberBot.

Standalone and lightweight: no extra dependencies, no extra processes. bot.py only has to
create a PresenceManager and call start() once (it is safe to call again on reconnects).

Pick a category first (exact probabilities below), then an entry inside it by individual weight.
"""

from __future__ import annotations

import asyncio
import os
import random
import re
import time
from dataclasses import dataclass
from typing import Callable, Optional

import discord
from discord.ext import tasks

INTERVAL_MINUTES = int(os.getenv("PRESENCE_MINUTES", "10") or 10)
STATS_REFRESH_SECONDS = 30 * 60
ENABLED = os.getenv("PRESENCE_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")

# Category -> probability in percent. Must add up to 100.
CATEGORY_WEIGHTS = {
    "common": 65.0,
    "uncommon": 20.0,
    "funny": 8.0,
    "unusual": 5.0,
    "rare": 1.5,
    "ultra": 0.5,
}

COMMON = [
    "Watching over {servers} servers",
    "Watching {members} members",
    "Serving {users} users",
    "Handling {reports} reports",
    "Managing {cases} cases",
    "Supporting {support} sessions",
    "Protecting {partners} communities",
    "Connecting communities",
    "Playing CyberByte Network",
    "Watching over your community",
    "Protecting online communities",
    "Supporting online safety",
    "Keeping the internet safer",
    "Watching for suspicious activity",
    "Helping communities stay safe",
    "Fighting online scams",
    "Reviewing reports",
    "Keeping CyberByte online",
    "Building a safer internet",
    "Working behind the scenes",
    "Protecting Discord communities",
    "Looking out for scammers",
    "Serving the CyberByte Network",
    "Listening to your reports",
]

UNCOMMON = [
    "The CyberByte archives", "CyberByte never sleeps", "Another day on the internet",
    "The network is expanding", "The reports keep coming", "One more scam prevented",
    "The investigation continues", "Another suspicious link", "The blacklist grows",
    "Trust, but verify", "Not everything online is real", "Stay alert out there",
    "Your safety matters", "The internet needs moderation", "Watching Discord communities",
    "Listening to server activity", "Playing with slash commands", "Watching the Gateway",
    "Waiting for an interaction", "Handling another interaction", "Reading another embed",
    "Counting server members", "Watching the audit logs",
]

FUNNY = [
    "Playing hide and seek", "Arguing with Discord's API", "Counting pixels",
    "Running on 512 MB of RAM", "Trying to find my purpose", "Pretending to be productive",
    "Looking for free Nitro", "Avoiding suspicious links", "Definitely not a scammer",
    "Fighting the internet's bullshit", "Reading the terms of service", "Trying not to crash",
    "Looking for a new CPU", "Calculating absolutely nothing",
    "Waiting for someone to report a scam", "Wondering why Discord is down",
    "Searching for the owner", "Doing important bot things", "Existing",
    "Thinking about databases", "Being chronically online", "Trying to understand humans",
    "Asking Claude for help", "Waiting for a restart", "Checking the logs again",
    "Hoping the database behaves", "404: Scams not found", "Error 418: I am a teapot",
    "System operational. Probably.", "No suspicious activity detected. Yet.",
    "Please do not feed the bot", "This status is statistically unlikely",
    "The database is judging you", "I know what you did last summer", "Your firewall called",
    "I am not sentient. Yet.", "This is not an Easter egg", "Nothing to see here",
    "Please remain calm", "The logs remember everything",
]

UNUSUAL = [
    "The CyberByte archives are open", "The network remembers", "Someone is reading the logs",
    "The observer has arrived", "Everything is connected", "The reports never end",
    "Another investigation begins", "The blacklist is growing", "Connection established",
    "The archives are incomplete", "System integrity: questionable",
    "This was not in the documentation", "The database remembers", "The network is listening",
    "No further information available", "An unexpected visitor", "The investigation continues",
    "The seventh report", "The system is operational", "Something is happening",
]

RARE = [
    "Watching you. 👀", "You weren't supposed to see this.", "CyberByte knows.",
    "The eye is watching.", "Why are you still here?", "You found me.", "There is no escape.",
    "We meet again.", "Don't tell the owner.", "I saw that.", "Are you sure you're alone?",
    "Someone forgot to close the database.", "This message will self-destruct. (It won't.)",
    "Have you checked the basement?", "It was never just a bot.", "You found something unusual.",
    "Why did you summon me?", "Hello, administrator.", "The network is watching.",
    "The archives are waiting.", "The system remembers everything.", "The observer is watching.",
    "Access granted.", "The logs know.", "Welcome back.",
]

ULTRA = [
    "You have reached the end.", "This was a mistake.", "The owner knows.",
    "There is something behind you.", "CyberByte was here.", "The last connection.",
    "0xDEADBEEF", "We have been expecting you.", "This instance is different.",
    "You should not be seeing this.", "The archive has been opened.",
    "There is no version 0.0.0.", "Goodbye, for now.", "The final report.",
    "It is already too late.", "Who gave you access?", "You found the hidden layer.",
    "The observer is no longer observing.", "End of transmission.", "The final connection.",
    "You were never meant to find this.", "The system has noticed you.",
    "This is not the real ending.", "Something has changed.", "The final entry.",
]


def _tiered(count: int, start: float, decay: float) -> list[float]:
    """Unequal weights for the Easter egg lists: the first entries are noticeably likelier than the last."""
    return [max(1.0, round(start * decay ** i, 2)) for i in range(count)]


# Explicit per-entry weights for the Easter egg categories (uneven on purpose).
_RARE_W = _tiered(len(RARE), 20, 0.88)
_ULTRA_W = _tiered(len(ULTRA), 20, 0.80)

_STAT_RE = re.compile(r"\{(servers|members|users|reports|cases|support|partners)\}")


@dataclass(frozen=True)
class Entry:
    template: str
    weight: float = 1.0

    @property
    def needs(self) -> tuple:
        return tuple(_STAT_RE.findall(self.template))


def _entries(texts, weights=None) -> list[Entry]:
    return [Entry(t, (weights[i] if weights else 1.0)) for i, t in enumerate(texts)]


CATEGORIES: dict[str, list[Entry]] = {
    "common": _entries(COMMON),
    "uncommon": _entries(UNCOMMON),
    "funny": _entries(FUNNY),
    "unusual": _entries(UNUSUAL),
    "rare": _entries(RARE, _RARE_W),
    "ultra": _entries(ULTRA, _ULTRA_W),
}


# ------------------------------------------------------------------------------
# Turning text into a Discord activity whose type matches the wording
# ------------------------------------------------------------------------------
def build_activity(text: str):
    """'Watching over 5 servers' -> Watching 'over 5 servers'. Lines without a verb are shown as a custom status."""
    for prefix, kind in (
        ("Watching ", discord.ActivityType.watching),
        ("Playing ", discord.ActivityType.playing),
        ("Listening to ", discord.ActivityType.listening),
    ):
        if text.startswith(prefix):
            return discord.Activity(type=kind, name=text[len(prefix):][:128])
    return discord.CustomActivity(name=text[:128])


def activity_kind(text: str) -> str:
    return {
        discord.ActivityType.watching: "watching",
        discord.ActivityType.playing: "playing",
        discord.ActivityType.listening: "listening",
    }.get(build_activity(text).type, "custom")


# ------------------------------------------------------------------------------
# Selection
# ------------------------------------------------------------------------------
def choose_category(rng: random.Random) -> str:
    names = list(CATEGORY_WEIGHTS)
    return rng.choices(names, weights=[CATEGORY_WEIGHTS[n] for n in names], k=1)[0]


def eligible(category: str, stats: dict) -> list[Entry]:
    """Entries whose placeholders all have a usable value."""
    return [e for e in CATEGORIES[category] if all(stats.get(k) is not None for k in e.needs)]


def pick(rng: random.Random, stats: dict, last: Optional[str] = None) -> str:
    """Returns the finished text. Never repeats `last` when the category has another entry to offer."""
    return pick_with_category(rng, stats, last)[1]


def pick_with_category(rng: random.Random, stats: dict, last: Optional[str] = None) -> tuple:
    category = choose_category(rng)
    pool = eligible(category, stats)
    if not pool:  # can't happen for the stat-free categories, but never fail
        pool = eligible("uncommon", stats)
    entries = pool
    if last is not None and len(pool) > 1:
        # drop the repeat inside the SAME category, so category odds stay exact
        entries = [e for e in pool if render(e.template, stats) != last] or pool
    chosen = rng.choices(entries, weights=[e.weight for e in entries], k=1)[0]
    return category, render(chosen.template, stats)


def render(template: str, stats: dict) -> str:
    return _STAT_RE.sub(lambda m: f"{stats[m.group(1)]:,}", template)


# ------------------------------------------------------------------------------
# Manager
# ------------------------------------------------------------------------------
class PresenceManager:
    """Owns the rotation loop and the cached statistics.

    count_provider: sync callable returning {"reports": int, "cases": int, "support": int}
    partner_count: number of configured partner servers
    """

    def __init__(self, bot, count_provider: Callable[[], dict], partner_count: int = 0):
        self.bot = bot
        self.count_provider = count_provider
        self.partner_count = partner_count
        self.stats: dict = {}
        self._stats_at = 0.0
        self.last_text: Optional[str] = None
        self.rng = random.Random()
        self.loop = tasks.loop(minutes=INTERVAL_MINUTES)(self._tick)
        self.loop.before_loop(self._before)
        self.loop.error(self._on_loop_error)

    def start(self) -> None:
        """Starts the rotation once. Calling it again (e.g. on every reconnect) does nothing."""
        if ENABLED and not self.loop.is_running():
            self.loop.start()

    def stop(self) -> None:
        self.loop.cancel()

    async def _before(self):
        await self.bot.wait_until_ready()

    async def _on_loop_error(self, error: BaseException):
        print(f"⚠️ Presence rotation error (will retry next cycle): {error!r}")

    async def refresh_stats(self, force: bool = False) -> dict:
        if not force and self.stats and time.monotonic() - self._stats_at < STATS_REFRESH_SECONDS:
            return self.stats
        stats: dict = {"servers": len(self.bot.guilds), "partners": self.partner_count or None}
        stats["members"] = sum(
            (sum(1 for m in g.members if not m.bot) or max((g.member_count or 0) - 1, 0))
            for g in self.bot.guilds
        ) or None
        try:
            counts = await asyncio.to_thread(self.count_provider)
            stats.update({k: counts.get(k) for k in ("reports", "cases", "support")})
        except Exception as exc:
            print(f"⚠️ Presence stats from the database failed: {exc!r}")
        try:
            info = await self.bot.application_info()
            stats["users"] = getattr(info, "approximate_user_install_count", None) or None
        except Exception:
            stats["users"] = None
        self.stats, self._stats_at = stats, time.monotonic()
        return stats

    async def _tick(self):
        stats = await self.refresh_stats()
        text = pick(self.rng, stats, self.last_text)
        try:
            await self.bot.change_presence(activity=build_activity(text))
        except Exception as exc:  # the bot keeps working if Discord refuses a presence update
            print(f"⚠️ Could not update presence: {exc!r}")
            return
        self.last_text = text


if __name__ == "__main__":  # quick self-check: python presence.py
    from collections import Counter
    rng = random.Random(1)
    stats = dict(servers=5, members=9000, users=12, reports=40, cases=30, support=7, partners=3)
    n = 1_000_000
    seen = Counter()
    last = None
    for _ in range(n):
        category, last = pick_with_category(rng, stats, last)
        seen[category] += 1
    for name, target in CATEGORY_WEIGHTS.items():
        print(f"{name:9s} target {target:5.1f}%  measured {seen[name] * 100 / n:6.3f}%")
