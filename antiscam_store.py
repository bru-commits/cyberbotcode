"""Database layer for CyberBot's anti-scam system.

Everything lives in new tables whose names start with "as_", created by versioned migrations.
No existing table is touched, so the current bot, its cases and its blacklist are unaffected.
Functions are synchronous (SQLite); the Discord side calls them through asyncio.to_thread.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

import antiscam_scoring as scoring
import cyberbot_core as core

_UNSET = object()
GLOBAL_SCOPE = 0   # guild_id used for global threat intelligence in as_domains

# ------------------------------------------------------------------------------
# Migrations
# ------------------------------------------------------------------------------
MIGRATIONS: List[Tuple[int, str, str]] = [
    (1, "antiscam_initial", """
CREATE TABLE IF NOT EXISTS as_guild_config (
    guild_id INTEGER PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    dry_run INTEGER NOT NULL DEFAULT 1,
    log_channel_id INTEGER,
    notify_channel_id INTEGER,
    config_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL,
    updated_by INTEGER
);
CREATE TABLE IF NOT EXISTS as_exemptions (
    guild_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('role', 'user', 'channel')),
    target_id INTEGER NOT NULL,
    added_by INTEGER,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (guild_id, kind, target_id)
);
CREATE TABLE IF NOT EXISTS as_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL DEFAULT 0,
    domain TEXT NOT NULL,
    classification TEXT NOT NULL CHECK (classification IN ('malicious', 'suspicious', 'safe')),
    source TEXT NOT NULL DEFAULT 'manual',
    note TEXT,
    added_by INTEGER,
    added_at INTEGER NOT NULL,
    UNIQUE (guild_id, domain)
);
CREATE TABLE IF NOT EXISTS as_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT,
    message_id INTEGER NOT NULL,
    channel_id INTEGER NOT NULL,
    category TEXT NOT NULL,
    confidence TEXT NOT NULL,
    points INTEGER NOT NULL DEFAULT 0,
    dry_run INTEGER NOT NULL DEFAULT 0,
    actions TEXT NOT NULL DEFAULT '[]',
    detail TEXT NOT NULL DEFAULT '{}',
    snippet TEXT,
    review_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending', 'confirmed', 'false_positive')),
    reviewed_by INTEGER,
    reviewed_at INTEGER,
    created_at INTEGER NOT NULL,
    UNIQUE (guild_id, message_id, category)
);
CREATE INDEX IF NOT EXISTS idx_as_inc_guild_time ON as_incidents (guild_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_as_inc_user ON as_incidents (guild_id, user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_as_inc_message ON as_incidents (guild_id, message_id);
CREATE TABLE IF NOT EXISTS as_score_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    delta INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('detection', 'adjustment', 'reversal', 'reset')),
    reason TEXT,
    category TEXT,
    incident_id INTEGER,
    actor_id INTEGER,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_as_score_user ON as_score_events (guild_id, user_id, id);
CREATE TABLE IF NOT EXISTS as_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    author_id INTEGER NOT NULL,
    note TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_as_notes_user ON as_notes (guild_id, user_id, id);
CREATE TABLE IF NOT EXISTS as_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    actor_id INTEGER,
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_as_audit_guild ON as_audit (guild_id, id DESC);
"""),
    (2, "dashboard_access_and_indexes", """
CREATE TABLE IF NOT EXISTS as_dashboard_access (
    guild_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'role')),
    target_id INTEGER NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('viewer', 'reviewer', 'manager')),
    added_by INTEGER,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (guild_id, kind, target_id)
);
CREATE INDEX IF NOT EXISTS idx_as_inc_cat ON as_incidents (guild_id, category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_as_inc_status ON as_incidents (guild_id, review_status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_as_score_guild_time ON as_score_events (guild_id, created_at);
CREATE INDEX IF NOT EXISTS idx_as_domains_scope ON as_domains (guild_id, classification);
"""),
]


@contextmanager
def _db():
    conn = core.connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def migrate() -> List[int]:
    """Applies pending migrations in order, each in one transaction. Safe to run on every start."""
    applied: List[int] = []
    conn = core.connect()
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations "
                     "(version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)")
        conn.commit()
        done = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations")}
        for version, name, sql in MIGRATIONS:
            if version in done:
                continue
            try:
                conn.executescript("BEGIN;\n" + sql + "\nCOMMIT;")
                conn.execute("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                             (version, name, int(time.time())))
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            applied.append(version)
    finally:
        conn.close()
    _invalidate()
    return applied


def schema_version() -> int:
    with _db() as conn:
        try:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        except sqlite3.OperationalError:
            return 0
        return int(row["v"] or 0)


# ------------------------------------------------------------------------------
# Caches (the hot path reads these, never the database)
# ------------------------------------------------------------------------------
CACHE_SECONDS = 30
DOMAIN_CACHE_SECONDS = 120
_config_cache: Dict[int, Tuple[float, "GuildConfig"]] = {}
_domain_cache: Dict[int, Tuple[float, Dict[str, str]]] = {}


def _invalidate(guild_id: Optional[int] = None) -> None:
    if guild_id is None:
        _config_cache.clear()
        _domain_cache.clear()
    else:
        _config_cache.pop(guild_id, None)
        _domain_cache.pop(guild_id, None)
        _domain_cache.pop(GLOBAL_SCOPE, None)


def cached_config(guild_id: int) -> Optional["GuildConfig"]:
    """The cached config if it is still fresh, otherwise None (never touches the database)."""
    cached = _config_cache.get(guild_id)
    if cached and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    return None


def domains_warm(guild_id: int) -> bool:
    now = time.monotonic()
    return all((entry := _domain_cache.get(scope)) is not None and now - entry[0] < DOMAIN_CACHE_SECONDS
               for scope in (guild_id, GLOBAL_SCOPE))


def warm_domains(guild_id: int) -> None:
    _domain_map(guild_id)
    _domain_map(GLOBAL_SCOPE)


# ------------------------------------------------------------------------------
# Audit log
# ------------------------------------------------------------------------------
def _audit(conn, guild_id: int, actor_id: Optional[int], action: str, target: str = "", detail=None) -> None:
    conn.execute(
        "INSERT INTO as_audit (guild_id, actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (guild_id, actor_id, action, target, json.dumps(detail, default=str)[:2000] if detail is not None else None,
         int(time.time())))


def audit_log(guild_id: int, limit: int = 50, offset: int = 0) -> List[sqlite3.Row]:
    with _db() as conn:
        return conn.execute("SELECT * FROM as_audit WHERE guild_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                            (guild_id, min(max(limit, 1), 200), max(offset, 0))).fetchall()


def write_audit(guild_id: int, actor_id: Optional[int], action: str, target: str = "", detail=None) -> None:
    with _db() as conn:
        _audit(conn, guild_id, actor_id, action, target, detail)


# ------------------------------------------------------------------------------
# Per-server configuration
# ------------------------------------------------------------------------------
@dataclass(frozen=True)
class GuildConfig:
    guild_id: int
    enabled: bool = False
    dry_run: bool = True
    log_channel_id: Optional[int] = None
    notify_channel_id: Optional[int] = None
    settings: dict = field(default_factory=lambda: scoring.normalize_config(None)[0])
    exempt_roles: FrozenSet[int] = frozenset()
    exempt_users: FrozenSet[int] = frozenset()
    exempt_channels: FrozenSet[int] = frozenset()

    @property
    def mode(self) -> str:
        return "off" if not self.enabled else "log_only" if self.dry_run else "active"


def _load_config(guild_id: int) -> GuildConfig:
    with _db() as conn:
        row = conn.execute("SELECT * FROM as_guild_config WHERE guild_id = ?", (guild_id,)).fetchone()
        exempt = conn.execute("SELECT kind, target_id FROM as_exemptions WHERE guild_id = ?", (guild_id,)).fetchall()
    sets: Dict[str, set] = {"role": set(), "user": set(), "channel": set()}
    for e in exempt:
        sets[e["kind"]].add(int(e["target_id"]))
    if row is None:
        return GuildConfig(guild_id, exempt_roles=frozenset(sets["role"]), exempt_users=frozenset(sets["user"]),
                           exempt_channels=frozenset(sets["channel"]))
    try:
        raw = json.loads(row["config_json"] or "{}")
    except ValueError:
        raw = {}
    settings, _ = scoring.normalize_config(raw)
    return GuildConfig(guild_id, bool(row["enabled"]), bool(row["dry_run"]), row["log_channel_id"],
                       row["notify_channel_id"], settings, frozenset(sets["role"]), frozenset(sets["user"]),
                       frozenset(sets["channel"]))


def get_config(guild_id: int, fresh: bool = False) -> GuildConfig:
    cached = _config_cache.get(guild_id)
    if cached and not fresh and time.monotonic() - cached[0] < CACHE_SECONDS:
        return cached[1]
    cfg = _load_config(guild_id)
    _config_cache[guild_id] = (time.monotonic(), cfg)
    return cfg


def _deep_merge(base: dict, patch: dict) -> dict:
    out = dict(base)
    for key, value in patch.items():
        out[key] = _deep_merge(out[key], value) if isinstance(value, dict) and isinstance(out.get(key), dict) else value
    return out


def _valid_id(value) -> Optional[int]:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 < number < 2 ** 63 else None


def save_config(guild_id: int, *, enabled=_UNSET, dry_run=_UNSET, log_channel_id=_UNSET, notify_channel_id=_UNSET,
                settings_patch: Optional[dict] = None, actor_id: Optional[int] = None) -> Tuple[GuildConfig, List[str]]:
    """Changes a server's anti-scam settings. Every value is validated here, whoever asked."""
    current = get_config(guild_id, fresh=True)
    problems: List[str] = []
    new_enabled = current.enabled if enabled is _UNSET else bool(enabled)
    new_dry = current.dry_run if dry_run is _UNSET else bool(dry_run)

    def channel(value, old, label):
        if value is _UNSET:
            return old
        if value is None:
            return None
        valid = _valid_id(value)
        if valid is None:
            problems.append(f"{label} is not a valid channel ID; kept the previous one")
            return old
        return valid

    log_id = channel(log_channel_id, current.log_channel_id, "log_channel_id")
    notify_id = channel(notify_channel_id, current.notify_channel_id, "notify_channel_id")
    settings = current.settings
    if settings_patch:
        settings, found = scoring.normalize_config(_deep_merge(current.settings, settings_patch))
        problems.extend(found)
    with _db() as conn:
        conn.execute(
            "INSERT INTO as_guild_config (guild_id, enabled, dry_run, log_channel_id, notify_channel_id, config_json, "
            "updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(guild_id) DO UPDATE SET "
            "enabled = excluded.enabled, dry_run = excluded.dry_run, log_channel_id = excluded.log_channel_id, "
            "notify_channel_id = excluded.notify_channel_id, config_json = excluded.config_json, "
            "updated_at = excluded.updated_at, updated_by = excluded.updated_by",
            (guild_id, int(new_enabled), int(new_dry), log_id, notify_id, json.dumps(settings),
             int(time.time()), actor_id))
        changes = {}
        if new_enabled != current.enabled:
            changes["enabled"] = new_enabled
        if new_dry != current.dry_run:
            changes["dry_run"] = new_dry
        if log_id != current.log_channel_id:
            changes["log_channel_id"] = log_id
        if notify_id != current.notify_channel_id:
            changes["notify_channel_id"] = notify_id
        if settings != current.settings:
            changes["settings"] = settings_patch
        if changes:
            _audit(conn, guild_id, actor_id, "config.update", "", changes)
    _invalidate(guild_id)
    return get_config(guild_id, fresh=True), problems


# ------------------------------------------------------------------------------
# Exemptions
# ------------------------------------------------------------------------------
def add_exemption(guild_id: int, kind: str, target_id, actor_id: Optional[int] = None) -> bool:
    target = _valid_id(target_id)
    if kind not in ("role", "user", "channel") or target is None:
        raise ValueError("invalid exemption")
    with _db() as conn:
        cur = conn.execute("INSERT OR IGNORE INTO as_exemptions (guild_id, kind, target_id, added_by, added_at) "
                           "VALUES (?, ?, ?, ?, ?)", (guild_id, kind, target, actor_id, int(time.time())))
        if cur.rowcount:
            _audit(conn, guild_id, actor_id, "exemption.add", f"{kind}:{target}")
    _invalidate(guild_id)
    return bool(cur.rowcount)


def remove_exemption(guild_id: int, kind: str, target_id, actor_id: Optional[int] = None) -> bool:
    target = _valid_id(target_id)
    if kind not in ("role", "user", "channel") or target is None:
        raise ValueError("invalid exemption")
    with _db() as conn:
        cur = conn.execute("DELETE FROM as_exemptions WHERE guild_id = ? AND kind = ? AND target_id = ?",
                           (guild_id, kind, target))
        if cur.rowcount:
            _audit(conn, guild_id, actor_id, "exemption.remove", f"{kind}:{target}")
    _invalidate(guild_id)
    return bool(cur.rowcount)


# ------------------------------------------------------------------------------
# Domains: global threat intelligence (guild 0) and per-server lists
# ------------------------------------------------------------------------------
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def clean_domain(raw: str) -> str:
    """'https://WWW.Evil.com/path' -> 'evil.com'. Raises ValueError for anything that isn't a domain."""
    text = (raw or "").strip().lower()
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = re.split(r"[/?#\s]", text, maxsplit=1)[0].rsplit("@", 1)[-1]
    text = re.sub(r":\d+$", "", text).strip(".")
    if text.startswith("www."):
        text = text[4:]
    try:
        text = text.encode("idna").decode("ascii") if not text.isascii() else text
    except UnicodeError:
        raise ValueError("not a valid domain")
    if not _DOMAIN_RE.match(text):
        raise ValueError("not a valid domain")
    return text


def set_domain(guild_id: int, domain: str, classification: str, *, source: str = "manual", note: str = "",
               actor_id: Optional[int] = None) -> str:
    if classification not in ("malicious", "suspicious", "safe"):
        raise ValueError("classification must be malicious, suspicious or safe")
    name = clean_domain(domain)
    with _db() as conn:
        conn.execute(
            "INSERT INTO as_domains (guild_id, domain, classification, source, note, added_by, added_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(guild_id, domain) DO UPDATE SET "
            "classification = excluded.classification, source = excluded.source, note = excluded.note, "
            "added_by = excluded.added_by, added_at = excluded.added_at",
            (guild_id, name, classification, source[:40], (note or "")[:200], actor_id, int(time.time())))
        _audit(conn, guild_id, actor_id, "domain.set", name, {"classification": classification})
    _invalidate(guild_id)
    return name


def remove_domain(guild_id: int, domain: str, actor_id: Optional[int] = None) -> bool:
    name = clean_domain(domain)
    with _db() as conn:
        cur = conn.execute("DELETE FROM as_domains WHERE guild_id = ? AND domain = ?", (guild_id, name))
        if cur.rowcount:
            _audit(conn, guild_id, actor_id, "domain.remove", name)
    _invalidate(guild_id)
    return bool(cur.rowcount)


def list_domains(guild_id: int, include_global: bool = True, limit: int = 200, offset: int = 0) -> List[sqlite3.Row]:
    scopes = (guild_id, GLOBAL_SCOPE) if include_global else (guild_id,)
    marks = ",".join("?" for _ in scopes)
    with _db() as conn:
        return conn.execute(f"SELECT * FROM as_domains WHERE guild_id IN ({marks}) ORDER BY added_at DESC LIMIT ? OFFSET ?",
                            (*scopes, min(max(limit, 1), 500), max(offset, 0))).fetchall()


def _domain_map(scope: int) -> Dict[str, str]:
    cached = _domain_cache.get(scope)
    if cached and time.monotonic() - cached[0] < DOMAIN_CACHE_SECONDS:
        return cached[1]
    with _db() as conn:
        rows = conn.execute("SELECT domain, classification FROM as_domains WHERE guild_id = ?", (scope,)).fetchall()
    mapping = {r["domain"]: r["classification"] for r in rows}
    _domain_cache[scope] = (time.monotonic(), mapping)
    return mapping


def domain_lookup(guild_id: int) -> Callable[[str], Optional[str]]:
    """A lookup for the engine. A server's own entry beats the global list in either direction."""
    local, shared = _domain_map(guild_id), _domain_map(GLOBAL_SCOPE)

    def lookup(domain: str) -> Optional[str]:
        return local.get(domain) or shared.get(domain)
    return lookup


# ------------------------------------------------------------------------------
# Incidents and scores
# ------------------------------------------------------------------------------
def record_incident(*, guild_id: int, user_id: int, username: str, message_id: int, channel_id: int, category: str,
                    confidence: str, points: int, dry_run: bool, actions: Sequence[str], detail: dict,
                    snippet: str, ts: Optional[float] = None) -> Optional[int]:
    """Stores one detection. Returns None if this message already has an incident for this category."""
    ts = int(ts if ts is not None else time.time())
    clean_snippet = "".join(ch for ch in (snippet or "") if ch >= " " or ch in "\n\t")[:300]
    with _db() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO as_incidents (guild_id, user_id, username, message_id, channel_id, category, "
            "confidence, points, dry_run, actions, detail, snippet, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (guild_id, user_id, (username or "")[:100], message_id, channel_id, category, confidence, points,
             int(dry_run), json.dumps(list(actions)), json.dumps(detail, default=str)[:2000], clean_snippet, ts))
        if not cur.rowcount:
            return None
        incident_id = int(cur.lastrowid)
        if points > 0 and not dry_run:
            conn.execute(
                "INSERT INTO as_score_events (guild_id, user_id, delta, kind, reason, category, incident_id, created_at) "
                "VALUES (?, ?, ?, 'detection', ?, ?, ?, ?)",
                (guild_id, user_id, points, f"{category} ({confidence})", category, incident_id, ts))
        return incident_id


def update_incident_actions(incident_id: int, actions: Sequence[str]) -> None:
    with _db() as conn:
        conn.execute("UPDATE as_incidents SET actions = ? WHERE id = ?", (json.dumps(list(actions)), incident_id))


def get_incident(incident_id: int) -> Optional[sqlite3.Row]:
    with _db() as conn:
        return conn.execute("SELECT * FROM as_incidents WHERE id = ?", (incident_id,)).fetchone()


def incidents_for_message(guild_id: int, message_id: int) -> List[sqlite3.Row]:
    with _db() as conn:
        return conn.execute("SELECT * FROM as_incidents WHERE guild_id = ? AND message_id = ? ORDER BY id",
                            (guild_id, message_id)).fetchall()


def list_incidents(guild_id: int, *, user_id: Optional[int] = None, category: Optional[str] = None,
                   status: Optional[str] = None, since: Optional[int] = None, limit: int = 50,
                   offset: int = 0) -> List[sqlite3.Row]:
    where, args = ["guild_id = ?"], [guild_id]
    for column, value in (("user_id", user_id), ("category", category), ("review_status", status)):
        if value is not None:
            where.append(f"{column} = ?")
            args.append(value)
    if since is not None:
        where.append("created_at >= ?")
        args.append(int(since))
    with _db() as conn:
        return conn.execute(
            f"SELECT * FROM as_incidents WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*args, min(max(limit, 1), 200), max(offset, 0))).fetchall()


def review_message(guild_id: int, message_id: int, status: str, reviewer_id: int) -> List[int]:
    """Marks every incident on a message as confirmed or a false positive.

    A false positive also cancels the points those incidents added. Returns the incident ids changed.
    """
    if status not in (scoring.REVIEW_CONFIRMED, scoring.REVIEW_FALSE_POSITIVE):
        raise ValueError("status must be confirmed or false_positive")
    changed: List[int] = []
    now = int(time.time())
    with _db() as conn:
        rows = conn.execute("SELECT * FROM as_incidents WHERE guild_id = ? AND message_id = ?",
                            (guild_id, message_id)).fetchall()
        for row in rows:
            if row["review_status"] == status:
                continue
            was_fp = row["review_status"] == scoring.REVIEW_FALSE_POSITIVE
            conn.execute("UPDATE as_incidents SET review_status = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?",
                         (status, reviewer_id, now, row["id"]))
            if status == scoring.REVIEW_FALSE_POSITIVE and row["points"] > 0 and not row["dry_run"]:
                conn.execute(
                    "INSERT INTO as_score_events (guild_id, user_id, delta, kind, reason, category, incident_id, "
                    "actor_id, created_at) VALUES (?, ?, ?, 'reversal', ?, ?, ?, ?, ?)",
                    (guild_id, row["user_id"], -row["points"], "marked as false positive", row["category"],
                     row["id"], reviewer_id, now))
            elif was_fp and row["points"] > 0 and not row["dry_run"]:
                # taking back a false-positive mark: the points count again, from the original time
                conn.execute(
                    "INSERT INTO as_score_events (guild_id, user_id, delta, kind, reason, category, incident_id, "
                    "actor_id, created_at) VALUES (?, ?, ?, 'detection', ?, ?, ?, ?, ?)",
                    (guild_id, row["user_id"], row["points"], "false-positive mark removed", row["category"],
                     row["id"], reviewer_id, row["created_at"]))
            changed.append(int(row["id"]))
        if changed:
            _audit(conn, guild_id, reviewer_id, f"incident.{status}", f"message:{message_id}", {"incidents": changed})
    return changed


def _events(conn, guild_id: int, user_id: int) -> List[scoring.ScoreEvent]:
    rows = conn.execute("SELECT delta, kind, created_at, incident_id FROM as_score_events "
                        "WHERE guild_id = ? AND user_id = ? ORDER BY id", (guild_id, user_id)).fetchall()
    return [scoring.ScoreEvent(r["delta"], r["kind"], r["created_at"], r["incident_id"]) for r in rows]


def get_score(guild_id: int, user_id: int, settings: dict, now: Optional[float] = None) -> int:
    with _db() as conn:
        events = _events(conn, guild_id, user_id)
    return scoring.compute_score(events, now if now is not None else time.time(), settings["decay_per_day"],
                                 settings["score_cap"])


def score_history(guild_id: int, user_id: int, limit: int = 100, offset: int = 0) -> List[sqlite3.Row]:
    with _db() as conn:
        return conn.execute("SELECT * FROM as_score_events WHERE guild_id = ? AND user_id = ? ORDER BY id DESC "
                            "LIMIT ? OFFSET ?", (guild_id, user_id, min(max(limit, 1), 500), max(offset, 0))).fetchall()


def last_scored_at(guild_id: int, user_id: int, category: str) -> Optional[int]:
    with _db() as conn:
        row = conn.execute("SELECT MAX(created_at) AS t FROM as_score_events WHERE guild_id = ? AND user_id = ? "
                           "AND category = ? AND kind = 'detection'", (guild_id, user_id, category)).fetchone()
    return int(row["t"]) if row and row["t"] is not None else None


def adjust_score(guild_id: int, user_id: int, delta: int, reason: str, actor_id: Optional[int]) -> None:
    delta = int(delta)
    if delta == 0 or abs(delta) > 1000:
        raise ValueError("delta must be between -1000 and 1000 and not zero")
    with _db() as conn:
        conn.execute("INSERT INTO as_score_events (guild_id, user_id, delta, kind, reason, actor_id, created_at) "
                     "VALUES (?, ?, ?, 'adjustment', ?, ?, ?)",
                     (guild_id, user_id, delta, (reason or "manual adjustment")[:200], actor_id, int(time.time())))
        _audit(conn, guild_id, actor_id, "score.adjust", f"user:{user_id}", {"delta": delta, "reason": reason})


def reset_score(guild_id: int, user_id: int, actor_id: Optional[int], reason: str = "score reset") -> None:
    with _db() as conn:
        conn.execute("INSERT INTO as_score_events (guild_id, user_id, delta, kind, reason, actor_id, created_at) "
                     "VALUES (?, ?, 0, 'reset', ?, ?, ?)", (guild_id, user_id, reason[:200], actor_id, int(time.time())))
        _audit(conn, guild_id, actor_id, "score.reset", f"user:{user_id}")


def add_note(guild_id: int, user_id: int, author_id: int, note: str) -> int:
    text = (note or "").strip()[:500]
    if not text:
        raise ValueError("note is empty")
    with _db() as conn:
        cur = conn.execute("INSERT INTO as_notes (guild_id, user_id, author_id, note, created_at) VALUES (?,?,?,?,?)",
                           (guild_id, user_id, author_id, text, int(time.time())))
        _audit(conn, guild_id, author_id, "note.add", f"user:{user_id}")
        return int(cur.lastrowid)


def list_notes(guild_id: int, user_id: int, limit: int = 50) -> List[sqlite3.Row]:
    with _db() as conn:
        return conn.execute("SELECT * FROM as_notes WHERE guild_id = ? AND user_id = ? ORDER BY id DESC LIMIT ?",
                            (guild_id, user_id, min(max(limit, 1), 200))).fetchall()


def stats(guild_id: int, since: int) -> dict:
    """Counts for the overview: used by the bot now and the dashboard later."""
    with _db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND created_at >= ?",
                             (guild_id, since)).fetchone()[0]
        users = conn.execute("SELECT COUNT(DISTINCT user_id) FROM as_incidents WHERE guild_id = ? AND created_at >= ?",
                             (guild_id, since)).fetchone()[0]
        false_pos = conn.execute("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND created_at >= ? "
                                 "AND review_status = 'false_positive'", (guild_id, since)).fetchone()[0]
        by_category = {r["category"]: r["n"] for r in conn.execute(
            "SELECT category, COUNT(*) AS n FROM as_incidents WHERE guild_id = ? AND created_at >= ? "
            "GROUP BY category ORDER BY n DESC", (guild_id, since))}
    return {"detections": total, "users_flagged": users, "false_positives": false_pos, "by_category": by_category}


# ------------------------------------------------------------------------------
# Dashboard support (v2.0.0): filtered queries, analytics, access list
# ------------------------------------------------------------------------------
import datetime as _dt
from collections import Counter as _Counter

LINK_CATEGORIES = ("malicious_link", "suspicious_link", "lookalike_domain", "shortened_url", "suspicious_redirect",
                   "link_distribution")
ACCESS_LEVELS = ("viewer", "reviewer", "manager")
ACCESS_RANK = {"viewer": 1, "reviewer": 2, "manager": 3}


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _incident_where(guild_id: int, *, user_id=None, category=None, status=None, confidence=None, since=None,
                    until=None, search=None, dry_run=None, after_id=None) -> Tuple[str, list]:
    where, args = ["guild_id = ?"], [guild_id]
    for column, value in (("user_id", user_id), ("category", category), ("review_status", status),
                          ("confidence", confidence)):
        if value is not None:
            where.append(f"{column} = ?")
            args.append(value)
    if since is not None:
        where.append("created_at >= ?")
        args.append(int(since))
    if until is not None:
        where.append("created_at < ?")
        args.append(int(until))
    if dry_run is not None:
        where.append("dry_run = ?")
        args.append(int(bool(dry_run)))
    if after_id is not None:
        where.append("id > ?")
        args.append(int(after_id))
    if search:
        text = search.strip()[:100]
        number = _valid_id(text) if text.isdigit() else None
        if number is not None:
            where.append("(user_id = ? OR message_id = ? OR channel_id = ? OR id = ?)")
            args.extend([number, number, number, number])
        elif text:
            where.append("username LIKE ? ESCAPE '\\'")
            args.append(_like(text))
    return " AND ".join(where), args


def query_incidents(guild_id: int, *, limit: int = 50, offset: int = 0, **filters) -> Tuple[List[sqlite3.Row], int]:
    """Filtered, paged incidents plus the total number that match (for the dashboard's log table)."""
    clause, args = _incident_where(guild_id, **filters)
    with _db() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM as_incidents WHERE {clause}", args).fetchone()[0]
        rows = conn.execute(f"SELECT * FROM as_incidents WHERE {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                            (*args, min(max(int(limit), 1), 200), max(int(offset), 0))).fetchall()
    return rows, int(total)


def incident_in_guild(guild_id: int, incident_id: int) -> Optional[sqlite3.Row]:
    row = get_incident(incident_id)
    return row if row is not None and row["guild_id"] == guild_id else None


def count_audit(guild_id: int) -> int:
    with _db() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM as_audit WHERE guild_id = ?", (guild_id,)).fetchone()[0])


def count_notes(guild_id: int, user_id: int) -> int:
    with _db() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM as_notes WHERE guild_id = ? AND user_id = ?",
                                (guild_id, user_id)).fetchone()[0])


def query_domains(guild_id: int, *, scope: str = "all", classification: Optional[str] = None,
                  search: Optional[str] = None, limit: int = 100, offset: int = 0) -> Tuple[List[sqlite3.Row], int]:
    scopes = {"guild": (guild_id,), "global": (GLOBAL_SCOPE,)}.get(scope, (guild_id, GLOBAL_SCOPE))
    where, args = [f"guild_id IN ({','.join('?' for _ in scopes)})"], list(scopes)
    if classification in ("malicious", "suspicious", "safe"):
        where.append("classification = ?")
        args.append(classification)
    if search:
        where.append("domain LIKE ? ESCAPE '\\'")
        args.append(_like(search.strip().lower()[:100]))
    clause = " AND ".join(where)
    with _db() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM as_domains WHERE {clause}", args).fetchone()[0]
        rows = conn.execute(f"SELECT * FROM as_domains WHERE {clause} ORDER BY added_at DESC LIMIT ? OFFSET ?",
                            (*args, min(max(int(limit), 1), 200), max(int(offset), 0))).fetchall()
    return rows, int(total)


def domain_sources(guild_id: int) -> Dict[str, int]:
    with _db() as conn:
        return {r["source"]: r["n"] for r in conn.execute(
            "SELECT source, COUNT(*) AS n FROM as_domains WHERE guild_id IN (?, ?) GROUP BY source ORDER BY n DESC",
            (guild_id, GLOBAL_SCOPE))}


def risk_users(guild_id: int, settings: dict, *, now: Optional[float] = None, search: Optional[str] = None,
               min_level: Optional[str] = None, limit: int = 50, offset: int = 0) -> Tuple[List[dict], int]:
    """Users with a score above zero, highest first. Only users with recent score events can have points left."""
    now = now if now is not None else time.time()
    decay = float(settings["decay_per_day"])
    horizon = (settings["score_cap"] / decay + 1) * 86400 if decay > 0 else None
    with _db() as conn:
        if horizon is None:
            ids = [r[0] for r in conn.execute("SELECT DISTINCT user_id FROM as_score_events WHERE guild_id = ?", (guild_id,))]
        else:
            ids = [r[0] for r in conn.execute("SELECT DISTINCT user_id FROM as_score_events WHERE guild_id = ? AND "
                                              "created_at >= ?", (guild_id, int(now - horizon)))]
        ids = ids[:3000]
        by_user: Dict[int, List[scoring.ScoreEvent]] = {}
        for i in range(0, len(ids), 400):
            chunk = ids[i:i + 400]
            marks = ",".join("?" for _ in chunk)
            for r in conn.execute(f"SELECT user_id, delta, kind, created_at, incident_id FROM as_score_events "
                                  f"WHERE guild_id = ? AND user_id IN ({marks}) ORDER BY id", (guild_id, *chunk)):
                by_user.setdefault(r["user_id"], []).append(
                    scoring.ScoreEvent(r["delta"], r["kind"], r["created_at"], r["incident_id"]))
        scored = []
        for uid, events in by_user.items():
            score = scoring.compute_score(events, now, decay, settings["score_cap"])
            if score > 0:
                scored.append((uid, score))
        scored.sort(key=lambda p: (-p[1], p[0]))
        results = []
        for uid, score in scored:
            level = scoring.risk_level(settings, score)
            if min_level and not scoring.level_at_least(level, min_level):
                continue
            results.append((uid, score, level))
        info = {}
        keep = [u for u, _, _ in results]
        for i in range(0, len(keep), 400):
            chunk = keep[i:i + 400]
            marks = ",".join("?" for _ in chunk)
            for r in conn.execute(
                    f"SELECT user_id, COUNT(*) AS n, MAX(created_at) AS last_at, "
                    f"(SELECT username FROM as_incidents i2 WHERE i2.guild_id = i.guild_id AND i2.user_id = i.user_id "
                    f"ORDER BY id DESC LIMIT 1) AS username FROM as_incidents i "
                    f"WHERE guild_id = ? AND user_id IN ({marks}) GROUP BY user_id", (guild_id, *chunk)):
                info[r["user_id"]] = r
    rows = []
    needle = (search or "").strip().lower()
    for uid, score, level in results:
        meta = info.get(uid)
        name = (meta["username"] if meta else None) or ""
        if needle and needle not in name.lower() and needle != str(uid):
            continue
        rows.append({"user_id": uid, "username": name, "score": score, "level": level,
                     "incidents": int(meta["n"]) if meta else 0, "last_incident_at": meta["last_at"] if meta else None})
    total = len(rows)
    return rows[max(int(offset), 0): max(int(offset), 0) + min(max(int(limit), 1), 200)], total


def _bucket_start(ts: float, granularity: str) -> _dt.datetime:
    d = _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    if granularity == "weekly":
        return d - _dt.timedelta(days=d.weekday())
    if granularity == "monthly":
        return d.replace(day=1)
    return d


def _bucket_next(d: _dt.datetime, granularity: str) -> _dt.datetime:
    if granularity == "weekly":
        return d + _dt.timedelta(days=7)
    if granularity == "monthly":
        return (d.replace(day=28) + _dt.timedelta(days=4)).replace(day=1)
    return d + _dt.timedelta(days=1)


ANALYTICS_RANGES = {"daily": 30, "weekly": 12, "monthly": 12}


def _blocked(actions: Sequence[str]) -> bool:
    return "delete" in actions


def analytics(guild_id: int, granularity: str = "daily", *, now: Optional[float] = None,
              periods: Optional[int] = None) -> dict:
    """One pass over the period's incidents: time series, categories, domains, actions, false positives."""
    if granularity not in ANALYTICS_RANGES:
        raise ValueError("granularity must be daily, weekly or monthly")
    now = now if now is not None else time.time()
    periods = min(max(int(periods or ANALYTICS_RANGES[granularity]), 1), 60)
    end = _bucket_start(now, granularity)
    starts = [end]
    for _ in range(periods - 1):
        prev = starts[0]
        starts.insert(0, (prev - _dt.timedelta(days=1)).replace(day=1) if granularity == "monthly"
                      else prev - _dt.timedelta(days=7 if granularity == "weekly" else 1))
    first = starts[0]
    with _db() as conn:
        rows = conn.execute("SELECT created_at, category, actions, review_status, dry_run, detail, user_id "
                            "FROM as_incidents WHERE guild_id = ? AND created_at >= ? ORDER BY id LIMIT 50000",
                            (guild_id, int(first.timestamp()))).fetchall()
    series = {st: {"detections": 0, "blocked": 0, "false_positives": 0, "dry_run": 0} for st in starts}
    categories, domains, performed, failed, would = _Counter(), _Counter(), _Counter(), _Counter(), _Counter()
    users = set()
    for r in rows:
        bucket = series.get(_bucket_start(r["created_at"], granularity))
        try:
            actions = json.loads(r["actions"] or "[]")
        except ValueError:
            actions = []
        dry = bool(r["dry_run"])
        if bucket is not None:
            bucket["detections"] += 1
            bucket["dry_run"] += int(dry)
            bucket["blocked"] += int(_blocked(actions))
            bucket["false_positives"] += int(r["review_status"] == "false_positive")
        categories[r["category"]] += 1
        users.add(r["user_id"])
        for action in actions:
            if action.startswith("dry_run:"):
                would[action[8:]] += 1
            elif action.startswith("failed:"):
                failed[action[7:].split("(")[0]] += 1
            else:
                performed[action] += 1
        try:
            detail = json.loads(r["detail"] or "{}")
        except ValueError:
            detail = {}
        for dom in str(detail.get("domains") or detail.get("domain") or "").split(","):
            if dom.strip():
                domains[dom.strip()] += 1
    return {
        "granularity": granularity,
        "series": [{"start": int(st.timestamp()), "label": st.strftime("%Y-%m" if granularity == "monthly" else "%m-%d"),
                    **series[st]} for st in starts],
        "categories": dict(categories.most_common()),
        "top_domains": [{"domain": d, "count": n} for d, n in domains.most_common(10)],
        "actions": {"performed": dict(performed), "failed": dict(failed), "would_have": dict(would)},
        "totals": {"detections": len(rows), "users": len(users),
                   "blocked": sum(b["blocked"] for b in series.values()),
                   "false_positives": sum(b["false_positives"] for b in series.values())},
    }


def overview(guild_id: int, *, now: Optional[float] = None) -> dict:
    """Headline numbers for the dashboard's first page."""
    now = now if now is not None else time.time()
    day, week = int(now - 86400), int(now - 7 * 86400)
    marks = ",".join("?" for _ in LINK_CATEGORIES)
    with _db() as conn:
        def one(sql, *args):
            return int(conn.execute(sql, (guild_id, *args)).fetchone()[0])
        data = {
            "total_detections": one("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ?"),
            "detections_24h": one("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND created_at >= ?", day),
            "detections_7d": one("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND created_at >= ?", week),
            "blocked_messages": one("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND actions LIKE '%\"delete\"%'"),
            "suspicious_links": one(f"SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND category IN ({marks})",
                                    *LINK_CATEGORIES),
            "users_flagged": one("SELECT COUNT(DISTINCT user_id) FROM as_incidents WHERE guild_id = ? "
                                 "AND review_status != 'false_positive'"),
            "pending_review": one("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND review_status = 'pending' "
                                  "AND dry_run = 0 AND confidence != 'potential'"),
            "false_positives": one("SELECT COUNT(*) FROM as_incidents WHERE guild_id = ? AND review_status = 'false_positive'"),
        }
    return data


# ---- who may use the dashboard -------------------------------------------------------
def set_access(guild_id: int, kind: str, target_id, level: str, actor_id: Optional[int] = None) -> None:
    target = _valid_id(target_id)
    if kind not in ("user", "role") or level not in ACCESS_LEVELS or target is None:
        raise ValueError("invalid access entry")
    with _db() as conn:
        conn.execute("INSERT INTO as_dashboard_access (guild_id, kind, target_id, level, added_by, added_at) "
                     "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(guild_id, kind, target_id) DO UPDATE SET "
                     "level = excluded.level, added_by = excluded.added_by, added_at = excluded.added_at",
                     (guild_id, kind, target, level, actor_id, int(time.time())))
        _audit(conn, guild_id, actor_id, "access.set", f"{kind}:{target}", {"level": level})


def remove_access(guild_id: int, kind: str, target_id, actor_id: Optional[int] = None) -> bool:
    target = _valid_id(target_id)
    if kind not in ("user", "role") or target is None:
        raise ValueError("invalid access entry")
    with _db() as conn:
        cur = conn.execute("DELETE FROM as_dashboard_access WHERE guild_id = ? AND kind = ? AND target_id = ?",
                           (guild_id, kind, target))
        if cur.rowcount:
            _audit(conn, guild_id, actor_id, "access.remove", f"{kind}:{target}")
    return bool(cur.rowcount)


def list_access(guild_id: int) -> List[sqlite3.Row]:
    with _db() as conn:
        return conn.execute("SELECT * FROM as_dashboard_access WHERE guild_id = ? ORDER BY added_at DESC",
                            (guild_id,)).fetchall()


def access_level(guild_id: int, user_id: int, role_ids: Iterable[int]) -> Optional[str]:
    """The highest level an explicit access entry gives this user (directly or through a role)."""
    roles = [int(r) for r in role_ids]
    with _db() as conn:
        rows = conn.execute("SELECT kind, target_id, level FROM as_dashboard_access WHERE guild_id = ?",
                            (guild_id,)).fetchall()
    best = None
    for r in rows:
        if (r["kind"] == "user" and r["target_id"] == user_id) or (r["kind"] == "role" and r["target_id"] in roles):
            if best is None or ACCESS_RANK[r["level"]] > ACCESS_RANK[best]:
                best = r["level"]
    return best
