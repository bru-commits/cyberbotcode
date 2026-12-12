"""Secure REST API for CyberBot's anti-scam system. It runs inside the bot process.

The web dashboard (a separate server) is the only intended client. Every request is signed with a
shared secret (HMAC-SHA256, timestamp, one-time nonce). The signature only proves the request came
from the dashboard backend; it never decides what a person may do. For every server-specific route
the bot works out the acting person's rights itself, from its own view of the server, so a bug or
a stolen dashboard session can't grant more than the person has in Discord.

If the API can't start (no secret, port busy...) the bot carries on without it, and if the dashboard
is down the anti-scam engine is unaffected: nothing here is on the message-scanning path.

Contract: docs/API.md
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import time
import traceback
from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

from aiohttp import web

import antiscam
import antiscam_engine as eng
import antiscam_scoring as sc
import antiscam_store as store
import cyberbot_core as core

# aiohttp 3.10+ wants typed request keys; older versions only know plain strings.
_ACTOR = web.RequestKey("cb_actor", str) if hasattr(web, "RequestKey") else "cb_actor"
MAX_SKEW_SECONDS = 60
NONCE_TTL_SECONDS = 180
MAX_BODY_BYTES = 64 * 1024
MIN_SECRET_LENGTH = 32
READ_LIMIT_PER_MINUTE = 240
WRITE_LIMIT_PER_MINUTE = 40
LEVEL_RANK = {"viewer": 1, "reviewer": 2, "manager": 3}
_ID_RE = re.compile(r"^\d{1,20}$")
_INCIDENT_STATUSES = (sc.REVIEW_PENDING, sc.REVIEW_CONFIRMED, sc.REVIEW_FALSE_POSITIVE)


# ------------------------------------------------------------------------------
# Signing (the dashboard backend has its own copy of this function)
# ------------------------------------------------------------------------------
def canonical_target(path: str, pairs) -> str:
    """The path and query in one fixed spelling, so proxies that re-encode a URL can't break the signature."""
    query = urlencode(sorted((str(k), str(v)) for k, v in pairs), quote_via=quote, safe="")
    return path + ("?" + query if query else "")


def canonical_from_url(path_and_query: str) -> str:
    """For clients: '/api/v1/x?b=2&a=1' -> the canonical form the bot computes from the request it receives."""
    parts = urlsplit(path_and_query)
    return canonical_target(unquote(parts.path), parse_qsl(parts.query, keep_blank_values=True))


def sign(secret: str, timestamp: str, nonce: str, method: str, target: str, user_id: str, body: bytes) -> str:
    """HMAC over timestamp, nonce, method, canonical path+query, acting user and the body's hash."""
    canonical = "\n".join([timestamp, nonce, method.upper(), target, user_id, hashlib.sha256(body).hexdigest()])
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------------------
# Errors and small helpers
# ------------------------------------------------------------------------------
class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, **extra):
        super().__init__(message)
        self.status, self.code, self.message, self.extra = status, code, message, extra


def bad(message: str) -> ApiError:
    return ApiError(400, "bad_request", message)


def forbidden(message: str = "You don't have access to that.") -> ApiError:
    return ApiError(403, "forbidden", message)


def parse_id(raw, label: str = "id") -> int:
    text = str(raw).strip()
    if not _ID_RE.match(text):
        raise bad(f"{label} is not a valid Discord ID")
    value = int(text)
    if not 0 < value < 2 ** 63:
        raise bad(f"{label} is not a valid Discord ID")
    return value


def opt_id(raw, label: str) -> Optional[int]:
    return None if raw in (None, "") else parse_id(raw, label)


def clamp_int(raw, default: int, low: int, high: int) -> int:
    try:
        return min(max(int(raw), low), high)
    except (TypeError, ValueError):
        return default


async def read_json(request: web.Request) -> dict:
    if not request.body_exists:
        return {}
    try:
        data = await request.json()
    except (ValueError, UnicodeDecodeError):
        raise bad("The request body must be valid JSON")
    if not isinstance(data, dict):
        raise bad("The request body must be a JSON object")
    return data


def text_field(data: dict, key: str, limit: int, required: bool = False) -> str:
    value = data.get(key)
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise bad(f"{key} must be text")
    value = "".join(ch for ch in value if ch >= " " or ch in "\n\t").strip()
    if required and not value:
        raise bad(f"{key} can't be empty")
    return value[:limit]


def sid(value) -> Optional[str]:
    return None if value is None else str(value)


# ------------------------------------------------------------------------------
# Global threat alerts (shown on the Threat Intelligence page)
# ------------------------------------------------------------------------------
def record_global_alert(title: str, message: str) -> None:
    """Called by the /alert broadcast so the dashboard can show recent global alerts."""
    try:
        items = json.loads(core.get_kv("global_alerts") or "[]")
    except ValueError:
        items = []
    items.insert(0, {"title": str(title)[:200], "message": str(message)[:1500], "created_at": int(time.time())})
    core.set_kv("global_alerts", json.dumps(items[:20]))


def global_alerts() -> List[dict]:
    try:
        items = json.loads(core.get_kv("global_alerts") or "[]")
    except ValueError:
        return []
    return [i for i in items if isinstance(i, dict)][:20]


# ------------------------------------------------------------------------------
# Configuration
# ------------------------------------------------------------------------------
@dataclass(frozen=True)
class ApiConfig:
    secret: str
    host: str = "127.0.0.1"
    port: int = 8787
    allowed_ips: Tuple[str, ...] = ()
    owner_override: bool = False      # bot owner is manager in EVERY server (off unless BOT_API_OWNER_OVERRIDE=true)


def load_config(env=None) -> Optional[ApiConfig]:
    """None means the API is off: no secret set, or a secret too weak to trust."""
    env = os.environ if env is None else env
    secret = (env.get("BOT_API_SECRET") or "").strip()
    if not secret:
        return None
    if len(secret) < MIN_SECRET_LENGTH:
        print(f"⚠️ BOT_API_SECRET is shorter than {MIN_SECRET_LENGTH} characters; the dashboard API stays off.")
        return None
    try:
        port = int(env.get("BOT_API_PORT") or env.get("SERVER_PORT") or 8787)   # SERVER_PORT: set by Pterodactyl panels
    except ValueError:
        port = 8787
    ips = tuple(p for p in (env.get("BOT_API_ALLOWED_IPS") or "").replace(" ", "").split(",") if p)
    override = (env.get("BOT_API_OWNER_OVERRIDE") or "").strip().lower() in ("1", "true", "yes", "on")
    return ApiConfig(secret, (env.get("BOT_API_HOST") or "127.0.0.1").strip(), port, ips, override)


# ------------------------------------------------------------------------------
# Rate limiting and replay protection (in memory, bounded)
# ------------------------------------------------------------------------------
class RateLimiter:
    def __init__(self, limit: int, window: float = 60.0, max_keys: int = 2000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._hits: Dict[str, Deque[float]] = {}

    def check(self, key: str, now: Optional[float] = None) -> float:
        """0 when allowed, otherwise the seconds to wait."""
        now = time.monotonic() if now is None else now
        bucket = self._hits.setdefault(key, deque())
        while bucket and bucket[0] <= now - self.window:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return max(bucket[0] + self.window - now, 0.1)
        bucket.append(now)
        if len(self._hits) > self.max_keys:
            for stale in [k for k, q in self._hits.items() if not q or q[-1] <= now - self.window][: self.max_keys // 2]:
                self._hits.pop(stale, None)
        return 0.0


class NonceCache:
    def __init__(self, ttl: float = NONCE_TTL_SECONDS, max_items: int = 20000):
        self.ttl, self.max_items = ttl, max_items
        self._seen: Dict[str, float] = {}

    def use(self, nonce: str, now: Optional[float] = None) -> bool:
        """False if this nonce was already used."""
        now = time.monotonic() if now is None else now
        if len(self._seen) > self.max_items // 2:
            for key in [k for k, t in self._seen.items() if t <= now]:
                del self._seen[key]
        if nonce in self._seen and self._seen[nonce] > now:
            return False
        if len(self._seen) >= self.max_items:
            return False  # under attack: refuse rather than grow without bound
        self._seen[nonce] = now + self.ttl
        return True


# ------------------------------------------------------------------------------
# The API
# ------------------------------------------------------------------------------
@dataclass
class Actor:
    user_id: int
    level: Optional[str]
    is_owner: bool = False

    def at_least(self, level: str) -> bool:
        return self.level is not None and LEVEL_RANK[self.level] >= LEVEL_RANK[level]


class Api:
    def __init__(self, bot, config: ApiConfig, version: str = "dev"):
        self.bot, self.config, self.version = bot, config, version
        self.nonces = NonceCache()
        self.reads = RateLimiter(READ_LIMIT_PER_MINUTE)
        self.writes = RateLimiter(WRITE_LIMIT_PER_MINUTE)
        self._networks = []
        for item in config.allowed_ips:
            try:
                self._networks.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                print(f"⚠️ BOT_API_ALLOWED_IPS: ignoring {item!r}")
        self.app = web.Application(middlewares=[self.middleware], client_max_size=MAX_BODY_BYTES)
        self._routes()

    # ----- access -----------------------------------------------------------
    async def member_for(self, guild, user_id: int, allow_fetch: bool = True):
        member = guild.get_member(user_id)
        if member is None and allow_fetch:
            try:
                member = await asyncio.wait_for(guild.fetch_member(user_id), 5)
            except Exception:
                member = None
        return member

    async def actor_in(self, guild, user_id: int, allow_fetch: bool = True) -> Actor:
        """What this person may do in this server, decided here from Discord's own data."""
        try:
            owner = bool(await self.bot.is_owner(_Snowflake(user_id)))
        except Exception:
            owner = False
        member = await self.member_for(guild, user_id, allow_fetch)
        best: Optional[str] = "manager" if (owner and self.config.owner_override) else None

        def raise_to(level: str):
            nonlocal best
            if best is None or LEVEL_RANK[level] > LEVEL_RANK[best]:
                best = level

        if member is not None:
            perms = member.guild_permissions
            if guild.owner_id == user_id or perms.administrator or perms.manage_guild:
                raise_to("manager")
            elif perms.manage_messages or perms.moderate_members:
                raise_to("reviewer")
            explicit = await asyncio.to_thread(store.access_level, guild.id, user_id, [r.id for r in member.roles])
            if explicit:
                raise_to(explicit)
        elif guild.owner_id == user_id:
            raise_to("manager")
        return Actor(user_id, best, owner)

    # ----- middleware -------------------------------------------------------
    @web.middleware
    async def middleware(self, request: web.Request, handler):
        try:
            self._check_ip(request)
            await self._verify(request)
            actor_id = int(request[_ACTOR])
            key = f"user:{actor_id}" if actor_id else f"ip:{request.remote}"
            limiter = self.reads if request.method in ("GET", "HEAD") else self.writes
            wait = limiter.check(key)
            if wait:
                raise ApiError(429, "rate_limited", "Too many requests. Slow down.", retry_after=round(wait, 1))
            response = await handler(request)
        except ApiError as exc:
            response = web.json_response({"error": exc.code, "message": exc.message, **exc.extra}, status=exc.status)
        except web.HTTPException as exc:
            code = {404: "not_found", 405: "bad_request", 413: "bad_request"}.get(exc.status, "bad_request")
            response = web.json_response({"error": code, "message": exc.reason or "Request refused"}, status=exc.status)
        except asyncio.CancelledError:
            raise
        except Exception:
            traceback.print_exc()
            response = web.json_response({"error": "server_error", "message": "Something went wrong."}, status=500)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def _check_ip(self, request: web.Request) -> None:
        if not self._networks:
            return
        try:
            address = ipaddress.ip_address(request.remote or "")
        except ValueError:
            raise ApiError(403, "forbidden", "Not allowed.")
        if not any(address in net for net in self._networks):
            raise ApiError(403, "forbidden", "Not allowed.")

    async def _verify(self, request: web.Request) -> None:
        headers = request.headers
        timestamp, nonce = headers.get("X-CB-Timestamp", ""), headers.get("X-CB-Nonce", "")
        user, signature = headers.get("X-CB-User", ""), headers.get("X-CB-Signature", "")
        if not (timestamp and nonce and signature and user.isdigit() and 8 <= len(nonce) <= 64):
            raise ApiError(401, "unauthorized", "Missing or malformed authentication headers.")
        try:
            skew = abs(time.time() - int(timestamp))
        except ValueError:
            raise ApiError(401, "unauthorized", "Bad timestamp.")
        if skew > MAX_SKEW_SECONDS:
            raise ApiError(401, "unauthorized", "Request expired (check the clocks on both servers).")
        body = await request.read()
        target = canonical_target(request.path, request.query.items())
        expected = sign(self.config.secret, timestamp, nonce, request.method, target, user, body)
        if not hmac.compare_digest(expected, signature):
            raise ApiError(401, "unauthorized", "Bad signature.")
        if not self.nonces.use(nonce):
            raise ApiError(401, "unauthorized", "Request already used.")
        request[_ACTOR] = user

    # ----- routing ----------------------------------------------------------
    def _routes(self) -> None:
        r = self.app.router
        P = "/api/v1"
        r.add_get(f"{P}/health", self.health)
        r.add_get(f"{P}/schema", self.schema)
        r.add_get(f"{P}/me/guilds", self.my_guilds)
        G = f"{P}/guilds/{{gid}}"
        for method, path, fn, level in [
            ("GET", "/overview", self.overview, "viewer"),
            ("GET", "/meta", self.meta, "viewer"),
            ("GET", "/config", self.get_config, "viewer"),
            ("PATCH", "/config", self.patch_config, "manager"),
            ("POST", "/exemptions", self.add_exemption, "manager"),
            ("DELETE", "/exemptions/{kind}/{target}", self.remove_exemption, "manager"),
            ("GET", "/threats/summary", self.threat_summary, "viewer"),
            ("GET", "/threats/domains", self.list_domains, "viewer"),
            ("POST", "/threats/domains", self.add_domain, "manager"),
            ("DELETE", "/threats/domains", self.delete_domain, "manager"),
            ("GET", "/threats/blacklist", self.list_blacklist, "viewer"),
            ("GET", "/incidents", self.list_incidents, "viewer"),
            ("GET", "/incidents/stream", self.incident_stream, "viewer"),
            ("GET", "/incidents/{iid}", self.get_incident, "viewer"),
            ("POST", "/incidents/{iid}/review", self.review_incident, "reviewer"),
            ("GET", "/users", self.list_users, "viewer"),
            ("GET", "/users/{uid}", self.get_user, "viewer"),
            ("POST", "/users/{uid}/adjust", self.adjust_user, "manager"),
            ("POST", "/users/{uid}/reset", self.reset_user, "manager"),
            ("POST", "/users/{uid}/notes", self.add_user_note, "reviewer"),
            ("GET", "/stats", self.stats, "viewer"),
            ("POST", "/test", self.test_text, "reviewer"),
            ("GET", "/access", self.get_access, "manager"),
            ("PUT", "/access", self.put_access, "manager"),
            ("DELETE", "/access/{kind}/{target}", self.delete_access, "manager"),
            ("GET", "/audit", self.audit, "manager"),
        ]:
            r.add_route(method, G + path, self._guarded(fn, level))

    def _guarded(self, fn, level: str):
        async def handler(request: web.Request):
            gid = parse_id(request.match_info["gid"], "server id")
            guild = self.bot.get_guild(gid)
            actor_id = int(request[_ACTOR])
            if guild is None or actor_id == 0:
                raise forbidden("You don't have access to that server.")
            actor = await self.actor_in(guild, actor_id)
            if not actor.at_least("viewer"):
                raise forbidden("You don't have access to that server.")
            if not actor.at_least(level):
                raise forbidden(f"That needs the {level} role on this server's dashboard.")
            return await fn(request, guild, actor)
        return handler

    # ----- serializers ------------------------------------------------------
    @staticmethod
    def incident(row) -> dict:
        def load(text, default):
            try:
                return json.loads(text or "")
            except ValueError:
                return default
        return {
            "id": row["id"], "user_id": str(row["user_id"]), "username": row["username"] or "",
            "message_id": str(row["message_id"]), "channel_id": str(row["channel_id"]),
            "category": row["category"], "category_label": eng.CATEGORY_LABELS.get(row["category"], row["category"]),
            "confidence": row["confidence"], "points": row["points"], "dry_run": bool(row["dry_run"]),
            "actions": load(row["actions"], []), "detail": load(row["detail"], {}), "snippet": row["snippet"] or "",
            "review_status": row["review_status"], "reviewed_by": sid(row["reviewed_by"]),
            "reviewed_at": row["reviewed_at"], "created_at": row["created_at"],
        }

    @staticmethod
    def channel_ref(guild, channel_id) -> Optional[dict]:
        if not channel_id:
            return None
        channel = guild.get_channel(channel_id)
        return {"id": str(channel_id), "name": channel.name if channel is not None else "deleted channel"}

    @staticmethod
    def name_of(guild, user_id) -> str:
        member = guild.get_member(user_id) if user_id else None
        return (member.display_name if member is not None else str(user_id or ""))[:100]

    # ----- global routes ----------------------------------------------------
    async def health(self, request):
        version = await asyncio.to_thread(store.schema_version)
        return web.json_response({"ok": True, "bot_version": self.version, "schema_version": version,
                                  "guilds": len(self.bot.guilds)})

    async def schema(self, request):
        return web.json_response({
            "categories": [{"key": k, "label": v} for k, v in eng.CATEGORY_LABELS.items()],
            "actions": [{"key": a, "label": a.capitalize(), "punishing": a in sc.PUNISHING_ACTIONS} for a in sc.ALL_ACTIONS],
            "confidence": [eng.CONF_POTENTIAL, eng.CONF_HIGH, eng.CONF_CONFIRMED],
            "levels": list(sc.LEVELS), "level_labels": sc.LEVEL_LABELS, "defaults": sc.DEFAULT_CONFIG,
        })

    async def my_guilds(self, request):
        actor_id = int(request[_ACTOR])
        if actor_id == 0:
            raise ApiError(400, "bad_request", "A user is required.")
        guilds = list(self.bot.guilds)[:100]
        allow_fetch = len(guilds) <= 25
        cards = []
        for guild in guilds:
            actor = await self.actor_in(guild, actor_id, allow_fetch)
            if not actor.at_least("viewer"):
                continue
            cfg = store.cached_config(guild.id) or await asyncio.to_thread(store.get_config, guild.id)
            cards.append({"id": str(guild.id), "name": guild.name,
                          "icon_url": guild.icon.url if getattr(guild, "icon", None) else None,
                          "member_count": guild.member_count or 0, "level": actor.level, "mode": cfg.mode,
                          "is_owner": actor.is_owner})
        cards.sort(key=lambda c: c["name"].lower())
        return web.json_response({"guilds": cards})

    # ----- overview and metadata -------------------------------------------
    def _checks(self, guild, cfg) -> List[dict]:
        me = guild.me
        perms = me.guild_permissions if me is not None else None
        log_id = cfg.notify_channel_id or cfg.log_channel_id
        channel = guild.get_channel(log_id) if log_id else None
        can_send = bool(channel is not None and me is not None and channel.permissions_for(me).send_messages)
        return [
            {"key": "log_channel", "label": "Log channel", "ok": can_send,
             "hint": "Choose a channel the bot can write to, so staff see detections." if not can_send else ""},
            {"key": "delete", "label": "Can delete messages", "ok": bool(perms and perms.manage_messages),
             "hint": "Give the bot Manage Messages so active mode can remove scams."},
            {"key": "timeout", "label": "Can time out members",
             "ok": bool(perms and perms.moderate_members) or not cfg.settings["timeout"]["enabled"],
             "hint": "Timeouts are on but the bot lacks Moderate Members."},
            {"key": "content", "label": "Can read message text", "ok": bool(self.bot.intents.message_content),
             "hint": "Enable the Message Content intent in the Discord Developer Portal."},
        ]

    async def overview(self, request, guild, actor):
        gid = guild.id
        cfg = await asyncio.to_thread(store.get_config, gid)
        stats = await asyncio.to_thread(store.overview, gid)
        trend = await asyncio.to_thread(store.analytics, gid, "daily", periods=14)
        rows, _ = await asyncio.to_thread(store.query_incidents, gid, limit=10)
        return web.json_response({
            "guild": {"id": str(gid), "name": guild.name, "icon_url": guild.icon.url if guild.icon else None,
                      "member_count": guild.member_count or 0},
            "level": actor.level, "is_owner": actor.is_owner,
            "protection": {"mode": cfg.mode, "enabled": cfg.enabled, "dry_run": cfg.dry_run,
                           "log_channel": self.channel_ref(guild, cfg.log_channel_id),
                           "notify_channel": self.channel_ref(guild, cfg.notify_channel_id),
                           "checks": self._checks(guild, cfg)},
            "stats": stats, "trend": trend["series"], "recent": [self.incident(r) for r in rows],
        })

    async def meta(self, request, guild, actor):
        channels = []
        for ch in list(guild.text_channels)[:400]:
            channels.append({"id": str(ch.id), "name": ch.name, "category": ch.category.name if ch.category else None,
                             "type": "announcement" if ch.is_news() else "text"})
        for ch in list(getattr(guild, "forums", []))[:50]:
            channels.append({"id": str(ch.id), "name": ch.name, "category": ch.category.name if ch.category else None,
                             "type": "forum"})
        roles = [{"id": str(r.id), "name": r.name, "color": r.color.value, "position": r.position}
                 for r in guild.roles if not r.is_default()]
        roles.sort(key=lambda r: -r["position"])
        perms = guild.me.guild_permissions if guild.me is not None else None
        bot = {name: bool(perms and getattr(perms, name)) for name in
               ("manage_messages", "moderate_members", "manage_channels", "ban_members")}
        return web.json_response({"channels": channels, "roles": roles[:250], "bot": bot})

    # ----- configuration ----------------------------------------------------
    def _exemptions(self, guild, cfg) -> dict:
        return {
            "roles": [{"id": str(i), "name": (guild.get_role(i).name if guild.get_role(i) else "deleted role")}
                      for i in sorted(cfg.exempt_roles)],
            "users": [{"id": str(i), "name": self.name_of(guild, i)} for i in sorted(cfg.exempt_users)],
            "channels": [{"id": str(i), "name": (guild.get_channel(i).name if guild.get_channel(i) else "deleted channel")}
                         for i in sorted(cfg.exempt_channels)],
        }

    def _config_json(self, guild, cfg) -> dict:
        return {"enabled": cfg.enabled, "dry_run": cfg.dry_run, "mode": cfg.mode,
                "log_channel_id": sid(cfg.log_channel_id), "notify_channel_id": sid(cfg.notify_channel_id),
                "settings": cfg.settings, "exemptions": self._exemptions(guild, cfg)}

    async def get_config(self, request, guild, actor):
        cfg = await asyncio.to_thread(store.get_config, guild.id, True)
        return web.json_response(self._config_json(guild, cfg))

    async def patch_config(self, request, guild, actor):
        data = await read_json(request)
        unknown = set(data) - {"enabled", "dry_run", "log_channel_id", "notify_channel_id", "settings"}
        if unknown:
            raise bad(f"Unknown field(s): {', '.join(sorted(unknown))}")
        kwargs: Dict[str, Any] = {}
        for key in ("enabled", "dry_run"):
            if key in data:
                if not isinstance(data[key], bool):
                    raise bad(f"{key} must be true or false")
                kwargs[key] = data[key]
        for key in ("log_channel_id", "notify_channel_id"):
            if key in data:
                channel_id = opt_id(data[key], key)
                if channel_id is not None and guild.get_channel(channel_id) is None:
                    raise bad(f"{key} is not a channel in this server")
                kwargs[key] = channel_id
        patch = None
        if "settings" in data:
            if not isinstance(data["settings"], dict):
                raise bad("settings must be an object")
            patch = data["settings"]
        cfg, problems = await asyncio.to_thread(lambda: store.save_config(
            guild.id, settings_patch=patch, actor_id=actor.user_id, **kwargs))
        return web.json_response({"config": self._config_json(guild, cfg), "problems": problems})

    async def add_exemption(self, request, guild, actor):
        data = await read_json(request)
        kind, target = data.get("kind"), parse_id(data.get("id"), "id")
        if kind == "role" and guild.get_role(target) is None:
            raise bad("That role isn't in this server")
        if kind == "channel" and guild.get_channel(target) is None:
            raise bad("That channel isn't in this server")
        try:
            await asyncio.to_thread(store.add_exemption, guild.id, kind, target, actor.user_id)
        except ValueError as exc:
            raise bad(str(exc))
        cfg = await asyncio.to_thread(store.get_config, guild.id, True)
        return web.json_response({"exemptions": self._exemptions(guild, cfg)})

    async def remove_exemption(self, request, guild, actor):
        target = parse_id(request.match_info["target"], "id")
        try:
            await asyncio.to_thread(store.remove_exemption, guild.id, request.match_info["kind"], target, actor.user_id)
        except ValueError as exc:
            raise bad(str(exc))
        cfg = await asyncio.to_thread(store.get_config, guild.id, True)
        return web.json_response({"exemptions": self._exemptions(guild, cfg)})

    # ----- threat intelligence ---------------------------------------------
    async def threat_summary(self, request, guild, actor):
        gid = guild.id

        def work():
            _, global_total = store.query_domains(gid, scope="global", limit=1)
            _, server_total = store.query_domains(gid, scope="guild", limit=1)
            return (global_total, server_total, len(core.blacklist_entries()), store.domain_sources(gid),
                    store.analytics(gid, "daily", periods=30)["categories"], store.query_incidents(gid, limit=10)[0])
        g_total, s_total, bl_total, sources, categories, recent = await asyncio.to_thread(work)
        return web.json_response({
            "global_domains": g_total, "guild_domains": s_total, "blacklist_total": bl_total, "sources": sources,
            "categories_30d": categories, "recent": [self.incident(r) for r in recent],
            "global_alerts": await asyncio.to_thread(global_alerts),
        })

    async def list_domains(self, request, guild, actor):
        q = request.query
        scope = q.get("scope", "all")
        if scope not in ("all", "server", "global"):
            raise bad("scope must be all, server or global")
        rows, total = await asyncio.to_thread(
            lambda: store.query_domains(guild.id, scope="guild" if scope == "server" else scope,
                                        classification=q.get("classification"), search=q.get("q"),
                                        limit=clamp_int(q.get("limit"), 50, 1, 200), offset=clamp_int(q.get("offset"), 0, 0, 10 ** 6)))
        items = [{"id": r["id"], "domain": r["domain"], "scope": "global" if r["guild_id"] == store.GLOBAL_SCOPE else "server",
                  "classification": r["classification"], "source": r["source"], "note": r["note"] or "",
                  "added_by": sid(r["added_by"]), "added_at": r["added_at"]} for r in rows]
        return web.json_response({"items": items, "total": total})

    def _domain_scope(self, guild, actor, scope) -> int:
        if scope == "global":
            if not actor.is_owner:
                raise forbidden("Only the bot owner can change the global list.")
            return store.GLOBAL_SCOPE
        if scope in ("server", None, ""):
            return guild.id
        raise bad("scope must be server or global")

    async def add_domain(self, request, guild, actor):
        data = await read_json(request)
        target = self._domain_scope(guild, actor, data.get("scope"))
        try:
            domain = await asyncio.to_thread(lambda: store.set_domain(
                target, text_field(data, "domain", 300, True), str(data.get("classification")), source="dashboard",
                note=text_field(data, "note", 200), actor_id=actor.user_id))
        except ValueError as exc:
            raise bad(str(exc))
        return web.json_response({"domain": domain})

    async def delete_domain(self, request, guild, actor):
        target = self._domain_scope(guild, actor, request.query.get("scope"))
        try:
            removed = await asyncio.to_thread(store.remove_domain, target, request.query.get("domain", ""), actor.user_id)
        except ValueError as exc:
            raise bad(str(exc))
        return web.json_response({"removed": removed})

    async def list_blacklist(self, request, guild, actor):
        q = (request.query.get("q") or "").strip().lower()[:100]
        limit, offset = clamp_int(request.query.get("limit"), 50, 1, 200), clamp_int(request.query.get("offset"), 0, 0, 10 ** 6)

        def work():
            entries = core.blacklist_entries()
            if q:
                entries = [e for e in entries if q in str(e["user_id"]) or q in e["reason"].lower()]
            entries.reverse()
            return entries
        entries = await asyncio.to_thread(work)
        items = [{"user_id": str(e["user_id"]), "reason": e["reason"], "type": e["type"], "case_id": e["case_id"]}
                 for e in entries[offset: offset + limit]]
        return web.json_response({"items": items, "total": len(entries)})

    # ----- incidents --------------------------------------------------------
    async def list_incidents(self, request, guild, actor):
        q = request.query
        filters: Dict[str, Any] = {}
        if q.get("user_id"):
            filters["user_id"] = parse_id(q["user_id"], "user_id")
        if q.get("category"):
            if q["category"] not in eng.ALL_CATEGORIES:
                raise bad("unknown category")
            filters["category"] = q["category"]
        if q.get("status"):
            if q["status"] not in _INCIDENT_STATUSES:
                raise bad("unknown status")
            filters["status"] = q["status"]
        if q.get("confidence"):
            if q["confidence"] not in (eng.CONF_POTENTIAL, eng.CONF_HIGH, eng.CONF_CONFIRMED):
                raise bad("unknown confidence")
            filters["confidence"] = q["confidence"]
        for key in ("since", "until"):
            if q.get(key):
                filters[key] = clamp_int(q[key], 0, 0, 2 ** 40)
        if q.get("dry_run") in ("true", "false"):
            filters["dry_run"] = q["dry_run"] == "true"
        if q.get("q"):
            filters["search"] = q["q"]
        rows, total = await asyncio.to_thread(lambda: store.query_incidents(
            guild.id, limit=clamp_int(q.get("limit"), 50, 1, 100), offset=clamp_int(q.get("offset"), 0, 0, 10 ** 6), **filters))
        return web.json_response({"items": [self.incident(r) for r in rows], "total": total})

    async def incident_stream(self, request, guild, actor):
        after = clamp_int(request.query.get("after"), 0, 0, 2 ** 62)
        rows, _ = await asyncio.to_thread(lambda: store.query_incidents(guild.id, after_id=after, limit=50))
        rows = list(reversed(rows))
        latest = rows[-1]["id"] if rows else after
        return web.json_response({"items": [self.incident(r) for r in rows], "latest_id": latest})

    async def get_incident(self, request, guild, actor):
        row = await asyncio.to_thread(store.incident_in_guild, guild.id, parse_id(request.match_info["iid"], "incident id"))
        if row is None:
            raise ApiError(404, "not_found", "No such incident.")
        return web.json_response({"incident": self.incident(row)})

    async def review_incident(self, request, guild, actor):
        iid = parse_id(request.match_info["iid"], "incident id")
        data = await read_json(request)
        status = data.get("status")
        if status not in (sc.REVIEW_CONFIRMED, sc.REVIEW_FALSE_POSITIVE):
            raise bad("status must be confirmed or false_positive")
        row = await asyncio.to_thread(store.incident_in_guild, guild.id, iid)
        if row is None:
            raise ApiError(404, "not_found", "No such incident.")
        changed, note = await antiscam.review_message_incidents(guild, row["message_id"], status, actor.user_id)
        fresh = await asyncio.to_thread(store.incident_in_guild, guild.id, iid)
        return web.json_response({"incident": self.incident(fresh), "changed": changed, "note": note.strip()})

    # ----- users ------------------------------------------------------------
    async def list_users(self, request, guild, actor):
        q = request.query
        cfg = await asyncio.to_thread(store.get_config, guild.id)
        min_level = q.get("min_level") or None
        if min_level is not None and min_level not in sc.LEVELS[1:]:
            raise bad("unknown level")
        items, total = await asyncio.to_thread(lambda: store.risk_users(
            guild.id, cfg.settings, search=q.get("q"), min_level=min_level,
            limit=clamp_int(q.get("limit"), 50, 1, 200), offset=clamp_int(q.get("offset"), 0, 0, 10 ** 6)))
        for item in items:
            item["user_id"] = str(item["user_id"])
        return web.json_response({"items": items, "total": total, "thresholds": cfg.settings["levels"]})

    async def _user_detail(self, guild, user_id: int) -> dict:
        gid = guild.id
        cfg = await asyncio.to_thread(store.get_config, gid)

        def work():
            return (store.get_score(gid, user_id, cfg.settings), store.score_history(gid, user_id, 100),
                    store.list_incidents(gid, user_id=user_id, limit=50), store.list_notes(gid, user_id, 50))
        score, history, incidents, notes = await asyncio.to_thread(work)
        member = guild.get_member(user_id)
        last_name = next((r["username"] for r in incidents if r["username"]), "")
        return {
            "user": {"id": str(user_id), "username": member.name if member else last_name,
                     "display_name": member.display_name if member else last_name,
                     "avatar_url": member.display_avatar.url if member else None, "in_server": member is not None},
            "score": score, "level": sc.risk_level(cfg.settings, score), "thresholds": cfg.settings["levels"],
            "history": [{"id": h["id"], "delta": h["delta"], "kind": h["kind"], "reason": h["reason"] or "",
                         "category": h["category"], "incident_id": h["incident_id"], "actor_id": sid(h["actor_id"]),
                         "created_at": h["created_at"]} for h in history],
            "incidents": [self.incident(r) for r in incidents],
            "notes": [{"id": n["id"], "author_id": str(n["author_id"]), "author_name": self.name_of(guild, n["author_id"]),
                       "note": n["note"], "created_at": n["created_at"]} for n in notes],
        }

    async def get_user(self, request, guild, actor):
        return web.json_response(await self._user_detail(guild, parse_id(request.match_info["uid"], "user id")))

    async def adjust_user(self, request, guild, actor):
        uid = parse_id(request.match_info["uid"], "user id")
        data = await read_json(request)
        delta = data.get("delta")
        if isinstance(delta, bool) or not isinstance(delta, int):
            raise bad("delta must be a whole number")
        try:
            await asyncio.to_thread(store.adjust_score, guild.id, uid, delta, text_field(data, "reason", 200) or "manual adjustment",
                                    actor.user_id)
        except ValueError as exc:
            raise bad(str(exc))
        return web.json_response(await self._user_detail(guild, uid))

    async def reset_user(self, request, guild, actor):
        uid = parse_id(request.match_info["uid"], "user id")
        data = await read_json(request)
        await asyncio.to_thread(store.reset_score, guild.id, uid, actor.user_id, text_field(data, "reason", 200) or "score reset")
        return web.json_response(await self._user_detail(guild, uid))

    async def add_user_note(self, request, guild, actor):
        uid = parse_id(request.match_info["uid"], "user id")
        data = await read_json(request)
        try:
            await asyncio.to_thread(store.add_note, guild.id, uid, actor.user_id, text_field(data, "note", 500, True))
        except ValueError as exc:
            raise bad(str(exc))
        return web.json_response(await self._user_detail(guild, uid))

    # ----- statistics and testing ------------------------------------------
    async def stats(self, request, guild, actor):
        granularity = request.query.get("range", "daily")
        if granularity not in store.ANALYTICS_RANGES:
            raise bad("range must be daily, weekly or monthly")
        return web.json_response(await asyncio.to_thread(store.analytics, guild.id, granularity))

    async def test_text(self, request, guild, actor):
        data = await read_json(request)
        text = text_field(data, "text", 1500, True)
        cfg = await asyncio.to_thread(store.get_config, guild.id)
        await asyncio.to_thread(store.warm_domains, guild.id)
        analysis = eng.analyze(text, (), store.domain_lookup(guild.id))
        findings = sc.enabled_findings(cfg.settings, analysis.findings)
        allocation = sc.allocate_points(cfg.settings, findings)
        total = sum(points for _, points in allocation)
        top = max((f.confidence for f in findings), key=lambda c: eng.CONF_ORDER[c], default=eng.CONF_NONE)
        level = sc.risk_level(cfg.settings, total)
        return web.json_response({
            "verdict": top,
            "findings": [{"category": f.category, "label": eng.CATEGORY_LABELS.get(f.category, f.category),
                          "confidence": f.confidence, "reason": f.reason, "points": p} for f, p in allocation],
            "total_points": total, "level": level, "actions": sc.plan_actions(cfg.settings, top, level).actions,
        })

    # ----- access and audit -------------------------------------------------
    def _access_entries(self, guild, rows) -> List[dict]:
        entries = []
        for r in rows:
            if r["kind"] == "role":
                role = guild.get_role(r["target_id"])
                name = role.name if role else "deleted role"
            else:
                name = self.name_of(guild, r["target_id"])
            entries.append({"kind": r["kind"], "id": str(r["target_id"]), "name": name, "level": r["level"],
                            "added_by": sid(r["added_by"]), "added_at": r["added_at"]})
        return entries

    async def get_access(self, request, guild, actor):
        rows = await asyncio.to_thread(store.list_access, guild.id)
        return web.json_response({"entries": self._access_entries(guild, rows), "defaults": [
            "Server owner, Administrator and Manage Server: manager (everything).",
            "Manage Messages or Moderate Members: reviewer (review incidents, add notes, run tests).",
            "The bot owner: manager on every server the bot is in.",
            "Anyone else: no access unless added below.",
        ]})

    async def put_access(self, request, guild, actor):
        data = await read_json(request)
        kind, target = data.get("kind"), parse_id(data.get("id"), "id")
        if kind == "role" and guild.get_role(target) is None:
            raise bad("That role isn't in this server")
        try:
            await asyncio.to_thread(store.set_access, guild.id, kind, target, data.get("level"), actor.user_id)
        except ValueError as exc:
            raise bad(str(exc))
        rows = await asyncio.to_thread(store.list_access, guild.id)
        return web.json_response({"entries": self._access_entries(guild, rows)})

    async def delete_access(self, request, guild, actor):
        target = parse_id(request.match_info["target"], "id")
        try:
            await asyncio.to_thread(store.remove_access, guild.id, request.match_info["kind"], target, actor.user_id)
        except ValueError as exc:
            raise bad(str(exc))
        rows = await asyncio.to_thread(store.list_access, guild.id)
        return web.json_response({"entries": self._access_entries(guild, rows)})

    async def audit(self, request, guild, actor):
        limit, offset = clamp_int(request.query.get("limit"), 50, 1, 200), clamp_int(request.query.get("offset"), 0, 0, 10 ** 6)
        rows, total = await asyncio.to_thread(lambda: (store.audit_log(guild.id, limit, offset), store.count_audit(guild.id)))
        items = []
        for r in rows:
            try:
                detail = json.loads(r["detail"]) if r["detail"] else None
            except ValueError:
                detail = None
            items.append({"id": r["id"], "actor_id": sid(r["actor_id"]), "actor_name": self.name_of(guild, r["actor_id"]),
                          "action": r["action"], "target": r["target"] or "", "detail": detail, "created_at": r["created_at"]})
        return web.json_response({"items": items, "total": total})


class _Snowflake:
    """Just enough of a Discord object for bot.is_owner()."""

    def __init__(self, id: int):
        self.id = id


# ------------------------------------------------------------------------------
# Starting and stopping inside the bot
# ------------------------------------------------------------------------------
_runner: Optional[web.AppRunner] = None


async def start(bot, version: str = "dev", env=None) -> bool:
    """Starts the API if a valid BOT_API_SECRET is set. Never raises: the bot must not depend on it."""
    global _runner
    try:
        config = load_config(env)
        if config is None:
            print("ℹ️ Dashboard API is off (set BOT_API_SECRET to turn it on).")
            return False
        api = Api(bot, config, version)
        runner = web.AppRunner(api.app, access_log=None)
        await runner.setup()
        await web.TCPSite(runner, config.host, config.port).start()
        _runner = runner
        print(f"🌐 Dashboard API listening on {config.host}:{config.port}")
        return True
    except Exception:
        traceback.print_exc()
        print("⚠️ The dashboard API failed to start; CyberBot is running without it.")
        return False


async def stop() -> None:
    global _runner
    if _runner is not None:
        try:
            await _runner.cleanup()
        finally:
            _runner = None
