"""Discord side of CyberBot's anti-scam system.

bot.py only has to: call init(bot) once, call schedule(message) for guild messages, call
on_edit(before, after) for edits, and use the helpers below from the /setup panel.
Every Discord action here is wrapped so a failure is logged and skipped; nothing in this module
can stop the rest of the bot from working.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import time
import traceback
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Sequence, Set

import discord
from discord import app_commands
from discord.ext import tasks

import antiscam_engine as eng
import antiscam_scoring as sc
import antiscam_store as store
import cyberbot_core as core

LOG_CHANNEL_NAME = "cyberbot-scam-log"
NO_MENTIONS = discord.AllowedMentions.none()
STAFF_PERMS = ("administrator", "manage_guild", "manage_messages", "moderate_members", "kick_members", "ban_members")
REVIEW_PERMS = ("administrator", "manage_guild", "manage_messages", "moderate_members")
MAX_PENDING = 40

_bot: Optional[discord.Client] = None
tracker = eng.BehaviourTracker()
_notify_times: Dict[int, Deque[float]] = {}
_blacklist = {"at": -1e9, "ids": frozenset()}
_tasks: Set[asyncio.Task] = set()
_gate = asyncio.Semaphore(MAX_PENDING)


def now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def safe(text: str, limit: int = 200) -> str:
    """Untrusted text for an embed: no markdown, no mentions, no overflow."""
    return core.clip(discord.utils.escape_mentions(discord.utils.escape_markdown(str(text or ""))), limit)


# ------------------------------------------------------------------------------
# Setup
# ------------------------------------------------------------------------------
def init(bot: discord.Client) -> None:
    """Runs migrations, registers the persistent review buttons and starts the housekeeping loop."""
    global _bot
    _bot = bot
    applied = store.migrate()
    if applied:
        print(f"🗄️ Anti-scam database migrated to version {store.schema_version()}.")
    bot.add_dynamic_items(IncidentButton)
    if bot.tree.get_command("scamcheck") is None:
        bot.tree.add_command(scamcheck)
    if not _housekeeping.is_running():
        _housekeeping.start()


@tasks.loop(minutes=10)
async def _housekeeping():
    tracker.purge(time.time())
    cutoff = time.monotonic() - 120
    for guild_id in [g for g, q in _notify_times.items() if not q or q[-1] < cutoff]:
        del _notify_times[guild_id]


# ------------------------------------------------------------------------------
# Scanning
# ------------------------------------------------------------------------------
def schedule(message: discord.Message, edited: bool = False) -> None:
    """Starts scanning a message without making the caller wait. Never raises."""
    if message.guild is None or message.author.bot or message.webhook_id is not None:
        return
    task = asyncio.create_task(_safe_scan(message, edited))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


def on_edit(before: discord.Message, after: discord.Message) -> None:
    if before.content != after.content or len(before.attachments) != len(after.attachments):
        schedule(after, edited=True)


async def _safe_scan(message: discord.Message, edited: bool) -> None:
    try:
        async with _gate:
            await scan_message(message, edited)
    except Exception:
        traceback.print_exc()


def is_exempt(member, channel, cfg: store.GuildConfig) -> bool:
    if member.id in cfg.exempt_users:
        return True
    parent_id = getattr(channel, "parent_id", None)
    if channel.id in cfg.exempt_channels or (parent_id and parent_id in cfg.exempt_channels):
        return True
    if cfg.exempt_roles and any(r.id in cfg.exempt_roles for r in getattr(member, "roles", ())):
        return True
    if cfg.settings["exempt_staff"]:
        perms = getattr(member, "guild_permissions", None)
        if perms is not None and any(getattr(perms, p) for p in STAFF_PERMS):
            return True
    return False


async def _config_for(guild_id: int) -> store.GuildConfig:
    cfg = store.cached_config(guild_id)
    return cfg if cfg is not None else await asyncio.to_thread(store.get_config, guild_id)


async def _is_blacklisted(user_id: int) -> bool:
    if time.monotonic() - _blacklist["at"] > 60:
        ids = await asyncio.to_thread(lambda: frozenset(e["user_id"] for e in core.blacklist_entries()))
        _blacklist.update(at=time.monotonic(), ids=ids)
    return user_id in _blacklist["ids"]


@dataclass
class Outcome:
    findings: List[eng.Finding] = field(default_factory=list)
    incident_ids: List[int] = field(default_factory=list)
    points: int = 0
    score: int = 0
    level: str = "normal"
    confidence: str = eng.CONF_NONE
    plan: Optional[sc.ActionPlan] = None
    duplicate: bool = False


def _persist(guild_id: int, user_id: int, username: str, message: discord.Message, findings, cfg: store.GuildConfig,
             snippet: str, domains: Sequence[str] = ()) -> Outcome:
    """All database work for one detection, done in a worker thread."""
    settings = cfg.settings
    domain_text = ",".join(list(domains)[:5])
    allocation = sc.allocate_points(settings, findings)
    cooldown = settings["category_cooldown_seconds"]
    now = time.time()
    out = Outcome(findings=[f for f, _ in allocation])
    out.confidence = max((f.confidence for f in out.findings), key=lambda c: eng.CONF_ORDER[c],
                         default=eng.CONF_NONE)
    for finding, points in allocation:
        detail = finding.detail_dict()
        detail["reason"] = finding.reason
        if domain_text:
            detail.setdefault("domains", domain_text)  # lets the dashboard rank the most-seen domains
        if points and cooldown:
            last = store.last_scored_at(guild_id, user_id, finding.category)
            if last is not None and now - last < cooldown:
                points = 0
                detail["cooldown"] = True
        incident_id = store.record_incident(
            guild_id=guild_id, user_id=user_id, username=username, message_id=message.id,
            channel_id=message.channel.id, category=finding.category, confidence=finding.confidence,
            points=points, dry_run=cfg.dry_run, actions=[], detail=detail, snippet=snippet)
        if incident_id is not None:
            out.incident_ids.append(incident_id)
            out.points += points
    if not out.incident_ids:
        out.duplicate = True
        return out
    score = store.get_score(guild_id, user_id, settings)
    if cfg.dry_run:
        score = min(score + out.points, settings["score_cap"])  # what the score would be
    out.score = score
    out.level = sc.risk_level(settings, score)
    out.plan = sc.plan_actions(settings, out.confidence, out.level)
    planned = [("dry_run:" if cfg.dry_run else "") + a for a in out.plan.actions]
    for incident_id in out.incident_ids:
        store.update_incident_actions(incident_id, planned)
    return out


async def scan_message(message: discord.Message, edited: bool = False) -> Optional[Outcome]:
    guild = message.guild
    cfg = await _config_for(guild.id)
    if not cfg.enabled or is_exempt(message.author, message.channel, cfg):
        return None
    attachments = [(a.filename, a.content_type or "") for a in message.attachments]
    if not message.content and not attachments:
        return None
    if not store.domains_warm(guild.id):
        await asyncio.to_thread(store.warm_domains, guild.id)
    analysis = eng.analyze(message.content, attachments, store.domain_lookup(guild.id))
    findings = list(analysis.findings)

    interesting = analysis.has_link or bool(findings) or analysis.obfuscated
    if interesting and await _is_blacklisted(message.author.id):
        findings.append(eng.Finding(eng.CAT_BLACKLISTED_USER, eng.CONF_CONFIRMED,
                                    "Sender is on the CyberBot blacklist"))
    behaviour = cfg.settings["behaviour"]
    if behaviour["enabled"] and interesting and not edited:
        findings.extend(tracker.observe(
            guild.id, message.author.id, now=time.time(), analysis=analysis, channel_id=message.channel.id,
            mentions=len(message.mentions), repeat_count=behaviour["repeat_count"],
            repeat_window=behaviour["repeat_window"], spread_channels=behaviour["spread_channels"],
            spread_window=behaviour["spread_window"]))
    findings = sc.enabled_findings(cfg.settings, findings)
    if not findings:
        return None

    snippet = message.content or "[attachment only]"
    outcome = await asyncio.to_thread(_persist, guild.id, message.author.id, str(message.author), message,
                                      findings, cfg, snippet, analysis.domains)
    if outcome.duplicate or outcome.plan is None:
        return outcome
    applied = await _execute(message, cfg, outcome, analysis)
    if applied:
        await asyncio.to_thread(lambda: [store.update_incident_actions(i, applied) for i in outcome.incident_ids])
    return outcome


# ------------------------------------------------------------------------------
# Acting on a detection
# ------------------------------------------------------------------------------
async def _execute(message: discord.Message, cfg: store.GuildConfig, outcome: Outcome, analysis) -> List[str]:
    """Carries out the plan. Returns what really happened, with failures marked."""
    plan = outcome.plan
    dry = cfg.dry_run
    prefix = "dry_run:" if dry else ""
    done: List[str] = []
    channel_perms = message.channel.permissions_for(message.guild.me)

    for action in plan.actions:
        if dry and action in sc.PUNISHING_ACTIONS:
            done.append(prefix + action)
            continue
        if action == sc.ACTION_DELETE:
            if not channel_perms.manage_messages:
                done.append("failed:delete(missing Manage Messages)")
                continue
            try:
                await message.delete()
                done.append(action)
            except discord.NotFound:
                done.append(action)  # already gone
            except discord.HTTPException as exc:
                done.append(f"failed:delete({exc.status})")
        elif action == sc.ACTION_WARN:
            try:
                await message.channel.send(f"{message.author.mention} {cfg.settings['warn_text']}", delete_after=20,
                                           allowed_mentions=discord.AllowedMentions(users=[message.author]))
                done.append(action)
            except discord.HTTPException:
                done.append("failed:warn")
        elif action == sc.ACTION_TIMEOUT:
            done.append(await _timeout(message, plan.timeout_minutes))
        elif action in (sc.ACTION_NOTIFY, sc.ACTION_ESCALATE, sc.ACTION_LOG):
            done.append(action)
    if sc.ACTION_NOTIFY in plan.actions or sc.ACTION_ESCALATE in plan.actions:
        await _notify(message, cfg, outcome, analysis, done)
    return done


async def _timeout(message: discord.Message, minutes: int) -> str:
    member = message.author
    me = message.guild.me
    if not isinstance(member, discord.Member) or not me.guild_permissions.moderate_members:
        return "failed:timeout(missing Moderate Members)"
    if member.id == message.guild.owner_id or member.top_role >= me.top_role:
        return "failed:timeout(their role is above mine)"
    try:
        await member.timeout(datetime.timedelta(minutes=minutes), reason="[CyberBot anti-scam] repeated scam activity")
    except discord.HTTPException as exc:
        return f"failed:timeout({exc.status})"
    return sc.ACTION_TIMEOUT


def _notify_allowed(guild_id: int, limit: int) -> bool:
    bucket = _notify_times.setdefault(guild_id, deque())
    cutoff = time.monotonic() - 60
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    if len(bucket) >= limit:
        return False
    bucket.append(time.monotonic())
    return True


CONFIDENCE_COLORS = {eng.CONF_CONFIRMED: 0xED4245, eng.CONF_HIGH: 0xE67E22, eng.CONF_POTENTIAL: 0xFEE75C}


def incident_embed(message_content: str, user, channel_id: int, outcome: Outcome, actions: Sequence[str], dry_run: bool,
                   escalated: bool, reviewed: Optional[str] = None) -> discord.Embed:
    title = "🧪 Scam detected (log-only)" if dry_run else "🚨 Scam detected"
    if escalated and not dry_run:
        title = "🚨 Scam detected: needs review"
    embed = discord.Embed(title=title, color=CONFIDENCE_COLORS.get(outcome.confidence, 0x5865F2), timestamp=now_utc())
    embed.set_thumbnail(url=user.display_avatar.url)
    embed.add_field(name="User", value=f"{user.mention}\n`{user.id}`", inline=True)
    embed.add_field(name="Channel", value=f"<#{channel_id}>", inline=True)
    embed.add_field(name="Confidence", value=outcome.confidence.capitalize(), inline=True)
    embed.add_field(name="Risk", value=f"{outcome.score} points · {sc.LEVEL_LABELS[outcome.level]}"
                    + ("\n-# projected, nothing was added" if dry_run else ""), inline=True)
    embed.add_field(name="Points added", value=str(0 if dry_run else outcome.points), inline=True)
    embed.add_field(name="Detected", value="\n".join(
        f"• **{eng.CATEGORY_LABELS.get(f.category, f.category)}**: {safe(f.reason, 120)}" for f in outcome.findings[:6]
    ) or "—", inline=False)
    shown = []
    for a in actions:
        shown.append(("would " if a.startswith("dry_run:") else "") + a.replace("dry_run:", ""))
    embed.add_field(name="Actions", value=", ".join(shown) or "none", inline=False)
    embed.add_field(name="Message", value=core.code_block(message_content or "[attachment only]", 500), inline=False)
    if reviewed:
        embed.add_field(name="Review", value=reviewed, inline=False)
    embed.set_footer(text=f"Incident {', '.join('#' + str(i) for i in outcome.incident_ids[:5])}")
    return embed


async def _notify(message: discord.Message, cfg: store.GuildConfig, outcome: Outcome, analysis, done: List[str]) -> None:
    channel_id = cfg.notify_channel_id or cfg.log_channel_id
    if not channel_id:
        return
    if not _notify_allowed(message.guild.id, cfg.settings["notify_rate_per_minute"]):
        return
    channel = message.guild.get_channel(channel_id)
    if channel is None or not hasattr(channel, "send"):
        return
    escalated = sc.ACTION_ESCALATE in outcome.plan.actions
    embed = incident_embed(message.content, message.author, message.channel.id, outcome, done, cfg.dry_run, escalated)
    view = discord.ui.View(timeout=None)
    view.add_item(IncidentButton("ok", message.guild.id, message.id))
    view.add_item(IncidentButton("fp", message.guild.id, message.id))
    try:
        await channel.send(embed=embed, view=view, allowed_mentions=NO_MENTIONS)
    except discord.HTTPException as exc:
        print(f"⚠️ Anti-scam: could not post to the log channel in {message.guild.name}: {exc}")


# ------------------------------------------------------------------------------
# Staff review buttons
# ------------------------------------------------------------------------------
class IncidentButton(
    discord.ui.DynamicItem[discord.ui.Button],
    template=r"as:(?P<act>ok|fp):(?P<guild>\d+):(?P<msg>\d+)",
):
    LOOKS = {
        "ok": ("Confirm scam", discord.ButtonStyle.success, "✅"),
        "fp": ("False positive", discord.ButtonStyle.danger, "↩️"),
    }

    def __init__(self, act: str, guild_id: int, message_id: int):
        label, style, emoji = self.LOOKS[act]
        super().__init__(discord.ui.Button(label=label, style=style, emoji=emoji,
                                           custom_id=f"as:{act}:{guild_id}:{message_id}"))
        self.act, self.guild_id, self.message_id = act, guild_id, message_id

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: discord.ui.Button, match, /):
        return cls(match["act"], int(match["guild"]), int(match["msg"]))

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        perms = getattr(interaction.user, "guild_permissions", None)
        allowed = (interaction.guild_id == self.guild_id and perms is not None
                   and any(getattr(perms, p) for p in REVIEW_PERMS))
        if not allowed:
            await interaction.response.send_message("❌ You need Manage Messages (or similar) to review this.",
                                                    ephemeral=True)
        return allowed

    async def callback(self, interaction: discord.Interaction):
        await interaction.response.defer()
        status = sc.REVIEW_CONFIRMED if self.act == "ok" else sc.REVIEW_FALSE_POSITIVE
        changed, note = await review_message_incidents(interaction.guild, self.message_id, status, interaction.user.id)
        if not changed:
            await interaction.followup.send("This was already reviewed that way.", ephemeral=True)
            return
        label = "✅ Confirmed as a scam" if status == sc.REVIEW_CONFIRMED else "↩️ Marked as a false positive: points removed"
        review = f"{label} by {interaction.user.mention} <t:{int(time.time())}:R>{note}"
        try:
            embed = interaction.message.embeds[0] if interaction.message and interaction.message.embeds else None
            if embed is not None:
                embed = embed.copy()
                for i, field_ in enumerate(embed.fields):
                    if field_.name == "Review":
                        embed.remove_field(i)
                        break
                embed.add_field(name="Review", value=review, inline=False)
                await interaction.edit_original_response(embed=embed, view=None)
        except discord.HTTPException:
            pass

async def _lift_timeout(guild: discord.Guild, user_id: int, rows) -> str:
    applied = any(a == "timeout" for r in rows for a in json.loads(r["actions"] or "[]"))
    member = guild.get_member(user_id) if guild else None
    if not applied or member is None or not member.is_timed_out():
        return ""
    try:
        await member.timeout(None, reason="[CyberBot anti-scam] marked as a false positive")
        return "\nTimeout lifted."
    except discord.HTTPException:
        return "\n⚠️ I couldn't lift the timeout; remove it by hand."


async def review_message_incidents(guild: discord.Guild, message_id: int, status: str, actor_id: int) -> tuple:
    """Confirms a scam or marks it a false positive (points come back, a timeout CyberBot applied is lifted).

    Shared by the Discord review buttons and the dashboard so both behave identically.
    Returns (incident ids changed, note about side effects).
    """
    changed = await asyncio.to_thread(store.review_message, guild.id, message_id, status, actor_id)
    note = ""
    if changed and status == sc.REVIEW_FALSE_POSITIVE:
        rows = await asyncio.to_thread(store.incidents_for_message, guild.id, message_id)
        if rows:
            note = await _lift_timeout(guild, rows[0]["user_id"], rows)
    return changed, note


# ------------------------------------------------------------------------------
# /setup panel helpers
# ------------------------------------------------------------------------------
async def enable_for_guild(guild: discord.Guild, user: discord.abc.User) -> str:
    """Turns the system on in log-only mode and makes sure there is a private log channel."""
    cfg = await asyncio.to_thread(store.get_config, guild.id, True)
    note = ""
    channel = guild.get_channel(cfg.log_channel_id) if cfg.log_channel_id else None
    if channel is None:
        channel = discord.utils.get(guild.text_channels, name=LOG_CHANNEL_NAME)
    if channel is None:
        overwrites = {
            guild.default_role: discord.PermissionOverwrite(view_channel=False),
            guild.me: discord.PermissionOverwrite(view_channel=True, send_messages=True, embed_links=True,
                                                  read_message_history=True),
        }
        if isinstance(user, discord.Member):
            overwrites[user] = discord.PermissionOverwrite(view_channel=True, send_messages=True,
                                                           read_message_history=True)
        try:
            channel = await guild.create_text_channel(
                LOG_CHANNEL_NAME, overwrites=overwrites, reason="CyberBot anti-scam log",
                topic="Private log of CyberBot anti-scam detections. Review incidents with the buttons.")
        except discord.HTTPException:
            channel = None
            note = "\n⚠️ I couldn't create a log channel (I need **Manage Channels**), so detections are only stored."
    await asyncio.to_thread(lambda: store.save_config(
        guild.id, enabled=True, dry_run=cfg.dry_run if cfg.enabled else True,
        log_channel_id=channel.id if channel else cfg.log_channel_id, actor_id=user.id))
    where = f" Detections are logged in {channel.mention}." if channel else ""
    return ("✅ Anti-scam protection is **on** in **log-only** mode: it records and reports scams but removes "
            f"nothing yet.{where} Switch to **Active** when you're happy with what it finds.{note}")


async def disable_for_guild(guild: discord.Guild, user: discord.abc.User) -> str:
    await asyncio.to_thread(lambda: store.save_config(guild.id, enabled=False, actor_id=user.id))
    return "✅ Anti-scam protection is **off**. Past incidents and scores are kept."


async def set_mode(guild: discord.Guild, user: discord.abc.User, active: bool) -> str:
    cfg = await asyncio.to_thread(store.get_config, guild.id, True)
    if not cfg.enabled:
        return "⚪ Switch anti-scam protection on first."
    await asyncio.to_thread(lambda: store.save_config(guild.id, dry_run=not active, actor_id=user.id))
    if active:
        return ("✅ Anti-scam is **active**: confirmed and high-confidence scams are removed and reported. "
                "Uncertain ones are only logged for staff.")
    return "🧪 Anti-scam is in **log-only** mode: it reports what it would do but removes nothing."


async def summary(guild: discord.Guild) -> dict:
    cfg = await _config_for(guild.id)
    channel = guild.get_channel(cfg.notify_channel_id or cfg.log_channel_id or 0)
    return {"mode": cfg.mode, "channel": channel}


# ------------------------------------------------------------------------------
# /scamcheck (test a message without punishing anyone)
# ------------------------------------------------------------------------------
@app_commands.command(name="scamcheck", description="[Staff] Test what the anti-scam system makes of a message. Nothing is punished.")
@app_commands.describe(text="The message to test")
@app_commands.allowed_installs(guilds=True, users=False)
@app_commands.guild_only()
@app_commands.checks.has_permissions(manage_messages=True)
async def scamcheck(interaction: discord.Interaction, text: app_commands.Range[str, 1, 1500]):
    guild = interaction.guild
    await interaction.response.defer(ephemeral=True)
    cfg = await asyncio.to_thread(store.get_config, guild.id)
    await asyncio.to_thread(store.warm_domains, guild.id)
    analysis = eng.analyze(text, (), store.domain_lookup(guild.id))
    findings = sc.enabled_findings(cfg.settings, analysis.findings)
    allocation = sc.allocate_points(cfg.settings, findings)
    total = sum(p for _, p in allocation)
    top = max((f.confidence for f in findings), key=lambda c: eng.CONF_ORDER[c], default=eng.CONF_NONE)
    level = sc.risk_level(cfg.settings, total)
    plan = sc.plan_actions(cfg.settings, top, level)
    embed = discord.Embed(
        title="🔬 Anti-scam test",
        color=CONFIDENCE_COLORS.get(top, 0x57F287), timestamp=now_utc())
    embed.add_field(name="Verdict", value=("No scam signals found." if not findings else
                                           f"**{top.capitalize()}** confidence"), inline=False)
    if allocation:
        embed.add_field(name="Detections", value="\n".join(
            f"• **{eng.CATEGORY_LABELS[f.category]}** ({f.confidence}, +{p}): {safe(f.reason, 150)}"
            for f, p in allocation[:8]), inline=False)
        embed.add_field(name="Points", value=f"+{total} → {sc.LEVEL_LABELS[level]} on its own", inline=True)
        embed.add_field(name="Actions it could trigger",
                        value=", ".join(plan.actions) or "none", inline=True)
    mode = {"off": "⚫ Off (this test works anyway)", "log_only": "🧪 Log-only", "active": "🟢 Active"}[cfg.mode]
    embed.add_field(name="This server's mode", value=mode, inline=False)
    embed.add_field(name="Tested text", value=core.code_block(text, 500), inline=False)
    embed.set_footer(text="Test only: nothing was deleted, scored or logged.")
    await interaction.followup.send(embed=embed, ephemeral=True)
