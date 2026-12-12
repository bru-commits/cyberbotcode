# CyberBot v2.0.0

**CyberBot by CyberByte Network™**: a Discord bot that protects servers from scams, malicious links and known scammers, with a web dashboard for staff.

## Features
- **Anti-scam automod**: detects malicious and look-alike links, fake giveaways, free-Nitro bait and credential requests. Uncertain detections are only flagged for staff and never punished on their own.
- **Risk scores**: configurable points with decay, history, resets and adjustments. Scores are signals, not proof.
- **Scammer database** with evidence, a honeypot trap channel, and a `/report` review flow with appeals.
- **One `/setup` panel** for every module, plus `/help`.
- **Dry-run mode**: shows what would happen and punishes nobody.
- **Audit trail and reversal**: staff can mark a false positive and undo what the bot did.
- **Web dashboard** (separate server): Discord sign-in; Overview, Anti-Scam Config, Threat Intelligence, User Risk, Incident Logs, Server Settings and Statistics.
- **Custom detection lists**: edit `antiscam_custom.txt` or use `ANTISCAM_*` variables in `.env`.

## Layout
| Path | What |
|---|---|
| `bot.py`, `cyberbot_core.py`, `presence.py` | The bot |
| `antiscam_engine.py`, `antiscam_scoring.py`, `antiscam.py`, `antiscam_store.py` | Detection, scoring, actions, storage |
| `antiscam_api.py` | Signed REST API the dashboard talks to |
| `antiscam_custom.py` / `.txt` | Your own phrases and lists |
| `dashboard/` | Flask dashboard (deploy separately) |
| `docs/` | `API.md` (contract) and `DEPLOYMENT.md` |
| `tests/` | `python -m unittest discover -s tests -t .` |

## Quick start (bot)
```
pip install -r requirements.txt
cp .env.example .env      # set DISCORD_TOKEN and REVIEW_FORUM_ID
python bot.py
```
Then run `/setup` in your server. Keep anti-scam in dry-run while you tune it.

## Dashboard
See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md). The dashboard never sees the bot token or database. It signs in users with Discord and calls the bot's API with HMAC-signed requests, and the bot re-checks every user's permissions.

## Security
Never commit `.env`, `cyberbot.db` or a real `scammers.json`. Report vulnerabilities privately to the maintainers, not in public issues.
