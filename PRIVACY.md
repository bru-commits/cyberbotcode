CyberBot Privacy Notice
Version 2.0.0 · Last updated 12 December 2026

CyberBot is a Discord bot run by CyberByte. It exists to help communities deal with scams and cyberbullying. This page says what it stores, why, who can see it, and how long it is kept.

Early access notice: CyberBot is in early access. Most data described below is currently kept and cannot yet be deleted on request. There is no delete or purge feature for case data, and we are not able to process deletion requests at this time. Please read the "Retention" section before you use the bot.

Who is responsible
CyberByte Network™ (the bot's owner and sole reviewer) decides what is stored and why. Contact: cyberbyte.network@outlook.com or bruno09213 on discord

Server administrators who turn on the anti-scam module or give people access to the dashboard decide how it is used in their own server. They can see the data about their own server only.

What CyberBot stores

When someone files a report
The reporter's Discord user ID.
The reported user's Discord user ID and username at the time of the report.
The type of report (scam, cyberbullying or other).
If a message was reported: its text, its ID, when it was sent, and the server and channel it came from (or that it came from a DM).
What the reporter wrote, any conversation they pasted, and anything they add later (text and screenshots).
Screenshots and image attachments. Only images are copied, and they are copied into a private review forum, not into the bot's database. Other file types are not copied.
Whether the message was verified by Discord or only supplied by the reporter.

When a case is reviewed
The decision (dismissed, or which actions were taken), the reviewer's internal reason, who decided and when.
A timeline of events on the case (for example "more info requested", "actions run", "appeal filed").
Whether the bot could DM the reporter.

When someone appeals
The appellant's user ID, their statement, the original decision, and the reviewer's ruling and note.

When someone opens a help chat
Your user ID, the chat mode you chose (victim, general question or cyberbullying help), whether you chose anonymous, and when the chat was opened, last active and closed.
Every message you and the reviewer exchange in the chat, including images. Only images are copied; they go into the private review forum.
If you choose anonymous (cyberbullying help only), your name and ID are hidden from the reviewer in the forum post. The bot still stores your ID, because it needs it to send you replies, and the bot's owner can access the database.
If a chat is closed with "block", your user ID is stored on a list that stops you opening new chats.
Chats close when you or a reviewer closes them, or after 7 days without messages. A closed chat is still kept.

The blacklist
If someone is blacklisted: their user ID, the reason given, the case number and the case type.

Anti-scam protection (only in servers where an administrator turns it on)
Messages are scanned automatically for scam links, scam wording, suspicious files and suspicious behaviour (for example the same message sent in many channels). The scan happens in memory. An ordinary message that is not flagged is not saved.
Short-term behaviour information (such as recent message counts) is kept in the bot's memory for a short time and is not written to disk.
When a message is flagged, CyberBot saves an incident record: the user's ID and username, the server, channel and message ID, up to 300 characters of the message text, the category and confidence of the detection, the domains found, the points added, whether it was only a test (dry-run), and what the bot did.
Risk score history for each user in each server: every change in points, the reason, and any manual adjustment or reset by staff.
Staff notes written about a user, and the review status of each incident (confirmed, or marked as a false positive).
An audit log of changes staff make to the anti-scam settings and the dashboard, with who made them and when.
Per-server settings: points, thresholds, actions, exempt roles, channels and users, trusted and blocked domains, and the list of people and roles with dashboard access.
A risk score is a signal and not proof. Detections that are uncertain are only flagged for staff review. They never delete a message, warn or time out anyone on their own. Anti-scam never bans anyone automatically. Staff can mark an incident as a false positive, which reverses the points and lifts a timeout the bot applied.
Server owners can also use a test (dry-run) mode, where nothing is punished.

The dashboard
Staff sign in to the CyberBot dashboard with Discord. CyberBot asks Discord for your user ID, username, avatar and the list of servers you are in (the "identify" and "guilds" permissions). It does not ask for your email or messages, and it cannot act in Discord as you.
After you sign in, the dashboard keeps a session record with your user ID, username, avatar and the servers you can manage, linked to a random session ID stored in a cookie. A session lasts up to 12 hours, or 2 hours without activity, and expired sessions are removed. The Discord access token is used once and then revoked. The cookies are used only to keep you signed in and to protect against attacks.
The dashboard runs on a separate server from the bot and is hosted by a third-party provider (Render). It does not receive the bot's token or its database. It asks the bot for the information a signed-in user is allowed to see.
Who can sign in and what they see is decided by the bot for each server: the server owner and anyone with the Manage Server or Administrator permission, plus any people or roles an administrator adds as viewers, reviewers or managers.

Server invites
For each server the bot is in, the owner can ask the bot for an invite link. The bot keeps one invite code per server (so it reuses it rather than creating a new one each time), with the channel it was created in and when.

Server settings
For servers that use the honeypot: the honeypot channel ID, its punishment and the notice message ID.
For servers that turn on pre-ban: the server ID, who turned it on and when.

What CyberBot does not store
It does not keep a log of ordinary messages. Messages are only analysed in memory. They are saved only if they are posted in a honeypot channel and deleted (the content is not saved), if they are reported by a member, or if the anti-scam module flags them (see above).
It does not store IP addresses, emails, payment details or anything outside Discord. (The dashboard's hosting provider may keep ordinary technical logs, such as IP addresses, under its own terms.)
Direct messages to the bot are only used to add proof to your report or to file an appeal. They are not otherwise kept as a chat log. What you send for those purposes is stored as described above.

Why we use it
To answer people who ask for help through a chat.
To review reports and keep a record of how each case was decided.
To detect and reduce scams in servers that choose to use the anti-scam module, and to let their staff review and correct what the bot did.
To act on confirmed cases: DM warnings, public scam warnings, bans, and the blacklist.
To let people appeal, and to undo actions when an appeal is accepted.
To protect other communities that choose to use the blacklist, the honeypot or pre-ban.
To keep an audit trail so that staff actions can be checked.
We do not sell data, show ads or use the data for anything else.

Automated decisions
In servers where anti-scam actions are turned on, the bot can delete a message, warn a user or apply a timeout automatically, based on high-confidence detections and the settings the server chose. It never does this for uncertain detections. Every automatic action is logged, can be reviewed on the dashboard or in Discord, and can be reversed by staff. If you think the bot got it wrong, contact the server's staff or use the details above.

Who can see it
The reviewer(s): the bot owner and anyone given the reviewer role can see full case files, including the reporter's identity, evidence, and internal reasons.
Server staff with dashboard access: in each server, the people and roles an administrator has allowed can see that server's anti-scam incidents, including the flagged message text (up to 300 characters), user IDs, risk scores, notes and the audit log. They cannot see other servers' data.
The reported user: they are never told who reported them. If action is taken, they get a DM with the case number, the kind of report and how to appeal. The DM does not include the reporter, the evidence or the internal reason.
The reporter: they are told when their report has been reviewed, plus an optional note from the reviewer. They are not told what action was taken.
Other servers using CyberBot: servers that run /scan-members can see the user ID and the reason text of blacklisted users who are in their server. Servers that turn on pre-ban only apply the ban, with a generic reason that does not include internal notes or the reporter. Reviewers write blacklist reasons knowing admins of other servers may read them.
Audit logs: a ban in the CyberByte server is recorded in that server's audit log with the case number and the reviewer's reason.
Public warnings: for confirmed scam cases only, a warning naming the user and their ID may be posted in the warnings channel. Harassment cases are never announced publicly.
Service providers: the dashboard is hosted by Render, and the bot by its hosting provider. They process data on our behalf to run the service.
Discord: the bot runs on Discord, which handles its own data under Discord's own terms and privacy policy.

Where it is kept
Case data and anti-scam data are in a database file on the machine that hosts the bot, and the blacklist is a JSON file next to it.
Evidence images and case posts are in a private Discord forum that only reviewers can access.
Dashboard sign-in sessions are kept in a small database on the dashboard's server.
Access to the hosts and to the forum is limited to the bot's owner and reviewers.

Retention (early access)
Reports, help chats, cases, evidence, decisions, appeals and the blacklist are kept indefinitely so that a case can be pulled back up later, for example if someone appeals, reoffends or a decision is questioned.
Anti-scam incident records, risk score history, staff notes and the audit log are also kept for now, with no automatic deletion. Risk scores themselves fade over time, and staff can reset a score or mark an incident as a false positive, but the history of what happened stays on record.
Dashboard sessions are removed when they expire (see above).
Deletion on request is not available yet. This applies to reporters, reported users, appellants and users who were flagged by anti-scam alike.
An accepted appeal does not erase the case. It lifts the ban and removes the user from the blacklist and the case is marked as overturned, but the case file stays on record.
Dismissed reports and incidents marked as false positives are also kept.
When the early-access period ends we plan to add retention limits and a way to request deletion or a copy of your data. This notice will be updated before that happens.
If you do not want your information stored under these terms, please do not file a report, and think carefully before pasting private conversations into one.

Your choices today
Reporting is optional and you can decide how much to include.
Appeals: if action was taken against you, you can appeal once per case (the Appeal button, /appeal, or a DM saying appeal #N and your explanation).
Adding proof: reporters can add more proof to their own open reports.
Server admins can turn the honeypot, pre-ban, alerts and the anti-scam module on or off in their own servers, and can use dry-run mode, exemptions and the dashboard access list.
Signing in to the dashboard is optional, and you can sign out at any time to end your session.
Questions or concerns: contact us using the details above. We can answer questions and review appeals, but we cannot delete data yet.

Children
Discord requires users to be at least 13 (or older where local law says so). CyberBot is not designed for younger children and we do not knowingly collect data from them. Reports about harassment may include minors as reporters or reported users. Such reports are handled like any other.

Changes to this notice
We will update this page when the bot's data practices change and change the date at the top. Significant changes, especially the end of the "cannot be deleted" period, will be announced in the CyberByte server.
