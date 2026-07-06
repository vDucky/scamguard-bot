# ScamGuard — Discord bot for MrBeast-style impersonation scam images

Detects and removes posts containing "compromised account / crypto giveaway"
scam screenshots (fake celebrity account promoting a promo-code / crypto
casino withdrawal), then actions the poster and logs it.

Detection uses **two combined signals**, either of which can trigger an action:

1. **Perceptual hashing (pHash)** — matches re-uploads of images you've
   already seen (even if resized/re-compressed/screenshotted again) against
   a library you build with `/scamguard add-reference`.
2. **OCR + pattern scoring** — reads the text embedded in the image
   (Tesseract OCR) and scores it against phrases common to this scam family
   ("withdrawal success", "promo code", "activate code", urgency language
   like "deleted in an hour", wallet/USDT payout screens, etc.), plus any
   scam domains you add. This catches **new** scam images too, not just
   exact repeats.

## 1. Requirements

- Python 3.10+
- [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) installed on the host (this is a system binary, not a pip package):
  - Ubuntu/Debian: `sudo apt-get install tesseract-ocr`
  - macOS: `brew install tesseract`
  - Windows: install from the [UB-Mannheim build](https://github.com/UB-Mannheim/tesseract/wiki) and add it to PATH
- A Discord bot application (see step 2)

## 2. Discord bot setup

1. Go to the [Discord Developer Portal](https://discord.com/developers/applications) → New Application.
2. Bot tab → enable **Privileged Gateway Intents**: `SERVER MEMBERS INTENT` and `MESSAGE CONTENT INTENT`.
3. Copy the bot token.
4. OAuth2 → URL Generator → scopes: `bot`, `applications.commands`. Bot permissions needed:
   - Manage Messages (to delete scam posts)
   - Moderate Members (for timeout)
   - Kick Members / Ban Members (if you use those actions)
   - View Channels, Send Messages, Embed Links (for logging)
5. Invite the bot to your server with the generated URL.
6. **Role order matters**: the bot's role must sit above any member it needs to timeout/kick/ban.

## 3. Install & run

```bash
cd scamguard-bot
pip install -r requirements.txt

export DISCORD_BOT_TOKEN="your-token-here"
python bot.py
```

Slash commands sync automatically on startup (may take up to an hour to
appear globally the first time; per-guild sync is usually near-instant).

## 4. Configuration (all via slash commands, admin/Manage Server only)

| Command | Purpose |
|---|---|
| `/scamguard status` | View current config for this server |
| `/scamguard toggle enabled:<true/false>` | Turn detection on/off |
| `/scamguard set-action action:<timeout/kick/ban> [timeout_minutes]` | What happens after a scam image is removed |
| `/scamguard set-log-channel channel:#mod-log` | Where action logs get posted |
| `/scamguard ping-role mode:<add/remove> role:@Mods` | Roles pinged when an action is taken |
| `/scamguard exclude-role mode:<add/remove> role:@Trusted` | Roles never actioned |
| `/scamguard exclude-member mode:<add/remove> member:@user` | Specific members never actioned |
| `/scamguard add-reference image:<attach>` | Teach the bot a new scam screenshot by its hash |
| `/scamguard list-references` / `remove-reference` | Manage the hash library |
| `/scamguard set-sensitivity hash_threshold:<int> ocr_score_threshold:<int>` | Tune false-positive/negative balance |
| `/scamguard add-domain domain_regex:<pattern>` | Add more scam domains to catch in OCR'd text |
| `/scamguard set-dm-message message:<text>` | Customize the DM sent to actioned users |

Defaults: action = `timeout` for 24h (1440 min), hash distance threshold =
10 (0 = identical, higher = more lenient match), OCR score threshold = 3
(lower = more sensitive, higher = fewer false positives).

## 5. What happens when a scam image is detected

1. The message is deleted.
2. The user is sent a DM: *"Your account appears to be compromised. Please
   make sure your account is secured before rejoining the server."* (editable)
3. The configured action (timeout / kick / ban) is applied.
4. An embed is posted to your log channel with: user mention, user ID,
   account creation date, join date, avatar, which detection signal(s)
   fired, and an excerpt of the OCR'd text.
5. Configured roles are pinged with a short alert, if set.

## 6. Notes & limitations

- OCR quality depends on image resolution/compression — very blurry or
  tiny screenshots may not score high enough. Lower `ocr_score_threshold`
  if you're missing real scams, raise it if you get false positives on
  legitimate screenshots.
- The pattern list in `utils/imagecheck.py` (`_PATTERNS`) is generic to
  this "impersonation + urgency + crypto-payout-screenshot" scam family
  by design, so it catches variants beyond the exact 4 images you shared —
  but you should still add real screenshots via `/scamguard add-reference`
  as you see them, and add new scam domains via `/scamguard add-domain`.
- Config and hash libraries are stored per-guild as JSON under
  `data/guilds/<guild_id>.json` — no external database needed. Back this
  folder up if you want to preserve your reference library.
- This bot only reads message attachments it can see; it does not access
  DMs or other servers.
