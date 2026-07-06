import os
import asyncio
import logging

import discord
from discord.ext import commands

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("scamguard.bot")

TOKEN = os.environ.get("DISCORD_BOT_TOKEN")

INTENTS = discord.Intents.default()
INTENTS.message_content = True   # required to read message attachments/content
INTENTS.members = True           # required for join dates, role checks, moderation actions

bot = commands.Bot(command_prefix="!scamguard-unused-", intents=INTENTS)


@bot.event
async def on_ready():
    log.info("Logged in as %s (%s)", bot.user, bot.user.id)
    try:
        synced = await bot.tree.sync()
        log.info("Synced %d application command(s).", len(synced))
    except Exception as e:
        log.exception("Failed to sync commands: %s", e)


async def main():
    if not TOKEN:
        raise SystemExit(
            "Set the DISCORD_BOT_TOKEN environment variable before running the bot.\n"
            "e.g. export DISCORD_BOT_TOKEN='your-token-here'"
        )
    async with bot:
        await bot.load_extension("cogs.scamguard")
        await bot.start(TOKEN)


if __name__ == "__main__":
    asyncio.run(main())
