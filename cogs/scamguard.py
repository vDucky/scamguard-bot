import io
import logging
import datetime as dt

import discord
from discord import app_commands
from discord.ext import commands

from utils import store
from utils.imagecheck import analyze_image, compute_phash

log = logging.getLogger("scamguard.cog")

IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif")
ACTIONS = ["timeout", "kick", "ban"]


def is_manage_guild():
    async def predicate(interaction: discord.Interaction) -> bool:
        return interaction.user.guild_permissions.manage_guild
    return app_commands.check(predicate)


class ScamGuard(commands.Cog):
    def __init__(self, bot: commands.Bot):
        self.bot = bot

    # ------------------------------------------------------------------
    # Message listener - the actual detection pipeline
    # ------------------------------------------------------------------
    @commands.Cog.listener()
    async def on_message(self, message: discord.Message):
        if message.author.bot or not message.guild:
            return
        if not message.attachments:
            return

        cfg = await store.get_config(message.guild.id)
        if not cfg["enabled"]:
            return

        member = message.author
        if not isinstance(member, discord.Member):
            return

        # --- exclusions ---
        if member.id in cfg["excluded_member_ids"]:
            return
        member_role_ids = {r.id for r in member.roles}
        if member_role_ids & set(cfg["excluded_role_ids"]):
            return

        for attachment in message.attachments:
            filename = (attachment.filename or "").lower()
            if not filename.endswith(IMAGE_EXTS) and not (attachment.content_type or "").startswith("image/"):
                continue

            try:
                image_bytes = await attachment.read()
            except discord.HTTPException:
                continue

            result = analyze_image(
                image_bytes,
                known_hashes=cfg["known_hashes"],
                hash_threshold=cfg["hash_threshold"],
                ocr_score_threshold=cfg["ocr_score_threshold"],
                extra_domain_patterns=cfg.get("extra_domain_patterns", []),
            )

            if result.matched:
                await self._take_action(message, member, cfg, result)
                return  # one match on the message is enough

    # ------------------------------------------------------------------
    # Action pipeline: delete message -> DM user -> action -> log
    # ------------------------------------------------------------------
    async def _take_action(self, message: discord.Message, member: discord.Member,
                            cfg: dict, result) -> None:
        guild = message.guild

        # 1) remove the message first
        try:
            await message.delete()
        except (discord.Forbidden, discord.NotFound):
            pass

        # 2) DM the user before actioning (best-effort; DMs may be closed)
        dm_sent = False
        try:
            await member.send(cfg["dm_message"])
            dm_sent = True
        except (discord.Forbidden, discord.HTTPException):
            dm_sent = False

        # 3) apply the configured action
        action = cfg["action"]
        action_taken = None
        action_error = None
        try:
            if action == "timeout":
                minutes = cfg.get("timeout_minutes", 1440)
                until = discord.utils.utcnow() + dt.timedelta(minutes=minutes)
                await member.timeout(until, reason="ScamGuard: posted suspected scam image")
                action_taken = f"timeout ({minutes} min)"
            elif action == "kick":
                await member.kick(reason="ScamGuard: posted suspected scam image")
                action_taken = "kick"
            elif action == "ban":
                await member.ban(reason="ScamGuard: posted suspected scam image", delete_message_days=1)
                action_taken = "ban"
            else:
                action_taken = "none (unknown action configured)"
        except discord.Forbidden:
            action_error = "Missing permissions to perform this action (check role hierarchy / bot permissions)."
        except discord.HTTPException as e:
            action_error = f"Discord API error: {e}"

        # 4) log to configured channel
        await self._send_log(guild, member, cfg, result, action_taken, action_error, dm_sent)

        # 5) ping configured roles, if any, as a separate short alert
        if cfg["ping_role_ids"] and cfg["log_channel_id"]:
            channel = guild.get_channel(cfg["log_channel_id"])
            if channel:
                mentions = " ".join(f"<@&{rid}>" for rid in cfg["ping_role_ids"])
                try:
                    await channel.send(
                        f"{mentions} ScamGuard actioned {member.mention} for a suspected MrBeast-style scam post.",
                        allowed_mentions=discord.AllowedMentions(roles=True, users=False, everyone=False),
                    )
                except discord.Forbidden:
                    pass

    async def _send_log(self, guild: discord.Guild, member: discord.Member, cfg: dict,
                         result, action_taken, action_error, dm_sent: bool) -> None:
        if not cfg["log_channel_id"]:
            return
        channel = guild.get_channel(cfg["log_channel_id"])
        if channel is None:
            return

        embed = discord.Embed(
            title="🚨 ScamGuard action taken",
            color=discord.Color.red(),
            timestamp=discord.utils.utcnow(),
        )
        embed.set_thumbnail(url=member.display_avatar.url)
        embed.add_field(name="User", value=f"{member.mention} ({member})", inline=False)
        embed.add_field(name="User ID", value=str(member.id), inline=True)
        embed.add_field(name="Account created", value=discord.utils.format_dt(member.created_at, "F"), inline=True)
        joined = member.joined_at
        embed.add_field(
            name="Joined server",
            value=discord.utils.format_dt(joined, "F") if joined else "Unknown",
            inline=True,
        )
        embed.add_field(name="Action taken", value=action_taken or "none", inline=True)
        embed.add_field(name="DM sent", value="Yes" if dm_sent else "No (DMs closed/blocked)", inline=True)
        if action_error:
            embed.add_field(name="Action error", value=action_error, inline=False)

        detail_lines = []
        if result.hash_match:
            detail_lines.append(f"Perceptual hash match (distance={result.matched_hash_distance})")
        if result.ocr_score:
            detail_lines.append(f"OCR suspicion score: {result.ocr_score}")
        if result.matched_domain:
            detail_lines.append(f"Scam domain pattern: `{result.matched_domain}`")
        if detail_lines:
            embed.add_field(name="Detection detail", value="\n".join(detail_lines), inline=False)

        if result.extracted_text:
            snippet = result.extracted_text[:500]
            embed.add_field(name="OCR text (excerpt)", value=f"```{snippet}```", inline=False)

        try:
            await channel.send(embed=embed)
        except discord.Forbidden:
            pass

    # ------------------------------------------------------------------
    # Slash commands
    # ------------------------------------------------------------------
    group = app_commands.Group(name="scamguard", description="Configure the MrBeast-scam image guard")

    @group.command(name="status", description="Show current ScamGuard configuration")
    @is_manage_guild()
    async def status(self, interaction: discord.Interaction):
        cfg = await store.get_config(interaction.guild_id)
        embed = discord.Embed(title="ScamGuard configuration", color=discord.Color.blurple())
        embed.add_field(name="Enabled", value=str(cfg["enabled"]), inline=True)
        embed.add_field(name="Action", value=cfg["action"], inline=True)
        if cfg["action"] == "timeout":
            embed.add_field(name="Timeout length", value=f"{cfg['timeout_minutes']} min", inline=True)
        log_ch = f"<#{cfg['log_channel_id']}>" if cfg["log_channel_id"] else "Not set"
        embed.add_field(name="Log channel", value=log_ch, inline=True)
        ping_roles = ", ".join(f"<@&{r}>" for r in cfg["ping_role_ids"]) or "None"
        embed.add_field(name="Ping roles", value=ping_roles, inline=False)
        excl_roles = ", ".join(f"<@&{r}>" for r in cfg["excluded_role_ids"]) or "None"
        embed.add_field(name="Excluded roles", value=excl_roles, inline=False)
        excl_members = ", ".join(f"<@{m}>" for m in cfg["excluded_member_ids"]) or "None"
        embed.add_field(name="Excluded members", value=excl_members, inline=False)
        embed.add_field(name="Hash threshold", value=str(cfg["hash_threshold"]), inline=True)
        embed.add_field(name="OCR score threshold", value=str(cfg["ocr_score_threshold"]), inline=True)
        embed.add_field(name="Reference images stored", value=str(len(cfg["known_hashes"])), inline=True)
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @group.command(name="toggle", description="Enable or disable ScamGuard for this server")
    @is_manage_guild()
    async def toggle(self, interaction: discord.Interaction, enabled: bool):
        await store.update_config(interaction.guild_id, enabled=enabled)
        await interaction.response.send_message(f"ScamGuard is now **{'enabled' if enabled else 'disabled'}**.", ephemeral=True)

    @group.command(name="set-action", description="Set what happens to a user after their scam image is removed")
    @app_commands.choices(action=[app_commands.Choice(name=a, value=a) for a in ACTIONS])
    @is_manage_guild()
    async def set_action(self, interaction: discord.Interaction, action: app_commands.Choice[str],
                          timeout_minutes: int | None = None):
        kwargs = {"action": action.value}
        if action.value == "timeout" and timeout_minutes:
            kwargs["timeout_minutes"] = timeout_minutes
        await store.update_config(interaction.guild_id, **kwargs)
        msg = f"Action set to **{action.value}**."
        if action.value == "timeout":
            cfg = await store.get_config(interaction.guild_id)
            msg += f" (duration: {cfg['timeout_minutes']} minutes)"
        await interaction.response.send_message(msg, ephemeral=True)

    @group.command(name="set-log-channel", description="Set the channel ScamGuard posts action logs to")
    @is_manage_guild()
    async def set_log_channel(self, interaction: discord.Interaction, channel: discord.TextChannel):
        await store.update_config(interaction.guild_id, log_channel_id=channel.id)
        await interaction.response.send_message(f"Log channel set to {channel.mention}.", ephemeral=True)

    @group.command(name="ping-role", description="Add or remove a role to ping when ScamGuard actions someone")
    @app_commands.choices(mode=[app_commands.Choice(name="add", value="add"), app_commands.Choice(name="remove", value="remove")])
    @is_manage_guild()
    async def ping_role(self, interaction: discord.Interaction, mode: app_commands.Choice[str], role: discord.Role):
        cfg = await store.get_config(interaction.guild_id)
        roles = set(cfg["ping_role_ids"])
        if mode.value == "add":
            roles.add(role.id)
        else:
            roles.discard(role.id)
        await store.update_config(interaction.guild_id, ping_role_ids=list(roles))
        await interaction.response.send_message(f"Ping role {role.mention} {'added' if mode.value == 'add' else 'removed'}.", ephemeral=True)

    @group.command(name="exclude-role", description="Exclude (or stop excluding) a role from ScamGuard actions")
    @app_commands.choices(mode=[app_commands.Choice(name="add", value="add"), app_commands.Choice(name="remove", value="remove")])
    @is_manage_guild()
    async def exclude_role(self, interaction: discord.Interaction, mode: app_commands.Choice[str], role: discord.Role):
        cfg = await store.get_config(interaction.guild_id)
        roles = set(cfg["excluded_role_ids"])
        if mode.value == "add":
            roles.add(role.id)
        else:
            roles.discard(role.id)
        await store.update_config(interaction.guild_id, excluded_role_ids=list(roles))
        await interaction.response.send_message(f"Excluded role {role.mention} {'added' if mode.value == 'add' else 'removed'}.", ephemeral=True)

    @group.command(name="exclude-member", description="Exclude (or stop excluding) a member from ScamGuard actions")
    @app_commands.choices(mode=[app_commands.Choice(name="add", value="add"), app_commands.Choice(name="remove", value="remove")])
    @is_manage_guild()
    async def exclude_member(self, interaction: discord.Interaction, mode: app_commands.Choice[str], member: discord.Member):
        cfg = await store.get_config(interaction.guild_id)
        members = set(cfg["excluded_member_ids"])
        if mode.value == "add":
            members.add(member.id)
        else:
            members.discard(member.id)
        await store.update_config(interaction.guild_id, excluded_member_ids=list(members))
        await interaction.response.send_message(f"Excluded member {member.mention} {'added' if mode.value == 'add' else 'removed'}.", ephemeral=True)

    @group.command(name="add-reference", description="Add an attached image as a known-scam reference (perceptual hash)")
    @is_manage_guild()
    async def add_reference(self, interaction: discord.Interaction, image: discord.Attachment):
        if not (image.content_type or "").startswith("image/"):
            await interaction.response.send_message("That attachment isn't an image.", ephemeral=True)
            return
        data = await image.read()
        phash = compute_phash(data)
        if phash is None:
            await interaction.response.send_message("Couldn't process that image.", ephemeral=True)
            return
        cfg = await store.get_config(interaction.guild_id)
        hashes = cfg["known_hashes"]
        hex_hash = str(phash)
        if hex_hash not in hashes:
            hashes.append(hex_hash)
            await store.update_config(interaction.guild_id, known_hashes=hashes)
        await interaction.response.send_message(f"Reference added. Hash: `{hex_hash}` (library size: {len(hashes)})", ephemeral=True)

    @group.command(name="list-references", description="List stored reference hashes")
    @is_manage_guild()
    async def list_references(self, interaction: discord.Interaction):
        cfg = await store.get_config(interaction.guild_id)
        hashes = cfg["known_hashes"]
        if not hashes:
            await interaction.response.send_message("No reference images stored yet.", ephemeral=True)
            return
        text = "\n".join(f"`{h}`" for h in hashes[:30])
        more = f"\n... and {len(hashes) - 30} more" if len(hashes) > 30 else ""
        await interaction.response.send_message(f"**{len(hashes)} reference hash(es):**\n{text}{more}", ephemeral=True)

    @group.command(name="remove-reference", description="Remove a stored reference hash")
    @is_manage_guild()
    async def remove_reference(self, interaction: discord.Interaction, hash_value: str):
        cfg = await store.get_config(interaction.guild_id)
        hashes = cfg["known_hashes"]
        if hash_value in hashes:
            hashes.remove(hash_value)
            await store.update_config(interaction.guild_id, known_hashes=hashes)
            await interaction.response.send_message("Removed.", ephemeral=True)
        else:
            await interaction.response.send_message("That hash isn't in the library.", ephemeral=True)

    @group.command(name="set-sensitivity", description="Tune detection sensitivity")
    @is_manage_guild()
    async def set_sensitivity(self, interaction: discord.Interaction,
                               hash_threshold: int | None = None,
                               ocr_score_threshold: int | None = None):
        kwargs = {}
        if hash_threshold is not None:
            kwargs["hash_threshold"] = hash_threshold
        if ocr_score_threshold is not None:
            kwargs["ocr_score_threshold"] = ocr_score_threshold
        if not kwargs:
            await interaction.response.send_message("Provide at least one value to change.", ephemeral=True)
            return
        await store.update_config(interaction.guild_id, **kwargs)
        await interaction.response.send_message(f"Updated: {kwargs}", ephemeral=True)

    @group.command(name="add-domain", description="Add a scam domain pattern to detect in OCR'd text")
    @is_manage_guild()
    async def add_domain(self, interaction: discord.Interaction, domain_regex: str):
        cfg = await store.get_config(interaction.guild_id)
        patterns = cfg.get("extra_domain_patterns", [])
        if domain_regex not in patterns:
            patterns.append(domain_regex)
            await store.update_config(interaction.guild_id, extra_domain_patterns=patterns)
        await interaction.response.send_message(f"Added domain pattern `{domain_regex}`.", ephemeral=True)

    @group.command(name="set-dm-message", description="Set the DM sent to actioned users")
    @is_manage_guild()
    async def set_dm_message(self, interaction: discord.Interaction, message: str):
        await store.update_config(interaction.guild_id, dm_message=message)
        await interaction.response.send_message("DM message updated.", ephemeral=True)


async def setup(bot: commands.Bot):
    cog = ScamGuard(bot)
    await bot.add_cog(cog)
    bot.tree.add_command(cog.group)
