"""
Tiny async-safe per-guild JSON config store. No external DB required.
Each guild gets its own file at data/guilds/<guild_id>.json so servers
never share config or scam-hash libraries.
"""

import json
import asyncio
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
GUILD_DIR = BASE_DIR / "data" / "guilds"
GUILD_DIR.mkdir(parents=True, exist_ok=True)

DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "action": "timeout",          # "timeout" | "kick" | "ban"
    "timeout_minutes": 1440,      # used only when action == "timeout"
    "log_channel_id": None,
    "ping_role_ids": [],
    "excluded_role_ids": [],
    "excluded_member_ids": [],
    "hash_threshold": 10,         # lower = stricter match required
    "ocr_score_threshold": 3,     # lower = more sensitive
    "known_hashes": [],
    "extra_domain_patterns": [],
    "dm_message": (
        "Your account appears to be compromised. Please make sure your "
        "account is secured (enable 2FA, change your password, and review "
        "connected apps) before rejoining the server."
    ),
}

_locks: dict[int, asyncio.Lock] = {}


def _path(guild_id: int) -> Path:
    return GUILD_DIR / f"{guild_id}.json"


def _lock(guild_id: int) -> asyncio.Lock:
    if guild_id not in _locks:
        _locks[guild_id] = asyncio.Lock()
    return _locks[guild_id]


async def get_config(guild_id: int) -> dict:
    async with _lock(guild_id):
        p = _path(guild_id)
        if not p.exists():
            cfg = dict(DEFAULTS)
            p.write_text(json.dumps(cfg, indent=2))
            return cfg
        try:
            cfg = json.loads(p.read_text())
        except json.JSONDecodeError:
            cfg = dict(DEFAULTS)
        # backfill any new fields added in later versions
        changed = False
        for k, v in DEFAULTS.items():
            if k not in cfg:
                cfg[k] = v
                changed = True
        if changed:
            p.write_text(json.dumps(cfg, indent=2))
        return cfg


async def save_config(guild_id: int, cfg: dict) -> None:
    async with _lock(guild_id):
        _path(guild_id).write_text(json.dumps(cfg, indent=2))


async def update_config(guild_id: int, **kwargs) -> dict:
    cfg = await get_config(guild_id)
    cfg.update(kwargs)
    await save_config(guild_id, cfg)
    return cfg
