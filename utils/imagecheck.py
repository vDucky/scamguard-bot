"""
Core detection logic for ScamGuard.

Two independent signals are combined:

1. Perceptual hashing (pHash) - catches known scam screenshots even if
   they've been re-encoded, cropped slightly, or re-uploaded, by comparing
   against a guild-maintained library of reference hashes.

2. OCR + keyword/pattern scoring - reads text baked into the image and
   scores it against patterns commonly seen in "impersonated celebrity /
   crypto giveaway" scam screenshots (fake verified account posts, promo
   codes, withdrawal-success screens, urgency language, etc). This catches
   *new* scam images the bot has never seen before, not just exact repeats.

Nothing here identifies real people; it only matches generic scam-page
UI text and structure.
"""

import io
import re
import logging
from dataclasses import dataclass, field
from typing import Optional

import imagehash
import pytesseract
from PIL import Image

log = logging.getLogger("scamguard.imagecheck")

# ---------------------------------------------------------------------------
# OCR scam-pattern scoring
# ---------------------------------------------------------------------------
# Each pattern contributes points toward a total "suspicion score". This is
# intentionally generic (not tied to any single scam site) so it generalizes
# to new lookalike scams, not just the exact ones we've already seen.

_PATTERNS: list[tuple[re.Pattern, int]] = [
    # Fake giveaway / promo-code flow
    (re.compile(r"\bpromo\s*code\b", re.I), 2),
    (re.compile(r"\bwithdrawal\s+success", re.I), 3),
    (re.compile(r"\bwas\s+successfully\b", re.I), 1),
    (re.compile(r"\bclaim\s+your\s+(reward|bonus|prize)\b", re.I), 2),
    (re.compile(r"\bactivate\s+code\b", re.I), 2),
    (re.compile(r"\brakeback\b", re.I), 2),
    (re.compile(r"\bvip[\s\-]?club\b", re.I), 1),

    # Urgency / scarcity manipulation common to these posts
    (re.compile(r"deleted?\s+(in|after)\s+an?\s+hour", re.I), 3),
    (re.compile(r"\bdon'?t\s+miss\s+your\s+chance\b", re.I), 2),
    (re.compile(r"\bfastest\s+people\b", re.I), 2),
    (re.compile(r"\bstay\s+tuned\b", re.I), 1),

    # Crypto payout screenshots
    (re.compile(r"\busdt\b|\btether\b", re.I), 1),
    (re.compile(r"\bwallet\s+address\b", re.I), 2),
    (re.compile(r"\bnetwork\s+fee\b", re.I), 2),
    (re.compile(r"\bview\s+on\s+block\s*explorer\b", re.I), 2),
    (re.compile(r"\$\s?\d{3,}(\.\d{2})?\b"), 1),  # large dollar figure

    # Impersonation cues
    (re.compile(r"\bfollow\s+me\s+for\s+a\s+cookie\b", re.I), 3),
    (re.compile(r"\bmedia\s+personality\b", re.I), 1),
    (re.compile(r"\bpinned\b", re.I), 1),

    # Generic gambling/casino site chrome
    (re.compile(r"\bbonuses\b", re.I), 1),
    (re.compile(r"\bdeposit\b.{0,20}\bwithdraw\b", re.I), 2),
]

# Domains frequently rotated through by this scam family. Guild admins can
# extend this list at runtime via the /scamguard blocklist command.
DEFAULT_DOMAIN_PATTERNS = [
    r"molewin\.com",
]


@dataclass
class DetectionResult:
    matched: bool
    ocr_score: int = 0
    hash_match: bool = False
    matched_hash_distance: Optional[int] = None
    matched_domain: Optional[str] = None
    extracted_text: str = ""
    reasons: list[str] = field(default_factory=list)


def compute_phash(image_bytes: bytes) -> Optional[imagehash.ImageHash]:
    try:
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        return imagehash.phash(img)
    except Exception as e:
        log.warning("Failed to compute phash: %s", e)
        return None


def _ocr_text(image_bytes: bytes) -> str:
    try:
        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        return pytesseract.image_to_string(img)
    except Exception as e:
        log.warning("OCR failed: %s", e)
        return ""


def analyze_image(
    image_bytes: bytes,
    known_hashes: list[str],
    hash_threshold: int,
    ocr_score_threshold: int,
    extra_domain_patterns: Optional[list[str]] = None,
) -> DetectionResult:
    """
    Run both detection signals on a single image and return a combined result.
    `known_hashes` is a list of hex strings (str(imagehash.phash(...))).
    """
    reasons = []

    # --- perceptual hash check ---
    hash_match = False
    matched_distance = None
    phash = compute_phash(image_bytes)
    if phash is not None and known_hashes:
        best = None
        for h in known_hashes:
            try:
                ref = imagehash.hex_to_hash(h)
            except ValueError:
                continue
            dist = phash - ref
            if best is None or dist < best:
                best = dist
        if best is not None and best <= hash_threshold:
            hash_match = True
            matched_distance = best
            reasons.append(f"perceptual hash matched known scam image (distance={best})")

    # --- OCR + keyword scoring ---
    text = _ocr_text(image_bytes)
    score = 0
    for pattern, weight in _PATTERNS:
        if pattern.search(text):
            score += weight

    matched_domain = None
    domain_patterns = list(DEFAULT_DOMAIN_PATTERNS) + (extra_domain_patterns or [])
    for dp in domain_patterns:
        if re.search(dp, text, re.I):
            matched_domain = dp
            score += 4  # a known scam domain appearing in the image is a strong signal
            reasons.append(f"scam domain pattern found in image text: {dp}")
            break

    if score >= ocr_score_threshold:
        reasons.append(f"OCR text scored {score} against scam-pattern threshold {ocr_score_threshold}")

    matched = hash_match or score >= ocr_score_threshold

    return DetectionResult(
        matched=matched,
        ocr_score=score,
        hash_match=hash_match,
        matched_hash_distance=matched_distance,
        matched_domain=matched_domain,
        extracted_text=text.strip(),
        reasons=reasons,
    )
