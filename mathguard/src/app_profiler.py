"""Automatic App-Mode Profiler for MathGuard.

Classifies projects into 4 application archetypes (social, fintech, saas, general)
by analyzing dependency manifests, READMEs/specs, and database schema entities.
Adapts default verification rulebooks according to the domain's real business logic.
"""

from dataclasses import dataclass, field
import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .repo_scanner import normalize_entity_name


MODE_SOCIAL = "social"
MODE_FINTECH = "fintech"
MODE_SAAS = "saas"
MODE_GENERAL = "general"

VALID_MODES = {MODE_SOCIAL, MODE_FINTECH, MODE_SAAS, MODE_GENERAL}

# Entity keywords associated with each archetype
SOCIAL_ENTITY_KEYWORDS = {
    "post",
    "posts",
    "feed",
    "feeds",
    "story",
    "stories",
    "flash",
    "flashes",
    "reel",
    "reels",
    "comment",
    "comments",
    "like",
    "likes",
    "follower",
    "followers",
    "following",
    "public_profile",
    "public_profiles",
    "video",
    "videos",
    "photo",
    "photos",
    "tag",
    "tags",
    "vibe",
}

FINTECH_ENTITY_KEYWORDS = {
    "wallet",
    "wallets",
    "transaction",
    "transactions",
    "ledger",
    "bank_account",
    "bank_accounts",
    "transfer",
    "transfers",
    "payment",
    "payments",
    "payout",
    "payouts",
    "escrow",
    "crypto",
    "coin",
    "coins",
    "balance",
    "credits",
    "invoice",
    "invoices",
    "savings_goal",
    "savings_goals",
    "subscription",
    "subscriptions",
}

SAAS_ENTITY_KEYWORDS = {
    "org_id",
    "tenant_id",
    "workspace_id",
    "team_id",
    "company_id",
    "organization",
    "organizations",
    "tenant",
    "tenants",
    "workspace",
    "workspaces",
    "team",
    "teams",
    "membership",
    "memberships",
    "project",
    "projects",
}

# Package/SDK keywords
SOCIAL_PACKAGES = {
    "image_picker",
    "video_player",
    "share_plus",
    "social_share",
    "agora",
    "webrtc",
    "stream_chat",
    "camera",
}

FINTECH_PACKAGES = {
    "stripe",
    "razorpay",
    "plaid",
    "paypal",
    "flutter_stripe",
    "square",
    "web3",
    "bip39",
    "braintree",
    "adyen",
    "ccavenue",
}

SAAS_PACKAGES = {
    "multitenancy",
    "django-tenants",
    "auth0",
    "clerk",
    "workos",
}


@dataclass
class AppProfile:
    """Represents the operational archetype and query mirroring metrics of an application."""

    mode: str  # "social", "fintech", "saas", "general"
    confidence: float  # 0.0 to 1.0
    indicators: List[str] = field(default_factory=list)
    shared_feeds_detected: int = 0
    private_collections_locked: int = 0

    @property
    def summary_line(self) -> str:
        return (
            f"App Mode: {self.mode.upper()} | "
            f"Query Mirroring: {self.shared_feeds_detected} shared feeds detected, "
            f"{self.private_collections_locked} private collections locked"
        )


def inspect_dependency_manifests(repo_dir: str) -> List[Tuple[str, str]]:
    """Discovers dependency packages mentioned in manifests (package.json, pubspec.yaml, requirements.txt)."""
    detected: List[Tuple[str, str]] = []  # (package_name, manifest_file)
    abs_repo = os.path.abspath(repo_dir)

    for root, dirs, files in os.walk(abs_repo):
        # Don't recurse deep into dependencies
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "venv", "build", "dist"}]

        for fname in files:
            fpath = os.path.join(root, fname)
            f_lower = fname.lower()

            if f_lower in ("package.json", "pubspec.yaml", "pubspec.yml", "requirements.txt", "pyproject.toml", "go.mod"):
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read().lower()

                    for pkg in SOCIAL_PACKAGES:
                        if pkg in content:
                            detected.append((pkg, fname))
                    for pkg in FINTECH_PACKAGES:
                        if pkg in content:
                            detected.append((pkg, fname))
                    for pkg in SAAS_PACKAGES:
                        if pkg in content:
                            detected.append((pkg, fname))
                except Exception:
                    continue

    return detected


def profile_application(
    repo_dir: str,
    target_entities: Optional[Set[str]] = None,
    lockfile_path: Optional[str] = None,
    query_patterns_by_entity: Optional[Dict[str, Set[str]]] = None,
) -> AppProfile:
    """Profiles a codebase into one of 4 app archetypes: social, fintech, saas, general.

    Respects explicit app_mode overrides from .mathguard.yml if configured.
    """
    abs_repo = os.path.abspath(repo_dir)

    # 1. Check lockfile for explicit user override
    from .config_loader import load_lockfile

    lf_candidate = lockfile_path or os.path.join(abs_repo, ".mathguard.yml")
    if not os.path.exists(lf_candidate):
        alt = os.path.join(os.getcwd(), ".mathguard.yml")
        if os.path.exists(alt):
            lf_candidate = alt

    config = load_lockfile(lf_candidate) if os.path.exists(lf_candidate) else {}
    override_mode = config.get("app_mode")
    if override_mode and isinstance(override_mode, str) and override_mode.lower() in VALID_MODES:
        shared_cnt = 0
        priv_cnt = 0
        if query_patterns_by_entity:
            for _, pats in query_patterns_by_entity.items():
                if "FEED_QUERY" in pats:
                    shared_cnt += 1
                if "OWNER_ONLY_QUERY" in pats:
                    priv_cnt += 1

        return AppProfile(
            mode=override_mode.lower(),
            confidence=1.0,
            indicators=[f"Explicit override in {os.path.basename(lf_candidate)}: app_mode: {override_mode}"],
            shared_feeds_detected=shared_cnt,
            private_collections_locked=priv_cnt,
        )

    # 2. Score archetypes based on discovered evidence
    scores: Dict[str, float] = {MODE_SOCIAL: 0.0, MODE_FINTECH: 0.0, MODE_SAAS: 0.0}
    indicators: List[str] = []

    # A. Target Entities (Tables & Collections)
    norm_entities = {normalize_entity_name(e) for e in target_entities} if target_entities else set()

    for ent in norm_entities:
        for sk in SOCIAL_ENTITY_KEYWORDS:
            if sk == ent or sk in ent:
                scores[MODE_SOCIAL] += 15.0
                indicators.append(f"Entity '{ent}' matches social keyword '{sk}'")
                break
        for fk in FINTECH_ENTITY_KEYWORDS:
            if fk == ent or fk in ent:
                scores[MODE_FINTECH] += 15.0
                indicators.append(f"Entity '{ent}' matches fintech keyword '{fk}'")
                break
        for sak in SAAS_ENTITY_KEYWORDS:
            if sak == ent or sak in ent:
                scores[MODE_SAAS] += 15.0
                indicators.append(f"Entity '{ent}' matches saas keyword '{sak}'")
                break

    # B. Dependency Manifests
    detected_pkgs = inspect_dependency_manifests(abs_repo)
    for pkg, mfile in detected_pkgs:
        if pkg in SOCIAL_PACKAGES:
            scores[MODE_SOCIAL] += 20.0
            indicators.append(f"Package '{pkg}' in {mfile} (social)")
        elif pkg in FINTECH_PACKAGES:
            scores[MODE_FINTECH] += 20.0
            indicators.append(f"Package '{pkg}' in {mfile} (fintech)")
        elif pkg in SAAS_PACKAGES:
            scores[MODE_SAAS] += 20.0
            indicators.append(f"Package '{pkg}' in {mfile} (saas)")

    # C. Documentation / Readme
    readme_paths = [os.path.join(abs_repo, f) for f in ("README.md", "SPEC.md", "ARCHITECTURE.md")]
    for rp in readme_paths:
        if os.path.exists(rp):
            try:
                with open(rp, "r", encoding="utf-8", errors="ignore") as f:
                    readme_txt = f.read().lower()

                # Check social terms
                if any(w in readme_txt for w in ("social network", "feed", "stories", "posts", "community app")):
                    scores[MODE_SOCIAL] += 10.0
                    indicators.append(f"Documentation in {os.path.basename(rp)} indicates social archetype")
                # Check fintech terms
                if any(w in readme_txt for w in ("fintech", "banking", "wallet", "payments", "ledger", "transactions")):
                    scores[MODE_FINTECH] += 10.0
                    indicators.append(f"Documentation in {os.path.basename(rp)} indicates fintech archetype")
                # Check saas terms
                if any(w in readme_txt for w in ("multi-tenant", "b2b", "workspace", "organization", "saas")):
                    scores[MODE_SAAS] += 10.0
                    indicators.append(f"Documentation in {os.path.basename(rp)} indicates saas archetype")
            except Exception:
                pass

    # 3. Determine Winner
    highest_score = max(scores.values()) if scores else 0.0
    if highest_score < 10.0:
        dominant_mode = MODE_GENERAL
        confidence = 0.5
    else:
        # Sort by score descending
        sorted_modes = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        dominant_mode = sorted_modes[0][0]
        total_score = sum(scores.values())
        confidence = min(1.0, round(sorted_modes[0][1] / (total_score or 1.0), 2))

    # 4. Compute Query-Pattern Mirroring Metrics
    shared_cnt = 0
    priv_cnt = 0
    if query_patterns_by_entity:
        for _, pats in query_patterns_by_entity.items():
            if "FEED_QUERY" in pats:
                shared_cnt += 1
            if "OWNER_ONLY_QUERY" in pats:
                priv_cnt += 1

    return AppProfile(
        mode=dominant_mode,
        confidence=confidence,
        indicators=indicators,
        shared_feeds_detected=shared_cnt,
        private_collections_locked=priv_cnt,
    )
