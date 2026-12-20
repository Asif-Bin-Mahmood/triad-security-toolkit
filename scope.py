"""scope.py - configuration loading and an OPTIONAL target allow-list.

TRIAD is meant to be run against a lab you are authorised to test, and it
behaves like an ordinary automation tool: you give it a target and it
runs. For teams who want a hard guard rail, config.yaml may define an
`allowed_targets` list; when that list is non-empty, only those targets
are accepted. Left empty (the default), any target is allowed - no
prompts, no friction.
"""
from __future__ import annotations

import os

import yaml


class ConfigError(Exception):
    """Raised when the config file is missing or malformed."""


def load_config(path: str | None = None) -> dict:
    if path is None:
        path = os.path.join(os.path.dirname(__file__), "config.yaml")
    with open(path) as f:
        cfg = yaml.safe_load(f) or {}
    if not isinstance(cfg, dict):
        raise ConfigError(f"config at {path} is not a mapping")
    # Expand ~ in wordlist paths so modules get absolute, usable paths.
    wl = cfg.get("wordlists", {}) or {}
    for k, v in list(wl.items()):
        if isinstance(v, str):
            wl[k] = os.path.expanduser(v)
    cfg["wordlists"] = wl
    return cfg


def is_allowed(target: str, cfg: dict) -> tuple[bool, str]:
    """Return (allowed, reason).

    - If no allow-list is configured (empty/absent), every target is
      allowed and reason is "".
    - If an allow-list is configured, only its members are allowed.
    """
    target = (target or "").strip()
    if not target:
        return False, "no target given"
    allowed = cfg.get("allowed_targets") or []
    if not allowed:
        return True, ""
    if target in allowed:
        return True, ""
    return False, (f"{target} is not in the configured allow-list "
                   f"(config.yaml: allowed_targets).")
