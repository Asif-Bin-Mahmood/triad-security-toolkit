"""scope.py - the authorisation / allow-list check. THE SAFETY GATE.

Nothing active runs until check_scope() passes. It does three things:

  1. Refuses any target not in config's allowed_targets.
  2. Refuses ffuf / nuclei against an nmap-only target (e.g. scanme).
  3. Asks the user to confirm ownership/authorisation, then records the
     confirmation in the database with a timestamp.

The confirm step is injectable (confirm_fn) so tests can drive it without
blocking on real keyboard input. Failures raise ScopeError rather than
calling sys.exit, so the caller (menu) can show a clean message and the
tests can assert on it.
"""
from __future__ import annotations

import os
from typing import Callable

import yaml

import db as db_module

# Names refused against an nmap-only target. The recon MODULE is allowed
# (it runs only nmap on such hosts - see recon.run_all's nmap_only path),
# but the web tools ffuf/nuclei are refused if ever requested directly.
_NMAP_ONLY_BLOCKED = {"ffuf", "nuclei"}


class ScopeError(Exception):
    """Raised when a scan is refused by the scope gate."""


def load_config(path: str | None = None) -> dict:
    if path is None:
        path = os.path.join(os.path.dirname(__file__), "config.yaml")
    with open(path) as f:
        cfg = yaml.safe_load(f)
    if not isinstance(cfg, dict) or "allowed_targets" not in cfg:
        raise ScopeError(f"config at {path} is missing allowed_targets")
    # Expand ~ in wordlist paths so modules get absolute, usable paths.
    wl = cfg.get("wordlists", {}) or {}
    for k, v in list(wl.items()):
        if isinstance(v, str):
            wl[k] = os.path.expanduser(v)
    cfg["wordlists"] = wl
    return cfg


def _default_confirm(target: str) -> bool:
    answer = input(
        f"Confirm you OWN or are AUTHORISED to test {target} (yes/no): "
    )
    return answer.strip().lower() == "yes"


def check_scope(
    target: str,
    cfg: dict,
    con,
    module_name: str,
    confirm_fn: Callable[[str], bool] = _default_confirm,
) -> bool:
    """Gate an active scan. Returns True on success, else raises ScopeError.

    On success, writes an authorizations row (target, module, timestamp).
    """
    target = (target or "").strip()
    if not target:
        raise ScopeError("no target given")

    allowed = cfg.get("allowed_targets", []) or []
    if target not in allowed:
        raise ScopeError(
            f"[REFUSED] {target} is not in the allow-list. "
            f"Add it to config.yaml only if you own or are authorised to test it."
        )

    nmap_only = cfg.get("nmap_only_targets", []) or []
    if target in nmap_only and module_name in _NMAP_ONLY_BLOCKED:
        raise ScopeError(
            f"[REFUSED] {target} allows nmap only; "
            f"'{module_name}' may not run against it."
        )

    if not confirm_fn(target):
        raise ScopeError("Authorisation not confirmed. Stopping.")

    db_module.log_authorization(con, target, module_name)
    return True
