"""Full configuration bundle export and backup-safe import."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import (
    CONFIG_DIR,
    CONFIG_FILE,
    SECRETS_FILE,
    atomic_write_text,
    build_export_bundle,
    load_config,
    load_secrets,
    merge_configs_for_import,
    parse_import_bundle,
    validate_config,
)
from ..logger import log_entry
from .config_apply import _apply_full_config_locked
from .state import CTRL_LOCK_FILE, _eng, _lock, _rt_dir


def export_config_bundle(
    include_secrets: bool = False,
    cfg_override: dict[str, Any] | None = None,
    secret_drafts: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    eng = _eng()
    cfg = validate_config(cfg_override) if cfg_override is not None else getattr(eng, "load_config", load_config)()
    sec = None
    if include_secrets:
        base_sec = getattr(eng, "load_secrets", load_secrets)(profile_names=list(cfg["profiles"].keys()))
        for pname, draft in (secret_drafts or {}).items():
            if pname in base_sec and isinstance(draft, dict):
                for k, v in draft.items():
                    if v:
                        base_sec[pname][k] = str(v)
        sec = base_sec
    bundle = build_export_bundle(cfg, secrets=sec, include_secrets=include_secrets)
    log_entry("INFO", "config", f"Exported configuration bundle (secrets={bool(include_secrets)}, profiles={len(cfg['profiles'])})")
    return bundle


def import_config_bundle(raw_payload: Any, mode: str = "replace") -> dict[str, Any]:
    eng = _eng()
    cdir = Path(getattr(eng, "CONFIG_DIR", CONFIG_DIR))
    cfile = Path(getattr(eng, "CONFIG_FILE", CONFIG_FILE))
    sfile = Path(getattr(eng, "SECRETS_FILE", SECRETS_FILE))
    imported_cfg, imported_sec, meta = parse_import_bundle(raw_payload)
    with _lock(_rt_dir() / CTRL_LOCK_FILE.name):
        if cfile.exists():
            atomic_write_text(cdir / "config.json.bak", cfile.read_text(encoding="utf-8"), mode=0o644)
        if sfile.exists():
            atomic_write_text(cdir / "secrets.json.bak", sfile.read_text(encoding="utf-8"), mode=0o600)
        cur_cfg = getattr(eng, "load_config", load_config)()
        cur_sec = getattr(eng, "load_secrets", load_secrets)(profile_names=list(cur_cfg["profiles"].keys()))
        m_cfg, m_sec = merge_configs_for_import(cur_cfg, imported_cfg, current_secrets=cur_sec, imported_secrets=imported_sec, mode=mode)
        saved = _apply_full_config_locked({"config": m_cfg, "secrets": m_sec}, replace_secrets=(mode == "replace" and imported_sec is not None))
        log_entry("INFO", "config", f"Imported configuration bundle (format={meta['format']}, mode={mode}, secrets={meta['includes_secrets']}, profiles={len(saved['profiles'])})")
        return {"ok": True, "mode": mode, "format": meta["format"], "imported_profiles": meta["profiles"], "includes_secrets": meta["includes_secrets"], "backup_created": True, "config": saved}
