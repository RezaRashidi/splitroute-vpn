"""Legacy v1 /etc/l2tp-split-vpn configuration migration."""

from __future__ import annotations

import copy
from typing import Any

from .validator_main import validate_config
from .validators_secrets import validate_secrets


def migrate_legacy_l2tp_config(
    legacy_cfg: dict[str, Any],
    legacy_secrets: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    """Migrate a v1 /etc/l2tp-split-vpn configuration cleanly to v2 SplitRoute VPN schema."""
    migrated = copy.deepcopy(legacy_cfg)
    migrated["version"] = 2
    profiles = migrated.get("profiles") or {}
    routing = migrated.get("routing") or {}
    cross_metric = int(routing.get("cross_metric", 200))

    for name, prof in profiles.items():
        prof.setdefault("protocol", "l2tp")
        if "server_ip" in prof and "server" not in prof:
            prof["server"] = prof.pop("server_ip")
        opts = prof.setdefault("options", {})
        for key in ("ipsec_enabled", "ike", "esp"):
            if key in prof:
                opts.setdefault(key, prof.pop(key))

        if "cross_routes" not in prof:
            c_list: list[dict[str, Any]] = []
            existing_peers = list(prof.get("cross_profiles") or [])
            legacy_target = prof.get("cross_target")
            if legacy_target and legacy_target in profiles and legacy_target not in existing_peers:
                c_list.append({
                    "id": f"x-{legacy_target}",
                    "enabled": False,
                    "label": f"Route to {legacy_target}",
                    "target_profile": legacy_target,
                    "subnets": [],
                    "metric": cross_metric,
                    "quick_toggle": True,
                })
            for peer in existing_peers:
                if peer in profiles and peer != name:
                    c_list.append({
                        "id": f"x-{peer}",
                        "enabled": True,
                        "label": f"Route to {peer}",
                        "target_profile": peer,
                        "subnets": [],
                        "metric": cross_metric,
                        "quick_toggle": True,
                    })
            prof["cross_routes"] = c_list

    validated_cfg = validate_config(migrated)
    validated_sec = validate_secrets(legacy_secrets, list(validated_cfg["profiles"].keys()))
    return validated_cfg, validated_sec
