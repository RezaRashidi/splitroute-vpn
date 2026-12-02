#!/bin/bash
set -euo pipefail

# Migrate legacy /etc/l2tp-split-vpn v1 installation cleanly to /etc/splitvpn v2.
migrate_v1_if_needed() {
    local install_dir="$1"
    local migrate_mode="$2"
    RESTORE_PROFILES=""
    [ "$migrate_mode" = "no" ] || [ ! -f /etc/l2tp-split-vpn/config.json ] && return 0

    if [ "$migrate_mode" = "yes" ] || [ ! -f /etc/splitvpn/config.json ]; then
        echo "==> Migrating legacy /etc/l2tp-split-vpn config to /etc/splitvpn..."
        RESTORE_PROFILES="$(PYTHONPATH="$install_dir" /usr/bin/python3 - <<'PY'
import json
from pathlib import Path
from splitvpn.config import iface_for_profile, migrate_legacy_l2tp_config, save_config, save_secrets, validate_config
from splitvpn.engine.state import _get_iface_addr

lcfg = json.loads(Path("/etc/l2tp-split-vpn/config.json").read_text(encoding="utf-8"))
lsec_p = Path("/etc/l2tp-split-vpn/secrets.json")
lsec = json.loads(lsec_p.read_text(encoding="utf-8")) if lsec_p.exists() else {}
cfg, sec = migrate_legacy_l2tp_config(lcfg, lsec)
cfg = validate_config(cfg)
active = [n for n, p in cfg["profiles"].items() if _get_iface_addr(iface_for_profile(p))[0]]
save_config(cfg)
save_secrets(sec, list(cfg["profiles"].keys()))
print(" ".join(active))
PY
)"
    fi

    if [ -n "$RESTORE_PROFILES" ] && [ -x /usr/local/bin/l2tp-vpn-ctl ]; then
        echo "==> Gracefully disconnecting legacy v1 tunnels ($RESTORE_PROFILES) for clean cutover..."
        /usr/local/bin/l2tp-vpn-ctl down all >/dev/null 2>&1 || true
    fi

    echo "==> Retiring legacy l2tp-split-vpn system artifacts..."
    rm -f /etc/ppp/ip-up.d/99-l2tp-split /etc/ppp/ip-down.d/99-l2tp-split /etc/ppp/options.l2tp-split.*
    rm -f /etc/ipsec.d/l2tp-split.conf /etc/ipsec.d/l2tp-split.secrets
    rm -f /usr/local/bin/l2tp-vpn /usr/local/bin/l2tp-vpn-ctl /usr/local/bin/l2tp-vpn-admin /usr/local/bin/l2tp-vpn-gui
    rm -f /etc/polkit-1/rules.d/50-l2tp-split-vpn.rules /usr/share/polkit-1/actions/com.local.l2tp-split-vpn.policy
    rm -f /usr/share/applications/l2tp-split-vpn.desktop

    PYTHONPATH="$install_dir" /usr/bin/python3 - <<'PY'
from pathlib import Path
for path in map(Path, ("/etc/ipsec.conf", "/etc/ipsec.secrets", "/etc/ppp/chap-secrets", "/etc/ppp/pap-secrets")):
    if not path.exists():
        continue
    txt = path.read_text(encoding="utf-8", errors="replace")
    for s_m, e_m in (("# >>> l2tp-split-vpn >>>", "# <<< l2tp-split-vpn <<<"), ("# >>> l2tp-split-vpn managed >>>", "# <<< l2tp-split-vpn managed <<<")):
        if s_m in txt and e_m in txt:
            before, after = txt.split(s_m, 1)[0].rstrip(), txt.split(e_m, 1)[1].lstrip()
            txt = (before + ("\n" if before and after else "") + after).strip()
            path.write_text(txt + ("\n" if txt else ""), encoding="utf-8")
PY
}
