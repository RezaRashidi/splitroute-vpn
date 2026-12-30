#!/bin/bash
set -euo pipefail

# Shared executable wrapper generator: install_wrappers <dest_root>
install_wrappers() {
    local root="${1:-}"
    local bin_dir="$root/usr/local/bin"
    mkdir -p "$bin_dir"

    cat >"$bin_dir/splitvpn" <<'EOF'
#!/bin/bash
unset PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE
export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="/opt/splitvpn"
exec /usr/bin/python3 -s -m splitvpn.cli "$@"
EOF
    cat >"$bin_dir/splitvpn-ctl" <<'EOF'
#!/bin/bash
unset PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE
export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="/opt/splitvpn"
cd /
exec /usr/bin/python3 -s -m splitvpn.ctl "$@"
EOF
    cat >"$bin_dir/splitvpn-admin" <<'EOF'
#!/bin/bash
unset PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE
export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="/opt/splitvpn"
cd /
exec /usr/bin/python3 -s -c 'from splitvpn.ctl import main_admin; raise SystemExit(main_admin())' "$@"
EOF
    cat >"$bin_dir/splitvpn-gui" <<'EOF'
#!/bin/bash
unset PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE
export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="/opt/splitvpn"
exec /usr/bin/python3 -s -m splitvpn.gui "$@"
EOF
    cat >"$bin_dir/splitvpn-tray" <<'EOF'
#!/bin/bash
unset PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE
export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1 PYTHONPATH="/opt/splitvpn"
exec /usr/bin/python3 -s -m splitvpn.tray "$@"
EOF
    chmod 0755 "$bin_dir"/splitvpn "$bin_dir"/splitvpn-ctl "$bin_dir"/splitvpn-admin "$bin_dir"/splitvpn-gui "$bin_dir"/splitvpn-tray
}
