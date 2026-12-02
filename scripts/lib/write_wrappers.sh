#!/bin/bash
set -euo pipefail

# Shared executable wrapper generator: install_wrappers <dest_root>
install_wrappers() {
    local root="${1:-}"
    local bin_dir="$root/usr/local/bin"
    mkdir -p "$bin_dir"

    cat >"$bin_dir/splitvpn" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.cli "$@"
EOF
    cat >"$bin_dir/splitvpn-ctl" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.ctl "$@"
EOF
    cat >"$bin_dir/splitvpn-admin" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -c 'import sys; from splitvpn.ctl import main_admin; raise SystemExit(main_admin())' "$@"
EOF
    cat >"$bin_dir/splitvpn-gui" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.gui "$@"
EOF
    cat >"$bin_dir/splitvpn-tray" <<'EOF'
#!/bin/bash
export PYTHONPATH="/opt/splitvpn${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m splitvpn.tray "$@"
EOF
    chmod 0755 "$bin_dir"/splitvpn "$bin_dir"/splitvpn-ctl "$bin_dir"/splitvpn-admin "$bin_dir"/splitvpn-gui "$bin_dir"/splitvpn-tray
}
