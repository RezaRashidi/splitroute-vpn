import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import GObject from 'gi://GObject';
import St from 'gi://St';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

const CTL_BIN = '/usr/local/bin/splitvpn-ctl';
const CLI_BIN = '/usr/local/bin/splitvpn';
const GUI_BIN = '/usr/local/bin/splitvpn-gui';

function execCommandAsync(argv, callback) {
    try {
        const proc = Gio.Subprocess.new(
            argv,
            Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE
        );
        proc.communicate_utf8_async(null, null, (p, res) => {
            try {
                const [, stdout, stderr] = p.communicate_utf8_finish(res);
                callback(p.get_successful(), stdout || '', stderr || '');
            } catch (e) {
                callback(false, '', String(e));
            }
        });
    } catch (e) {
        callback(false, '', String(e));
    }
}

const SplitVpnToggle = GObject.registerClass(
class SplitVpnToggle extends QuickSettings.QuickMenuToggle {
    _init() {
        super._init({
            title: 'SplitRoute VPN',
            iconName: 'network-vpn-symbolic',
            toggleMode: true,
        });

        this._busy = false;
        this._syncingUi = false;
        this._destroyed = false;
        this._debounceId = null;
        this._profileSwitches = new Map();
        this._crossSwitches = new Map();

        this.menu.setHeader('network-vpn-symbolic', 'SplitRoute VPN', 'Multi-protocol split routing');

        this._proxyLabel = new PopupMenu.PopupMenuItem('Checking environment...', {reactive: false});
        this._proxyLabel.label.add_style_class_name('splitvpn-status-label');
        this.menu.addMenuItem(this._proxyLabel);

        this._tunnelsSection = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._tunnelsSection);

        this._crossSection = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._crossSection);

        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        this._allOnItem = new PopupMenu.PopupMenuItem('Connect All Default Tunnels');
        this._allOnItem.connect('activate', () => this._runCtl(['up', 'all']));
        this.menu.addMenuItem(this._allOnItem);

        this._allOffItem = new PopupMenu.PopupMenuItem('Disconnect All');
        this._allOffItem.connect('activate', () => this._runCtl(['down', 'all']));
        this.menu.addMenuItem(this._allOffItem);

        const openGuiItem = new PopupMenu.PopupMenuItem('Open Manager & Logs...');
        openGuiItem.connect('activate', () => this._launchGui());
        this.menu.addMenuItem(openGuiItem);

        this.connect('clicked', () => {
            if (this._syncingUi || this._busy)
                return;
            this._runCtl(['toggle', 'all']);
        });

        this.menu.connect('open-state-changed', (_menu, isOpen) => {
            if (isOpen && !this._destroyed)
                this._refreshStatus();
        });

        this._setupMonitors();
        this._refreshStatus();
    }

    _setupMonitors() {
        this._monitors = [];
        for (const dirPath of ['/run/splitvpn', '/etc/splitvpn']) {
            try {
                const dir = Gio.File.new_for_path(dirPath);
                if (!dir.query_exists(null))
                    continue;
                const mon = dir.monitor_directory(Gio.FileMonitorFlags.NONE, null);
                mon.connect('changed', (_m, file) => {
                    const name = file?.get_basename?.() || '';
                    if (!name || name === 'state-stamp' || name === 'config.json' || name === 'desired.json')
                        this._scheduleRefresh();
                });
                this._monitors.push(mon);
            } catch (_e) {
                // Ignore missing directory during setup
            }
        }
        this._pollTimerId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 12, () => {
            if (this._destroyed)
                return GLib.SOURCE_REMOVE;
            this._refreshStatus();
            return GLib.SOURCE_CONTINUE;
        });
    }

    _scheduleRefresh() {
        if (this._destroyed)
            return;
        if (this._debounceId)
            GLib.source_remove(this._debounceId);
        this._debounceId = GLib.timeout_add(GLib.PRIORITY_DEFAULT, 180, () => {
            this._debounceId = null;
            if (!this._destroyed)
                this._refreshStatus();
            return GLib.SOURCE_REMOVE;
        });
    }

    _launchGui() {
        try {
            Gio.Subprocess.new([GUI_BIN], Gio.SubprocessFlags.NONE);
        } catch (e) {
            logError(e, 'SplitRoute GUI launch failed');
        }
    }

    _runCtl(args) {
        if (this._busy)
            return;
        this._busy = true;
        this.subtitle = 'Applying...';
        execCommandAsync(['pkexec', CTL_BIN, ...args], (ok, _out, err) => {
            this._busy = false;
            if (!ok && err && !err.includes('dismissed'))
                Main.notify('SplitRoute VPN', err.trim());
            if (!this._destroyed)
                this._refreshStatus();
        });
    }

    _refreshStatus() {
        execCommandAsync([CLI_BIN, 'status', '--json'], (ok, stdout, _stderr) => {
            if (this._destroyed || !ok || !stdout)
                return;
            try {
                const status = JSON.parse(stdout);
                this._applyStatus(status);
            } catch (e) {
                logError(e, 'SplitRoute status parse failed');
            }
        });
    }

    _applyStatus(status) {
        this._syncingUi = true;
        try {
            const activeCount = Number(status.active_count || 0);
            const profiles = status.profiles || {};
            const quickCross = status.quick_cross_routes || [];

            this.checked = activeCount > 0;
            if (activeCount > 0) {
                const upNames = Object.values(profiles)
                    .filter(p => p.connected)
                    .map(p => p.label);
                this.subtitle = `${activeCount} Active: ${upNames.join(', ')}`;
            } else {
                this.subtitle = 'Disconnected';
            }

            const proxy = status.proxy || {};
            const proxyText = proxy.active
                ? `Proxy: ${(proxy.overlays || []).map(o => o.name).join(', ')} (pref ${status.priorities?.bypass})`
                : 'No proxy overlay detected';
            const lanCount = (status.local_lans || []).length;
            this._proxyLabel.label.text = `${proxyText} | LANs guarded: ${lanCount}`;

            this._tunnelsSection.removeAll();
            this._profileSwitches.clear();
            for (const [key, pst] of Object.entries(profiles)) {
                if (!pst.enabled)
                    continue;
                const ipTag = pst.connected ? ` (${pst.local_ip})` : '';
                const item = new PopupMenu.PopupSwitchMenuItem(
                    `${pst.label} [${String(pst.protocol).toUpperCase()}]${ipTag}`,
                    Boolean(pst.connected)
                );
                item.connect('toggled', (_item, state) => {
                    if (!this._syncingUi)
                        this._runCtl([state ? 'up' : 'down', key]);
                });
                this._tunnelsSection.addMenuItem(item);
                this._profileSwitches.set(key, item);
            }

            this._crossSection.removeAll();
            this._crossSwitches.clear();
            if (quickCross.length > 0) {
                this._crossSection.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
                for (const cr of quickCross) {
                    const item = new PopupMenu.PopupSwitchMenuItem(
                        `Cross: ${cr.label}`,
                        Boolean(cr.enabled)
                    );
                    item.connect('toggled', (_item, state) => {
                        if (!this._syncingUi)
                            this._runCtl(['set-cross', cr.profile, cr.id, state ? '1' : '0']);
                    });
                    this._crossSection.addMenuItem(item);
                    this._crossSwitches.set(`${cr.profile}:${cr.id}`, item);
                }
            }
        } finally {
            this._syncingUi = false;
        }
    }

    destroy() {
        this._destroyed = true;
        if (this._debounceId) {
            GLib.source_remove(this._debounceId);
            this._debounceId = null;
        }
        if (this._pollTimerId) {
            GLib.source_remove(this._pollTimerId);
            this._pollTimerId = null;
        }
        for (const mon of this._monitors || [])
            mon.cancel();
        this._monitors = [];
        super.destroy();
    }
});

const SplitVpnIndicator = GObject.registerClass(
class SplitVpnIndicator extends QuickSettings.SystemIndicator {
    _init() {
        super._init();
        this._indicator = this._addIndicator();
        this._indicator.icon_name = 'network-vpn-symbolic';
        this._indicator.visible = false;

        this._toggle = new SplitVpnToggle();
        this._toggle.connect('notify::checked', () => {
            this._indicator.visible = this._toggle.checked;
        });
        this.quickSettingsItems.push(this._toggle);
    }

    destroy() {
        this.quickSettingsItems.forEach(item => {
            if (item.menu)
                item.menu.destroy();
            item.destroy();
        });
        super.destroy();
    }
});

export default class SplitVpnExtension extends Extension {
    enable() {
        this._indicator = new SplitVpnIndicator();
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
        this._placeNextToWifi();
    }

    _placeNextToWifi() {
        try {
            const qs = Main.panel.statusArea.quickSettings;
            const grid = qs.menu?._grid;
            const toggle = this._indicator?.quickSettingsItems?.[0];
            if (!grid || !toggle)
                return;
            const children = grid.get_children();
            const wifi = children.find(c =>
                c.constructor?.name?.includes('Wifi') || c.title === 'Wi-Fi'
            );
            if (wifi && toggle.get_parent() === grid)
                grid.set_child_below_sibling(toggle, wifi);
        } catch (_e) {
            // Leave default QuickSettings position if layout differs
        }
    }

    disable() {
        this._indicator?.destroy();
        this._indicator = null;
    }
}
