import GLib from 'gi://GLib';
import GObject from 'gi://GObject';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';

import {CLI_BIN, CTL_BIN} from './constants.js';
import {execCommandAsync} from './exec.js';
import {applyStatusToToggle, buildToggleMenuSkeleton} from './menuRenderer.js';
import {createMonitors, destroyMonitors} from './monitors.js';

export const SplitVpnToggle = GObject.registerClass(
class SplitVpnToggle extends QuickSettings.QuickMenuToggle {
    _init() {
        super._init({title: 'SplitRoute VPN', iconName: 'network-vpn-symbolic', toggleMode: true});
        this._busy = false;
        this._syncingUi = false;
        this._destroyed = false;
        this._leftClickAction = 'open_gui';
        this._debounceId = null;
        this._profileSwitches = new Map();
        this._crossSwitches = new Map();

        buildToggleMenuSkeleton(this);

        this.connect('clicked', () => {
            if (!this._syncingUi && !this._busy)
                this._runCtl(['toggle', 'all']);
        });
        this.menu.connect('open-state-changed', (_menu, isOpen) => {
            if (isOpen && !this._destroyed)
                this._refreshStatus();
        });

        const mon = createMonitors(() => this._scheduleRefresh(), () => {
            if (this._destroyed)
                return false;
            this._refreshStatus();
            return true;
        });
        this._monitors = mon.monitors;
        this._pollTimerId = mon.pollTimerId;
        this._refreshStatus();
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
        execCommandAsync([CLI_BIN, 'status', '--json', '--light'], (ok, stdout) => {
            if (this._destroyed || !ok || !stdout)
                return;
            try {
                const parsed = JSON.parse(stdout);
                this._leftClickAction = parsed?.tray?.left_click_action || 'open_gui';
                this._syncingUi = true;
                applyStatusToToggle(this, parsed);
                this._onStatusApplied?.();
            } catch (e) {
                logError(e, 'SplitRoute status parse failed');
            } finally {
                this._syncingUi = false;
            }
        });
    }

    destroy() {
        this._destroyed = true;
        destroyMonitors(this);
        super.destroy();
    }
});
