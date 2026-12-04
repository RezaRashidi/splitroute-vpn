import GObject from 'gi://GObject';

import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';
import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';

import {SplitVpnToggle} from './toggle.js';
import {createTrayClickPatcher} from './trayClick.js';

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
        this._trayPatcher = createTrayClickPatcher(() => this._indicator?._toggle?._leftClickAction || 'open_gui');
        if (this._indicator?._toggle)
            this._indicator._toggle._onStatusApplied = () => this._trayPatcher?.sync();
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
        this._trayPatcher?.destroy();
        this._trayPatcher = null;
        this._indicator?.destroy();
        this._indicator = null;
    }
}
