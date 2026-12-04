import Clutter from 'gi://Clutter';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {launchGui} from './exec.js';

export function createTrayClickPatcher(getLeftClickAction) {
    const hooked = new Map();
    const origAdd = Main.panel.addToStatusArea;

    function attachOne(key, icon) {
        if (!icon || hooked.has(icon))
            return;
        const idMatch = String(key || '').includes('splitvpn-tray') || icon._indicator?.id === 'splitvpn-tray';
        if (!idMatch)
            return;
        const pressId = icon.connect('button-press-event', (_actor, event) => {
            if (event.get_button() !== Clutter.BUTTON_PRIMARY)
                return Clutter.EVENT_PROPAGATE;
            const itemIsMenu = icon._indicator?._proxy?.get_cached_property?.('ItemIsMenu')?.unpack?.();
            if (itemIsMenu === true || getLeftClickAction() === 'open_menu')
                return Clutter.EVENT_PROPAGATE;
            icon.menu?.close?.();
            if (icon._indicator?.supportsActivation !== false && icon._indicator?.open)
                Promise.resolve(icon._indicator.open(...event.get_coords(), event.get_time())).catch(e => logError(e));
            else
                launchGui();
            return Clutter.EVENT_STOP;
        });
        const destroyId = icon.connect('destroy', () => hooked.delete(icon));
        hooked.set(icon, {pressId, destroyId});
    }

    function sync() {
        try {
            for (const [key, icon] of Object.entries(Main.panel.statusArea || {}))
                attachOne(key, icon);
        } catch (_e) {
            // Ignore transient statusArea lookup errors
        }
    }

    Main.panel.addToStatusArea = function (role, indicator, position, box) {
        const res = origAdd.call(this, role, indicator, position, box);
        attachOne(role, indicator);
        return res;
    };
    sync();

    return {
        sync,
        destroy() {
            if (Main.panel.addToStatusArea !== origAdd)
                Main.panel.addToStatusArea = origAdd;
            for (const [icon, ids] of hooked.entries()) {
                try {
                    icon.disconnect(ids.pressId);
                    icon.disconnect(ids.destroyId);
                } catch (_e) {
                    // Actor already destroyed
                }
            }
            hooked.clear();
        },
    };
}
