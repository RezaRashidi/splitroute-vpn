import Clutter from 'gi://Clutter';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import {launchGui} from './exec.js';

export function createTrayClickPatcher(getLeftClickAction) {
    const hooked = new Map();
    const readyWatched = new WeakSet();
    const origAdd = Main.panel.addToStatusArea;

    function attachOne(key, icon) {
        if (!icon || hooked.has(icon))
            return;
        const ind = icon._indicator;
        if (ind?.id !== 'splitvpn-tray' && !String(key || '').includes('splitvpn-tray')) {
            if (ind && !readyWatched.has(ind)) {
                readyWatched.add(ind);
                ind.connect('ready', () => attachOne(key, icon));
            }
            return;
        }
        const pressId = icon.connect('captured-event', (_actor, event) => {
            const etype = event.type();
            if (etype !== Clutter.EventType.BUTTON_PRESS && etype !== Clutter.EventType.BUTTON_RELEASE)
                return Clutter.EVENT_PROPAGATE;
            if (event.get_button() !== Clutter.BUTTON_PRIMARY)
                return Clutter.EVENT_PROPAGATE;
            const itemIsMenu = ind?._proxy?.get_cached_property?.('ItemIsMenu')?.unpack?.();
            if (itemIsMenu === true || getLeftClickAction() === 'open_menu')
                return Clutter.EVENT_PROPAGATE;
            if (etype === Clutter.EventType.BUTTON_PRESS) {
                icon.menu?.close?.();
                if (ind?.supportsActivation !== false && ind?.open)
                    Promise.resolve(ind.open(...event.get_coords(), event.get_time())).catch(e => logError(e));
                else
                    launchGui();
            }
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
