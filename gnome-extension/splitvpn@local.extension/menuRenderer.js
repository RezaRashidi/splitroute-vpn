import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {launchGui} from './exec.js';

export function buildToggleMenuSkeleton(toggle) {
    toggle.menu.setHeader('network-vpn-symbolic', 'SplitRoute VPN', 'Multi-protocol split routing');
    toggle._proxyLabel = new PopupMenu.PopupMenuItem('Checking environment...', {reactive: false});
    toggle._proxyLabel.label.add_style_class_name('splitvpn-status-label');
    toggle.menu.addMenuItem(toggle._proxyLabel);

    toggle._tunnelsSection = new PopupMenu.PopupMenuSection();
    toggle.menu.addMenuItem(toggle._tunnelsSection);
    toggle._crossSection = new PopupMenu.PopupMenuSection();
    toggle.menu.addMenuItem(toggle._crossSection);
    toggle.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

    toggle._allOnItem = new PopupMenu.PopupMenuItem('Connect All Default Tunnels');
    toggle._allOnItem.connect('activate', () => toggle._runCtl(['up', 'all']));
    toggle.menu.addMenuItem(toggle._allOnItem);

    toggle._allOffItem = new PopupMenu.PopupMenuItem('Disconnect All');
    toggle._allOffItem.connect('activate', () => toggle._runCtl(['down', 'all']));
    toggle.menu.addMenuItem(toggle._allOffItem);

    const openGuiItem = new PopupMenu.PopupMenuItem('Open Manager & Logs...');
    openGuiItem.connect('activate', () => launchGui());
    toggle.menu.addMenuItem(openGuiItem);
}

export function applyStatusToToggle(toggle, status) {
    const activeCount = Number(status.active_count || 0);
    const profiles = status.profiles || {};
    const quickCross = status.quick_cross_routes || [];

    toggle.checked = activeCount > 0;
    if (activeCount > 0) {
        const upNames = Object.values(profiles).filter(p => p.connected).map(p => p.label);
        toggle.subtitle = `${activeCount} Active: ${upNames.join(', ')}`;
    } else {
        toggle.subtitle = 'Disconnected';
    }

    const proxy = status.proxy || {};
    const proxyText = proxy.active
        ? `Proxy: ${(proxy.overlays || []).map(o => o.name).join(', ')} (pref ${status.priorities?.bypass})`
        : 'No proxy overlay detected';
    const lanCount = (status.local_lans || []).length;
    toggle._proxyLabel.label.text = `${proxyText} | LANs guarded: ${lanCount}`;

    toggle._tunnelsSection.removeAll();
    toggle._profileSwitches.clear();
    for (const [key, pst] of Object.entries(profiles)) {
        if (!pst.enabled)
            continue;
        const ipTag = pst.connected ? ` (${pst.local_ip})` : '';
        const item = new PopupMenu.PopupSwitchMenuItem(
            `${pst.label} [${String(pst.protocol).toUpperCase()}]${ipTag}`,
            Boolean(pst.connected)
        );
        item.connect('toggled', (_item, state) => {
            if (!toggle._syncingUi)
                toggle._runCtl([state ? 'up' : 'down', key]);
        });
        toggle._tunnelsSection.addMenuItem(item);
        toggle._profileSwitches.set(key, item);
    }

    toggle._crossSection.removeAll();
    toggle._crossSwitches.clear();
    if (quickCross.length > 0) {
        toggle._crossSection.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
        for (const cr of quickCross) {
            const item = new PopupMenu.PopupSwitchMenuItem(`Cross: ${cr.label}`, Boolean(cr.enabled));
            item.connect('toggled', (_item, state) => {
                if (!toggle._syncingUi)
                    toggle._runCtl(['set-cross', cr.profile, cr.id, state ? '1' : '0']);
            });
            toggle._crossSection.addMenuItem(item);
            toggle._crossSwitches.set(`${cr.profile}:${cr.id}`, item);
        }
    }
}
