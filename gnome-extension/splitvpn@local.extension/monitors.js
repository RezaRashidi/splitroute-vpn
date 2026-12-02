import GLib from 'gi://GLib';
import Gio from 'gi://Gio';

const WATCH_DIRS = ['/run/splitvpn', '/etc/splitvpn'];
const WATCH_FILES = new Set(['state-stamp', 'config.json', 'desired.json']);

export function createMonitors(onEvent, onPoll) {
    const monitors = [];
    for (const dirPath of WATCH_DIRS) {
        try {
            const dir = Gio.File.new_for_path(dirPath);
            if (!dir.query_exists(null))
                continue;
            const mon = dir.monitor_directory(Gio.FileMonitorFlags.NONE, null);
            mon.connect('changed', (_m, file) => {
                const name = file?.get_basename?.() || '';
                if (!name || WATCH_FILES.has(name))
                    onEvent();
            });
            monitors.push(mon);
        } catch (_e) {
            // Ignore missing directory during setup
        }
    }
    const pollTimerId = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 12, () => {
        return onPoll() ? GLib.SOURCE_CONTINUE : GLib.SOURCE_REMOVE;
    });
    return {monitors, pollTimerId};
}

export function destroyMonitors(state) {
    if (state.debounceId) {
        GLib.source_remove(state.debounceId);
        state.debounceId = null;
    }
    if (state.pollTimerId) {
        GLib.source_remove(state.pollTimerId);
        state.pollTimerId = null;
    }
    for (const mon of state.monitors || [])
        mon.cancel();
    state.monitors = [];
}
