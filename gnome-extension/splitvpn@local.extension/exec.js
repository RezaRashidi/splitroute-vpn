import Gio from 'gi://Gio';
import {GUI_BIN} from './constants.js';

export function execCommandAsync(argv, callback) {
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

export function launchGui() {
    try {
        Gio.Subprocess.new([GUI_BIN], Gio.SubprocessFlags.NONE);
    } catch (e) {
        logError(e, 'SplitRoute GUI launch failed');
    }
}
