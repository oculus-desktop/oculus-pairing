/* Which apps may use a paired computer. Programs of the system are trusted; an app from Flatpak is not until the
 * person says so in Settings. An app that asks and is refused is remembered, so that Settings can show it with a switch.
 * Kept per account in ~/.config/oculus-pairing/apps.json, by the session service. */
namespace Pairing {
    public class AppPolicy : Object {
        public string path { get; construct; }
        /* peer id -> app id -> "allowed" or "asked" */
        private HashTable<string, HashTable<string, string>> table = new HashTable<string, HashTable<string, string>> (str_hash, str_equal);

        public AppPolicy (string path) {
            Object (path: path);
            load ();
        }

        private void load () {
            try {
                var parser = new Json.Parser ();
                parser.load_from_file (path);
                var root = parser.get_root ().get_object ();
                foreach (var peer in root.get_members ()) {
                    var apps = root.get_object_member (peer);
                    foreach (var app in apps.get_members ()) {
                        set_state (peer, app, apps.get_string_member (app));
                    }
                }
            } catch (GLib.Error e) {
                // Nothing yet
            }
        }

        private void set_state (string peer, string app, string state) {
            var apps = table[peer];
            if (apps == null) {
                apps = new HashTable<string, string> (str_hash, str_equal);
                table[peer] = apps;
            }
            apps[app] = state;
        }

        private void save () {
            var builder = new Json.Builder ();
            builder.begin_object ();
            table.foreach ((peer, apps) => {
                builder.set_member_name (peer).begin_object ();
                apps.foreach ((app, state) => builder.set_member_name (app).add_string_value (state));
                builder.end_object ();
            });
            builder.end_object ();
            var generator = new Json.Generator () { pretty = true, root = builder.get_root () };
            try {
                DirUtils.create_with_parents (Path.get_dirname (path), 0700);
                FileUtils.set_contents_full (path, generator.to_data (null), -1, FileSetContentsFlags.CONSISTENT, 0600);
            } catch (GLib.Error e) {
                warning ("Could not save the app list: %s", e.message);
            }
        }

        /* "" for a program of the system (always allowed); otherwise the state of the app, "" if it never asked */
        public bool allows (string peer, string app) {
            if (app == "") {
                return true;
            }
            var apps = table[peer];
            return apps != null && apps[app] == "allowed";
        }

        /* An app tried and was not allowed: shown in Settings from now on */
        public void asked (string peer, string app) {
            var apps = table[peer];
            if (apps == null || !apps.contains (app)) {
                set_state (peer, app, "asked");
                save ();
            }
        }

        public void set_allowed (string peer, string app, bool allowed) {
            set_state (peer, app, allowed ? "allowed" : "asked");
            save ();
        }

        public void forget_peer (string peer) {
            table.remove (peer);
            save ();
        }

        /* [{app, allowed}] for the peer */
        public string to_json_for (string peer) {
            var builder = new Json.Builder ();
            builder.begin_array ();
            var apps = table[peer];
            if (apps != null) {
                var names = apps.get_keys ();
                names.sort (strcmp);
                foreach (var app in names) {
                    builder.begin_object ();
                    builder.set_member_name ("app").add_string_value (app);
                    builder.set_member_name ("allowed").add_boolean_value (apps[app] == "allowed");
                    builder.end_object ();
                }
            }
            builder.end_array ();
            var generator = new Json.Generator () { root = builder.get_root () };
            return generator.to_data (null);
        }
    }

    /* The Flatpak app a caller on the session bus is, or "" for a program of the system */
    public string app_of_process (int pid) {
        string text;
        try {
            if (FileUtils.get_contents ("/proc/%d/root/.flatpak-info".printf (pid), out text)) {
                var file = new KeyFile ();
                file.load_from_data (text, -1, KeyFileFlags.NONE);
                return file.get_string ("Application", "name");
            }
        } catch (GLib.Error e) {
            // Not in a sandbox
        }
        return "";
    }
}
