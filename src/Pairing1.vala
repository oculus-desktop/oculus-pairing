/* com.oculusdesktop.Pairing1, on the session bus: what an app uses to find the person's other computers and reach
 * services on them. It is the voice of oculus-pairingd to apps; apps never see keys or addresses, only a Unix socket
 * that leads to the named service. */
namespace Pairing {
    [DBus (name = "com.oculusdesktop.PairingD1")]
    private interface PairingService : Object {
        public signal void changed ();
        public abstract async string get_state () throws GLib.Error;
        public abstract async bool reach (string pair_id) throws GLib.Error;
    }

    [DBus (name = "com.oculusdesktop.Pairing1")]
    public class Pairing1 : Object {
        private Channels channels;
        private Services services;
        private AppPolicy policy;
        private DBusConnection? session = null;
        private PairingService? daemon = null;
        private HashTable<string, bool> known = new HashTable<string, bool> (str_hash, str_equal);

        /* A paired computer has come on, gone off, or been paired or unpaired. `peer` is its id. */
        public signal void peer_changed (string peer);

        public Pairing1 (Channels channels, Services services, AppPolicy policy) {
            this.policy = policy;
            this.channels = channels;
            this.services = services;
        }

        private async PairingService connect () throws GLib.Error {
            if (daemon == null) {
                var proxy = yield Bus.get_proxy<PairingService> (BusType.SYSTEM, "com.oculusdesktop.PairingD1",
                                                         "/com/oculusdesktop/PairingD1");
                proxy.changed.connect (() => compare.begin ());
                daemon = proxy;
            }
            return daemon;
        }

        private async Json.Object state () throws GLib.Error {
            var parser = new Json.Parser ();
            parser.load_from_data (yield (yield connect ()).get_state ());
            return parser.get_root ().get_object ();
        }

        /* Tells apps what changed since last time */
        public async void compare () {
            try {
                var now = new HashTable<string, bool> (str_hash, str_equal);
                foreach (var element in (yield state ()).get_array_member ("pairs").get_elements ()) {
                    var pair = element.get_object ();
                    var id = pair.get_string_member ("id");
                    var online = pair.get_boolean_member ("online");
                    now[id] = online;
                    if (!known.contains (id) || known[id] != online) {
                        peer_changed (id);
                    }
                }
                known.foreach ((id, online) => {
                    if (!now.contains (id)) {
                        channels.close (alias_of.lookup (id) ?? "");
                        policy.forget_peer (id);
                        peer_changed (id);
                    }
                });
                known = now;
                alias_of_refresh.begin ();
            } catch (GLib.Error e) {
                debug ("%s", e.message);
            }
        }

        private HashTable<string, string> alias_of = new HashTable<string, string> (str_hash, str_equal);

        private async void alias_of_refresh () {
            try {
                foreach (var element in (yield state ()).get_array_member ("pairs").get_elements ()) {
                    var pair = element.get_object ();
                    alias_of[pair.get_string_member ("id")] = pair.get_string_member ("alias");
                }
            } catch (GLib.Error e) {
                debug ("%s", e.message);
            }
        }

        /* The person's other computers paired with this account, as JSON: [{id, name, account, online}] */
        public async string peers () throws GLib.Error {
            var builder = new Json.Builder ();
            builder.begin_array ();
            foreach (var element in (yield state ()).get_array_member ("pairs").get_elements ()) {
                var pair = element.get_object ();
                builder.begin_object ();
                builder.set_member_name ("id").add_string_value (pair.get_string_member ("id"));
                builder.set_member_name ("name").add_string_value (pair.get_string_member ("peer-name"));
                builder.set_member_name ("account").add_string_value (pair.get_string_member ("peer-account"));
                builder.set_member_name ("online").add_boolean_value (pair.get_boolean_member ("online"));
                builder.end_object ();
            }
            builder.end_array ();
            var generator = new Json.Generator ();
            generator.root = builder.get_root ();
            return generator.to_data (null);
        }

        /* Whether the computer answers right now */
        public async bool reach (string peer) throws GLib.Error {
            return yield (yield connect ()).reach (peer);
        }

        /* The services this computer offers to its paired ones */
        public string[] offered () throws GLib.Error {
            return services.names ();
        }

        /* A Unix socket on this computer that leads to `service` on `peer`. Connections made to it are made again
         * for each use, so it stays valid while the pairing does. */
        public async string open_channel (string peer, string service, BusName sender) throws GLib.Error {
            var app = yield caller_app (sender);
            if (!policy.allows (peer, app)) {
                policy.asked (peer, app);
                peer_changed (peer);
                throw new IOError.PERMISSION_DENIED (dgettext (null, "%s may not use that computer. Allow it in Settings, under Paired Computers."), app);
            }
            var current = yield state ();
            foreach (var element in current.get_array_member ("pairs").get_elements ()) {
                var pair = element.get_object ();
                if (pair.get_string_member ("id") == peer) {
                    if (!pair.get_boolean_member ("online")) {
                        throw new IOError.HOST_UNREACHABLE (dgettext (null, "That computer is not on."));
                    }
                    return channels.open (pair.get_string_member ("alias"), service);
                }
            }
            throw new IOError.NOT_FOUND (dgettext (null, "That is not one of your paired computers."));
        }

        private async string caller_app (BusName sender) throws GLib.Error {
            var bus = yield Bus.get (BusType.SESSION);
            var reply = yield bus.call ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                        "GetConnectionUnixProcessID", new Variant ("(s)", sender), new VariantType ("(u)"),
                                        DBusCallFlags.NONE, -1);
            uint pid;
            reply.get ("(u)", out pid);
            return app_of_process ((int) pid);
        }

        /* Settings only: which apps have asked to use `peer` and whether each may. An app cannot change this. */
        public async string apps (string peer, BusName sender) throws GLib.Error {
            if ((yield caller_app (sender)) != "") {
                throw new IOError.PERMISSION_DENIED ("Not for apps");
            }
            return policy.to_json_for (peer);
        }

        public async void set_app (string peer, string app, bool allowed, BusName sender) throws GLib.Error {
            if ((yield caller_app (sender)) != "") {
                throw new IOError.PERMISSION_DENIED ("Not for apps");
            }
            policy.set_allowed (peer, app, allowed);
            if (!allowed) {
                channels.close_all ();
            }
        }
    }
}
