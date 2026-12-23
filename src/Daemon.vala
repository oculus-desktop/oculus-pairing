/* oculus-pairingd: pairs an account on this computer with the same person's account on another. Runs as root on the
 * system bus as com.oculusdesktop.PairingD1 (it writes into people's home folders, reads sshd's host keys and asks
 * sudo what an account may do); the session service and Settings are its clients. Who is asking is the bus's say. */
namespace Pairing {
    using OculusLink;

    [DBus (name = "com.oculusdesktop.PairingD1")]
    public class Daemon : Object {
        private const string STATE_DIR = "/var/lib/oculus-pairing";

        /* GetState () changed */
        public signal void changed ();
        /* Another computer of someone on this tailnet asks to pair with an account here */
        public signal void request_received (string link, string peer_name, string peer_account);

        private DBusConnection bus;
        private Polkit.Authority authority;
        private Tailnet tailnet = new Tailnet ();
        private Engine engine;
        private Server server;
        private RealHost host = new RealHost ();
        private Desktop desktop;
        private TailnetNetwork network = new TailnetNetwork ();
        private int tick = 0;

        [DBus (visible = false)]
        public async void start (DBusConnection connection, string? state_dir = null) throws GLib.Error {
            bus = connection;
            authority = yield Polkit.Authority.get_async ();
            var directory = state_dir ?? STATE_DIR;
            DirUtils.create_with_parents (directory, 0700);
            var store = new Store (Path.build_filename (directory, "pairs.json"));
            store.load ();
            desktop = new Desktop (connection);
            host.desktop = desktop;
            engine = new Engine (store, host, network);
            engine.changed.connect (() => changed ());
            engine.request_received.connect ((incoming) => {
                request_received (incoming.link, incoming.peer_name, incoming.peer_account);
            });
            server = new Server (engine, tailnet);
            yield refresh ();
            Timeout.add_seconds (30, () => {
                refresh.begin ();
                return Source.CONTINUE;
            });
        }

        /* The addresses to listen on, farewells to deliver, and (now and then) the pairings to check */
        private async void refresh () {
            try {
                var net = yield network.state ();
                server.listen (net.running && net.self.ip != "" ? new string[] { net.self.ip } : new string[0]);
            } catch (GLib.Error e) {
                debug ("No tailnet: %s", e.message);
            }
            // Who is paired has to be able to sign in: sshd has to be running
            if (engine.store.pairs.size > 0) {
                try {
                    yield host.enable_ssh ();
                } catch (GLib.Error e) {
                    debug ("sshd: %s", e.message);
                }
            }
            yield engine.send_farewells ();
            yield engine.collect ();
            if (tick++ % 10 == 0) {
                foreach (var pair in engine.store.pairs.to_array ()) {
                    try {
                        yield engine.reach (pair.id);
                    } catch (GLib.Error e) {
                        debug ("%s", e.message);
                    }
                }
            }
        }

        // ------------------------------------------------------------ who is asking

        private async int caller_uid (BusName sender) throws GLib.Error {
            var reply = yield bus.call ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                        "GetConnectionUnixUser", new Variant ("(s)", sender), new VariantType ("(u)"),
                                        DBusCallFlags.NONE, -1);
            uint uid;
            reply.get ("(u)", out uid);
            return (int) uid;
        }

        private async string caller_account (BusName sender) throws GLib.Error {
            return host.account_of (yield caller_uid (sender));
        }

        private async void authorize (BusName sender, string action, string message) throws GLib.Error {
            var details = new Polkit.Details ();
            details.insert ("polkit.message", message);
            var result = yield authority.check_authorization (
                new Polkit.SystemBusName (sender), action, details, Polkit.CheckAuthorizationFlags.ALLOW_USER_INTERACTION);
            if (!result.get_is_authorized ()) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
        }

        /* A pairing that belongs to the caller's account */
        private async Pair own (BusName sender, string id) throws GLib.Error {
            var account = yield caller_account (sender);
            var pair = engine.store.find (id);
            if (pair == null || pair.local_account != account) {
                throw new LinkError.REFUSED (_("That is not one of your paired computers."));
            }
            return pair;
        }

        // ------------------------------------------------------------ what the page shows

        /* This account's pairings and open requests, and whether Tailscale is up */
        public async string get_state (BusName sender) throws GLib.Error {
            var account = yield caller_account (sender);
            NetState net;
            try {
                net = yield network.state ();
            } catch (GLib.Error e) {
                net = new NetState ();
            }
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("tailscale").add_boolean_value (net.running);
            builder.set_member_name ("self-name").add_string_value (net.self.name);
            builder.set_member_name ("account").add_string_value (account);
            builder.set_member_name ("eligible").add_string_value (host.ineligible (account));
            builder.set_member_name ("pairs").begin_array ();
            foreach (var pair in engine.store.pairs) {
                if (pair.local_account != account) {
                    continue;
                }
                var who = net.peer (pair.peer_id);
                builder.begin_object ();
                builder.set_member_name ("id").add_string_value (pair.id);
                builder.set_member_name ("peer-name").add_string_value (pair.peer_name);
                builder.set_member_name ("peer-account").add_string_value (pair.peer_account);
                builder.set_member_name ("alias").add_string_value (pair.alias);
                builder.set_member_name ("online").add_boolean_value (who != null && who.online);
                builder.set_member_name ("created").add_int_value (pair.created);
                builder.set_member_name ("last-seen").add_int_value (pair.last_seen);
                builder.set_member_name ("allow-desktop").add_boolean_value (pair.allow_desktop);
                add_array (builder, "services", pair.services);
                builder.end_object ();
            }
            builder.end_array ();
            builder.set_member_name ("waiting").begin_array ();
            foreach (var farewell in engine.store.farewells) {
                var who = net.peer (farewell.peer_id);
                builder.begin_object ();
                builder.set_member_name ("name").add_string_value (who != null ? who.name : farewell.peer_id);
                builder.end_object ();
            }
            builder.end_array ();
            builder.set_member_name ("requests").begin_array ();
            foreach (var incoming in engine.pending ()) {
                builder.begin_object ();
                builder.set_member_name ("link").add_string_value (incoming.link);
                builder.set_member_name ("peer-name").add_string_value (incoming.peer_name);
                builder.set_member_name ("peer-account").add_string_value (incoming.peer_account);
                builder.set_member_name ("expires").add_int_value (incoming.expires);
                builder.end_object ();
            }
            builder.end_array ();
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* Computers of the same Tailscale user that are on and run this service */
        public async string get_candidates () throws GLib.Error {
            var net = yield network.state ();
            var client = new Client (PORT);
            var builder = new Json.Builder ();
            builder.begin_array ();
            foreach (var peer in net.peers) {
                if (!peer.online || peer.ip == "" || peer.user != net.self.user || net.self.user == "") {
                    continue;
                }
                try {
                    var reply = yield client.get_hello (peer.ip);
                    if (str (reply, "service") != SERVICE) {
                        continue;
                    }
                } catch (GLib.Error e) {
                    continue;
                }
                builder.begin_object ();
                builder.set_member_name ("id").add_string_value (peer.id);
                builder.set_member_name ("name").add_string_value (peer.name);
                builder.set_member_name ("os").add_string_value (peer.os);
                builder.end_object ();
            }
            builder.end_array ();
            return to_json (builder.get_root ());
        }

        // ------------------------------------------------------------ pairing

        /* Asks a computer to pair with the caller's account; the person's password is asked here */
        public async string pair (string peer_id, BusName sender) throws GLib.Error {
            var account = yield caller_account (sender);
            var net = yield network.state ();
            var peer = net.peer (peer_id);
            if (peer == null || !peer.online) {
                throw new LinkError.UNREACHABLE (_("That computer is not on."));
            }
            yield authorize (sender, "com.oculusdesktop.pairing.pair",
                             _("Authentication is required to pair this account with %s").printf (peer.name));
            var started = yield engine.start (account, peer);
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("link").add_string_value (started.link);
            builder.set_member_name ("number").add_string_value (started.number);
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* "waiting", "done", "declined" or "failed" */
        public async string get_pairing (string link, BusName sender) throws GLib.Error {
            var account = yield caller_account (sender);
            var entry = engine.outgoing_for (link);
            var builder = new Json.Builder ();
            builder.begin_object ();
            if (entry != null && entry.account == account) {
                builder.set_member_name ("state").add_string_value (entry.state);
                builder.set_member_name ("number").add_string_value (entry.number);
                builder.set_member_name ("reason").add_string_value (entry.reason);
            } else {
                // Finished: it is a pairing now
                var pair = engine.store.find (link);
                builder.set_member_name ("state").add_string_value (pair != null ? "done" : "failed");
            }
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        public async void cancel_pairing (string link, BusName sender) throws GLib.Error {
            var account = yield caller_account (sender);
            var entry = engine.outgoing_for (link);
            if (entry != null && entry.account == account) {
                engine.cancel (link);
            }
        }

        /* Says yes to a request: the number is the one shown on the other computer */
        public async void accept (string link, string number, BusName sender) throws GLib.Error {
            var account = yield caller_account (sender);
            var incoming = engine.incoming_for (link);
            if (incoming == null) {
                throw new LinkError.REFUSED (_("That request is no longer open."));
            }
            yield authorize (sender, "com.oculusdesktop.pairing.pair",
                             _("Authentication is required to pair this account with %s").printf (incoming.peer_name));
            yield engine.accept (link, account, number);
        }

        public async void decline (string link, BusName sender) throws GLib.Error {
            yield caller_account (sender);
            yield engine.decline (link);
        }

        // ------------------------------------------------------------ afterwards

        public async void unpair (string pair_id, BusName sender) throws GLib.Error {
            var pair = yield own (sender, pair_id);
            yield engine.unpair (pair.id);
        }

        public async bool reach (string pair_id, BusName sender) throws GLib.Error {
            var pair = yield own (sender, pair_id);
            return yield engine.reach (pair.id);
        }

        /* A request to a program on the other computer (handlers.d there). For programs of the same account. */
        public async string call_peer (string pair_id, string service, string payload, BusName sender) throws GLib.Error {
            var pair = yield own (sender, pair_id);
            return yield engine.call_service (pair.id, service, payload);
        }

        /* Same, for a system service acting for an account (Family's daemon, for a parent). Root only. */
        public async string call_peer_for (string account, string pair_id, string service, string payload,
                                           BusName sender) throws GLib.Error {
            if ((yield caller_uid (sender)) != 0) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            var pair = engine.store.find (pair_id);
            if (pair == null || pair.local_account != account) {
                throw new LinkError.REFUSED (_("That is not one of your paired computers."));
            }
            return yield engine.call_service (pair.id, service, payload);
        }

        /* What the other computer says this account may do with sudo there: "none", "password" or "passwordless" */
        public async string get_peer_sudo (string pair_id, BusName sender) throws GLib.Error {
            var pair = yield own (sender, pair_id);
            return (yield engine.peer_sudo (pair.id)).to_text ();
        }

        public async void set_allow_desktop (string pair_id, bool allow, BusName sender) throws GLib.Error {
            var pair = yield own (sender, pair_id);
            yield engine.set_allow_desktop (pair.id, allow);
        }

        /* What it takes to connect to the other computer's desktop, with its address */
        public async string open_desktop (string pair_id, BusName sender) throws GLib.Error {
            var pair = yield own (sender, pair_id);
            return yield engine.open_desktop (pair.id);
        }

        /* A session of this computer offers itself for "Open Desktop" (each time the service starts) */
        public async void register_agent (BusName sender) throws GLib.Error {
            desktop.register_agent (yield caller_uid (sender), sender);
        }

        /* An off-screen desktop has been left for a while */
        public async void desktop_ended (BusName sender) throws GLib.Error {
            yield desktop.ended (yield caller_uid (sender));
        }
    }

    private static async void serve (MainLoop loop) throws GLib.Error {
        var connection = yield Bus.get (BusType.SYSTEM);
        var daemon = new Daemon ();
        yield daemon.start (connection, Environment.get_variable ("STATE_DIRECTORY"));
        connection.register_object ("/com/oculusdesktop/PairingD1", daemon);
        Bus.own_name_on_connection (connection, "com.oculusdesktop.PairingD1", BusNameOwnerFlags.NONE, null, () => {
            critical ("Could not own the bus name");
            loop.quit ();
        });
        serving = daemon;
    }

    private static Daemon? serving = null;

    public static int main (string[] args) {
        Intl.setlocale (LocaleCategory.ALL, "");
        Intl.bindtextdomain (GETTEXT_PACKAGE, LOCALEDIR);
        Intl.textdomain (GETTEXT_PACKAGE);
        if (Sodium.init () < 0) {
            critical ("libsodium did not start");
            return 1;
        }
        var loop = new MainLoop ();
        var status = 0;
        serve.begin (loop, (obj, res) => {
            try {
                serve.end (res);
            } catch (GLib.Error e) {
                critical ("Could not start: %s", e.message);
                status = 1;
                loop.quit ();
            }
        });
        loop.run ();
        return status;
    }
}
