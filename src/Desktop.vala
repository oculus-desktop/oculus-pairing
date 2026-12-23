/* "Open Desktop", on the computer being opened: finds the account's session (or starts an off-screen one), has its
 * agent share it with a password made here for this once, and says what the other computer needs to connect.
 * Runs as root, inside oculus-pairingd. */
namespace Pairing {
    using OculusLink;

    public class Desktop : Object {
        public const string AGENT_PATH = "/com/oculusdesktop/PairingViewer";
        public const string AGENT_INTERFACE = "com.oculusdesktop.PairingViewer";

        private DBusConnection bus;
        /* The session agent of each account that has one, as the system bus names it */
        private HashTable<int, string> agents = new HashTable<int, string> (direct_hash, direct_equal);
        /* Accounts whose off-screen desktop this service started, so it may stop it */
        private HashTable<int, bool> started = new HashTable<int, bool> (direct_hash, direct_equal);

        public Desktop (DBusConnection bus) {
            this.bus = bus;
        }

        public void register_agent (int uid, string name) {
            agents[uid] = name;
        }

        /* The agent of an off-screen desktop says nobody has been there for a while */
        public async void ended (int uid) throws GLib.Error {
            if (started[uid]) {
                started.remove (uid);
                yield systemd_unit ("StopUnit", unit_of (uid));
            }
        }

        private static string unit_of (int uid) {
            unowned var entry = Posix.getpwuid ((Posix.uid_t) uid);
            return "oculus-remote-desktop@%s.service".printf (entry != null ? entry.pw_name : "%d".printf (uid));
        }

        private async void systemd_unit (string method, string unit) throws GLib.Error {
            yield bus.call ("org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                            method, new Variant ("(ss)", unit, "replace"), null, DBusCallFlags.NONE, -1);
        }

        /* Whether a graphical session of the account is at its lock screen */
        private async bool locked (int uid) throws GLib.Error {
            var list = yield bus.call ("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                                       "ListSessions", null, new VariantType ("(a(susso))"), DBusCallFlags.NONE, -1);
            foreach (var session in list.get_child_value (0)) {
                var id_uid = session.get_child_value (1).get_uint32 ();
                var path = session.get_child_value (4).get_string ();
                if ((int) id_uid != uid) {
                    continue;
                }
                var type = yield property (path, "Type");
                if (type.get_string () != "wayland" && type.get_string () != "x11") {
                    continue;
                }
                if ((yield property (path, "LockedHint")).get_boolean ()) {
                    return true;
                }
            }
            return false;
        }

        private async Variant property (string path, string name) throws GLib.Error {
            var reply = yield bus.call ("org.freedesktop.login1", path, "org.freedesktop.DBus.Properties", "Get",
                                        new Variant ("(ss)", "org.freedesktop.login1.Session", name),
                                        new VariantType ("(v)"), DBusCallFlags.NONE, -1);
            Variant value;
            reply.get ("(v)", out value);
            return value;
        }

        /* What the other computer needs to connect, as JSON: port, username, password, fingerprint */
        public async string open (int uid, string computer, string address) throws GLib.Error {
            if (yield locked (uid)) {
                throw new LinkError.REFUSED (dgettext (null, "This computer is locked. Unlock it, or sign out of this account, and try again."));
            }
            var reply = yield share (uid, computer, address);
            if (reply == null) {
                // Nobody is signed in as this account: an off-screen desktop, which nobody at the computer sees
                yield systemd_unit ("StartUnit", unit_of (uid));
                started[uid] = true;
                // Its agent reports in once the session is up
                for (var i = 0; i < 120 && reply == null; i++) {
                    Timeout.add (500, open.callback);
                    yield;
                    reply = yield share (uid, computer, address);
                }
                if (reply == null) {
                    started.remove (uid);
                    yield systemd_unit ("StopUnit", unit_of (uid));
                    throw new LinkError.FAILED (dgettext (null, "The desktop could not be started."));
                }
            }
            return reply;
        }

        /* Ends the sharing and an off-screen desktop of the account, at once */
        public async void close (int uid) {
            var agent = agents[uid];
            if (agent != null) {
                try {
                    yield bus.call (agent, AGENT_PATH, AGENT_INTERFACE, "StopAll", null, null, DBusCallFlags.NONE, 5000);
                } catch (GLib.Error e) {
                    debug ("%s", e.message);
                }
            }
            if (started[uid]) {
                started.remove (uid);
                try {
                    yield systemd_unit ("StopUnit", unit_of (uid));
                } catch (GLib.Error e) {
                    debug ("%s", e.message);
                }
            }
        }

        private async string? share (int uid, string computer, string address) throws GLib.Error {
            var agent = agents[uid];
            if (agent == null) {
                return null;
            }
            var password = random_id ();
            string fingerprint;
            try {
                var reply = yield bus.call (agent, AGENT_PATH, AGENT_INTERFACE, "Start",
                                            new Variant ("(sss)", computer, address, password),
                                            new VariantType ("(s)"), DBusCallFlags.NONE, 25000);
                reply.get ("(s)", out fingerprint);
            } catch (GLib.Error e) {
                if (e is DBusError.SERVICE_UNKNOWN || e is DBusError.NAME_HAS_NO_OWNER) {
                    agents.remove (uid);
                    return null;
                }
                message ("Could not share the desktop of uid %d: %s", uid, e.message);
                throw new LinkError.FAILED (dgettext (null, "The desktop could not be shared."));
            }
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("port").add_int_value (DESKTOP_PORT);
            builder.set_member_name ("username").add_string_value ("paired");
            builder.set_member_name ("password").add_string_value (password);
            builder.set_member_name ("fingerprint").add_string_value (fingerprint);
            builder.end_object ();
            return to_json (builder.get_root ());
        }
    }
}
