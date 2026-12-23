/* What this computer keeps about each pairing: one record per local account and peer account, in one root-only file. */
namespace Pairing {
    using OculusLink;

    public const uint16 PORT = 47633;
    public const int PROTOCOL_VERSION = 1;
    public const string SERVICE = "oculus-pairing";
    /* How long a pairing request may wait for the other person */
    public const int64 REQUEST_LIFETIME = 600;
    public const int MAX_NUMBER_TRIES = 3;

    /* The person's account on this computer linked to their account on another one. Carries the per-pairing keys and
     * what the person chose. */
    public class Pair : Object {
        public string id { get; set; default = ""; }
        public string local_account { get; set; default = ""; }
        public int local_uid { get; set; default = -1; }
        public string peer_account { get; set; default = ""; }
        /* The other computer, as tailscaled names it (stable node ID), its name and its Tailscale user */
        public string peer_id { get; set; default = ""; }
        public string peer_name { get; set; default = ""; }
        public string peer_dns_name { get; set; default = ""; }
        public string peer_user { get; set; default = ""; }
        /* The name in `ssh <alias>` */
        public string alias { get; set; default = ""; }
        public string my_sign_public { get; set; default = ""; }
        public string my_sign_secret { get; set; default = ""; }
        public string my_box_public { get; set; default = ""; }
        public string my_box_secret { get; set; default = ""; }
        public string peer_sign_key { get; set; default = ""; }
        public string peer_box_key { get; set; default = ""; }
        /* The SSH key pair made for this pairing (the private half stays in the account's ~/.ssh/oculus-pair) */
        public string peer_ssh_key { get; set; default = ""; }
        public string[] peer_host_keys = {};
        public int64 created { get; set; default = 0; }
        public int64 last_seen { get; set; default = 0; }
        /* The person's choices */
        public bool allow_desktop { get; set; default = true; }
        public string[] services = {};

        private const string[] STRINGS = {
            "id", "local-account", "peer-account", "peer-id", "peer-name", "peer-dns-name", "peer-user", "alias",
            "my-sign-public", "my-sign-secret", "my-box-public", "my-box-secret", "peer-sign-key", "peer-box-key",
            "peer-ssh-key"
        };

        public void save (Json.Builder builder) {
            builder.begin_object ();
            foreach (unowned var name in STRINGS) {
                var value = Value (typeof (string));
                get_property (name, ref value);
                builder.set_member_name (name).add_string_value (value.get_string ());
            }
            builder.set_member_name ("local-uid").add_int_value (local_uid);
            builder.set_member_name ("created").add_int_value (created);
            builder.set_member_name ("last-seen").add_int_value (last_seen);
            builder.set_member_name ("allow-desktop").add_boolean_value (allow_desktop);
            add_array (builder, "peer-host-keys", peer_host_keys);
            add_array (builder, "services", services);
            builder.end_object ();
        }

        public static Pair load (Json.Object object) {
            var pair = new Pair ();
            foreach (unowned var name in STRINGS) {
                pair.set_property (name, str (object, name));
            }
            pair.local_uid = (int) num (object, "local-uid");
            pair.created = num (object, "created");
            pair.last_seen = num (object, "last-seen");
            pair.allow_desktop = !object.has_member ("allow-desktop") || object.get_boolean_member ("allow-desktop");
            pair.peer_host_keys = strings (object, "peer-host-keys");
            pair.services = strings (object, "services");
            return pair;
        }
    }

    /* An unpairing the other computer has not heard about yet. Everything of the pairing is gone from this computer
     * already; only what is needed to tell the other side, signed, is kept. */
    public class Farewell : Object {
        public string link { get; set; default = ""; }
        public string peer_id { get; set; default = ""; }
        public string peer_user { get; set; default = ""; }
        public string sign_secret { get; set; default = ""; }
        public string peer_sign_key { get; set; default = ""; }
        /* To seal the notice for a relay to hold */
        public string my_box_secret { get; set; default = ""; }
        public string peer_box_key { get; set; default = ""; }
        public bool deposited { get; set; default = false; }
        public int64 expires { get; set; default = 0; }
    }

    public void add_array (Json.Builder builder, string name, string[] values) {
        builder.set_member_name (name).begin_array ();
        foreach (unowned var value in values) {
            builder.add_string_value (value);
        }
        builder.end_array ();
    }

    public class Store : Object {
        public const int64 FAREWELL_LIFETIME = 90 * 24 * 3600;

        public string path { get; construct; }
        public Gee.ArrayList<Pair> pairs = new Gee.ArrayList<Pair> ();
        public Gee.ArrayList<Farewell> farewells = new Gee.ArrayList<Farewell> ();

        public Store (string path) {
            Object (path: path);
        }

        public void load () throws GLib.Error {
            pairs.clear ();
            farewells.clear ();
            if (!FileUtils.test (path, FileTest.EXISTS)) {
                return;
            }
            string contents;
            FileUtils.get_contents (path, out contents);
            var root = parse_object (contents);
            if (root.has_member ("pairs")) {
                foreach (var element in root.get_array_member ("pairs").get_elements ()) {
                    pairs.add (Pair.load (element.get_object ()));
                }
            }
            if (root.has_member ("farewells")) {
                foreach (var element in root.get_array_member ("farewells").get_elements ()) {
                    var object = element.get_object ();
                    farewells.add (new Farewell () {
                        link = str (object, "link"), peer_id = str (object, "peer-id"),
                        peer_user = str (object, "peer-user"), sign_secret = str (object, "sign-secret"),
                        peer_sign_key = str (object, "peer-sign-key"), expires = num (object, "expires"),
                        my_box_secret = str (object, "my-box-secret"), peer_box_key = str (object, "peer-box-key"),
                        deposited = object.has_member ("deposited") && object.get_boolean_member ("deposited")
                    });
                }
            }
        }

        public void save () throws GLib.Error {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("pairs").begin_array ();
            foreach (var pair in pairs) {
                pair.save (builder);
            }
            builder.end_array ();
            builder.set_member_name ("farewells").begin_array ();
            foreach (var farewell in farewells) {
                builder.begin_object ();
                builder.set_member_name ("link").add_string_value (farewell.link);
                builder.set_member_name ("peer-id").add_string_value (farewell.peer_id);
                builder.set_member_name ("peer-user").add_string_value (farewell.peer_user);
                builder.set_member_name ("sign-secret").add_string_value (farewell.sign_secret);
                builder.set_member_name ("peer-sign-key").add_string_value (farewell.peer_sign_key);
                builder.set_member_name ("my-box-secret").add_string_value (farewell.my_box_secret);
                builder.set_member_name ("peer-box-key").add_string_value (farewell.peer_box_key);
                builder.set_member_name ("deposited").add_boolean_value (farewell.deposited);
                builder.set_member_name ("expires").add_int_value (farewell.expires);
                builder.end_object ();
            }
            builder.end_array ();
            builder.end_object ();
            save_private (path, to_json (builder.get_root ()));
        }

        public Pair? find (string id) {
            foreach (var pair in pairs) {
                if (pair.id == id) {
                    return pair;
                }
            }
            return null;
        }

        public Pair? between (string account, string peer_id, string peer_account) {
            foreach (var pair in pairs) {
                if (pair.local_account == account && pair.peer_id == peer_id && pair.peer_account == peer_account) {
                    return pair;
                }
            }
            return null;
        }

        /* A name for `ssh`, from the other computer's name, that no other pairing of this account uses */
        public string alias_for (string account, string peer_name, string link) {
            var name = new StringBuilder ();
            foreach (var c in peer_name.down ().to_utf8 ()) {
                if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                    name.append_c (c);
                } else if (name.len > 0 && name.str[name.len - 1] != '-') {
                    name.append_c ('-');
                }
            }
            var base_name = name.str.strip ().replace ("--", "-");
            while (base_name.has_suffix ("-")) {
                base_name = base_name[0:-1];
            }
            if (base_name == "") {
                base_name = "computer";
            }
            var candidate = base_name;
            foreach (var pair in pairs) {
                if (pair.local_account == account && pair.alias == candidate) {
                    candidate = base_name + "-" + link[0:4];
                    break;
                }
            }
            return candidate;
        }
    }
}
