/* Pairing two accounts of one person: the handshake, the SSH files it leads to, and taking it all back. The
 * handshake has two halves, as Family's has:
 *
 *   A (asks)                                B (is asked)
 *   POST /v1/pair-account  ───────────────▶ whois: same Tailscale user as this computer, or refused
 *                         ◀───────────────  B's keys, a nonce
 *   shows a number, made from both sets     shows the same number, notifies the person
 *   of keys and both SSH identities         the person types A's number and their password
 *                         ◀───────────────  POST /v1/pair-account-finish, signed with B's key:
 *                                           B's SSH key, B's host keys
 *   A pins B, answers (signed)  ───────────▶ B records the pairing
 *
 * Nothing is trusted on first use: SSH host keys and keys come from this exchange only. */
namespace Pairing {
    using OculusLink;

    public class Outgoing : Object {
        public string link { get; set; default = ""; }
        public string account { get; set; default = ""; }
        public Peer peer { get; set; default = new Peer (); }
        public string peer_address { get; set; default = ""; }
        public KeyPair sign { get; set; }
        public KeyPair box { get; set; }
        public string nonce { get; set; default = ""; }
        public string ssh_key { get; set; default = ""; }
        public string[] host_keys = {};
        public string their_sign { get; set; default = ""; }
        public string their_box { get; set; default = ""; }
        public string their_nonce { get; set; default = ""; }
        public string number { get; set; default = ""; }
        public int64 expires { get; set; default = 0; }
        /* "waiting", "done", "declined" or "failed" */
        public string state { get; set; default = "waiting"; }
        public string reason { get; set; default = ""; }
    }

    public class Incoming : Object {
        public string link { get; set; default = ""; }
        public Peer caller { get; set; default = new Peer (); }
        public string peer_account { get; set; default = ""; }
        public string peer_name { get; set; default = ""; }
        public string their_sign { get; set; default = ""; }
        public string their_box { get; set; default = ""; }
        public string their_nonce { get; set; default = ""; }
        public string their_ssh { get; set; default = ""; }
        public string[] their_host_keys = {};
        public KeyPair sign { get; set; }
        public KeyPair box { get; set; }
        public string nonce { get; set; default = ""; }
        public string number { get; set; default = ""; }
        public int64 expires { get; set; default = 0; }
        public int tries { get; set; default = 0; }
    }

    public class Engine : Object {
        public Store store { get; construct; }
        public Host host { get; construct; }
        public Network network { get; construct; }

        public signal void request_received (Incoming incoming);
        public signal void changed ();

        private ReplayGuard replays = new ReplayGuard ();
        private Gee.HashMap<string, Outgoing> outgoing = new Gee.HashMap<string, Outgoing> ();
        private Gee.HashMap<string, Incoming> incoming = new Gee.HashMap<string, Incoming> ();

        public Engine (Store store, Host host, Network network) {
            Object (store: store, host: host, network: network);
        }

        // ---------------------------------------------------------------- asking

        /* Asks `peer` to pair with `account`. Returns the pairing in progress: its number is shown to the person. */
        public async Outgoing start (string account, Peer peer) throws GLib.Error {
            var why = host.ineligible (account);
            if (why != "") {
                throw new LinkError.REFUSED (why);
            }
            var net = yield network.state ();
            if (!net.running || net.self.user == "") {
                throw new LinkError.UNREACHABLE (dgettext (null, "Tailscale is not connected."));
            }
            if (peer.user != net.self.user) {
                throw new LinkError.REFUSED (dgettext (null, "That computer belongs to someone else on your tailnet."));
            }
            if (peer.id == net.self.id) {
                throw new LinkError.REFUSED (dgettext (null, "That is this computer."));
            }
            yield host.enable_ssh ();

            var entry = new Outgoing () {
                link = random_id ()[0:16], account = account, peer = peer, peer_address = peer.ip,
                sign = KeyPair.signing (), box = KeyPair.sealing (), nonce = random_id (),
                host_keys = host.host_keys (), expires = unix_now () + REQUEST_LIFETIME
            };
            entry.ssh_key = yield host.make_key (account, entry.link);

            var body = new Json.Builder ();
            body.begin_object ();
            body.set_member_name ("version").add_int_value (PROTOCOL_VERSION);
            body.set_member_name ("link").add_string_value (entry.link);
            body.set_member_name ("account").add_string_value (account);
            body.set_member_name ("name").add_string_value (net.self.name);
            body.set_member_name ("sign-key").add_string_value (entry.sign.public_key);
            body.set_member_name ("box-key").add_string_value (entry.box.public_key);
            body.set_member_name ("nonce").add_string_value (entry.nonce);
            body.set_member_name ("ssh-key").add_string_value (entry.ssh_key);
            add_array (body, "host-keys", entry.host_keys);
            body.end_object ();

            try {
                var reply = yield network.post (peer.ip, "pair-account", to_json (body.get_root ()));
                entry.their_sign = str (reply, "sign-key");
                entry.their_box = str (reply, "box-key");
                entry.their_nonce = str (reply, "nonce");
                if (entry.their_sign == "" || entry.their_nonce.length < 16 || str (reply, "link") != entry.link) {
                    throw new LinkError.INVALID ("The other computer answered badly");
                }
            } catch (GLib.Error e) {
                SshFiles.remove (host.home_of (account), entry.link);
                throw e;
            }
            entry.number = number_for (entry.link, entry.sign.public_key, entry.their_sign, entry.nonce,
                                       entry.their_nonce, net.self.id, peer.id, entry.ssh_key, entry.host_keys);
            outgoing[entry.link] = entry;
            changed ();
            return entry;
        }

        public Outgoing? outgoing_for (string link) {
            var entry = outgoing[link];
            if (entry != null && entry.state == "waiting" && entry.expires <= unix_now ()) {
                entry.state = "failed";
                entry.reason = dgettext (null, "Nobody answered on the other computer in time.");
                cancel (link);
            }
            return entry;
        }

        /* Gives up on a request, or forgets how one ended */
        public void cancel (string link) {
            var entry = outgoing[link];
            if (entry == null) {
                return;
            }
            outgoing.unset (link);
            if (entry.state != "done") {
                try {
                    SshFiles.remove (host.home_of (entry.account), link);
                } catch (GLib.Error e) {
                    debug ("%s", e.message);
                }
            }
            changed ();
        }

        // ---------------------------------------------------------------- being asked

        public Gee.Collection<Incoming> pending () {
            var now = unix_now ();
            var keys = new Gee.ArrayList<string> ();
            foreach (var entry in incoming.entries) {
                if (entry.value.expires <= now) {
                    keys.add (entry.key);
                }
            }
            foreach (var key in keys) {
                incoming.unset (key);
            }
            return incoming.values;
        }

        public Incoming? incoming_for (string link) {
            foreach (var entry in pending ()) {
                if (entry.link == link) {
                    return entry;
                }
            }
            return null;
        }

        /* The person at this computer says yes: `account` is who they are, `typed` the number they read on the other
         * computer. Their password has been checked by whoever calls this. */
        public async Pair accept (string link, string account, string typed) throws GLib.Error {
            var entry = incoming_for (link);
            if (entry == null) {
                throw new LinkError.REFUSED (dgettext (null, "That request is no longer open."));
            }
            var why = host.ineligible (account);
            if (why != "") {
                throw new LinkError.REFUSED (why);
            }
            if (typed.strip () != entry.number) {
                entry.tries++;
                if (entry.tries >= MAX_NUMBER_TRIES) {
                    incoming.unset (link);
                    changed ();
                    throw new LinkError.REFUSED (dgettext (null, "The number was wrong three times, so the request was cancelled."));
                }
                throw new LinkError.REFUSED (dgettext (null, "That is not the number shown on the other computer."));
            }
            var net = yield network.state ();
            var existing = store.between (account, entry.caller.id, entry.peer_account);
            if (existing != null) {
                throw new LinkError.REFUSED (dgettext (null, "These accounts are already paired."));
            }
            yield host.enable_ssh ();

            var home = host.home_of (account);
            var uid = host.uid_of (account);
            var gid = host.gid_of (account);
            var pair = new Pair () {
                id = entry.link, local_account = account, local_uid = uid, peer_account = entry.peer_account,
                peer_id = entry.caller.id, peer_name = entry.peer_name != "" ? entry.peer_name : entry.caller.name,
                peer_dns_name = peer_host_name (net, entry.caller), peer_user = entry.caller.user,
                my_sign_public = entry.sign.public_key, my_sign_secret = entry.sign.secret_key,
                my_box_public = entry.box.public_key, my_box_secret = entry.box.secret_key,
                peer_sign_key = entry.their_sign, peer_box_key = entry.their_box, peer_ssh_key = entry.their_ssh,
                created = unix_now (), last_seen = unix_now ()
            };
            pair.peer_host_keys = entry.their_host_keys;
            pair.alias = store.alias_for (account, pair.peer_name, pair.id);
            var mine = yield host.make_key (account, pair.id);
            install (pair, home, uid, gid);

            var args = new Json.Object ();
            args.set_string_member ("account", account);
            args.set_string_member ("name", net.self.name);
            args.set_string_member ("ssh-key", mine);
            var keys = new Json.Array ();
            foreach (unowned var key in host.host_keys ()) {
                keys.add_string_element (key);
            }
            args.set_array_member ("host-keys", keys);
            args.set_string_member ("box-key", entry.box.public_key);
            try {
                yield network.call (entry.caller.ip != "" ? entry.caller.ip : peer_address (net, entry.caller), pair.id,
                                    pair.my_sign_secret, pair.peer_sign_key, "pair-account-finish", args);
            } catch (GLib.Error e) {
                SshFiles.remove (home, pair.id);
                throw e;
            }
            incoming.unset (link);
            store.pairs.add (pair);
            store.save ();
            changed ();
            return pair;
        }

        public async void decline (string link) throws GLib.Error {
            var entry = incoming_for (link);
            if (entry == null) {
                return;
            }
            incoming.unset (link);
            changed ();
            try {
                var net = yield network.state ();
                yield network.call (peer_address (net, entry.caller), link, entry.sign.secret_key, entry.their_sign,
                                    "pair-account-decline");
            } catch (GLib.Error e) {
                debug ("Could not say no: %s", e.message);
            }
        }

        private static string peer_address (NetState net, Peer who) {
            var known = net.peer (who.id);
            return known != null ? known.ip : who.ip;
        }

        private static string peer_host_name (NetState net, Peer who) {
            var known = net.peer (who.id);
            return known != null && known.dns_name != "" ? known.dns_name : (known != null ? known.ip : who.ip);
        }

        /* The SSH side of a pairing: the peer may sign in with its key, this computer trusts its host keys, and a
         * name gets there */
        private void install (Pair pair, string home, int uid, int gid) throws GLib.Error {
            try {
                SshFiles.allow (home, uid, gid, pair.id, pair.peer_ssh_key == "" ? "" : pair.peer_ssh_key);
                SshFiles.trust_host (home, uid, gid, pair.id, pair.alias, pair.peer_host_keys);
                SshFiles.name_host (home, uid, gid, pair.id, pair.alias,
                                    pair.peer_dns_name != "" ? pair.peer_dns_name : pair.peer_id, pair.peer_account);
            } catch (GLib.Error e) {
                SshFiles.remove (home, pair.id);
                throw e;
            }
        }

        public static string number_for (string link, string a_sign, string b_sign, string a_nonce, string b_nonce,
                                         string a_id, string b_id, string a_ssh, string[] a_host_keys) {
            return confirmation_number ({ link, a_sign, b_sign, a_nonce, b_nonce, a_id, b_id, a_ssh,
                                          string.joinv ("\n", a_host_keys) });
        }

        // ---------------------------------------------------------------- answering the other computer

        /* `caller` is who tailscaled says is at the other end. `reply_key` is set when the reply is to be signed. */
        public async string handle (string path, string method, Peer caller, string body, string signature,
                                    out string? reply_key, out string nonce) throws GLib.Error {
            reply_key = null;
            nonce = "";
            if (method == "GET" && path == "/v1/hello") {
                return hello ();
            }
            if (method != "POST") {
                throw new LinkError.INVALID ("Unknown request");
            }
            var net = yield network.state ();
            // Only this person's own computers: the same Tailscale user, whatever else is asked
            if (!net.running || net.self.user == "" || caller.user != net.self.user) {
                throw new LinkError.REFUSED ("Not your computer");
            }
            if (path == "/v1/pair-account") {
                return receive (net, caller, parse_object (body));
            }

            var request = parse_object (body);
            var link = str (request, "link");
            // A pairing being made is signed with the keys exchanged for it
            var wait = outgoing[link];
            var ask = incoming[link];
            string? sign_key = null;
            string? my_secret = null;
            Pair? pair = store.find (link);
            if (pair != null) {
                if (pair.peer_id != caller.id || pair.peer_user != caller.user) {
                    throw new LinkError.REFUSED ("Not paired: not this computer's pairing");
                }
                sign_key = pair.peer_sign_key;
                my_secret = pair.my_sign_secret;
            } else if (wait != null && wait.peer.id == caller.id && path == "/v1/pair-account-finish") {
                sign_key = wait.their_sign;
                my_secret = wait.sign.secret_key;
            } else if (ask != null && ask.caller.id == caller.id && path == "/v1/pair-account-decline") {
                sign_key = ask.their_sign;
                my_secret = ask.sign.secret_key;
            } else {
                throw new LinkError.REFUSED ("Not paired: unknown pairing");
            }
            if (!verify (body, signature, sign_key)) {
                throw new LinkError.REFUSED ("Not paired: bad signature");
            }
            replays.check (link, str (request, "nonce"), num (request, "time"), unix_now ());
            if (path != "/v1/" + str (request, "method")) {
                throw new LinkError.REFUSED ("The request is for something else");
            }
            reply_key = my_secret;
            nonce = str (request, "nonce");
            var args = request.has_member ("args") && request.get_member ("args").get_node_type () == Json.NodeType.OBJECT
                ? request.get_object_member ("args") : new Json.Object ();

            switch (path) {
                case "/v1/pair-account-finish":
                    if (wait == null) {
                        throw new LinkError.REFUSED ("Not paired: unknown pairing");
                    }
                    return yield finish (wait, net, caller, args);
                case "/v1/pair-account-decline":
                    incoming.unset (link);
                    changed ();
                    return "{}";
                case "/v1/ping":
                    if (pair == null) {
                        throw new LinkError.REFUSED ("Not paired: unknown pairing");
                    }
                    pair.last_seen = unix_now ();
                    return "{}";
                case "/v1/sudo":
                    if (pair == null) {
                        throw new LinkError.REFUSED ("Not paired: unknown pairing");
                    }
                    return "{\"sudo\":\"%s\"}".printf ((yield host.sudo_state (pair.local_account)).to_text ());
                case "/v1/service":
                    if (pair == null) {
                        throw new LinkError.REFUSED ("Not paired: unknown pairing");
                    }
                    return yield host.call_service (str (args, "service"), pair.local_account, pair.peer_name,
                                                    str (args, "payload"));
                case "/v1/desktop":
                    if (pair == null) {
                        throw new LinkError.REFUSED ("Not paired: unknown pairing");
                    }
                    return yield desktop (pair, caller);
                case "/v1/unpair":
                    if (pair == null) {
                        throw new LinkError.REFUSED ("Not paired: unknown pairing");
                    }
                    drop (pair);
                    return "{}";
                default:
                    throw new LinkError.INVALID ("Unknown request");
            }
        }

        /* Opening the desktop of this account for the paired computer: only if the person allows it, only for the one
         * connection, and not too often */
        private Gee.HashMap<string, Gee.ArrayList<int64?>> desktop_times = new Gee.HashMap<string, Gee.ArrayList<int64?>> ();

        private async string desktop (Pair pair, Peer caller) throws GLib.Error {
            if (!pair.allow_desktop) {
                throw new LinkError.REFUSED (dgettext (null, "Open Desktop is turned off on that computer."));
            }
            var why = host.ineligible (pair.local_account);
            if (why != "") {
                throw new LinkError.REFUSED (why);
            }
            var times = desktop_times[pair.id] ?? new Gee.ArrayList<int64?> ();
            var now = unix_now ();
            for (var i = times.size - 1; i >= 0; i--) {
                if (times[i] < now - 60) {
                    times.remove_at (i);
                }
            }
            if (times.size >= 5) {
                throw new LinkError.REFUSED (dgettext (null, "Too many tries. Wait a minute."));
            }
            times.add (now);
            desktop_times[pair.id] = times;
            message ("Open Desktop for %s requested by %s (%s)", pair.local_account, pair.peer_name, caller.ip);
            return yield host.open_desktop (pair.local_account, pair.peer_name, caller.ip);
        }

        /* On the computer that asks: what is needed to connect to the other one's desktop, with its address */
        public async string open_desktop (string pair_id) throws GLib.Error {
            var pair = store.find (pair_id);
            if (pair == null) {
                throw new LinkError.REFUSED ("Not paired");
            }
            var net = yield network.state ();
            var who = net.peer (pair.peer_id);
            if (who == null || !who.online) {
                throw new LinkError.UNREACHABLE (dgettext (null, "That computer is not on."));
            }
            var reply = yield network.call (who.ip, pair.id, pair.my_sign_secret, pair.peer_sign_key, "desktop");
            reply.set_string_member ("address", who.ip);
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        /* A request to a program on the other computer that registered for `service`. Both ends are the same person's
         * accounts, so what the program there does is its own business, but only the paired computer can ask. */
        public async string call_service (string pair_id, string service, string payload) throws GLib.Error {
            var pair = store.find (pair_id);
            if (pair == null) {
                throw new LinkError.REFUSED ("Not paired");
            }
            var net = yield network.state ();
            var who = net.peer (pair.peer_id);
            if (who == null || !who.online) {
                throw new LinkError.UNREACHABLE (dgettext (null, "That computer is not on."));
            }
            var args = new Json.Object ();
            args.set_string_member ("service", service);
            args.set_string_member ("payload", payload);
            var reply = yield network.call (who.ip, pair.id, pair.my_sign_secret, pair.peer_sign_key, "service", args);
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        /* The person's switch for this pairing: turning it off ends any session at once */
        public async void set_allow_desktop (string pair_id, bool allow) throws GLib.Error {
            var pair = store.find (pair_id);
            if (pair == null) {
                return;
            }
            pair.allow_desktop = allow;
            store.save ();
            changed ();
            if (!allow) {
                yield host.end_desktop (pair.local_account);
            }
        }

        public static string hello () {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("service").add_string_value (SERVICE);
            builder.set_member_name ("version").add_int_value (PROTOCOL_VERSION);
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        private string receive (NetState net, Peer caller, Json.Object object) throws GLib.Error {
            var link = str (object, "link");
            var a_sign = str (object, "sign-key");
            var a_nonce = str (object, "nonce");
            var ssh_key = str (object, "ssh-key");
            var host_keys = strings (object, "host-keys");
            if (!Regex.match_simple ("^[0-9a-f]{16}$", link) || a_sign == "" || a_sign.length > 100
                || a_nonce.length < 16 || a_nonce.length > 64 || host_keys.length > 8 || host_keys.length == 0
                || str (object, "account") == "" || str (object, "account").length > 64
                || num (object, "version") != PROTOCOL_VERSION) {
                throw new LinkError.INVALID ("Bad request");
            }
            // Only the keys it could really have made
            SshFiles.authorized_line (ssh_key, link);
            SshFiles.known_host_lines ("check", host_keys);

            if (pending ().size >= 8 || incoming.has_key (link) || store.find (link) != null) {
                throw new LinkError.REFUSED ("Too many requests");
            }
            var entry = new Incoming () {
                link = link, caller = caller, peer_account = str (object, "account"),
                peer_name = str (object, "name").length > 64 ? caller.name : str (object, "name"),
                their_sign = a_sign, their_box = str (object, "box-key"), their_nonce = a_nonce,
                their_ssh = ssh_key, their_host_keys = host_keys,
                sign = KeyPair.signing (), box = KeyPair.sealing (), nonce = random_id (),
                expires = unix_now () + REQUEST_LIFETIME
            };
            entry.caller.ip = peer_address (net, caller);
            entry.number = number_for (link, a_sign, entry.sign.public_key, a_nonce, entry.nonce, caller.id,
                                       net.self.id, ssh_key, host_keys);
            incoming[link] = entry;
            request_received (entry);
            changed ();

            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("link").add_string_value (link);
            builder.set_member_name ("sign-key").add_string_value (entry.sign.public_key);
            builder.set_member_name ("box-key").add_string_value (entry.box.public_key);
            builder.set_member_name ("nonce").add_string_value (entry.nonce);
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* B has said yes: record the pairing and let B in */
        private async string finish (Outgoing wait, NetState net, Peer caller, Json.Object args) throws GLib.Error {
            var ssh_key = str (args, "ssh-key");
            var host_keys = strings (args, "host-keys");
            SshFiles.authorized_line (ssh_key, wait.link);
            if (host_keys.length == 0 || host_keys.length > 8) {
                throw new LinkError.INVALID ("Bad request");
            }
            SshFiles.known_host_lines ("check", host_keys);

            var home = host.home_of (wait.account);
            var uid = host.uid_of (wait.account);
            var gid = host.gid_of (wait.account);
            var pair = new Pair () {
                id = wait.link, local_account = wait.account, local_uid = uid, peer_account = str (args, "account"),
                peer_id = caller.id, peer_name = str (args, "name") != "" ? str (args, "name") : caller.name,
                peer_dns_name = peer_host_name (net, caller), peer_user = caller.user,
                my_sign_public = wait.sign.public_key, my_sign_secret = wait.sign.secret_key,
                my_box_public = wait.box.public_key, my_box_secret = wait.box.secret_key,
                peer_sign_key = wait.their_sign, peer_box_key = wait.their_box,
                peer_ssh_key = ssh_key, created = unix_now (), last_seen = unix_now ()
            };
            pair.peer_host_keys = host_keys;
            pair.alias = store.alias_for (wait.account, pair.peer_name, pair.id);
            if (pair.peer_account == "" || store.between (wait.account, caller.id, pair.peer_account) != null) {
                throw new LinkError.REFUSED ("Already paired");
            }
            install (pair, home, uid, gid);
            store.pairs.add (pair);
            store.save ();
            wait.state = "done";
            outgoing.unset (wait.link);
            changed ();
            return "{\"paired\":true}";
        }

        // ---------------------------------------------------------------- afterwards

        /* The other side of an existing pairing, said `sudo` */
        public async Sudo.State peer_sudo (string pair_id) throws GLib.Error {
            var pair = store.find (pair_id);
            if (pair == null) {
                throw new LinkError.REFUSED ("Not paired");
            }
            var reply = yield call (pair, "sudo");
            return Sudo.State.parse (str (reply, "sudo"));
        }

        /* Whether the other computer is there and still has the pairing. A pairing it has dropped is dropped here. */
        public async bool reach (string pair_id) throws GLib.Error {
            var pair = store.find (pair_id);
            if (pair == null) {
                return false;
            }
            try {
                yield call (pair, "ping");
                pair.last_seen = unix_now ();
                return true;
            } catch (LinkError e) {
                if (e is LinkError.REFUSED && "Not paired" in e.message) {
                    drop (pair);
                }
                return false;
            } catch (GLib.Error e) {
                return false;
            }
        }

        private async Json.Object call (Pair pair, string method) throws GLib.Error {
            var net = yield network.state ();
            var who = net.peer (pair.peer_id);
            if (who == null || !who.online) {
                throw new LinkError.UNREACHABLE (dgettext (null, "That computer is not on."));
            }
            return yield network.call (who.ip, pair.id, pair.my_sign_secret, pair.peer_sign_key, method);
        }

        /* Takes everything of the pairing from this computer at once, whether or not the other one is on, and tells it
         * as soon as it can be told. */
        public async void unpair (string pair_id) throws GLib.Error {
            var pair = store.find (pair_id);
            if (pair == null) {
                return;
            }
            var farewell = new Farewell () {
                link = pair.id, peer_id = pair.peer_id, peer_user = pair.peer_user,
                sign_secret = pair.my_sign_secret, peer_sign_key = pair.peer_sign_key,
                my_box_secret = pair.my_box_secret, peer_box_key = pair.peer_box_key,
                expires = unix_now () + Store.FAREWELL_LIFETIME
            };
            drop (pair);
            store.farewells.add (farewell);
            store.save ();
            yield send_farewells ();
        }

        /* A pairing gone from this computer, without telling anyone */
        public void drop (Pair pair) {
            try {
                SshFiles.remove (host.home_of (pair.local_account), pair.id);
            } catch (GLib.Error e) {
                warning ("Could not clean up for %s: %s", pair.id, e.message);
            }
            store.pairs.remove (pair);
            host.end_desktop.begin (pair.local_account);
            try {
                store.save ();
            } catch (GLib.Error e) {
                warning ("Could not save: %s", e.message);
            }
            changed ();
        }

        /* Tells the computers that have not heard. Called when one comes on, and now and then. */
        public async void send_farewells () {
            if (store.farewells.size == 0) {
                return;
            }
            NetState net;
            try {
                net = yield network.state ();
            } catch (GLib.Error e) {
                return;
            }
            var done = new Gee.ArrayList<Farewell> ();
            var changed_farewell = false;
            foreach (var farewell in store.farewells) {
                if (farewell.expires <= unix_now ()) {
                    done.add (farewell);
                    continue;
                }
                var who = net.peer (farewell.peer_id);
                if (who == null || !who.online) {
                    // A relay holds the notice until it is on, so it learns even if this computer is off by then
                    if (!farewell.deposited && yield deposit_farewell (farewell, net)) {
                        changed_farewell = true;
                    }
                    continue;
                }
                try {
                    yield network.call (who.ip, farewell.link, farewell.sign_secret, farewell.peer_sign_key, "unpair");
                    done.add (farewell);
                } catch (LinkError e) {
                    // It has already forgotten the pairing, or never had it: either way there is nothing to tell
                    if (e is LinkError.REFUSED) {
                        done.add (farewell);
                    }
                } catch (GLib.Error e) {
                    debug ("Could not tell %s: %s", who.name, e.message);
                }
            }
            if (done.size > 0 || changed_farewell) {
                store.farewells.remove_all (done);
                try {
                    store.save ();
                } catch (GLib.Error e) {
                    warning ("Could not save: %s", e.message);
                }
            }
        }

        /* Seals the signed notice for the other computer and leaves it with the relays. Only the other computer can
         * read it, and only a notice signed with the pairing's key is acted on. */
        private async bool deposit_farewell (Farewell farewell, NetState net) {
            if (farewell.my_box_secret == "" || farewell.peer_box_key == "") {
                return false;
            }
            string[] relays;
            try {
                relays = yield network.relays (net);
            } catch (GLib.Error e) {
                return false;
            }
            var body = request_body (farewell.link, "unpair", unix_now (), random_id ());
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("body").add_string_value (body);
            builder.set_member_name ("signature").add_string_value (sign (body, farewell.sign_secret));
            builder.end_object ();
            var deposited = false;
            try {
                var envelope = Envelope.seal (to_json (builder.get_root ()), farewell.peer_id, farewell.link,
                                              farewell.peer_box_key, farewell.my_box_secret, unix_now ());
                foreach (var relay in relays) {
                    try {
                        yield network.deposit (relay, envelope.to_text ());
                        deposited = true;
                    } catch (GLib.Error e) {
                        debug ("Relay %s: %s", relay, e.message);
                    }
                }
            } catch (GLib.Error e) {
                warning ("Could not seal the notice: %s", e.message);
            }
            farewell.deposited = deposited;
            return deposited;
        }

        /* Takes what relays held for this computer: notices that a pairing was ended while it was off */
        public async void collect () {
            if (store.pairs.size == 0) {
                return;
            }
            try {
                var net = yield network.state ();
                foreach (var relay in yield network.relays (net)) {
                    try {
                        var reply = yield network.collect (relay);
                        string[] ids = {};
                        foreach (var element in reply.get_array_member ("messages").get_elements ()) {
                            try {
                                var envelope = Envelope.read (element.get_object (), unix_now ());
                                ids += envelope.id;
                                receive_notice (envelope);
                            } catch (GLib.Error e) {
                                debug ("Skipped a message: %s", e.message);
                            }
                        }
                        if (ids.length > 0) {
                            yield network.acknowledge (relay, ids);
                        }
                    } catch (GLib.Error e) {
                        debug ("Relay %s: %s", relay, e.message);
                    }
                }
            } catch (GLib.Error e) {
                debug ("Nothing collected: %s", e.message);
            }
        }

        private void receive_notice (Envelope envelope) throws GLib.Error {
            var pair = store.find (envelope.link);
            if (pair == null) {
                return;
            }
            var payload = parse_object (envelope.open (pair.peer_box_key, pair.my_box_secret));
            var body = str (payload, "body");
            if (!verify (body, str (payload, "signature"), pair.peer_sign_key)) {
                throw new LinkError.REFUSED ("Not signed by the other computer");
            }
            var request = parse_object (body);
            if (str (request, "link") != pair.id || str (request, "method") != "unpair") {
                throw new LinkError.REFUSED ("Not a notice that the pairing has ended");
            }
            drop (pair);
        }
    }
}
