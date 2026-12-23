/* The tailnet as the engine sees it: who is there, and how to call them. The real one is tailscaled and HTTP; tests
 * connect engines to each other directly. */
namespace Pairing {
    using OculusLink;

    public class NetState : Object {
        public Peer self { get; set; default = new Peer (); }
        public Gee.ArrayList<Peer> peers = new Gee.ArrayList<Peer> ();
        /* Whether Tailscale is connected */
        public bool running { get; set; default = false; }

        public Peer? peer (string id) {
            foreach (var peer in peers) {
                if (peer.id == id) {
                    return peer;
                }
            }
            return null;
        }
    }

    public interface Network : Object {
        public abstract async NetState state () throws GLib.Error;
        /* An unsigned call, to an address tailscaled gave */
        public abstract async Json.Object post (string address, string method, string body) throws GLib.Error;
        /* A signed call; the reply has to be signed by the other side */
        public abstract async Json.Object call (string address, string link, string my_sign_secret, string peer_sign_key,
                                                string method, Json.Object? args = null) throws GLib.Error;
        /* Computers on the tailnet that hold messages for ones that are away (Family's relays) */
        public abstract async string[] relays (NetState net) throws GLib.Error;
        public abstract async void deposit (string relay, string body) throws GLib.Error;
        /* What the relay holds for this computer */
        public abstract async Json.Object collect (string relay) throws GLib.Error;
        public abstract async void acknowledge (string relay, string[] ids) throws GLib.Error;
    }

    public class TailnetNetwork : Object, Network {
        private Tailnet tailnet = new Tailnet ();
        private Client client = new Client (PORT);
        /* Family's service, which also holds messages: the same relays serve both */
        private Client family = new Client (47632);

        public async NetState state () throws GLib.Error {
            Peer self;
            string[] ips;
            string text;
            var peers = yield tailnet.status (out self, out ips, out text);
            var result = new NetState () { self = self, running = text == "Running" };
            if (ips.length > 0) {
                self.ip = ips[0];
            }
            result.peers.add_all (peers);
            return result;
        }

        public async Json.Object post (string address, string method, string body) throws GLib.Error {
            return yield client.post (address, method, body, null);
        }

        public async Json.Object call (string address, string link, string my_sign_secret, string peer_sign_key,
                                       string method, Json.Object? args = null) throws GLib.Error {
            return yield client.call_signed (link, my_sign_secret, peer_sign_key, address, method, args);
        }

        private string[] known_relays = {};
        private int64 relays_found = 0;

        public async string[] relays (NetState net) throws GLib.Error {
            if (unix_now () - relays_found < 300) {
                return known_relays;
            }
            string[] found = {};
            foreach (var peer in net.peers) {
                if (!peer.online || peer.ip == "") {
                    continue;
                }
                try {
                    var reply = yield family.get_hello (peer.ip);
                    if (str (reply, "service") == "oculus-family" && reply.has_member ("relay")
                        && reply.get_boolean_member ("relay")) {
                        found += peer.ip;
                    }
                } catch (GLib.Error e) {
                    // Not running Family: not a relay
                }
            }
            known_relays = found;
            relays_found = unix_now ();
            return found;
        }

        public async void deposit (string relay, string body) throws GLib.Error {
            yield family.deposit (relay, body);
        }

        public async Json.Object collect (string relay) throws GLib.Error {
            return yield family.post (relay, "collect", "{}", null);
        }

        public async void acknowledge (string relay, string[] ids) throws GLib.Error {
            var builder = new Json.Builder ();
            builder.begin_object ().set_member_name ("ids").begin_array ();
            foreach (var id in ids) {
                builder.add_string_value (id);
            }
            builder.end_array ().end_object ();
            yield family.post (relay, "ack", to_json (builder.get_root ()), null);
        }
    }
}
