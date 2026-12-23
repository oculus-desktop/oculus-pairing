/* An HTTP server on the Tailscale address only. tailscaled says which device is calling and whose it is; the engine
 * decides what that caller may ask. */
namespace Pairing {
    using OculusLink;

    public class Server : Object {
        private const size_t MAX_BODY = 64 * 1024;

        private Engine engine;
        private Tailnet tailnet;
        private Soup.Server? server = null;
        private string listening = "";

        public Server (Engine engine, Tailnet tailnet) {
            this.engine = engine;
            this.tailnet = tailnet;
        }

        /* Listens on `addresses`, or not at all when the list is empty. Called again when they change. */
        public void listen (string[] addresses, uint16 port = PORT) {
            var wanted = string.joinv (" ", addresses);
            if (wanted == listening) {
                return;
            }
            if (server != null) {
                server.disconnect ();
                server = null;
            }
            listening = "";
            if (addresses.length == 0) {
                return;
            }
            var next = new Soup.Server ("server-header", SERVICE);
            next.add_handler ("/v1", handle);
            var bound = false;
            foreach (unowned var address in addresses) {
                try {
                    next.listen (new InetSocketAddress.from_string (address, port), 0);
                    bound = true;
                } catch (GLib.Error e) {
                    warning ("Could not listen on %s: %s", address, e.message);
                }
            }
            if (bound) {
                server = next;
                listening = wanted;
            }
        }

        private void handle (Soup.Server source, Soup.ServerMessage request, string path,
                             HashTable<string, string>? query) {
            var remote = request.get_remote_address () as InetSocketAddress;
            if (remote == null) {
                request.set_status (403, null);
                return;
            }
            if (request.get_request_body ().length > MAX_BODY) {
                request.set_status (413, null);
                return;
            }
            var body = (string) request.get_request_body ().flatten ().get_data ();
            var signature = request.get_request_headers ().get_one (SIGNATURE_HEADER) ?? "";

            request.pause ();
            answer.begin (path, request.get_method (), remote.address.to_string (), body ?? "", signature, (obj, res) => {
                uint status = 200;
                string reply;
                try {
                    string? key;
                    string nonce;
                    reply = answer.end (res, out key, out nonce);
                    if (key != null) {
                        request.get_response_headers ().append (SIGNATURE_HEADER, sign (reply_to_sign (nonce, reply), key));
                    }
                } catch (GLib.Error e) {
                    status = (e is LinkError.INVALID) ? 400 : 403;
                    var builder = new Json.Builder ();
                    builder.begin_object ().set_member_name ("error").add_string_value (e.message).end_object ();
                    reply = to_json (builder.get_root ());
                    message ("Refused %s from %s: %s", path, remote.address.to_string (), e.message);
                }
                request.set_status (status, null);
                request.set_response ("application/json", Soup.MemoryUse.COPY, reply.data);
                request.unpause ();
            });
        }

        private async string answer (string path, string method, string address, string body, string signature,
                                     out string? reply_key, out string nonce) throws GLib.Error {
            // Every caller has to be a device on the tailnet, whatever it asks
            var peer = yield tailnet.whois (address);
            peer.ip = address;
            return yield engine.handle (path, method, peer, body, signature, out reply_key, out nonce);
        }
    }
}
