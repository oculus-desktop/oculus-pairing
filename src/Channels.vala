/* Channels to the services of paired computers. For each (computer, service) a socket is made in this session's
 * runtime directory, and every connection to it runs `ssh <alias> oculus-pairing-bridge <service>` and joins the two.
 * Nothing is open on the network: ssh uses the pinned host key and the pairing's key, and the other computer's bridge
 * only reaches the services it offers. */
namespace Pairing {
    public class Channels : Object {
        private string directory;
        private string[] ssh;
        private HashTable<string, SocketService> listeners = new HashTable<string, SocketService> (str_hash, str_equal);

        /* `ssh` is the program and its leading arguments; the alias and the remote command follow */
        public Channels (string directory, string[] ssh = { "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10" }) {
            this.directory = directory;
            this.ssh = ssh;
        }

        /* The socket to connect to, made if it is not there yet */
        public string open (string alias, string service) throws GLib.Error {
            if (!Services.valid_name (service) || !valid_alias (alias)) {
                throw new IOError.INVALID_ARGUMENT ("Not a service or computer");
            }
            var path = Path.build_filename (directory, "%s.%s.sock".printf (alias, service));
            var key = "%s/%s".printf (alias, service);
            if (listeners.contains (key)) {
                return path;
            }
            DirUtils.create_with_parents (directory, 0700);
            FileUtils.unlink (path);
            var listener = new SocketService ();
            listener.add_address (new UnixSocketAddress (path), SocketType.STREAM, SocketProtocol.DEFAULT, null, null);
            listener.incoming.connect ((connection) => {
                bridge.begin (connection, alias, service);
                return true;
            });
            listener.start ();
            listeners[key] = listener;
            return path;
        }

        public void close_all () {
            listeners.foreach ((key, listener) => listener.stop ());
            listeners.remove_all ();
        }

        /* A computer that has been unpaired: its channels go */
        public void close (string alias) {
            var gone = new string[0];
            listeners.foreach ((key, listener) => {
                if (key.has_prefix (alias + "/")) {
                    listener.stop ();
                    gone += key;
                }
            });
            foreach (var key in gone) {
                listeners.remove (key);
            }
        }

        private static bool valid_alias (string alias) {
            if (alias.length == 0) {
                return false;
            }
            for (var i = 0; i < alias.length; i++) {
                var c = alias[i];
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) {
                    return false;
                }
            }
            return true;
        }

        private async void bridge (SocketConnection connection, string alias, string service) {
            try {
                string[] command = {};
                foreach (var part in ssh) {
                    command += part;
                }
                command += alias;
                command += "oculus-pairing-bridge";
                command += service;
                var process = new Subprocess.newv (command, SubprocessFlags.STDIN_PIPE | SubprocessFlags.STDOUT_PIPE);
                pump.begin (connection.input_stream, process.get_stdin_pipe ());
                pump.begin (process.get_stdout_pipe (), connection.output_stream);
                yield process.wait_async ();
                connection.close ();
            } catch (GLib.Error e) {
                debug ("Channel to %s: %s", alias, e.message);
                try {
                    connection.close ();
                } catch (GLib.Error ignored) {
                }
            }
        }

        private async void pump (InputStream from, OutputStream to) {
            try {
                yield to.splice_async (from, OutputStreamSpliceFlags.CLOSE_TARGET, Priority.DEFAULT, null);
            } catch (GLib.Error e) {
                debug ("%s", e.message);
            }
        }
    }
}
