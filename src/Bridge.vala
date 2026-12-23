/* oculus-pairing-bridge SERVICE: run on this computer by a paired one over SSH. Connects standard input and output
 * to the named service's socket, so that the other computer's program can talk to it as if it were here. It is run as
 * the paired account and can only do what that account can; the list of services keeps it to the ones offered. */
namespace Pairing {
    public int run_bridge (string name, Services services, string runtime) {
        var path = services.socket (name, runtime);
        if (path == null) {
            stderr.printf ("No such service: %s\n", name);
            return 2;
        }
        var loop = new MainLoop ();
        var status = 0;
        try {
            var client = new SocketClient ();
            var connection = client.connect (new UnixSocketAddress (path));
            var input = new UnixInputStream (0, false);
            var output = new UnixOutputStream (1, false);
            var pending = 2;
            var upstream = connection.output_stream;
            upstream.splice_async.begin (input, OutputStreamSpliceFlags.NONE,
                                         Priority.DEFAULT, null, (obj, res) => {
                try {
                    upstream.splice_async.end (res);
                    // Nothing more to send, but the service may still be answering: a half-close
                    connection.socket.shutdown (false, true);
                } catch (GLib.Error e) {
                    status = 1;
                }
                if (--pending == 0) {
                    loop.quit ();
                }
            });
            output.splice_async.begin (connection.input_stream, OutputStreamSpliceFlags.CLOSE_TARGET, Priority.DEFAULT,
                                       null, (obj, res) => {
                try {
                    output.splice_async.end (res);
                } catch (GLib.Error e) {
                    status = 1;
                }
                // The service has hung up: nothing more is coming
                loop.quit ();
            });
            loop.run ();
        } catch (GLib.Error e) {
            stderr.printf ("Could not reach %s: %s\n", name, e.message);
            return 1;
        }
        return status;
    }
}

int main (string[] args) {
    // Only for tests: where the list of services is
    if (args.length == 4 && args[1] == "--services") {
        return Pairing.run_bridge (args[3], new Pairing.Services ({ args[2] }), Environment.get_user_runtime_dir ());
    }
    if (args.length != 2) {
        stderr.printf ("Usage: oculus-pairing-bridge SERVICE\n");
        return 2;
    }
    return Pairing.run_bridge (args[1], new Pairing.Services (), Environment.get_user_runtime_dir ());
}
