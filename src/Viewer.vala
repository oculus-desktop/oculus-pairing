/* Another of the person's computers using this account's desktop. The system service asks for it here, and the screen
 * sharing server is started a second time beside the user's own, with a password that only this connection gets and
 * an address that only the paired computer has. The person at this computer is told for as long as it is connected,
 * with a button to disconnect. In an off-screen desktop (nobody is at the screen) the session ends a while after the
 * other computer leaves. Nothing is stored: the certificate lives in the session's runtime folder, the password only
 * in the server's memory. */
namespace Pairing {
    using OculusLink;

    [DBus (name = "com.oculusdesktop.PairingViewer")]
    public class Viewer : Object {
        private const string SERVER = "/usr/libexec/gnome-remote-desktop-daemon";
        private const string NOTIFICATION = "desktop-in-use";
        /* How long an off-screen desktop waits for its owner to come back, with what they had open */
        private const int LINGER = 300;

        /* The off-screen desktop is done with */
        public signal void abandoned ();

        private unowned Application application;
        private Subprocess? server = null;
        private uint deadline = 0;
        private uint lingering = 0;

        public Viewer (Application application) {
            this.application = application;
        }

        /* `address` is the paired computer's on the tailnet: nothing else is let in. Returns the certificate's
         * fingerprint once the server takes connections. Only the system can call this
         * (com.oculusdesktop.PairingD1.conf). */
        public async void start (string computer, string address, string password, out string fingerprint) throws GLib.Error {
            stop ();
            cancel_linger ();

            var directory = Path.build_filename (Environment.get_user_runtime_dir (), "oculus-pairing");
            DirUtils.create_with_parents (directory, 0700);
            var cert = Path.build_filename (directory, "tls.crt");
            var key = Path.build_filename (directory, "tls.key");
            var openssl = new Subprocess (
                SubprocessFlags.STDERR_SILENCE,
                "openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "2",
                "-subj", "/CN=%s".printf (Environment.get_host_name ()), "-keyout", key, "-out", cert
            );
            yield openssl.wait_check_async ();
            fingerprint = fingerprint_of (cert);

            var launcher = new SubprocessLauncher (SubprocessFlags.STDIN_PIPE | SubprocessFlags.STDOUT_PIPE);
            launcher.setenv ("OCULUS_ASSIST_CERT", cert, true);
            launcher.setenv ("OCULUS_ASSIST_KEY", key, true);
            launcher.setenv ("OCULUS_ASSIST_PEER", address, true);
            launcher.setenv ("OCULUS_ASSIST_CONTROL", "1", true);
            var started = launcher.spawnv ({ SERVER, "--oculus-assist", "--rdp-port", DESKTOP_PORT.to_string () });
            server = started;
            // Not on the command line, where every account could read it
            var input = started.get_stdin_pipe ();
            yield input.write_all_async ("paired\n%s\n".printf (password).data, Priority.DEFAULT, null, null);
            yield input.close_async ();

            var output = new DataInputStream (started.get_stdout_pipe ());
            give_up_after (15);
            string? line;
            while ((line = yield output.read_line_async ()) != null && line != "ready") {}
            if (line == null || server != started) {
                finish (started);
                throw new IOError.FAILED (_("The desktop could not be shared."));
            }

            // For the other computer to connect
            give_up_after (60);
            follow.begin (started, output, computer);
        }

        private async void follow (Subprocess started, DataInputStream output, string computer) {
            try {
                string? line;
                while ((line = yield output.read_line_async ()) != null && server == started) {
                    if (line == "connected") {
                        cancel_deadline ();
                        var notification = new Notification (_("%s is using this computer").printf (computer));
                        notification.set_body (_("It can see and control this desktop until you disconnect it."));
                        notification.set_priority (NotificationPriority.URGENT);
                        notification.add_button (_("Disconnect"), "app.disconnect");
                        application.send_notification (NOTIFICATION, notification);
                    } else if (line == "disconnected") {
                        break;
                    }
                }
            } catch (GLib.Error e) {
                debug ("%s", e.message);
            }
            finish (started);
        }

        /* The other computer has left, or never came, unless another connection has taken over since */
        private void finish (Subprocess started) {
            if (server != started) {
                return;
            }
            stop ();
            lingering = Timeout.add_seconds (LINGER, () => {
                lingering = 0;
                abandoned ();
                return Source.REMOVE;
            });
        }

        private void cancel_linger () {
            if (lingering != 0) {
                Source.remove (lingering);
                lingering = 0;
            }
        }

        /* The person at this computer, or Unpair, or the switch in the pairing */
        public void stop_all () {
            stop ();
        }

        private void stop () {
            cancel_deadline ();
            if (server != null) {
                server.force_exit ();
                server = null;
                application.withdraw_notification (NOTIFICATION);
            }
        }

        private void give_up_after (int seconds) {
            cancel_deadline ();
            deadline = Timeout.add_seconds (seconds, () => {
                deadline = 0;
                finish (server);
                return Source.REMOVE;
            });
        }

        private void cancel_deadline () {
            if (deadline != 0) {
                Source.remove (deadline);
                deadline = 0;
            }
        }

        /* As FreeRDP's /cert:fingerprint takes it */
        private static string fingerprint_of (string path) throws GLib.Error {
            string pem;
            FileUtils.get_contents (path, out pem);
            var start = pem.index_of ("-----BEGIN CERTIFICATE-----");
            var end = pem.index_of ("-----END CERTIFICATE-----");
            if (start < 0 || end < start) {
                throw new IOError.INVALID_DATA ("No certificate");
            }
            start += "-----BEGIN CERTIFICATE-----".length;
            var der = Base64.decode (pem.substring (start, end - start).replace ("\n", "").replace ("\r", ""));
            var hex = Checksum.compute_for_data (ChecksumType.SHA256, der);
            var pairs = new StringBuilder ();
            for (int i = 0; i < hex.length; i += 2) {
                if (i > 0) {
                    pairs.append_c (':');
                }
                pairs.append (hex.substring (i, 2));
            }
            return pairs.str;
        }
    }
}
