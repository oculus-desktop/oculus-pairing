/* A computer in a folder, for tests: homes under it, keys from the real ssh-keygen. */
namespace Pairing {
    using OculusLink;

    public class TestHost : Object, Host {
        public string root { get; construct; }
        public string[] keys = {};
        public Sudo.State sudo = Sudo.State.NO;
        public Gee.ArrayList<string> refused = new Gee.ArrayList<string> ();
        public int ssh_enabled = 0;
        public Gee.ArrayList<string> desktops = new Gee.ArrayList<string> ();
        public int ended = 0;
        public string desktop_refusal = "";

        public TestHost (string root, string keys_name) {
            Object (root: root);
            keys = { "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI%sHOSTKEYFORTESTING000000000000000000000".printf (keys_name) };
        }

        public string home_of (string account) throws GLib.Error {
            var home = Path.build_filename (root, "home", account);
            DirUtils.create_with_parents (home, 0755);
            return home;
        }

        public int uid_of (string account) throws GLib.Error {
            return -1;
        }

        public int gid_of (string account) throws GLib.Error {
            return -1;
        }

        public string account_of (int uid) throws GLib.Error {
            return "alex";
        }

        public string ineligible (string account) {
            return account in refused ? "Not this one" : "";
        }

        public string[] host_keys () {
            return keys;
        }

        public async string make_key (string account, string link) throws GLib.Error {
            var home = home_of (account);
            SshFiles.make_dir (SshFiles.pair_dir (home), -1, -1);
            var path = SshFiles.key_path (home, link);
            var process = new Subprocess (SubprocessFlags.STDOUT_SILENCE | SubprocessFlags.STDERR_SILENCE,
                                          "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "oculus-pair:" + link, "-f", path);
            yield process.wait_async ();
            string text;
            FileUtils.get_contents (path + ".pub", out text);
            return text.strip ();
        }

        public async Sudo.State sudo_state (string account) {
            return sudo;
        }

        public async void enable_ssh () throws GLib.Error {
            ssh_enabled++;
        }

        public async string open_desktop (string account, string computer, string address) throws GLib.Error {
            if (desktop_refusal != "") {
                throw new LinkError.REFUSED (desktop_refusal);
            }
            desktops.add ("%s from %s at %s".printf (account, computer, address));
            return "{\"port\":3392,\"username\":\"paired\",\"password\":\"%s\",\"fingerprint\":\"AA:BB\"}".printf (random_id ());
        }

        public async void end_desktop (string account) {
            ended++;
        }

        public Gee.ArrayList<string> service_calls = new Gee.ArrayList<string> ();

        public async string call_service (string service, string account, string peer_name, string payload) throws GLib.Error {
            if (service != "test-service") {
                throw new LinkError.REFUSED ("Nothing on that computer takes %s", service);
            }
            service_calls.add ("%s/%s/%s".printf (account, peer_name, payload));
            return "{\"echo\":%s}".printf (payload);
        }
    }
}
