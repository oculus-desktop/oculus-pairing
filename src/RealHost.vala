/* The computer itself: its accounts, its sshd and sudo. Runs as root. */
namespace Pairing {
    using OculusLink;

    public class RealHost : Object, Host {
        public const string REMOTE_ADMIN_GROUP = "oculus-remote-admin";
        public string family_links { get; set; default = "/var/lib/oculus-family/links.json"; }
        public Desktop? desktop { get; set; default = null; }

        private unowned Posix.Passwd entry (string account) throws GLib.Error {
            unowned Posix.Passwd? found = Posix.getpwnam (account);
            if (found == null) {
                throw new LinkError.INVALID ("No such account: %s".printf (account));
            }
            return found;
        }

        public string home_of (string account) throws GLib.Error {
            return entry (account).pw_dir;
        }

        public int uid_of (string account) throws GLib.Error {
            return (int) entry (account).pw_uid;
        }

        public int gid_of (string account) throws GLib.Error {
            return (int) entry (account).pw_gid;
        }

        public string account_of (int uid) throws GLib.Error {
            unowned Posix.Passwd? found = Posix.getpwuid ((Posix.uid_t) uid);
            if (found == null) {
                throw new LinkError.INVALID ("No such account");
            }
            return found.pw_name;
        }

        public string ineligible (string account) {
            unowned Posix.Passwd? found = Posix.getpwnam (account);
            if (found == null) {
                return dgettext (null, "No such account.");
            }
            // Ordinary accounts: 1000 up, including systemd-homed's 60001-60513, but not the reserved top of the range
            if (found.pw_uid < 1000 || found.pw_uid >= 65520) {
                return dgettext (null, "System accounts can't be paired.");
            }
            unowned Posix.Group? group = Posix.getgrnam (REMOTE_ADMIN_GROUP);
            if (group != null) {
                if (group.gr_gid == found.pw_gid) {
                    return dgettext (null, "A parent's remote account can't be paired.");
                }
                foreach (unowned var member in group.gr_mem) {
                    if (member == account) {
                        return dgettext (null, "A parent's remote account can't be paired.");
                    }
                }
            }
            if (supervised (account)) {
                return dgettext (null, "A parent has to allow pairing for this account.");
            }
            return "";
        }

        /* Accounts a parent supervises are the child's: they ask a parent first */
        private bool supervised (string account) {
            try {
                if (!FileUtils.test (family_links, FileTest.EXISTS)) {
                    return false;
                }
                string text;
                FileUtils.get_contents (family_links, out text);
                var root = parse_object (text);
                if (root.has_member ("links")) {
                    foreach (var element in root.get_array_member ("links").get_elements ()) {
                        var link = element.get_object ();
                        if (link.has_member ("parent") && link.get_boolean_member ("parent")
                            && account in strings (link, "users")) {
                            return true;
                        }
                    }
                }
            } catch (GLib.Error e) {
                // Not knowing is not a reason to let a child's account through
                return true;
            }
            return false;
        }

        public string[] host_keys () {
            string[] keys = {};
            foreach (var name in new string[] { "ssh_host_ed25519_key.pub" }) {
                try {
                    string text;
                    FileUtils.get_contents (Path.build_filename ("/etc/ssh", name), out text);
                    var parts = text.strip ().split (" ");
                    if (parts.length >= 2) {
                        keys += "%s %s".printf (parts[0], parts[1]);
                    }
                } catch (FileError e) {
                    warning ("No host key %s: %s", name, e.message);
                }
            }
            return keys;
        }

        private static async string run (string[] command) throws GLib.Error {
            var process = new Subprocess.newv (command, SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_PIPE);
            string? output, errors;
            yield process.communicate_utf8_async (null, null, out output, out errors);
            if (!process.get_successful ()) {
                throw new LinkError.FAILED ("%s: %s", Path.get_basename (command[0]), (errors ?? "").strip ());
            }
            return output ?? "";
        }

        public async string make_key (string account, string link) throws GLib.Error {
            var home = home_of (account);
            var uid = uid_of (account);
            var gid = gid_of (account);
            SshFiles.make_dir (SshFiles.pair_dir (home), uid, gid);
            var path = SshFiles.key_path (home, link);
            FileUtils.remove (path);
            yield run ({ "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", SshFiles.MARK + link, "-f", path });
            Posix.chown (path, uid, gid);
            Posix.chown (path + ".pub", uid, gid);
            string text;
            FileUtils.get_contents (path + ".pub", out text);
            return text.strip ();
        }

        public async Sudo.State sudo_state (string account) {
            try {
                return yield Sudo.of (account);
            } catch (GLib.Error e) {
                return Sudo.State.NO;
            }
        }

        private bool ssh_ready = false;

        /* sshd is the image's own (enabled by Fedora's preset); its defaults take public keys. Only host keys and running. */
        public async void enable_ssh () throws GLib.Error {
            if (!ssh_ready) {
                yield run ({ "ssh-keygen", "-A" });
                ssh_ready = true;
            }
            yield run ({ "systemctl", "enable", "--now", "sshd.service" });
        }

        public async string open_desktop (string account, string computer, string address) throws GLib.Error {
            if (desktop == null) {
                throw new LinkError.FAILED ("No desktop sharing");
            }
            return yield desktop.open (uid_of (account), computer, address);
        }

        public async void end_desktop (string account) {
            if (desktop != null) {
                try {
                    yield desktop.close (uid_of (account));
                } catch (GLib.Error e) {
                    debug ("%s", e.message);
                }
            }
        }

        public const string HANDLERS = "/usr/share/oculus-pairing/handlers.d";

        /* handlers.d/<service>.conf: [Handler] BusName= ObjectPath= Interface=; the program has Handle (account,
         * peer, payload) -> reply on the system bus, and decides for itself what to do */
        public async string call_service (string service, string account, string peer_name, string payload) throws GLib.Error {
            if (!Services.valid_name (service)) {
                throw new LinkError.INVALID ("Not a service");
            }
            var file = new KeyFile ();
            try {
                file.load_from_file (Path.build_filename (HANDLERS, service + ".conf"), KeyFileFlags.NONE);
            } catch (GLib.Error e) {
                throw new LinkError.REFUSED ("Nothing on that computer takes %s", service);
            }
            var bus = yield Bus.get (BusType.SYSTEM);
            var reply = yield bus.call (file.get_string ("Handler", "BusName"), file.get_string ("Handler", "ObjectPath"),
                                        file.get_string ("Handler", "Interface"), "Handle",
                                        new Variant ("(sss)", account, peer_name, payload), new VariantType ("(s)"),
                                        DBusCallFlags.NONE, 30000);
            string text;
            reply.get ("(s)", out text);
            return text;
        }
    }
}
