/* The named services that a paired computer may be given a channel to. Each is a file in services.d, installed by
 * the package that offers it:
 *
 *     [Service]
 *     Name=Models
 *     Socket=%t/oculus-models.sock
 *
 * `%t` is the account's runtime directory on the computer that serves it (/run/user/<uid>). Only these sockets can be
 * reached through a pairing; a service name is never turned into a path by anything but this file. */
namespace Pairing {
    public class Services : Object {
        public const string SYSTEM_DIR = "/usr/share/oculus-pairing/services.d";

        private string[] directories;

        public Services (string[] directories = { "/etc/oculus-pairing/services.d", SYSTEM_DIR }) {
            this.directories = directories;
        }

        /* A name is lower case letters, digits and dashes */
        public static bool valid_name (string name) {
            if (name.length == 0 || name.length > 40) {
                return false;
            }
            for (var i = 0; i < name.length; i++) {
                var c = name[i];
                if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
                    return false;
                }
            }
            return true;
        }

        public string[] names () {
            string[] found = {};
            foreach (var directory in directories) {
                try {
                    var dir = Dir.open (directory);
                    string? file;
                    while ((file = dir.read_name ()) != null) {
                        if (file.has_suffix (".conf")) {
                            var name = file.substring (0, file.length - 5);
                            if (valid_name (name) && !(name in found)) {
                                found += name;
                            }
                        }
                    }
                } catch (FileError e) {
                    // No such folder: nothing offered from it
                }
            }
            return found;
        }

        /* The path of the service's socket for the account whose runtime directory is `runtime`, or null if there
         * is no such service */
        public string? socket (string name, string runtime) {
            if (!valid_name (name)) {
                return null;
            }
            foreach (var directory in directories) {
                var file = new KeyFile ();
                try {
                    file.load_from_file (Path.build_filename (directory, name + ".conf"), KeyFileFlags.NONE);
                    var path = file.get_string ("Service", "Socket");
                    if (!path.has_prefix ("%t/") || ".." in path) {
                        continue;
                    }
                    return Path.build_filename (runtime, path.substring (3));
                } catch (GLib.Error e) {
                    continue;
                }
            }
            return null;
        }
    }
}
