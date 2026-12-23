/* Whether an account can use sudo on its own computer without a password, as the computer is set up now. Nothing is
 * ever written to sudoers: asking again after the setup changes gives the new answer. */
namespace Pairing.Sudo {
    public enum State {
        /* The account is not allowed to use sudo */
        NO,
        /* sudo asks for the account's password */
        PASSWORD,
        /* sudo, for anything, asks for nothing */
        PASSWORDLESS;

        public string to_text () {
            switch (this) {
                case PASSWORDLESS:
                    return "passwordless";
                case PASSWORD:
                    return "password";
                default:
                    return "none";
            }
        }

        public static State parse (string text) {
            switch (text) {
                case "passwordless":
                    return PASSWORDLESS;
                case "password":
                    return PASSWORD;
                default:
                    return NO;
            }
        }
    }

    /* What `sudo -n -l -U account` printed, as run by root */
    public State parse (string listing) {
        var state = State.NO;
        var in_commands = false;
        foreach (var raw in listing.split ("\n")) {
            var line = raw.strip ();
            if (line.has_prefix ("User ") && "may run the following commands" in line) {
                in_commands = true;
                continue;
            }
            if (!in_commands || !line.has_prefix ("(")) {
                continue;
            }
            // "(ALL : ALL) ALL" or "(ALL) NOPASSWD: ALL"
            var rest = line[line.index_of (")") + 1:].strip ();
            var passwordless = rest.has_prefix ("NOPASSWD:");
            while (rest.has_prefix ("NOPASSWD:") || rest.has_prefix ("PASSWD:") || rest.has_prefix ("SETENV:")
                   || rest.has_prefix ("NOSETENV:") || rest.has_prefix ("LOG_INPUT:") || rest.has_prefix ("NOLOG_INPUT:")) {
                var colon = rest.index_of (":");
                if (rest.has_prefix ("PASSWD:")) {
                    passwordless = false;
                } else if (rest.has_prefix ("NOPASSWD:")) {
                    passwordless = true;
                }
                rest = rest[colon + 1:].strip ();
            }
            // Only a rule for every command counts: a rule for one program is not "sudo works"
            if (rest == "ALL") {
                if (passwordless) {
                    return State.PASSWORDLESS;
                }
                state = State.PASSWORD;
            }
        }
        return state;
    }

    public async State of (string account) throws GLib.Error {
        var process = new Subprocess (SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_SILENCE,
                                      "sudo", "-n", "-l", "-U", account);
        string? output;
        yield process.communicate_utf8_async (null, null, out output, null);
        return parse (output ?? "");
    }
}
