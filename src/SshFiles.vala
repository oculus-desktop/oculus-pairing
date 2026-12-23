/* The files an account's SSH uses for one pairing: its key pair, who may sign in, who it trusts, and a name to
 * connect by. Everything is written for a home folder given, and removed again by the pairing's id alone. */
namespace Pairing.SshFiles {
    using OculusLink;

    public const string DIR = "oculus-pair";
    public const string MARK = "oculus-pair:";

    public string pair_dir (string home) {
        return Path.build_filename (home, ".ssh", DIR);
    }

    public string key_path (string home, string link) {
        return Path.build_filename (pair_dir (home), link);
    }

    public string known_hosts_path (string home) {
        return Path.build_filename (pair_dir (home), "known_hosts");
    }

    public string config_path (string home) {
        return Path.build_filename (home, ".ssh", "config.d", "oculus-pair");
    }

    /* A key as `authorized_keys` takes it: only from the tailnet, nothing forwarded, and named by the pairing */
    public string authorized_line (string public_key, string link) throws LinkError {
        var parts = public_key.strip ().split (" ");
        if ("\n" in public_key.strip () || parts.length < 2 || parts[0] != "ssh-ed25519" || !Regex.match_simple ("^[A-Za-z0-9+/=]+$", parts[1])
            || !Regex.match_simple ("^[0-9a-f]{8,64}$", link)) {
            throw new LinkError.INVALID ("Not an SSH key from a pairing");
        }
        return "from=\"%s\",no-agent-forwarding,no-X11-forwarding %s %s %s%s".printf (
            TAILNET_SOURCES, parts[0], parts[1], MARK, link);
    }

    /* Host keys as `known_hosts` takes them for a name; only ones sshd makes are accepted */
    public string known_host_lines (string alias, string[] host_keys) throws LinkError {
        var text = new StringBuilder ();
        foreach (unowned var key in host_keys) {
            var parts = key.strip ().split (" ");
            if ("\n" in key.strip () || parts.length < 2 || !Regex.match_simple ("^(ssh-ed25519|ecdsa-sha2-nistp[0-9]+|ssh-rsa)$", parts[0])
                || !Regex.match_simple ("^[A-Za-z0-9+/=]+$", parts[1])) {
                throw new LinkError.INVALID ("Not an SSH host key");
            }
            text.append ("%s %s %s %s%s\n".printf (alias, parts[0], parts[1], MARK, alias));
        }
        return text.str;
    }

    public void make_dir (string path, int uid, int gid) throws GLib.Error {
        if (!FileUtils.test (path, FileTest.IS_DIR)) {
            make_dir (Path.get_dirname (path), uid, gid);
            DirUtils.create (path, 0700);
            own (path, uid, gid);
        }
    }

    private void own (string path, int uid, int gid) {
        if (uid >= 0) {
            Posix.chown (path, uid, gid);
        }
    }

    private string read (string path) {
        string text;
        try {
            if (FileUtils.get_contents (path, out text)) {
                return text;
            }
        } catch (FileError e) {
        }
        return "";
    }

    private void write (string path, string text, int mode, int uid, int gid) throws GLib.Error {
        make_dir (Path.get_dirname (path), uid, gid);
        FileUtils.set_contents_full (path, text, -1, FileSetContentsFlags.CONSISTENT, mode);
        own (path, uid, gid);
    }

    private string drop_lines (string text, string tag) {
        var kept = new StringBuilder ();
        foreach (var line in text.split ("\n")) {
            if (line != "" && !line.has_suffix (" " + MARK + tag)) {
                kept.append (line).append_c ('\n');
            }
        }
        return kept.str;
    }

    /* Lets the peer's key sign in to this account, once for the pairing */
    public void allow (string home, int uid, int gid, string link, string peer_public_key) throws GLib.Error {
        var path = Path.build_filename (home, ".ssh", "authorized_keys");
        var text = drop_lines (read (path), link) + authorized_line (peer_public_key, link) + "\n";
        write (path, text, 0600, uid, gid);
    }

    /* Trusts the peer's host keys under `alias`, and nothing else for that name */
    public void trust_host (string home, int uid, int gid, string link, string alias, string[] host_keys) throws GLib.Error {
        var path = known_hosts_path (home);
        var text = drop_lines (read (path), alias) + known_host_lines (alias, host_keys);
        write (path, text, 0600, uid, gid);
        // So that removing the pairing finds them by its id as well as by the name
        write (Path.build_filename (pair_dir (home), link + ".alias"), alias, 0600, uid, gid);
    }

    /* `ssh <alias>` goes to the peer, as its account, with this pairing's key, checking the pinned host key only */
    public void name_host (string home, int uid, int gid, string link, string alias, string host_name,
                           string peer_account) throws GLib.Error {
        var path = config_path (home);
        var text = drop_blocks (read (path), link);
        text += "# %s%s\nHost %s\n    HostName %s\n    User %s\n    IdentityFile %s\n    IdentitiesOnly yes\n"
              .printf (MARK, link, alias, host_name, peer_account, key_path (home, link))
              + "    UserKnownHostsFile %s\n    StrictHostKeyChecking yes\n    HostKeyAlias %s\n    PasswordAuthentication no\n"
              .printf (known_hosts_path (home), alias);
        write (path, text, 0600, uid, gid);

        // The user's own ssh_config has to read it
        var main_path = Path.build_filename (home, ".ssh", "config");
        var main_text = read (main_path);
        var include = "Include " + config_path (home);
        if (!(include in main_text)) {
            write (main_path, include + "\n" + main_text, 0600, uid, gid);
        }
    }

    private string drop_blocks (string text, string link) {
        var kept = new StringBuilder ();
        var skipping = false;
        foreach (var line in text.split ("\n")) {
            if (line.has_prefix ("# " + MARK)) {
                skipping = line == "# " + MARK + link;
            }
            if (!skipping && line != "") {
                kept.append (line).append_c ('\n');
            }
        }
        return kept.str;
    }

    /* Rewrites a file that is already there, keeping whose it is. Run as root, so a plain write would hand the
     * account's own authorized_keys or ssh config to root, and ssh and sshd refuse files that are not the account's. */
    private void rewrite (string path, string text) throws GLib.Error {
        Posix.Stat info;
        var have = Posix.stat (path, out info) == 0;
        FileUtils.set_contents_full (path, text, -1, FileSetContentsFlags.CONSISTENT, 0600);
        if (have) {
            Posix.chown (path, info.st_uid, info.st_gid);
        }
    }

    /* Everything written for the pairing: the key pair, the line, the host keys and the name */
    public void remove (string home, string link) {
        try {
            var auth = Path.build_filename (home, ".ssh", "authorized_keys");
            if (FileUtils.test (auth, FileTest.EXISTS)) {
                rewrite (auth, drop_lines (read (auth), link));
            }
            var alias_file = Path.build_filename (pair_dir (home), link + ".alias");
            var alias = read (alias_file).strip ();
            if (alias != "") {
                var known = known_hosts_path (home);
                rewrite (known, drop_lines (read (known), alias));
            }
            if (FileUtils.test (config_path (home), FileTest.EXISTS)) {
                rewrite (config_path (home), drop_blocks (read (config_path (home)), link));
            }
        } catch (GLib.Error e) {
            warning ("Could not clean up SSH for %s: %s", link, e.message);
        }
        foreach (var name in new string[] { link, link + ".pub", link + ".alias" }) {
            FileUtils.remove (Path.build_filename (pair_dir (home), name));
        }
    }
}
