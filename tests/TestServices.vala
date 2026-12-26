/* The system service (Daemon) and the session's Pairing1, over private buses. The computer is a folder (TestHost),
 * `tailscale` is a script, and the two computers that pair are two loopback addresses. */
using Pairing;
using OculusLink;

[DBus (name = "org.freedesktop.PolicyKit1.Authority")]
public class FakeAuthority : Object {
    [DBus (visible = false)]
    public bool allow = true;
    [DBus (visible = false)]
    public GenericArray<string> asked = new GenericArray<string> ();

    public struct Subject {
        public string kind;
        public HashTable<string, Variant> details;
    }

    public struct Answer {
        public bool authorized;
        public bool challenge;
        public HashTable<string, string> details;
    }

    public Answer check_authorization (Subject subject, string action_id, HashTable<string, string> details,
                                       uint flags, string cancellation_id) throws GLib.Error {
        asked.add (action_id);
        return Answer () { authorized = allow, challenge = false, details = new HashTable<string, string> (str_hash, str_equal) };
    }
}

[DBus (name = "org.freedesktop.login1.Manager")]
public class FakeLogin : Object {
    public struct Session {
        public string id;
        public uint32 uid;
        public string user;
        public string seat;
        public ObjectPath path;
    }

    [DBus (visible = false)]
    public Session[] sessions = {};

    public Session[] list_sessions () throws GLib.Error {
        return sessions;
    }
}

[DBus (name = "org.freedesktop.login1.Session")]
public class FakeSession : Object {
    public string Type { owned get; set; default = "wayland"; }
    public bool LockedHint { get; set; default = false; }
}

[DBus (name = "org.freedesktop.systemd1.Manager")]
public class FakeSystemd : Object {
    [DBus (visible = false)]
    public GenericArray<string> calls = new GenericArray<string> ();
    public signal void unit_started ();

    public void start_unit (string name, string mode) throws GLib.Error {
        calls.add ("start " + name);
        unit_started ();
    }

    public void stop_unit (string name, string mode) throws GLib.Error {
        calls.add ("stop " + name);
    }
}

[DBus (name = "com.oculusdesktop.PairingViewer")]
public class FakeViewer : Object {
    [DBus (visible = false)]
    public bool broken = false;
    [DBus (visible = false)]
    public int stopped = 0;

    public void start (string computer, string address, string password, out string fingerprint) throws GLib.Error {
        if (broken) {
            throw new IOError.FAILED ("No screen");
        }
        fingerprint = "AA:BB";
    }

    public void stop_all () throws GLib.Error {
        stopped++;
    }
}

/* The system service as Pairing1 sees it */
[DBus (name = "com.oculusdesktop.PairingD1")]
public class FakePairingD : Object {
    public signal void changed ();
    [DBus (visible = false)]
    public string state = "{\"pairs\":[]}";

    public async string get_state () throws GLib.Error {
        return state;
    }

    public async bool reach (string pair_id) throws GLib.Error {
        return pair_id == "p1";
    }
}

/* The other computer: its own name in the tailnet, the same fake tailscaled */
class ShedNetwork : Object, Network {
    public TailnetNetwork real = new TailnetNetwork ();

    public async NetState state () throws GLib.Error {
        var net = new NetState () { running = true };
        net.self = new Peer () { id = "n-shed", name = "shed", ip = "127.0.0.2", user = "alex@example.com" };
        net.peers.add (new Peer () { id = "n-deck", name = "deck", ip = "127.0.0.1", user = "alex@example.com", online = true });
        return net;
    }

    public async Json.Object post (string address, string method, string body) throws GLib.Error {
        return yield real.post (address, method, body);
    }

    public async Json.Object call (string address, string link, string my_sign_secret, string peer_sign_key,
                                   string method, Json.Object? args = null) throws GLib.Error {
        return yield real.call (address, link, my_sign_secret, peer_sign_key, method, args);
    }

    public async string[] relays (NetState net) throws GLib.Error {
        return {};
    }

    public async void deposit (string relay, string body) throws GLib.Error {
    }

    public async Json.Object collect (string relay) throws GLib.Error {
        return new Json.Object ();
    }

    public async void acknowledge (string relay, string[] ids) throws GLib.Error {
    }
}

private TestDBus test_bus;
private string root;
/* The services' side of the bus, and the caller's */
private DBusConnection system_side;
private DBusConnection caller;
private uint[] objects;

private delegate bool Done ();

private void wait_for (Done done) {
    var deadline = get_monotonic_time () + 15 * TimeSpan.SECOND;
    while (!done ()) {
        assert_cmpint ((int) ((deadline - get_monotonic_time ()) / 1000), CompareOperator.GT, 0);
        MainContext.default ().iteration (false);
        Thread.usleep (1000);
    }
}

private DBusConnection connect_bus () {
    try {
        var connection = new DBusConnection.for_address_sync (test_bus.get_bus_address (),
            DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION);
        connection.exit_on_close = false;
        return connection;
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

private void own (string name) {
    try {
        system_side.call_sync ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                               new Variant ("(su)", name, 0), null, DBusCallFlags.NONE, -1);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

private void remove_tree (string path) {
    if (FileUtils.test (path, FileTest.IS_DIR) && !FileUtils.test (path, FileTest.IS_SYMLINK)) {
        try {
            var dir = Dir.open (path);
            unowned string? name;
            while ((name = dir.read_name ()) != null) {
                remove_tree (Path.build_filename (path, name));
            }
        } catch (FileError e) {
            error ("%s", e.message);
        }
    }
    assert_cmpint (FileUtils.remove (path), CompareOperator.EQ, 0);
}

private void set_up (void* fixture) {
    try {
        root = DirUtils.make_tmp ("pairing-services-XXXXXX");
    } catch (FileError e) {
        error ("%s", e.message);
    }
    system_side = connect_bus ();
    caller = connect_bus ();
    objects = {};
}

private void tear_down (void* fixture) {
    /* Also called for a case that a filtered run leaves out, which was never set up */
    if (system_side == null) {
        return;
    }
    try {
        foreach (var id in objects) {
            system_side.unregister_object (id);
        }
        system_side.close_sync ();
        caller.close_sync ();
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    system_side = null;
    caller = null;
    remove_tree (root);
}

/* A call made while this same loop serves it */
private Variant? call (string name, string path, string iface, string method, Variant? args, out string failure) {
    Variant? reply = null;
    string refused = "";
    var finished = false;
    caller.call.begin (name, path, iface, method, args, null, DBusCallFlags.NONE, 20000, null, (obj, res) => {
        try {
            reply = caller.call.end (res);
        } catch (GLib.Error e) {
            refused = e.message;
        }
        finished = true;
    });
    wait_for (() => finished);
    failure = refused;
    return reply;
}

private Variant? daemon_call (string method, Variant? args, out string failure) {
    return call ("com.oculusdesktop.PairingD1", "/com/oculusdesktop/PairingD1", "com.oculusdesktop.PairingD1", method,
                 args, out failure);
}

/* A daemon call that has to work */
private string daemon_text (string method, Variant? args = null) {
    string failure;
    var reply = daemon_call (method, args, out failure);
    assert_cmpstr (failure, CompareOperator.EQ, "");
    return reply.n_children () > 0 ? reply.get_child_value (0).get_string () : "";
}

private string daemon_refuses (string method, Variant? args = null) {
    string failure;
    daemon_call (method, args, out failure);
    assert_cmpstr (failure, CompareOperator.NE, "");
    return failure;
}

private Json.Object json (string text) {
    try {
        return parse_object (text);
    } catch (GLib.Error e) {
        error ("%s: %s", e.message, text);
    }
}

private Json.Object state () {
    return json (daemon_text ("GetState"));
}

private int count (string member) {
    return (int) state ().get_array_member (member).get_length ();
}

private Variant s (string value) {
    return new Variant ("(s)", value);
}

/* tailscaled as this computer ("deck") sees it. Calls on loopback all come from 127.0.0.1 whichever computer makes
 * them, so whois answers with the one the test says is calling. */
private const string TAILSCALE = """
case "$1" in
status) cat <<'END'
{"BackendState": "Running",
 "User": {"1": {"LoginName": "alex@example.com"}, "2": {"LoginName": "other@example.com"}},
 "Self": {"ID": "n-deck", "HostName": "deck", "UserID": 1, "TailscaleIPs": ["127.0.0.1"], "Online": true},
 "Peer": {
  "a": {"ID": "n-shed", "HostName": "shed", "UserID": 1, "TailscaleIPs": ["127.0.0.2"], "Online": true},
  "b": {"ID": "n-sleeper", "HostName": "sleeper", "UserID": 1, "TailscaleIPs": ["127.0.0.3"], "Online": false},
  "c": {"ID": "n-stranger", "HostName": "stranger", "UserID": 2, "TailscaleIPs": ["127.0.0.4"], "Online": true}}}
END
;;
whois) who=$(cat "$TEST_CALLER")
printf '{"Node": {"StableID": "n-%s", "ComputedName": "%s"}, "UserProfile": {"LoginName": "alex@example.com"}}\n' "$who" "$who"
;;
esac
""";

private void calling (string computer) {
    try {
        FileUtils.set_contents (Environment.get_variable ("TEST_CALLER"), computer);
    } catch (FileError e) {
        error ("%s", e.message);
    }
}

private void test_daemon () {
    var authority = new FakeAuthority ();
    try {
        objects += system_side.register_object ("/org/freedesktop/PolicyKit1/Authority", authority);
    } catch (IOError e) {
        error (e.message);
    }
    own ("org.freedesktop.PolicyKit1");

    var deck = new TestHost (Path.build_filename (root, "deck"), "deck");
    var shed_host = new TestHost (Path.build_filename (root, "shed"), "shed");
    DirUtils.create_with_parents (shed_host.root, 0700);
    var shed_network = new ShedNetwork ();
    var shed = new Engine (new Store (Path.build_filename (shed_host.root, "pairs.json")), shed_host, shed_network);
    var shed_server = new Server (shed, new Tailnet ());
    shed_server.listen ({ "127.0.0.2" });

    var daemon = new Daemon ();
    var ready = false;
    daemon.start.begin (system_side, Path.build_filename (root, "state"), deck, (obj, res) => {
        try {
            daemon.start.end (res);
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }
        ready = true;
    });
    wait_for (() => ready);
    try {
        objects += system_side.register_object ("/com/oculusdesktop/PairingD1", daemon);
    } catch (IOError e) {
        error (e.message);
    }
    own ("com.oculusdesktop.PairingD1");
    var changes = 0;
    daemon.changed.connect (() => changes++);

    var before = state ();
    assert_true (before.get_boolean_member ("tailscale"));
    assert_cmpstr (before.get_string_member ("self-name"), CompareOperator.EQ, "deck");
    assert_cmpstr (before.get_string_member ("account"), CompareOperator.EQ, "alex");
    assert_cmpstr (before.get_string_member ("eligible"), CompareOperator.EQ, "");

    /* Only the computer of the same Tailscale user that runs this service */
    var candidates = daemon_text ("GetCandidates");
    assert_true ("\"shed\"" in candidates);
    assert_false ("stranger" in candidates);
    assert_false ("sleeper" in candidates);

    daemon_refuses ("Pair", s ("n-sleeper"));
    authority.allow = false;
    assert_true ("Permission was not granted" in daemon_refuses ("Pair", s ("n-shed")));
    assert_cmpuint (shed.pending ().size, CompareOperator.EQ, 0);
    authority.allow = true;

    /* Started here and cancelled */
    calling ("deck");
    var started = json (daemon_text ("Pair", s ("n-shed")));
    var link = started.get_string_member ("link");
    assert_cmpstr (json (daemon_text ("GetPairing", s (link))).get_string_member ("state"), CompareOperator.EQ, "waiting");
    daemon_text ("CancelPairing", s (link));
    assert_cmpstr (json (daemon_text ("GetPairing", s (link))).get_string_member ("state"), CompareOperator.EQ, "failed");
    var declined = false;
    calling ("shed");
    shed.decline.begin (link, () => declined = true);
    wait_for (() => declined);

    /* Started here and accepted there */
    calling ("deck");
    started = json (daemon_text ("Pair", s ("n-shed")));
    link = started.get_string_member ("link");
    calling ("shed");
    var accepted = false;
    shed.accept.begin (link, "alex", started.get_string_member ("number"), (obj, res) => {
        try {
            shed.accept.end (res);
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }
        accepted = true;
    });
    wait_for (() => accepted && count ("pairs") == 1);
    assert_cmpint (changes, CompareOperator.GT, 0);
    assert_cmpstr (authority.asked[0], CompareOperator.EQ, "com.oculusdesktop.pairing.pair");
    assert_cmpstr (json (daemon_text ("GetPairing", s (link))).get_string_member ("state"), CompareOperator.EQ, "done");
    assert_cmpstr (json (daemon_text ("GetPairing", s ("nothing"))).get_string_member ("state"),
                   CompareOperator.EQ, "failed");
    var pair = state ().get_array_member ("pairs").get_object_element (0);
    assert_cmpstr (pair.get_string_member ("peer-name"), CompareOperator.EQ, "shed");
    assert_true (pair.get_boolean_member ("online"));

    /* What a pairing allows */
    calling ("deck");
    string failure;
    var reply = daemon_call ("Reach", s (link), out failure);
    assert_cmpstr (failure, CompareOperator.EQ, "");
    assert_true (reply.get_child_value (0).get_boolean ());
    assert_cmpstr (daemon_text ("GetPeerSudo", s (link)), CompareOperator.EQ, "none");
    shed_host.sudo = Sudo.State.PASSWORDLESS;
    assert_cmpstr (daemon_text ("GetPeerSudo", s (link)), CompareOperator.EQ, "passwordless");
    assert_cmpstr (daemon_text ("CallPeer", new Variant ("(sss)", link, "test-service", "42")),
                   CompareOperator.EQ, "{\"echo\":42}");
    assert_true ("Nothing on that computer" in daemon_refuses ("CallPeer", new Variant ("(sss)", link, "other", "1")));
    if (Posix.getuid () == 0) {
        assert_cmpstr (daemon_text ("CallPeerFor", new Variant ("(ssss)", "alex", link, "test-service", "7")),
                       CompareOperator.EQ, "{\"echo\":7}");
        daemon_refuses ("CallPeerFor", new Variant ("(ssss)", "someone", link, "test-service", "7"));
    } else {
        assert_true ("Permission was not granted" in
                     daemon_refuses ("CallPeerFor", new Variant ("(ssss)", "alex", link, "test-service", "7")));
    }
    assert_true ("3392" in daemon_text ("OpenDesktop", s (link)));
    assert_cmpuint (shed_host.desktops.size, CompareOperator.EQ, 1);
    daemon_text ("SetAllowDesktop", new Variant ("(sb)", link, false));
    assert_false (state ().get_array_member ("pairs").get_object_element (0).get_boolean_member ("allow-desktop"));
    daemon_refuses ("Reach", s ("not-mine"));

    daemon_text ("Unpair", s (link));
    assert_cmpint (count ("pairs"), CompareOperator.EQ, 0);
    wait_for (() => shed.store.pairs.size == 0);

    /* Asked from there: the number is checked, and no is an answer */
    daemon_refuses ("Accept", new Variant ("(ss)", "nothing", "000000"));
    foreach (var say_yes in new bool[] { false, true }) {
        Outgoing? outgoing = null;
        calling ("shed");
        shed.start.begin ("alex", new Peer () { id = "n-deck", name = "deck", ip = "127.0.0.1", user = "alex@example.com" },
                          (obj, res) => {
            try {
                outgoing = shed.start.end (res);
            } catch (GLib.Error e) {
                error ("%s", e.message);
            }
        });
        wait_for (() => outgoing != null && count ("requests") == 1);
        calling ("deck");
        if (say_yes) {
            daemon_text ("Accept", new Variant ("(ss)", outgoing.link, outgoing.number));
            assert_cmpint (count ("pairs"), CompareOperator.EQ, 1);
        } else {
            daemon_text ("Decline", s (outgoing.link));
            assert_cmpint (count ("requests"), CompareOperator.EQ, 0);
            assert_cmpint (count ("pairs"), CompareOperator.EQ, 0);
        }
    }

    daemon_text ("RegisterAgent");
    daemon_text ("DesktopEnded");
    shed_server.listen ({});
}

private void open_desktop (Desktop desktop, int uid, out string reply, out string failure) {
    string answer = "";
    string refused = "";
    var finished = false;
    desktop.open.begin (uid, "shed", "100.64.0.2", (obj, res) => {
        try {
            answer = desktop.open.end (res);
        } catch (GLib.Error e) {
            refused = e.message;
        }
        finished = true;
    });
    wait_for (() => finished);
    reply = answer;
    failure = refused;
}

private void test_desktop () {
    var login = new FakeLogin ();
    var session = new FakeSession ();
    var systemd = new FakeSystemd ();
    var viewer = new FakeViewer ();
    var uid = (int) Posix.getuid ();
    var desktop = new Desktop (system_side);
    try {
        objects += system_side.register_object ("/org/freedesktop/login1", login);
        objects += system_side.register_object ("/org/freedesktop/login1/session/s1", session);
        objects += system_side.register_object ("/org/freedesktop/systemd1", systemd);
        objects += system_side.register_object (Desktop.AGENT_PATH, viewer);
    } catch (IOError e) {
        error (e.message);
    }
    own ("org.freedesktop.login1");
    own ("org.freedesktop.systemd1");
    login.sessions = { FakeLogin.Session () {
        id = "1", uid = uid, user = "alex", seat = "seat0", path = new ObjectPath ("/org/freedesktop/login1/session/s1")
    } };

    string reply;
    string failure;

    /* Nobody signed in: an off-screen desktop is started, and its agent reports in */
    var name = system_side.unique_name;
    systemd.unit_started.connect (() => desktop.register_agent (uid, name));
    open_desktop (desktop, uid, out reply, out failure);
    assert_cmpstr (failure, CompareOperator.EQ, "");
    var details = json (reply);
    assert_cmpint ((int) details.get_int_member ("port"), CompareOperator.EQ, 3392);
    assert_cmpstr (details.get_string_member ("fingerprint"), CompareOperator.EQ, "AA:BB");
    assert_cmpuint (details.get_string_member ("password").length, CompareOperator.GT, 8);
    assert_cmpuint (systemd.calls.length, CompareOperator.EQ, 1);
    assert_true (systemd.calls[0].has_prefix ("start oculus-remote-desktop@"));

    /* Left alone: the desktop this started is stopped, once */
    var done = false;
    desktop.ended.begin (uid, () => done = true);
    wait_for (() => done);
    done = false;
    desktop.ended.begin (uid, () => done = true);
    wait_for (() => done);
    assert_cmpuint (systemd.calls.length, CompareOperator.EQ, 2);
    assert_true (systemd.calls[1].has_prefix ("stop "));

    session.LockedHint = true;
    open_desktop (desktop, uid, out reply, out failure);
    assert_true ("locked" in failure);
    session.LockedHint = false;

    viewer.broken = true;
    open_desktop (desktop, uid, out reply, out failure);
    assert_true ("could not be shared" in failure);
    viewer.broken = false;

    /* An agent that has gone is forgotten, and Unpair closes what is open */
    desktop.register_agent (uid, ":1.99999");
    open_desktop (desktop, uid, out reply, out failure);
    assert_cmpstr (failure, CompareOperator.EQ, "");
    done = false;
    desktop.close.begin (uid, () => done = true);
    wait_for (() => done);
    assert_cmpint (viewer.stopped, CompareOperator.EQ, 1);
    assert_true (systemd.calls[systemd.calls.length - 1].has_prefix ("stop "));
}

private Variant? pairing1 (out string failure, string method, Variant? args) {
    return call ("com.oculusdesktop.Pairing1", "/com/oculusdesktop/Pairing1", "com.oculusdesktop.Pairing1", method, args,
                 out failure);
}

private void test_pairing1 () {
    var daemon = new FakePairingD ();
    var services_dir = Path.build_filename (root, "services.d");
    DirUtils.create_with_parents (services_dir, 0700);
    try {
        FileUtils.set_contents (Path.build_filename (services_dir, "models.conf"),
                                "[Service]\nSocket=%t/oculus-models.sock\n");
        objects += system_side.register_object ("/com/oculusdesktop/PairingD1", daemon);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    own ("com.oculusdesktop.PairingD1");
    var channels = new Channels (Path.build_filename (root, "channels"), { "false" });
    var service = new Pairing1 (channels, new Services ({ services_dir }),
                                new AppPolicy (Path.build_filename (root, "apps.json")));
    try {
        objects += system_side.register_object ("/com/oculusdesktop/Pairing1", service);
    } catch (IOError e) {
        error (e.message);
    }
    own ("com.oculusdesktop.Pairing1");
    var changed = new GenericArray<string> ();
    service.peer_changed.connect ((peer) => changed.add (peer));

    daemon.state = """{"pairs":[{"id":"p1","peer-name":"shed","peer-account":"alex","alias":"shed","online":true},
                                {"id":"p2","peer-name":"attic","peer-account":"sam","alias":"attic","online":false}]}""";

    string failure;

    var listed = pairing1 (out failure, "Peers", null).get_child_value (0).get_string ();
    assert_true ("\"name\":\"shed\"" in listed.replace (" ", ""));
    assert_true ("\"account\":\"sam\"" in listed.replace (" ", ""));
    assert_false ("alias" in listed);
    assert_true (pairing1 (out failure, "Reach", s ("p1")).get_child_value (0).get_boolean ());
    assert_false (pairing1 (out failure, "Reach", s ("p2")).get_child_value (0).get_boolean ());
    assert_cmpstr (pairing1 (out failure, "Offered", null).get_child_value (0).get_strv ()[0], CompareOperator.EQ, "models");

    /* A channel only to a computer that is paired and on */
    var socket = pairing1 (out failure, "OpenChannel", new Variant ("(ss)", "p1", "models")).get_child_value (0).get_string ();
    assert_true (FileUtils.test (socket, FileTest.EXISTS));
    pairing1 (out failure, "OpenChannel", new Variant ("(ss)", "p2", "models"));
    assert_true ("not on" in failure);
    pairing1 (out failure, "OpenChannel", new Variant ("(ss)", "p9", "models"));
    assert_true ("not one of your paired" in failure);

    /* Settings (not an app in a sandbox) says which apps may */
    pairing1 (out failure, "SetApp", new Variant ("(ssb)", "p1", "org.example.Chat", true));
    assert_cmpstr (failure, CompareOperator.EQ, "");
    assert_true ("org.example.Chat" in pairing1 (out failure, "Apps", s ("p1")).get_child_value (0).get_string ());
    pairing1 (out failure, "SetApp", new Variant ("(ssb)", "p1", "org.example.Chat", false));
    assert_true ("false" in pairing1 (out failure, "Apps", s ("p1")).get_child_value (0).get_string ());

    /* Apps hear what changed: new, gone off, unpaired */
    daemon.changed ();
    wait_for (() => changed.length == 2);
    changed.remove_range (0, changed.length);
    daemon.state = """{"pairs":[{"id":"p1","peer-name":"shed","peer-account":"alex","alias":"shed","online":false}]}""";
    daemon.changed ();
    wait_for (() => changed.length == 2);
    assert_cmpstr (changed[0], CompareOperator.EQ, "p1");
    assert_cmpstr (changed[1], CompareOperator.EQ, "p2");
    channels.close_all ();
}

private void script (string directory, string name, string body) {
    try {
        var path = Path.build_filename (directory, name);
        FileUtils.set_contents (path, "#!/bin/sh\n" + body);
        FileUtils.chmod (path, 0700);
    } catch (FileError e) {
        error ("%s", e.message);
    }
}

int main (string[] args) {
    Test.init (ref args);
    assert_cmpint (Sodium.init (), CompareOperator.GE, 0);
    string bin;
    try {
        bin = DirUtils.make_tmp ("pairing-bin-XXXXXX");
        script (bin, "tailscale", TAILSCALE);
        Environment.set_variable ("TEST_CALLER", Path.build_filename (bin, "caller"), true);
        Environment.set_variable ("PATH", bin + ":" + Environment.get_variable ("PATH"), true);
    } catch (FileError e) {
        error ("%s", e.message);
    }
    /* The bus is a program of its own, which a package build need not have */
    if (Environment.find_program_in_path ("dbus-daemon") == null) {
        remove_tree (bin);
        return 77;
    }
    test_bus = new TestDBus (TestDBusFlags.NONE);
    test_bus.up ();
    Environment.set_variable ("DBUS_SYSTEM_BUS_ADDRESS", test_bus.get_bus_address (), true);

    var suite = new TestSuite ("services");
    suite.add (new TestCase ("daemon", set_up, (fixture) => test_daemon (), tear_down));
    suite.add (new TestCase ("desktop", set_up, (fixture) => test_desktop (), tear_down));
    suite.add (new TestCase ("pairing1", set_up, (fixture) => test_pairing1 (), tear_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    var result = Test.run ();
    test_bus.stop ();
    remove_tree (bin);
    return result;
}
