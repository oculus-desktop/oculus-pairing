/* Services (the list and its path rules) and Channels (a socket here that leads, through "ssh", to a socket there).
 * `ssh` is replaced by a program that runs the remote command on this computer, so the whole path is exercised
 * except the network: listener -> subprocess -> oculus-pairing-bridge -> the service's socket. */
using Pairing;

void remove_tree (string path) {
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

// The folder of the case that is running
string case_folder;

void set_up (void* fixture) {
    try {
        case_folder = DirUtils.make_tmp ("pairing-channels-XXXXXX");
    } catch (FileError e) {
        error ("%s", e.message);
    }
}

void tear_down (void* fixture) {
    remove_tree (case_folder);
}

string temp_dir () {
    var folder = DirUtils.mkdtemp (Path.build_filename (case_folder, "XXXXXX"));
    assert_nonnull (folder);
    return folder;
}

void test_services () throws GLib.Error {
    var dir = temp_dir ();
    FileUtils.set_contents (Path.build_filename (dir, "models.conf"), "[Service]\nName=Models\nSocket=%t/oculus-models/api.sock\n");
    FileUtils.set_contents (Path.build_filename (dir, "evil.conf"), "[Service]\nSocket=/etc/shadow\n");
    FileUtils.set_contents (Path.build_filename (dir, "up.conf"), "[Service]\nSocket=%t/../../etc/shadow\n");
    FileUtils.set_contents (Path.build_filename (dir, "Bad Name.conf"), "[Service]\nSocket=%t/x\n");
    var services = new Services ({ dir });
    assert_cmpstr (services.socket ("models", "/run/user/1000"), CompareOperator.EQ, "/run/user/1000/oculus-models/api.sock");
    assert_null (services.socket ("evil", "/run/user/1000"));
    assert_null (services.socket ("up", "/run/user/1000"));
    assert_null (services.socket ("../models", "/run/user/1000"));
    assert_null (services.socket ("nothing", "/run/user/1000"));
    var names = services.names ();
    assert_cmpint (names.length, CompareOperator.EQ, 3);
    assert_true (!("Bad Name" in names));
}

void test_channel () throws GLib.Error {
    var runtime = temp_dir ();
    var remote = Path.build_filename (runtime, "oculus-models");
    DirUtils.create_with_parents (remote, 0700);
    var services_dir = temp_dir ();
    FileUtils.set_contents (Path.build_filename (services_dir, "models.conf"), "[Service]\nSocket=%t/oculus-models/api.sock\n");

    // The "service": answers a line with the line in capitals
    var server = new SocketService ();
    server.add_address (new UnixSocketAddress (Path.build_filename (remote, "api.sock")), SocketType.STREAM,
                        SocketProtocol.DEFAULT, null, null);
    server.incoming.connect ((connection) => {
        serve.begin (connection);
        return true;
    });
    server.start ();

    // The "ssh": drops its options and the alias, runs the bridge here
    var bridge = Environment.get_variable ("TEST_BRIDGE");
    var script = Path.build_filename (temp_dir (), "ssh");
    FileUtils.set_contents (script, "#!/bin/sh\nexec env XDG_RUNTIME_DIR=%s %s --services %s \"$5\"\n".printf (
        runtime, bridge, services_dir), -1);
    FileUtils.chmod (script, 0700);

    var channels = new Channels (Path.build_filename (temp_dir (), "channels"), { script, "-o", "X" });
    var path = channels.open ("den-laptop", "models");
    assert_true (FileUtils.test (path, FileTest.EXISTS));
    // Opening again is the same socket
    assert_cmpstr (channels.open ("den-laptop", "models"), CompareOperator.EQ, path);

    var loop = new MainLoop ();
    var reply = "";
    talk.begin (path, "hello\n", (obj, res) => {
        reply = talk.end (res);
        loop.quit ();
    });
    Timeout.add_seconds (10, () => { loop.quit (); return Source.REMOVE; });
    loop.run ();
    assert_cmpstr (reply, CompareOperator.EQ, "HELLO\n");

    // Two at once are two connections
    var both = 0;
    for (var i = 0; i < 2; i++) {
        talk.begin (path, "n%d\n".printf (i), (obj, res) => {
            if (talk.end (res).has_prefix ("N")) {
                both++;
            }
            if (both == 2) {
                loop.quit ();
            }
        });
    }
    Timeout.add_seconds (10, () => { loop.quit (); return Source.REMOVE; });
    loop.run ();
    assert_cmpint (both, CompareOperator.EQ, 2);

    // Names that are not services or computers are refused
    try {
        channels.open ("den-laptop", "../models");
        assert_not_reached ();
    } catch (IOError e) {
    }
    try {
        channels.open ("a b", "models");
        assert_not_reached ();
    } catch (IOError e) {
    }
    // Unpair closes the socket's listener
    channels.close ("den-laptop");
    Timeout.add (300, () => { loop.quit (); return Source.REMOVE; });
    loop.run ();
}

async string talk (string path, string line) {
    try {
        var connection = new SocketClient ().connect (new UnixSocketAddress (path));
        yield connection.output_stream.write_all_async (line.data, Priority.DEFAULT, null, null);
        var input = new DataInputStream (connection.input_stream);
        var answer = yield input.read_line_async ();
        connection.close ();
        return (answer ?? "") + "\n";
    } catch (GLib.Error e) {
        return "error: " + e.message;
    }
}

async void serve (SocketConnection connection) {
    try {
        var input = new DataInputStream (connection.input_stream);
        var line = yield input.read_line_async ();
        if (line != null) {
            yield connection.output_stream.write_all_async ((line.up () + "\n").data, Priority.DEFAULT, null, null);
        }
        connection.close ();
    } catch (GLib.Error e) {
        debug ("%s", e.message);
    }
}

void test_policy () throws GLib.Error {
    var dir = temp_dir ();
    var path = Path.build_filename (dir, "apps.json");
    var policy = new AppPolicy (path);
    // A program of the system is trusted; an app from Flatpak is not until allowed
    assert_true (policy.allows ("p1", ""));
    assert_false (policy.allows ("p1", "org.example.Chat"));
    policy.asked ("p1", "org.example.Chat");
    assert_false (policy.allows ("p1", "org.example.Chat"));
    assert_true ("org.example.Chat" in policy.to_json_for ("p1"));
    assert_true ("\"allowed\":false" in policy.to_json_for ("p1"));
    policy.set_allowed ("p1", "org.example.Chat", true);
    assert_true (policy.allows ("p1", "org.example.Chat"));
    // Only for that computer
    assert_false (policy.allows ("p2", "org.example.Chat"));
    // Kept
    var again = new AppPolicy (path);
    assert_true (again.allows ("p1", "org.example.Chat"));
    // Asking again does not undo a yes
    again.asked ("p1", "org.example.Chat");
    assert_true (again.allows ("p1", "org.example.Chat"));
    again.set_allowed ("p1", "org.example.Chat", false);
    assert_false (again.allows ("p1", "org.example.Chat"));
    again.forget_peer ("p1");
    assert_cmpstr (again.to_json_for ("p1"), CompareOperator.EQ, "[]");
}

int main (string[] args) {
    Test.init (ref args);
    var suite = new TestSuite ("channels");
    suite.add (new TestCase ("services", set_up, (fixture) => {
        try { test_services (); } catch (GLib.Error e) { error ("%s", e.message); }
    }, tear_down));
    suite.add (new TestCase ("policy", set_up, (fixture) => {
        try { test_policy (); } catch (GLib.Error e) { error ("%s", e.message); }
    }, tear_down));
    suite.add (new TestCase ("channel", set_up, (fixture) => {
        try { test_channel (); } catch (GLib.Error e) { error ("%s", e.message); }
    }, tear_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    return Test.run ();
}
