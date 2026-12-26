using Pairing;
using OculusLink;

async void t_handshake () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    var requested = 0;
    shed.engine.request_received.connect (() => { requested++; });

    var pair = yield full_pairing (deck, shed);
    assert_cmpint (requested, CompareOperator.EQ, 1);
    assert_nonnull (pair);
    assert_cmpint (deck.store.pairs.size, CompareOperator.EQ, 1);
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 1);
    var a = deck.store.pairs[0];
    var b = shed.store.pairs[0];
    assert_cmpstr (a.id, CompareOperator.EQ, b.id);
    // Each knows the other's keys, and they differ per pairing
    assert_cmpstr (a.peer_sign_key, CompareOperator.EQ, b.my_sign_public);
    assert_cmpstr (b.peer_sign_key, CompareOperator.EQ, a.my_sign_public);
    assert_cmpstr (a.alias, CompareOperator.EQ, "shed");

    // The shed lets the deck's key in, from the tailnet only
    var deck_home = deck.host.home_of ("alex");
    var shed_home = shed.host.home_of ("alex");
    var shed_auth = read_file (Path.build_filename (shed_home, ".ssh", "authorized_keys"));
    var deck_pub = read_file (SshFiles.key_path (deck_home, a.id) + ".pub").split (" ")[1];
    assert_true (deck_pub in shed_auth);
    assert_true (shed_auth.has_prefix ("from=\"100.64.0.0/10,fd7a:115c:a1e0::/48\""));
    assert_true (shed_auth.strip ().has_suffix ("oculus-pair:" + a.id));
    // ... and the other way
    var shed_pub = read_file (SshFiles.key_path (shed_home, a.id) + ".pub").split (" ")[1];
    assert_true (shed_pub in read_file (Path.build_filename (deck_home, ".ssh", "authorized_keys")));

    // The host key came from the exchange and is the only one trusted for the name
    var known = read_file (SshFiles.known_hosts_path (deck_home));
    assert_true (known.has_prefix ("shed ssh-ed25519 "));
    assert_true (shed.host.keys[0].split (" ")[1] in known);
    var config = read_file (SshFiles.config_path (deck_home));
    assert_true ("Host shed" in config);
    assert_true ("StrictHostKeyChecking yes" in config);
    assert_true ("HostName shed.tail1234.ts.net" in config);
    assert_true ("Include " + SshFiles.config_path (deck_home) in read_file (Path.build_filename (deck_home, ".ssh", "config")));
    assert_cmpint (deck.host.ssh_enabled, CompareOperator.GT, 0);
    assert_cmpint (shed.host.ssh_enabled, CompareOperator.GT, 0);

    // Saved, and read back
    var again = new Store (deck.store.path);
    again.load ();
    assert_cmpint (again.pairs.size, CompareOperator.EQ, 1);
    assert_cmpstr (again.pairs[0].my_sign_secret, CompareOperator.EQ, a.my_sign_secret);
    Posix.Stat info;
    Posix.stat (deck.store.path, out info);
    assert_cmpuint ((uint) (info.st_mode & 0777), CompareOperator.EQ, 0600);

    // And it works
    assert_true (yield deck.engine.reach (a.id));
}

async void t_wrong_number () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    var started = yield deck.engine.start ("alex", shed.identity);
    var wrong = started.number == "000000" ? "111111" : "000000";
    for (var i = 0; i < MAX_NUMBER_TRIES; i++) {
        try {
            yield shed.engine.accept (started.link, "alex", wrong);
            assert_not_reached ();
        } catch (LinkError e) {
            assert_true (e is LinkError.REFUSED);
        }
    }
    // Cancelled after the third try: even the right number no longer works
    try {
        yield shed.engine.accept (started.link, "alex", started.number);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 0);
    // The deck's half is cleaned up when it gives up, leaving no keys behind
    deck.engine.cancel (started.link);
    assert_false (FileUtils.test (SshFiles.key_path (deck.host.home_of ("alex"), started.link), FileTest.EXISTS));
}

async void t_other_user () throws GLib.Error {
    Node deck, shed;
    var all = pair_of_computers (out deck, out shed);
    var stranger = make_node ("stranger", "someone-else@example.com", "100.64.0.9", all);

    // Asking somebody else's computer is refused before anything is sent
    try {
        yield deck.engine.start ("alex", stranger.identity);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    // And a request from another user is refused by the computer asked
    var body = "{\"version\":1,\"link\":\"0123456789abcdef\",\"account\":\"x\",\"name\":\"n\",\"sign-key\":\"k\","
             + "\"nonce\":\"%s\",\"ssh-key\":\"ssh-ed25519 AAAA\",\"host-keys\":[\"ssh-ed25519 AAAA\"]}".printf (random_id ());
    string? key;
    string nonce;
    try {
        yield shed.engine.handle ("/v1/pair-account", "POST", stranger.identity, body, "", out key, out nonce);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    assert_cmpint (shed.engine.pending ().size, CompareOperator.EQ, 0);
}

async void t_replay () throws GLib.Error {
    Node deck, shed;
    var all = pair_of_computers (out deck, out shed);
    yield full_pairing (deck, shed);
    var pair = deck.store.pairs[0];

    var nonce = random_id ();
    var body = request_body (pair.id, "ping", unix_now (), nonce);
    var signature = sign (body, pair.my_sign_secret);
    string? key;
    string reply_nonce;
    yield shed.engine.handle ("/v1/ping", "POST", deck.identity, body, signature, out key, out reply_nonce);
    assert_nonnull (key);
    try {
        yield shed.engine.handle ("/v1/ping", "POST", deck.identity, body, signature, out key, out reply_nonce);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }

    // Signed with someone else's key
    var other = KeyPair.signing ();
    var forged = request_body (pair.id, "ping", unix_now (), random_id ());
    try {
        yield shed.engine.handle ("/v1/ping", "POST", deck.identity, forged, sign (forged, other.secret_key),
                                  out key, out reply_nonce);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    // The right key, from another computer on the tailnet
    var third = make_node ("third", "alex@example.com", "100.64.0.3", all);
    var fresh = request_body (pair.id, "ping", unix_now (), random_id ());
    try {
        yield shed.engine.handle ("/v1/ping", "POST", third.identity, fresh, sign (fresh, pair.my_sign_secret),
                                  out key, out reply_nonce);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    // Too old
    var old = request_body (pair.id, "ping", unix_now () - 2 * MAX_CLOCK_SKEW, random_id ());
    try {
        yield shed.engine.handle ("/v1/ping", "POST", deck.identity, old, sign (old, pair.my_sign_secret),
                                  out key, out reply_nonce);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
}

async void t_unpair_peer_off () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    yield full_pairing (deck, shed);
    var id = deck.store.pairs[0].id;
    var deck_home = deck.host.home_of ("alex");
    var shed_home = shed.host.home_of ("alex");

    // The shed is off: everything of the pairing leaves the deck anyway
    shed.online = false;
    yield deck.engine.unpair (id);
    assert_cmpint (deck.store.pairs.size, CompareOperator.EQ, 0);
    assert_false (FileUtils.test (SshFiles.key_path (deck_home, id), FileTest.EXISTS));
    assert_false (id in read_file (Path.build_filename (deck_home, ".ssh", "authorized_keys")));
    assert_false ("shed" in read_file (SshFiles.known_hosts_path (deck_home)));
    assert_false ("Host shed" in read_file (SshFiles.config_path (deck_home)));
    assert_cmpint (deck.store.farewells.size, CompareOperator.EQ, 1);
    // The shed does not know yet
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 1);

    // The shed comes on, and is told
    shed.online = true;
    yield deck.engine.send_farewells ();
    assert_cmpint (deck.store.farewells.size, CompareOperator.EQ, 0);
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 0);
    assert_false (id in read_file (Path.build_filename (shed_home, ".ssh", "authorized_keys")));
    assert_false ("Host deck" in read_file (SshFiles.config_path (shed_home)));
    // Saved
    var again = new Store (shed.store.path);
    again.load ();
    assert_cmpint (again.pairs.size, CompareOperator.EQ, 0);
}

async void t_unpair_dropped_silently () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    yield full_pairing (deck, shed);
    var id = shed.store.pairs[0].id;
    // The deck lost the pairing (an account deleted) and told nobody: the shed finds out when it connects
    deck.engine.drop (deck.store.pairs[0]);
    assert_false (yield shed.engine.reach (id));
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 0);
}

async void t_sudo () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    yield full_pairing (deck, shed);
    var id = deck.store.pairs[0].id;
    // Asked of the other computer every time, as it is set up then
    shed.host.sudo = Sudo.State.PASSWORDLESS;
    assert_true ((yield deck.engine.peer_sudo (id)) == Sudo.State.PASSWORDLESS);
    shed.host.sudo = Sudo.State.PASSWORD;
    assert_true ((yield deck.engine.peer_sudo (id)) == Sudo.State.PASSWORD);
    shed.host.sudo = Sudo.State.NO;
    assert_true ((yield deck.engine.peer_sudo (id)) == Sudo.State.NO);
    // Nothing of sudo is written anywhere in the home
    assert_false ("sudo" in read_file (Path.build_filename (shed.host.home_of ("alex"), ".ssh", "authorized_keys")));
}

async void t_ineligible () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    deck.host.refused.add ("kid");
    try {
        yield deck.engine.start ("kid", shed.identity);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    // And on the computer that is asked
    shed.host.refused.add ("kid");
    var started = yield deck.engine.start ("alex", shed.identity);
    try {
        yield shed.engine.accept (started.link, "kid", started.number);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 0);
}

async void t_two_pairings () throws GLib.Error {
    Node deck, shed;
    var all = pair_of_computers (out deck, out shed);
    var den = make_node ("den", "alex@example.com", "100.64.0.4", all);
    yield full_pairing (deck, shed);
    yield full_pairing (deck, den);
    // Taking one away leaves the other
    var first = deck.store.pairs[0].id;
    yield deck.engine.unpair (first);
    var home = deck.host.home_of ("alex");
    assert_true ("Host den" in read_file (SshFiles.config_path (home)));
    assert_false ("Host shed" in read_file (SshFiles.config_path (home)));
    assert_true (deck.store.pairs[0].id in read_file (Path.build_filename (home, ".ssh", "authorized_keys")));
    assert_cmpint (deck.store.pairs.size, CompareOperator.EQ, 1);
    // The same two accounts cannot be paired twice
    var started = yield deck.engine.start ("alex", den.identity);
    try {
        yield den.engine.accept (started.link, "alex", started.number);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
}

async void t_desktop () throws GLib.Error {
    Node deck, shed;
    var all = pair_of_computers (out deck, out shed);
    yield full_pairing (deck, shed);
    var id = deck.store.pairs[0].id;

    // On by default: the shed shares its desktop for the deck's address, and the reply names where to connect
    var reply = parse_object (yield deck.engine.open_desktop (id));
    assert_cmpint ((int) num (reply, "port"), CompareOperator.EQ, 3392);
    assert_cmpstr (str (reply, "address"), CompareOperator.EQ, "100.64.0.2");
    assert_cmpuint (str (reply, "password").length, CompareOperator.GE, 16);
    assert_cmpint (shed.host.desktops.size, CompareOperator.EQ, 1);
    assert_cmpstr (shed.host.desktops[0], CompareOperator.EQ, "alex from deck at 100.64.0.1");
    // A password for each connection
    var again = parse_object (yield deck.engine.open_desktop (id));
    assert_cmpstr (str (again, "password"), CompareOperator.NE, str (reply, "password"));

    // Locked, or anything else the shed refuses, comes back as the reason
    shed.host.desktop_refusal = "This computer is locked.";
    try {
        yield deck.engine.open_desktop (id);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true ("locked" in e.message);
    }
    shed.host.desktop_refusal = "";

    // A computer that is not the pairing's cannot ask, even with the pairing's key
    var third = make_node ("third", "alex@example.com", "100.64.0.3", all);
    var body = request_body (id, "desktop", unix_now (), random_id ());
    string? key;
    string nonce;
    try {
        yield shed.engine.handle ("/v1/desktop", "POST", third.identity, body, sign (body, deck.store.pairs[0].my_sign_secret),
                                  out key, out nonce);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    assert_cmpint (shed.host.desktops.size, CompareOperator.EQ, 2);

    // The person's switch on the shed: off refuses and ends any session at once
    var ended = shed.host.ended;
    yield shed.engine.set_allow_desktop (shed.store.pairs[0].id, false);
    assert_cmpint (shed.host.ended, CompareOperator.EQ, ended + 1);
    try {
        yield deck.engine.open_desktop (id);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true ("turned off" in e.message);
    }
    yield shed.engine.set_allow_desktop (shed.store.pairs[0].id, true);
    yield deck.engine.open_desktop (id);

    // Unpair ends it too
    ended = shed.host.ended;
    yield deck.engine.unpair (id);
    assert_cmpint (shed.host.ended, CompareOperator.GT, ended);
}

async void t_desktop_rate () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    yield full_pairing (deck, shed);
    var id = deck.store.pairs[0].id;
    for (var i = 0; i < 5; i++) {
        yield deck.engine.open_desktop (id);
    }
    try {
        yield deck.engine.open_desktop (id);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true ("Too many" in e.message);
    }
    assert_cmpint (shed.host.desktops.size, CompareOperator.EQ, 5);
}

async void t_relayed_unpair () throws GLib.Error {
    Node deck, shed;
    var all = pair_of_computers (out deck, out shed);
    var relay = make_node ("nas", "alex@example.com", "100.64.0.9", all);
    relay.relay_box = new Mailbox (Path.build_filename (relay.dir, "mail.json"));
    yield full_pairing (deck, shed);
    var id = deck.store.pairs[0].id;

    // The shed is off when the deck unpairs: the notice is left with the relay
    shed.online = false;
    yield deck.engine.unpair (id);
    assert_cmpint (deck.store.pairs.size, CompareOperator.EQ, 0);
    assert_cmpint (deck.store.farewells.size, CompareOperator.EQ, 1);
    assert_true (deck.store.farewells[0].deposited);
    assert_cmpint (relay.relay_box.size, CompareOperator.EQ, 1);
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 1);

    // It comes on, and takes what is held for it before the deck has been able to say anything
    shed.online = true;
    yield shed.engine.collect ();
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 0);
    assert_cmpint (relay.relay_box.size, CompareOperator.EQ, 0);
    assert_false (FileUtils.test (Path.build_filename (shed.host.home_of ("alex"), ".ssh", "oculus-pair", id), FileTest.EXISTS));
}

async void t_relayed_forgery () throws GLib.Error {
    Node deck, shed;
    var all = pair_of_computers (out deck, out shed);
    var relay = make_node ("nas", "alex@example.com", "100.64.0.9", all);
    relay.relay_box = new Mailbox (Path.build_filename (relay.dir, "mail.json"));
    yield full_pairing (deck, shed);
    var id = deck.store.pairs[0].id;

    // Someone who holds the relay's mail cannot end the pairing: not sealed with the pairing's keys
    var stranger = KeyPair.sealing ();
    var stolen = Envelope.seal ("{\"body\":\"x\",\"signature\":\"y\"}", "n-shed", id,
                               shed.store.pairs[0].my_box_public, stranger.secret_key, unix_now ());
    relay.relay_box.put (stolen, "n-nas", unix_now ());
    yield shed.engine.collect ();
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 1);
    // Sealed by the right computer but not signed by it
    var inner = request_body (id, "unpair", unix_now (), random_id ());
    var other = KeyPair.signing ();
    var builder = new Json.Builder ();
    builder.begin_object ().set_member_name ("body").add_string_value (inner)
        .set_member_name ("signature").add_string_value (sign (inner, other.secret_key)).end_object ();
    var sealed_wrong = Envelope.seal (to_json (builder.get_root ()), "n-shed", id, shed.store.pairs[0].my_box_public,
                                      deck.store.pairs[0].my_box_secret, unix_now ());
    relay.relay_box.put (sealed_wrong, "n-deck", unix_now ());
    yield shed.engine.collect ();
    assert_cmpint (shed.store.pairs.size, CompareOperator.EQ, 1);
}

async void t_service_call () throws GLib.Error {
    Node deck, shed;
    pair_of_computers (out deck, out shed);
    yield full_pairing (deck, shed);
    var id = deck.store.pairs[0].id;
    var reply = parse_object (yield deck.engine.call_service (id, "test-service", "{\"hello\":1}"));
    assert_cmpint (shed.host.service_calls.size, CompareOperator.EQ, 1);
    assert_cmpstr (shed.host.service_calls[0], CompareOperator.EQ, "alex/deck/{\"hello\":1}");
    assert_true (reply.has_member ("echo"));
    try {
        yield deck.engine.call_service (id, "other", "{}");
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true ("Nothing on that computer" in e.message);
    }
    shed.online = false;
    try {
        yield deck.engine.call_service (id, "test-service", "{}");
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.UNREACHABLE);
    }
}

void test_ssh_lines () {
    try {
        var line = SshFiles.authorized_line ("ssh-ed25519 AAAAC3Nza comment", "0123456789abcdef");
        assert_cmpstr (line, CompareOperator.EQ,
                       "from=\"100.64.0.0/10,fd7a:115c:a1e0::/48\",no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAAC3Nza oculus-pair:0123456789abcdef");
    } catch (LinkError e) {
        assert_not_reached ();
    }
    string[] bad = {
        "ssh-rsa AAAA", "ssh-ed25519", "command=\"x\" ssh-ed25519 AAAA", "ssh-ed25519 AAAA\nssh-ed25519 BBBB"
    };
    foreach (unowned var key in bad) {
        try {
            SshFiles.authorized_line (key, "0123456789abcdef");
            assert_not_reached ();
        } catch (LinkError e) {
        }
    }
    try {
        SshFiles.authorized_line ("ssh-ed25519 AAAA", "../../etc");
        assert_not_reached ();
    } catch (LinkError e) {
    }
    try {
        SshFiles.known_host_lines ("a", { "ssh-ed25519 AAAA bad\nother" });
        assert_not_reached ();
    } catch (LinkError e) {
    }
}

void test_sudo_parse () {
    assert_true (Sudo.parse ("User alex is not allowed to run sudo on deck.\n") == Sudo.State.NO);
    assert_true (Sudo.parse ("") == Sudo.State.NO);
    assert_true (Sudo.parse ("Matching Defaults entries for alex on deck:\n    !visiblepw\n\n"
                             + "User alex may run the following commands on deck:\n    (ALL) ALL\n") == Sudo.State.PASSWORD);
    assert_true (Sudo.parse ("User alex may run the following commands on deck:\n    (ALL : ALL) NOPASSWD: ALL\n")
                 == Sudo.State.PASSWORDLESS);
    assert_true (Sudo.parse ("User alex may run the following commands on deck:\n    (ALL) NOPASSWD: ALL\n    (root) PASSWD: ALL\n")
                 == Sudo.State.PASSWORDLESS);
    // One program without a password is not "sudo works without one"
    assert_true (Sudo.parse ("User alex may run the following commands on deck:\n    (ALL) NOPASSWD: /usr/bin/systemctl\n")
                 == Sudo.State.NO);
    assert_true (Sudo.parse ("User alex may run the following commands on deck:\n    (ALL) NOPASSWD: /usr/bin/id\n    (ALL) ALL\n")
                 == Sudo.State.PASSWORD);
    assert_true (Sudo.parse ("User alex may run the following commands on deck:\n    (ALL) NOPASSWD: SETENV: ALL\n")
                 == Sudo.State.PASSWORDLESS);
}

void test_aliases () {
    var store = new Store ("unused");
    assert_cmpstr (store.alias_for ("alex", "Workshop PC", "abcd1234"), CompareOperator.EQ, "workshop-pc");
    assert_cmpstr (store.alias_for ("alex", "  ", "abcd1234"), CompareOperator.EQ, "computer");
    assert_cmpstr (store.alias_for ("alex", "../../x", "abcd1234"), CompareOperator.EQ, "x");
    store.pairs.add (new Pair () { local_account = "alex", alias = "shed" });
    assert_cmpstr (store.alias_for ("alex", "Shed", "abcd1234"), CompareOperator.EQ, "shed-abcd");
    assert_cmpstr (store.alias_for ("kit", "Shed", "abcd1234"), CompareOperator.EQ, "shed");
}

void set_up (void* fixture) {
    try {
        case_folder = DirUtils.make_tmp ("pairing-XXXXXX");
    } catch (FileError e) {
        error ("%s", e.message);
    }
}

void tear_down (void* fixture) {
    remove_tree (case_folder);
    case_folder = null;
}

void case_handshake (void* fixture) {
    var loop = new MainLoop ();
    t_handshake.begin ((o, r) => {
        try { t_handshake.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_wrong_number (void* fixture) {
    var loop = new MainLoop ();
    t_wrong_number.begin ((o, r) => {
        try { t_wrong_number.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_other_user (void* fixture) {
    var loop = new MainLoop ();
    t_other_user.begin ((o, r) => {
        try { t_other_user.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_replay (void* fixture) {
    var loop = new MainLoop ();
    t_replay.begin ((o, r) => {
        try { t_replay.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_unpair_peer_off (void* fixture) {
    var loop = new MainLoop ();
    t_unpair_peer_off.begin ((o, r) => {
        try { t_unpair_peer_off.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_unpair_dropped_silently (void* fixture) {
    var loop = new MainLoop ();
    t_unpair_dropped_silently.begin ((o, r) => {
        try { t_unpair_dropped_silently.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_sudo (void* fixture) {
    var loop = new MainLoop ();
    t_sudo.begin ((o, r) => {
        try { t_sudo.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_ineligible (void* fixture) {
    var loop = new MainLoop ();
    t_ineligible.begin ((o, r) => {
        try { t_ineligible.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_two_pairings (void* fixture) {
    var loop = new MainLoop ();
    t_two_pairings.begin ((o, r) => {
        try { t_two_pairings.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_desktop (void* fixture) {
    var loop = new MainLoop ();
    t_desktop.begin ((o, r) => {
        try { t_desktop.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_desktop_rate (void* fixture) {
    var loop = new MainLoop ();
    t_desktop_rate.begin ((o, r) => {
        try { t_desktop_rate.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_relayed_unpair (void* fixture) {
    var loop = new MainLoop ();
    t_relayed_unpair.begin ((o, r) => {
        try { t_relayed_unpair.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_relayed_forgery (void* fixture) {
    var loop = new MainLoop ();
    t_relayed_forgery.begin ((o, r) => {
        try { t_relayed_forgery.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

void case_service_call (void* fixture) {
    var loop = new MainLoop ();
    t_service_call.begin ((o, r) => {
        try { t_service_call.end (r); } catch (GLib.Error e) { error ("%s", e.message); }
        loop.quit ();
    });
    loop.run ();
}

int main (string[] args) {
    Test.init (ref args);
    Test.add_func ("/pairing/ssh-lines", test_ssh_lines);
    Test.add_func ("/pairing/sudo-parse", test_sudo_parse);
    Test.add_func ("/pairing/aliases", test_aliases);
    var suite = new TestSuite ("pairing");
    suite.add (new TestCase ("handshake", set_up, case_handshake, tear_down));
    suite.add (new TestCase ("wrong-number", set_up, case_wrong_number, tear_down));
    suite.add (new TestCase ("other-user", set_up, case_other_user, tear_down));
    suite.add (new TestCase ("replay", set_up, case_replay, tear_down));
    suite.add (new TestCase ("unpair-peer-off", set_up, case_unpair_peer_off, tear_down));
    suite.add (new TestCase ("unpair-dropped", set_up, case_unpair_dropped_silently, tear_down));
    suite.add (new TestCase ("sudo", set_up, case_sudo, tear_down));
    suite.add (new TestCase ("ineligible", set_up, case_ineligible, tear_down));
    suite.add (new TestCase ("two-pairings", set_up, case_two_pairings, tear_down));
    suite.add (new TestCase ("desktop", set_up, case_desktop, tear_down));
    suite.add (new TestCase ("desktop-rate", set_up, case_desktop_rate, tear_down));
    suite.add (new TestCase ("relayed-unpair", set_up, case_relayed_unpair, tear_down));
    suite.add (new TestCase ("relayed-forgery", set_up, case_relayed_forgery, tear_down));
    suite.add (new TestCase ("service-call", set_up, case_service_call, tear_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    return Test.run ();
}
