using Pairing;
using OculusLink;

/* Two computers wired to each other without a network: each engine answers the other's calls as the server would,
 * after tailscaled's say-so about who is calling. */
class Node : Object {
    public string name;
    public Peer identity;
    public TestHost host;
    public Store store;
    public Engine engine;
    public bool online = true;
    public Gee.ArrayList<Node> all;
    public string dir;
    /* A computer that holds messages for the others, as Family's relay does */
    public Mailbox? relay_box = null;
}

class WireNetwork : Object, Network {
    private Node me;

    public WireNetwork (Node me) {
        this.me = me;
    }

    public async NetState state () throws GLib.Error {
        var net = new NetState () { self = me.identity, running = true };
        foreach (var node in me.all) {
            if (node != me) {
                net.peers.add (new Peer () {
                    id = node.identity.id, name = node.name, ip = node.identity.ip, user = node.identity.user,
                    dns_name = node.name + ".tail1234.ts.net", online = node.online
                });
            }
        }
        return net;
    }

    private Node target (string address) throws GLib.Error {
        foreach (var node in me.all) {
            if (node.identity.ip == address && node.online) {
                return node;
            }
        }
        throw new LinkError.UNREACHABLE ("Could not reach that computer");
    }

    public async string[] relays (NetState net) throws GLib.Error {
        string[] found = {};
        foreach (var node in me.all) {
            if (node != me && node.relay_box != null && node.online) {
                found += node.identity.ip;
            }
        }
        return found;
    }

    public async void deposit (string relay, string body) throws GLib.Error {
        var node = target (relay);
        node.relay_box.put (Envelope.read (parse_object (body), unix_now ()), me.identity.id, unix_now ());
    }

    public async Json.Object collect (string relay) throws GLib.Error {
        var node = target (relay);
        node.relay_box.expire (unix_now ());
        return parse_object (node.relay_box.collect (me.identity.id));
    }

    public async void acknowledge (string relay, string[] ids) throws GLib.Error {
        target (relay).relay_box.acknowledge (me.identity.id, ids);
    }

    public async Json.Object post (string address, string method, string body) throws GLib.Error {
        var node = target (address);
        string? key;
        string nonce;
        try {
            return parse_object (yield node.engine.handle ("/v1/" + method, "POST", me.identity, body, "", out key, out nonce));
        } catch (LinkError e) {
            throw new LinkError.REFUSED ("That computer refused: %s", e.message);
        }
    }

    public async Json.Object call (string address, string link, string my_sign_secret, string peer_sign_key,
                                   string method, Json.Object? args = null) throws GLib.Error {
        var node = target (address);
        var nonce = random_id ();
        var body = request_body (link, method, unix_now (), nonce, args);
        string? key;
        string reply_nonce;
        string reply;
        try {
            reply = yield node.engine.handle ("/v1/" + method, "POST", me.identity, body, sign (body, my_sign_secret),
                                              out key, out reply_nonce);
        } catch (LinkError e) {
            throw new LinkError.REFUSED ("That computer refused: %s", e.message);
        }
        // The wire carries no signatures: what matters is that the other side signed the reply with a key
        if (key == null) {
            throw new LinkError.REFUSED ("The reply did not come from the linked computer.");
        }
        return parse_object (reply);
    }
}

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

// The folder of the case that is running, which its computers live in
string? case_folder = null;

string scratch () {
    if (case_folder != null) {
        var folder = DirUtils.mkdtemp (Path.build_filename (case_folder, "computer-XXXXXX"));
        assert_nonnull (folder);
        return folder;
    }
    try {
        return DirUtils.make_tmp ("pairing-XXXXXX");
    } catch (FileError e) {
        assert_not_reached ();
    }
}

Node make_node (string name, string user, string ip, Gee.ArrayList<Node> all, string? folder = null) {
    var node = new Node () {
        name = name, all = all, dir = folder ?? scratch (),
        identity = new Peer () { id = "n-" + name, name = name, ip = ip, user = user }
    };
    node.host = new TestHost (node.dir, name);
    DirUtils.create_with_parents (node.dir, 0755);
    node.store = new Store (Path.build_filename (node.dir, "pairs.json"));
    node.engine = new Engine (node.store, node.host, new WireNetwork (node));
    all.add (node);
    return node;
}

Gee.ArrayList<Node> pair_of_computers (out Node deck, out Node shed) {
    var all = new Gee.ArrayList<Node> ();
    deck = make_node ("deck", "alex@example.com", "100.64.0.1", all);
    shed = make_node ("shed", "alex@example.com", "100.64.0.2", all);
    return all;
}

string read_file (string path) {
    string text = "";
    try {
        FileUtils.get_contents (path, out text);
    } catch (FileError e) {
    }
    return text;
}

async Pair? full_pairing (Node deck, Node shed, string a_account = "alex", string b_account = "alex") throws GLib.Error {
    var started = yield deck.engine.start (a_account, shed.identity);
    var incoming = shed.engine.incoming_for (started.link);
    assert_nonnull (incoming);
    assert_cmpstr (started.number, CompareOperator.EQ, incoming.number);
    return yield shed.engine.accept (started.link, b_account, started.number);
}

