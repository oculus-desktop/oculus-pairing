using Pairing;
using OculusLink;

/* Pairs (or unpairs) two computers in folders for tests/ssh-real.sh, which then checks the files with a real ssh and
 * sshd. Usage: fixture pair DIR ACCOUNT | unpair DIR ACCOUNT. DIR/shed-host.pub is the shed's sshd host key. */
async void pair_them (string dir, string account) throws GLib.Error {
    var all = new Gee.ArrayList<Node> ();
    var deck = make_node ("deck", "alex@example.com", "100.64.0.1", all, Path.build_filename (dir, "deck"));
    var shed = make_node ("shed", "alex@example.com", "100.64.0.2", all, Path.build_filename (dir, "shed"));
    string text;
    FileUtils.get_contents (Path.build_filename (dir, "shed-host.pub"), out text);
    var parts = text.strip ().split (" ");
    shed.host.keys = { "%s %s".printf (parts[0], parts[1]) };
    yield full_pairing (deck, shed, account, account);
    print ("paired %s\n", deck.store.pairs[0].id);
}

async void unpair_them (string dir, string account) throws GLib.Error {
    var all = new Gee.ArrayList<Node> ();
    var deck = make_node ("deck", "alex@example.com", "100.64.0.1", all, Path.build_filename (dir, "deck"));
    make_node ("shed", "alex@example.com", "100.64.0.2", all, Path.build_filename (dir, "shed"));
    deck.store.load ();
    all[1].store.load ();
    yield deck.engine.unpair (deck.store.pairs[0].id);
    print ("unpaired; shed still has %d\n", all[1].store.pairs.size);
}

int main (string[] args) {
    var loop = new MainLoop ();
    var status = 0;
    AsyncReadyCallback done = (o, r) => {
        loop.quit ();
    };
    if (args[1] == "pair") {
        pair_them.begin (args[2], args[3], (o, r) => {
            try { pair_them.end (r); } catch (GLib.Error e) { printerr ("%s\n", e.message); status = 1; }
            loop.quit ();
        });
    } else {
        unpair_them.begin (args[2], args[3], (o, r) => {
            try { unpair_them.end (r); } catch (GLib.Error e) { printerr ("%s\n", e.message); status = 1; }
            loop.quit ();
        });
    }
    loop.run ();
    return status;
}
