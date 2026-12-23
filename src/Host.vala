/* What the engine needs from the computer it runs on. The real one reads accounts and sshd; tests give it a folder. */
namespace Pairing {
    using OculusLink;

    public interface Host : Object {
        /* Hands a request from a paired computer to the program that registered for `service` (handlers.d), on behalf
         * of `account`. Returns its reply, a JSON object. */
        public abstract async string call_service (string service, string account, string peer_name, string payload) throws GLib.Error;
        public abstract string home_of (string account) throws GLib.Error;
        public abstract int uid_of (string account) throws GLib.Error;
        public abstract int gid_of (string account) throws GLib.Error;
        /* The account that uid is, or an error */
        public abstract string account_of (int uid) throws GLib.Error;
        /* A reason this account may not be paired, or "" */
        public abstract string ineligible (string account);
        /* The public host keys sshd presents, one per line */
        public abstract string[] host_keys ();
        /* Makes an ed25519 key pair for the pairing in the account's folder and returns the public half */
        public abstract async string make_key (string account, string link) throws GLib.Error;
        public abstract async Sudo.State sudo_state (string account);
        /* Starts sshd's socket, so that the other computer can sign in */
        public abstract async void enable_ssh () throws GLib.Error;
        /* Shares the account's desktop with `address` for one connection: port, username, password, fingerprint as JSON */
        public abstract async string open_desktop (string account, string computer, string address) throws GLib.Error;
        /* Ends any sharing of the account's desktop at once */
        public abstract async void end_desktop (string account);
    }
}
