/* oculus-pairing-agent: the pairing service of a signed-in session (com.oculusdesktop.Pairing1 on the session bus).
 * It tells the person when another computer asks to pair, hosts "Open Desktop" for this session, and is what apps
 * talk to. The system service (oculus-pairingd) does the real work; this is its voice in the session. */
namespace Pairing {
    using OculusLink;

    [DBus (name = "com.oculusdesktop.PairingD1")]
    private interface System : Object {
        public signal void request_received (string link, string peer_name, string peer_account);
        public abstract async void register_agent () throws GLib.Error;
        public abstract async void desktop_ended () throws GLib.Error;
    }

    public class Agent : Application {
        private System? proxy = null;
        private Viewer viewer;
        private Channels channels;
        private Pairing1 service;

        public Agent () {
            Object (application_id: "com.oculusdesktop.PairingAgent", flags: ApplicationFlags.IS_SERVICE);
        }

        public override void startup () {
            base.startup ();

            var settings = new SimpleAction ("open-settings", null);
            settings.activate.connect (() => {
                try {
                    AppInfo.launch_default_for_uri ("settings://network/paired-computers", null);
                } catch (GLib.Error e) {
                    warning ("Could not open Settings: %s", e.message);
                }
            });
            add_action (settings);
            var disconnect = new SimpleAction ("disconnect", null);
            disconnect.activate.connect (() => viewer.stop_all ());
            add_action (disconnect);

            channels = new Channels (Path.build_filename (Environment.get_user_runtime_dir (), "oculus-pairing", "channels"));
            service = new Pairing1 (channels, new Services (),
                                  new AppPolicy (Path.build_filename (Environment.get_user_config_dir (), "oculus-pairing", "apps.json")));
            Bus.own_name (BusType.SESSION, "com.oculusdesktop.Pairing1", BusNameOwnerFlags.NONE, (connection) => {
                try {
                    connection.register_object ("/com/oculusdesktop/Pairing1", service);
                } catch (GLib.Error e) {
                    warning ("Could not offer Pairing1: %s", e.message);
                }
            }, null, null);
            service.compare.begin ();
            viewer = new Viewer (this);
            viewer.abandoned.connect (() => end_desktop.begin ());
            offer_desktop.begin ();
            hold ();
        }

        public override void activate () {
        }

        public override void shutdown () {
            viewer.stop_all ();
            channels.close_all ();
            base.shutdown ();
        }

        /* Puts "Open Desktop" within the system service's reach, and registers this session with it each time it starts */
        private async void offer_desktop () {
            try {
                var bus = yield Bus.get (BusType.SYSTEM);
                bus.register_object ("/com/oculusdesktop/PairingViewer", viewer);
                Bus.watch_name_on_connection (bus, "com.oculusdesktop.PairingD1", BusNameWatcherFlags.NONE, () => {
                    register.begin ();
                });
            } catch (GLib.Error e) {
                debug ("No Open Desktop: %s", e.message);
            }
        }

        private async System system () throws GLib.Error {
            if (proxy == null) {
                proxy = yield Bus.get_proxy<System> (BusType.SYSTEM, "com.oculusdesktop.PairingD1",
                                                     "/com/oculusdesktop/PairingD1");
                proxy.request_received.connect (on_request);
            }
            return proxy;
        }

        private async void register () {
            try {
                yield (yield system ()).register_agent ();
            } catch (GLib.Error e) {
                debug ("Could not register: %s", e.message);
            }
        }

        private async void end_desktop () {
            try {
                yield (yield system ()).desktop_ended ();
            } catch (GLib.Error e) {
                warning ("Could not end this session: %s", e.message);
            }
        }

        private void on_request (string link, string peer_name, string peer_account) {
            var notification = new Notification (_("%s wants to pair with you").printf (peer_name));
            notification.set_body (_("To pair, open Settings and type the number it shows."));
            notification.set_priority (NotificationPriority.HIGH);
            notification.set_default_action ("app.open-settings");
            notification.add_button (_("Review…"), "app.open-settings");
            send_notification ("pair-" + link, notification);
        }
    }

    public static int main (string[] args) {
        Intl.setlocale (LocaleCategory.ALL, "");
        Intl.bindtextdomain (GETTEXT_PACKAGE, LOCALEDIR);
        Intl.textdomain (GETTEXT_PACKAGE);
        return new Agent ().run (args);
    }
}
