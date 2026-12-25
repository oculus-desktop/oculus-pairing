# What the tests exercise without a daemon
core_files = files('Ports.vala', 'Records.vala', 'SshFiles.vala', 'Sudo.vala', 'Host.vala', 'Network.vala', 'Engine.vala')
channel_files = files('Services.vala', 'Channels.vala', 'AppPolicy.vala')

executable(
    'oculus-pairingd',
    core_files, 'Services.vala', 'Desktop.vala', 'RealHost.vala', 'Server.vala', 'Daemon.vala', 'DaemonMain.vala',
    dependencies: core_deps + [dependency('gio-unix-2.0'), dependency('polkit-gobject-1')],
    vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
    install: true,
    install_dir: libexecdir
)

executable(
    'oculus-pairing-agent',
    'Agent.vala', 'Viewer.vala', 'Ports.vala', 'Pairing1.vala', 'Channels.vala', 'Services.vala', 'AppPolicy.vala',
    dependencies: [
        dependency('glib-2.0'), dependency('gio-2.0'), dependency('gio-unix-2.0'), dependency('json-glib-1.0'),
        valac.find_library('posix'), core_deps[-1],
    ],
    vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
    install: true,
    install_dir: libexecdir
)

bridge_exe = executable(
    'oculus-pairing-bridge',
    'Bridge.vala', 'Services.vala',
    dependencies: core_deps + [dependency('gio-unix-2.0')],
    install: true,
    install_dir: get_option('bindir')
)
