# What the tests exercise without a daemon
core_files = files('Ports.vala', 'Records.vala', 'SshFiles.vala', 'Sudo.vala', 'Host.vala', 'Network.vala', 'Engine.vala')

executable(
    'oculus-pairingd',
    core_files, 'Desktop.vala', 'RealHost.vala', 'Server.vala', 'Daemon.vala',
    dependencies: core_deps + [dependency('gio-unix-2.0'), dependency('polkit-gobject-1')],
    vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
    install: true,
    install_dir: libexecdir
)

executable(
    'oculus-pairing-agent',
    'Agent.vala', 'Viewer.vala', 'Ports.vala',
    dependencies: [
        dependency('glib-2.0'), dependency('gio-2.0'), dependency('gio-unix-2.0'), dependency('json-glib-1.0'),
        valac.find_library('posix'), core_deps[-1],
    ],
    vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
    install: true,
    install_dir: libexecdir
)
