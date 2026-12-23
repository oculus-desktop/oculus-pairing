# What the tests exercise without a daemon
core_files = files('Records.vala', 'SshFiles.vala', 'Sudo.vala', 'Host.vala', 'Network.vala', 'Engine.vala')

executable(
    'oculus-pairingd',
    core_files, 'RealHost.vala', 'Server.vala', 'Daemon.vala',
    dependencies: core_deps + [dependency('gio-unix-2.0'), dependency('polkit-gobject-1')],
    vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
    install: true,
    install_dir: libexecdir
)
