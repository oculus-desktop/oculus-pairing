test_files = files('TestHost.vala', 'Wire.vala')

test('pairing', executable('test-pairing', core_files, test_files, 'TestPairing.vala', dependencies: core_deps), timeout: 60)

# Pairs two computers in folders; tests/ssh-real.sh then uses a real ssh and sshd on what it wrote
fixture = executable('pairing-fixture', core_files, test_files, 'Fixture.vala', dependencies: core_deps)

test('channels', executable('test-channels', channel_files, 'TestChannels.vala',
    dependencies: core_deps + [dependency('gio-unix-2.0')]),
    env: { 'TEST_BRIDGE': bridge_exe.full_path() }, depends: bridge_exe, timeout: 60)

# The system service and the session's Pairing1, over a private bus
test('services', executable('test-services', core_files, channel_files, test_files[0], 'TestServices.vala',
    meson.project_source_root() / 'src' / 'Desktop.vala',
    meson.project_source_root() / 'src' / 'RealHost.vala',
    meson.project_source_root() / 'src' / 'Server.vala',
    meson.project_source_root() / 'src' / 'Daemon.vala',
    meson.project_source_root() / 'src' / 'Pairing1.vala',
    dependencies: core_deps + [dependency('gio-unix-2.0'), dependency('polkit-gobject-1')],
    vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
    build_by_default: false), timeout: 60)
