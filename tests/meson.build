test_files = files('TestHost.vala', 'Wire.vala')

test('pairing', executable('test-pairing', core_files, test_files, 'TestPairing.vala', dependencies: core_deps), timeout: 60)

# Pairs two computers in folders; tests/ssh-real.sh then uses a real ssh and sshd on what it wrote
fixture = executable('pairing-fixture', core_files, test_files, 'Fixture.vala', dependencies: core_deps)
