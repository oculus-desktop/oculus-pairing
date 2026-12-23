unit = configuration_data()
unit.set('libexecdir', libexecdir)

configure_file(input: 'oculus-pairingd.service.in', output: 'oculus-pairingd.service', configuration: unit,
               install_dir: prefix / 'lib' / 'systemd' / 'system')
configure_file(input: 'com.oculusdesktop.PairingD1.service.in', output: 'com.oculusdesktop.PairingD1.service',
               configuration: unit, install_dir: datadir / 'dbus-1' / 'system-services')
install_data('com.oculusdesktop.PairingD1.conf', install_dir: datadir / 'dbus-1' / 'system.d')
install_data('com.oculusdesktop.pairing.policy', install_dir: datadir / 'polkit-1' / 'actions')
install_data('oculus-pairing.firewalld.xml', rename: 'oculus-pairing.xml',
             install_dir: prefix / 'lib' / 'firewalld' / 'services')
configure_file(input: 'oculus-pairing-agent.service.in', output: 'oculus-pairing-agent.service', configuration: unit,
               install_dir: prefix / 'lib' / 'systemd' / 'user')
configure_file(input: 'com.oculusdesktop.PairingAgent.service.in', output: 'com.oculusdesktop.PairingAgent.service',
               configuration: unit, install_dir: datadir / 'dbus-1' / 'services')
configure_file(input: 'com.oculusdesktop.PairingAgent.desktop.in', output: 'com.oculusdesktop.PairingAgent.desktop',
               copy: true, install_dir: datadir / 'applications')
configure_file(input: 'com.oculusdesktop.Pairing1.service.in', output: 'com.oculusdesktop.Pairing1.service',
               configuration: unit, install_dir: datadir / 'dbus-1' / 'services')
install_data('services.d/oculus-models.conf', install_dir: datadir / 'oculus-pairing' / 'services.d')
