project(
    'com.oculusdesktop.pairing',
    'vala', 'c',
    version: '0.1.0',
    license: 'GPL-3.0-or-later',
    meson_version: '>= 0.61'
)

i18n = import('i18n')

prefix = get_option('prefix')
libexecdir = prefix / get_option('libexecdir')
datadir = prefix / get_option('datadir')

add_project_arguments(
    '-DGETTEXT_PACKAGE="@0@"'.format(meson.project_name()),
    '-DLOCALEDIR="@0@"'.format(prefix / get_option('localedir')),
    language: 'c'
)

valac = meson.get_compiler('vala')
link = subproject('oculus-link')
link_vapidirs = link.get_variable('oculuslink_vapidir')
add_project_arguments('--vapidir', link_vapidirs[0], '--vapidir', link_vapidirs[1], '--pkg', 'oculus-link-1', language: 'vala')

core_deps = [
    dependency('glib-2.0', version: '>=2.74'),
    dependency('gio-2.0'),
    dependency('json-glib-1.0'),
    dependency('gee-0.8'),
    dependency('libsoup-3.0'),
    meson.get_compiler('c').find_library('sodium', has_headers: 'sodium.h'),
    valac.find_library('oculus-sodium', dirs: link_vapidirs[1], has_headers: []),
    valac.find_library('posix'),
    link.get_variable('oculuslink_dep'),
]

subdir('data')
subdir('src')
subdir('tests')
