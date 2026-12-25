# oculus-pairing

Pairs an account on this computer with the same person's account on another Oculus computer on the Tailscale network,
the way Family links a parent and a child. Not specific to any app: a pairing gives the two accounts SSH to each other
and is the thing apps use to reach "my other computer".

- `oculus-pairingd` (root, system bus `com.oculusdesktop.PairingD1`): the handshake, the SSH files, `sudo` detection,
  unpair. Listens on port 47633 on the Tailscale address only.
- `oculus-link` (a library, its own package): signing, replay guard, sealed envelopes, `tailscale` calls, HTTP client, shared with
  oculus-family.
- `oculus-settings-pairing`: the Settings page.

## Handshake (`src/Engine.vala`)

```
A (asks)                              B (is asked)
POST /v1/pair-account ──────────────▶ tailscale whois: same Tailscale user as this computer, or refused
                      ◀────────────── B's keys, a nonce
shows a six-digit number              the person types A's number and their password (polkit, auth_self)
                      ◀────────────── signed POST /v1/pair-account-finish: B's SSH key, B's host keys
A pins B, signed reply ─────────────▶ B records the pairing
```

The number is made from both sets of keys, both nonces, both device ids and A's SSH identity, so a man in the middle
that swaps keys makes the two numbers differ. Three wrong numbers cancel the request.

## SSH (`src/SshFiles.vala`)

Per pairing: an ed25519 key in `~/.ssh/oculus-pair/<link>`, the peer's key in `authorized_keys` as
`from="100.64.0.0/10,fd7a:115c:a1e0::/48",no-agent-forwarding,no-X11-forwarding ssh-ed25519 … oculus-pair:<link>`, the
peer's host key in `~/.ssh/oculus-pair/known_hosts` under a `HostKeyAlias` (never trust-on-first-use), and a `Host`
block in `~/.ssh/config.d/oculus-pair` with `StrictHostKeyChecking yes`. Unpair removes all of it by the link id.

sshd is the image's own `sshd.service` (enabled by Fedora's preset); pairing only makes sure it runs (its defaults already take public keys). Reaching it from the tailnet is the `tailscale` firewall zone's job (the `ssh` service is already in it).

## sudo (`src/Sudo.vala`)

Nothing is ever written to sudoers. The peer's root daemon asks `sudo -n -l -U <account>` each time and answers
`passwordless`, `password` or `none`.

## Tests

`meson test` (handshake, wrong number, other Tailscale user, replay, unpair with the peer off, silent drop, sudo both
ways, two pairings, ineligible accounts). `tests/ssh-real.sh BUILD [SSHD_ROOT]` runs a real sshd and ssh on what a
pairing wrote (the `from=` refusal, host key pinning, refusal after unpair).

Not built yet: Open Desktop, merging a parent's accounts, `OpenChannel`, the session service `Pairing1`.
