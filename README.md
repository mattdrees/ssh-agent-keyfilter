# ssh-agent-keyfilter

A tiny filtering proxy for an SSH agent. It connects to an upstream agent and
re-publishes it on a new socket that exposes **only a whitelisted subset of
keys**. Requests to sign with — or even enumerate — any other key are refused at
the filter and never reach the upstream agent.

## Why

An SSH agent has no per-client access control: anything that can reach the agent
socket can list every key and request a signature from any of them. So a plain
byte-pipe proxy (e.g. `socat`) that shares an agent socket with a less-trusted
user shares *all* of that agent's keys.

This tool was written to share a **single** [Secretive](https://github.com/maxgoedjen/secretive)
Secure Enclave key with an isolated macOS agent user, for GitHub authentication
and git commit signing, without exposing the owner's other keys. The private key
never leaves the Secure Enclave; the filtered socket can only ever use the one
permitted key.

Unlike the C++ [`ssh-agent-filter`](https://github.com/tiwe-de/ssh-agent-filter)
(Debian-only, not packaged for macOS), this is a single self-contained Go binary
with no dependencies beyond `golang.org/x/crypto`.

## How it works

```
client ──> ssh-agent-keyfilter (allow: one key) ──> upstream agent (all keys)
```

The filter implements the SSH agent protocol on the downstream socket:

- **List identities** returns only keys matching an allow rule.
- **Sign** is forwarded only if the requested key matches an allow rule;
  otherwise it is refused (and logged) without contacting the upstream agent.
- **Add / Remove / Lock / Unlock / Signers** are refused — the filter is
  strictly read-only, so a downstream client can never mutate the real agent or
  obtain raw signers that would bypass the allow-list.

This is hard enforcement, not advisory: a downstream client cannot reach the
upstream socket and cannot use any non-whitelisted key.

## Install

```sh
go install github.com/mattdrees/ssh-agent-keyfilter@latest
# or, from a clone:
make build && make install   # installs to /usr/local/bin
```

## Usage

```
ssh-agent-keyfilter -upstream <socket> -listen <socket> -allow <rule> [flags]

  -upstream string   upstream ssh-agent socket (default $SSH_AUTH_SOCK)
  -listen string     path of the filtered agent socket to create (required)
  -allow value       permit keys matching this SHA256 fingerprint or comment
                     substring (repeatable, required)
  -group string      chgrp the listen socket and its parent dir to this group
  -mode string       octal permission bits for the listen socket (default 0600)
  -dir-mode string   octal permission bits for the parent dir (default 0700)
  -verbose           log permitted sign requests too (denials are always logged)
```

An allow rule matches a key when it equals the key's SHA256 fingerprint
(`SHA256:...`, as shown by `ssh-add -l`) or is a substring of the key's comment.
Prefer the fingerprint — comments are not unique.

### Example: share one Secretive key with another user

```sh
ssh-agent-keyfilter \
  -upstream "$HOME/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh" \
  -listen   /Users/Shared/secretive-agent/agent.sock \
  -allow    SHA256:HKcmaV4IDIfgqRma5hs15TWd5wT9kSbjR6LUsU7LvJE \
  -group    developers -mode 0660 -dir-mode 02750 -verbose
```

The other user points `SSH_AUTH_SOCK` (or `IdentityAgent` in `~/.ssh/config`) at
`/Users/Shared/secretive-agent/agent.sock`.

### Running it as a macOS LaunchAgent

Secretive's agent only exists while you are logged in, so run the filter as a
**user LaunchAgent in your own GUI session** (not a system daemon). See
[`dist/com.local.ssh-agent-keyfilter.plist.example`](dist/com.local.ssh-agent-keyfilter.plist.example)
for a template:

```sh
cp dist/com.local.ssh-agent-keyfilter.plist.example \
   ~/Library/LaunchAgents/com.local.ssh-agent-keyfilter.plist
# edit the paths / fingerprint, then:
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.local.ssh-agent-keyfilter.plist
```

## Security notes

- The filter is only as good as its socket permissions. Restrict the listen
  socket (and its parent dir) to the intended consumer with `-group`/`-mode`.
- Denied sign requests are always logged — a useful audit trail of a downstream
  client trying to reach keys it shouldn't.
- The filter can only *use* upstream keys, never read them. If the upstream key
  requires authentication (e.g. Touch ID), that prompt still applies.

## License

MIT — see [LICENSE](LICENSE).
