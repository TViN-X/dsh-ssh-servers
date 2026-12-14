# SSH servers

A DeepSeek Harness bundle that adds an **SSH servers** panel and gives the agent
`ssh_exec`, so it can run commands on your servers without ever seeing their
addresses, passwords, or keys.

Requires DSH `^0.3.0-rc.1`.

## Install

The plugin loads its own `ssh2` dependency from its folder, so install the
dependency once after cloning:

```bash
git clone https://github.com/TViN-X/dsh-ssh-servers.git
cd dsh-ssh-servers
npm install --omit=optional
```

Then, in DSH, open **Plugins** > **Add plugin** and choose that directory
(installing a local directory links the checkout, so edits reload without
reinstalling). Alternatively add it to the profile's `package.json`:

```json
"@local/dsh-ssh-servers": "link:/absolute/path/to/dsh-ssh-servers"
```

Restart DSH (or recompose the profile) after the first install so the Host half
of the bundle is loaded.

The **System SSH** mode runs your own `ssh` program, so it needs an OpenSSH
client on the machine (`ssh.exe` on Windows, `ssh` elsewhere). The other modes
work without one.

## Features

Adds one row to the left sidebar: **SSH servers** (server-rack icon). The row
opens a page where only the user manages servers:

- name (shown to the agent), host, port, user;
- a password, an OpenSSH/PEM private key with an optional passphrase, or the
  keys already on this computer (see below);
- a group you create yourself (for example `Local`, `My VPS`);
- an optional jump server for hosts that your network cannot reach directly;
- an optional note, a **Test** action, a per-server connection status, and a
  **copy** button beside the name.

## Signing in with local keys

Two modes use the keys that are already on this computer, so a server whose key
is installed needs nothing pasted anywhere:

- **System SSH (like a terminal)** runs your own `ssh` program, so
  `~/.ssh/config`, `IdentityFile`, `Include`, `Match` and a running agent all
  apply exactly as they do in a terminal. This is the default for a new server.
- **Local keys (SSH agent)** keeps the built-in transport but reads the same key
  files that `ssh -G` resolves, falling back to `~/.ssh/id_ed25519`,
  `~/.ssh/id_ecdsa`, `~/.ssh/id_rsa`, and then the agent. It works with no
  `ssh` program installed.

In both modes the form shows which local keys will actually be offered, and an
agent that is stopped or holds no keys is skipped instead of being tried first.

The **public key** field is independent of all this: it is the key the server
should hold in `authorized_keys`, used by the **Install key** action. Adding a
server never requires it.

The agent reaches the same servers through two tools.

| Tool | Returns |
|---|---|
| `ssh_servers` | `id`, `label`, `group`, jump label (`via`), and `note` of every configured server. |
| `ssh_exec` | Exit code, stdout, stderr, duration for one command on one server, addressed by id or exact label. Jump servers are crossed automatically. |

## Composer button

Next to the shell's own **+** in the message composer there is a server button.
It opens a searchable list of servers grouped the way the panel groups them;
choosing one inserts its name at the caret, so the request can say
`run "df -h" on Prod` without typing the name by hand.

## Groups

Groups are free-form and created in the panel (**New group**). Every group can
be renamed or deleted; deleting a group leaves its servers configured and
ungrouped. The group strip filters the list and shows how many servers each
group holds.

## Jump servers

A server may be reached **through** another configured server. The panel's
`Connect through` field names that jump server, which may itself have one, up
to three hops. The transport opens the first hop directly and every later hop
over an SSH `direct-tcpip` channel through the previous one, so a host that is
unreachable from this machine but reachable from a VPS works unchanged.

Host-key fingerprints are checked per hop, and changing a host's address,
port, or authentication method clears its pin so the next test re-pins it.
Deleting a server that others use as a jump server clears those references
instead of leaving a broken route.

## What the model can and cannot see

- Passwords, private keys, passphrases, addresses, ports, and user names never
  appear in a tool schema, a tool result, or a prompt. `ssh_exec` resolves the
  server on the host side and returns only the command's output.
- Only names, group names, jump labels, and notes reach the model.
- Secrets are write-only in the panel: after saving, only *that a secret is
  stored* is visible, and the field stays empty until it is replaced.
- Stored records live in the profile's credential store (`records` section of
  the credentials file, owner-only permissions), not in `cordis.patch.yml` and
  not in the session log.

## Configuration

The bundle has no `Config` fields. Server entries are edited only in the panel.
The per-command deadline defaults to 120 s and can be set per tool call up to
900 s.

## Limitations

- One command per call; no file upload/download and no interactive shell.
- The panel refuses to clear the only credential of a server: replace it, or
  switch the authentication method.
- A credential that a local process could read from the user's own files is
  outside what this plugin can prevent; the guarantee here is that the agent's
  tools and context never carry those values.
