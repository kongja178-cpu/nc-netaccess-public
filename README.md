# nc.py

Run a command on a network device by name. Credentials come from a KeePassXC vault, so you do not put passwords in commands, scripts or chat.
The tool masks secrets in its output on a best-effort basis. See [Limits](#limits) before giving it to an AI agent.

## Setup
1. Install Python 3 and [KeePassXC](https://keepassxc.org), then `pip install -r requirements.txt`.
2. `cp devices.example.yaml devices.yaml` and list your devices. `platform` is a Netmiko device type.
3. In KeePassXC, create `vault/devices.kdbx`. Add one entry per device: Title = `vault_ref`, UserName, Password.
   Put the enable password (if any) in Notes.
4. `python nc.py --setup` stores the vault master password in the OS credential store.

## Usage
    python nc.py --list
    python nc.py "fortigate dc1" "get system status"
    python nc.py "core switch site1" "show ip int brief"

Every word of the name must match the device's alias, host, platform or site. If several devices match, nc.py lists them.
Shorthand: `forti`, `sw`, `rtr`, `core` (swc), `dist` (swd).

## Changes
Only read-only commands run by default. `--allow-write` permits others; separate config lines with `;;`.
The configuration is not saved on the device.

    python nc.py --allow-write "swc-01-site1" "interface Gi0/1;;shutdown"

## Environment variables
| Variable | Purpose |
|---|---|
| `NC_VAULT` | vault path |
| `NC_KEYFILE` | KeePass key file |
| `NC_KPCLI` | path to keepassxc-cli |
| `NC_VAULT_PW` | master password, overrides the credential store |
| `NC_NO_PROMPT` | never prompt for the password |
| `NC_AUDIT_DIR`, `NC_AUDIT_CO`, `NC_VIA` | audit log folder and labels |

## Audit log
Each run appends one JSON line to `audit/` (time, OS user, device, command, verdict). Output is not logged.

## SSH host keys
Unknown or changed host keys are rejected. Before first use, connect once with `ssh <user>@<host>`,
verify the fingerprint and accept it.

## Limits
The read-only check and output scrubbing are guard rails, not a security boundary.
Anything running as your OS user (including an AI agent) can read the stored master password, pass
`--allow-write` or edit `devices.yaml`. To keep credentials from an agent, run nc.py under a separate
account or service. Use least-privilege, read-only device accounts.

## Tests
    python -m unittest
