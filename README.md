# mystvpn

A Linux command-line client for connecting to Mysterium VPN with WireGuard.
Sign in through your browser, choose a country, and manage your VPN connection
from the terminal.

- [Quick start](#quick-start)
- [Installation](#installation)
- [Everyday use](#everyday-use)
- [Configuration and profiles](#configuration-and-profiles)
- [Updating](#updating)
- [Advanced setup](#advanced-setup)
- [Security](#security)
- [Development](#development)

## Quick start

You need Linux with WireGuard kernel support, Bash, and curl. The installer
installs missing dependencies on supported distributions and requests sudo
access when needed. You do not need Go to use a release build.

**1. Install the latest release.**

```sh
curl -fsSL https://github.com/mysteriumnetwork/mysteriumvpncli/releases/latest/download/install.sh | bash
```

**2. Sign in.**

```sh
sudo mystvpn auth
```

Open the URL printed in the terminal, sign in, and approve access. The command
waits for approval; the link expires after five minutes.

**3. Choose a country and connect.**

```sh
sudo mystvpn countries --ip-type residential
sudo mystvpn connect --country DE --ip-type residential
```

Replace `DE` with a country code from the list. You can also use `hosting`
instead of `residential` for both commands.

**4. Check your connection or disconnect.**

```sh
sudo mystvpn status
sudo mystvpn disconnect
```

Use the same operating-system user for authentication and all VPN commands.
The examples use `sudo` consistently because creating WireGuard interfaces
requires privileges. If you are already root, omit `sudo`. The CLI does not
elevate privileges automatically.

## Installation

### Automatic installer (recommended)

The [quick start](#quick-start) command detects your architecture and chooses
an installation method:

| System | Installation method | Executable |
| --- | --- | --- |
| Debian, Ubuntu, or another apt-based system | Debian package, installed through apt | `/usr/bin/mystvpn` |
| Other supported Linux distributions | Standalone binary from the release archive | `/usr/local/bin/mystvpn` |

If the latest release has no Debian package, the installer falls back to the
standalone binary. It verifies SHA-256 checksums before installing either format.
Download, checksum, and apt failures stop installation.

For custom destinations and dependency details, see [Advanced setup](#advanced-setup).
If you previously installed a standalone binary on an apt-based system, see
[Switching from standalone to a Debian package](#switching-from-standalone-to-a-debian-package).

### Install from the APT repository

On Debian, Ubuntu, or another apt-based system, add the Mysterium repository
and install `mystvpn`:

```sh
curl -fsSLo repository-key.asc https://repository.mysterium.network/repository-key.asc
sudo install -d -m 0755 /etc/apt/keyrings
sudo install -m 0644 repository-key.asc /etc/apt/keyrings/mysterium.asc
sudo tee /etc/apt/sources.list.d/mysterium.sources >/dev/null <<'EOF'
Types: deb
URIs: https://repository.mysterium.network
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/mysterium.asc
EOF
sudo apt update
sudo apt install mystvpn
```

Once configured, the repository provides future updates through apt. If you
previously installed a standalone binary, see
[Switching from standalone to a Debian package](#switching-from-standalone-to-a-debian-package).

If you added this repository before 1 January 2027, `apt update` now reports a
missing key, because the signing key was replaced on that date. Install the new
key once:

```sh
curl -fsSLo repository-key.asc https://repository.mysterium.network/repository-key.asc
sudo install -m 0644 repository-key.asc /etc/apt/keyrings/mysterium.asc
sudo apt update
```

### Install from the Arch Linux repository

On Arch Linux **x86_64**, the package and command are both named `mystvpn`.
Download the repository key and verify that its full fingerprint is
`E5D3EA58549CF3B3C04AF6645EF3B19D51E70FFA` before trusting it:

```sh
curl -fsSLo repository-key.asc https://repository.mysterium.network/repository-key.asc
gpg --show-keys --with-fingerprint repository-key.asc
sudo pacman-key --init
sudo pacman-key --add repository-key.asc
sudo pacman-key --lsign-key E5D3EA58549CF3B3C04AF6645EF3B19D51E70FFA
```

Add this section once to `/etc/pacman.conf`, keeping the literal `$arch`:

```ini
[mysterium]
SigLevel = Required TrustedOnly
Server = https://repository.mysterium.network/arch/stable/$arch
```

Install the package and update the system together:

```sh
sudo pacman -Syu mystvpn
```

The package installs `/usr/bin/mystvpn` and declares its runtime dependencies.
Future versions arrive through `sudo pacman -Syu`. If you previously installed a
standalone binary, remove `/usr/local/bin/mystvpn` after installing the package,
then run `hash -r` so your shell finds the packaged executable. Existing user
configuration and authentication state stay in place.

If you added this repository before 1 January 2027, remove the old signing key,
then repeat the key steps at the start of this section:

```sh
sudo pacman-key --delete F979027FD871A8BCC935CBF3350BCB79ADB738C2
```

For a manual package installation, download `mystvpn-<version>-1-x86_64.pkg.tar.zst`
and its `.sha256` from [GitHub Releases](https://github.com/mysteriumnetwork/mysteriumvpncli/releases),
verify the checksum, then install with `sudo pacman -U ./<downloaded-filename>`.
Use the repository for signature-verified distribution and automatic upgrades.
Arch Linux ARM packages are not currently built.

### Install a Debian package manually

Download the `.deb` for your system from
[GitHub Releases](https://github.com/mysteriumnetwork/mysteriumvpncli/releases).
Check your Debian architecture with:

```sh
dpkg --print-architecture
```

Install the downloaded file with apt. For example:

```sh
sudo apt install ./mystvpn_1.2.3_amd64.deb
```

Replace the example filename with the file you downloaded. Apt installs the
runtime dependencies and places the executable at `/usr/bin/mystvpn`.

### Supported architectures

The automatic installer selects the correct architecture for you. When
downloading files manually, use these names:

| Linux architecture (`uname -m`) | Archive filename | Debian architecture |
| --- | --- | --- |
| `x86_64` / `amd64` | `mystvpn-linux-amd64.tar.gz` | `amd64` |
| `aarch64` / `arm64` | `mystvpn-linux-arm64.tar.gz` | `arm64` |
| `armv7l` / `armv8l` (32-bit ARM, ARMv7 or later) | `mystvpn-linux-arm32.tar.gz` | `armhf` |

Debian filenames follow `mystvpn_<version>_<architecture>.deb`.

## Everyday use

### Command reference

| Command | What it does |
| --- | --- |
| `mystvpn help` | Show command descriptions and quick-start examples. Running `mystvpn` alone also shows help. |
| `mystvpn help connect` | Show a command's usage, flags, defaults, and examples. Also accepts `mystvpn connect --help` or `-h`. |
| `mystvpn help config profile create` | Show help for a nested subcommand. Also accepts `mystvpn config profile create --help`. |
| `mystvpn version` | Show the installed version. |
| `sudo mystvpn auth` | Sign in through browser approval. |
| `sudo mystvpn config profile list` | List profiles, marking the active selection with `*`. |
| `sudo mystvpn config profile create us-1` | Create a profile using built-in defaults. |
| `sudo mystvpn config profile use us-1` | Select the profile for the next connect or refresh. |
| `sudo mystvpn config profile current` | Print the selected profile's name. |
| `sudo mystvpn config profile delete us-1` | Delete an inactive profile. |
| `sudo mystvpn config` | Print the selected profile's saved overrides as JSON. |
| `sudo mystvpn config effective` | Print its effective settings, including built-in defaults. |
| `sudo mystvpn config --profile us-1 set country US` | Save a setting for a specific profile. |
| `sudo mystvpn config --profile us-1 get country` | Read a setting for a specific profile. |
| `sudo mystvpn config unset country` | Remove a saved override. |
| `sudo mystvpn config path` | Print the config file location. |
| `sudo mystvpn countries --ip-type residential` | List available country codes for an IP type. |
| `sudo mystvpn cities --country DE --ip-type residential` | List available city/state identifiers in a country. |
| `sudo mystvpn connect --country DE --city berlin --ip-type residential` | Connect to a city/state within a country. |
| `sudo mystvpn connect --country DE --ip-type residential` | Connect to a country, replacing any active connection. |
| `sudo mystvpn status` | Show the locally saved connection status. |
| `sudo mystvpn refresh` | Reconnect using the selected profile and saved WireGuard keypair. |
| `sudo mystvpn disconnect` | Disconnect the VPN. |
| `sudo mystvpn logout` | Disconnect and remove stored authentication tokens. |

### Configuration and profiles

Connections default to Germany (`DE`) with `residential` IPs. After signing
in, run `sudo mystvpn connect` to use these defaults.

Create and select a reusable preset:

```sh
sudo mystvpn config profile create us-1
sudo mystvpn config --profile us-1 set country US
sudo mystvpn config --profile us-1 set ip_type hosting
sudo mystvpn config profile use us-1
```

The selection persists across runs. Apply it with `sudo mystvpn connect`, or
`sudo mystvpn refresh` if already connected. Selecting a profile alone leaves
the running connection unchanged.

Use `--profile <name>` before `set` or `get` to target a specific profile;
omit it to use the selected profile. `config unset <key>` restores a setting's
default. `config` shows saved settings, and `config effective` includes defaults.

For a single connection, `connect --profile us-1` uses that preset without
changing the selection. Flags such as `--country CA` override its settings.

### Choose or change a location

List countries for the IP type you want:

```sh
sudo mystvpn countries --ip-type residential
sudo mystvpn countries --ip-type hosting
```

Country codes are listed alphabetically, with up to ten codes per line.
To connect, provide a two-letter country code and an IP type
(`residential` or `hosting`) through saved defaults or explicit flags:

```sh
sudo mystvpn connect --country DE --ip-type residential
```

To narrow a country to a city (or state where the service provides states),
list its targets and pass the exact identifier to `--city`:

```sh
sudo mystvpn cities --country DE --ip-type residential
sudo mystvpn connect --country DE --city berlin --ip-type residential
sudo mystvpn config set city berlin
sudo mystvpn config get city
sudo mystvpn config unset city
```

Run `connect` again with another country or IP type to replace the active
connection. You do not need to disconnect first. The client requests the new
configuration before bringing the existing tunnel down.

A successful connection prints:

```text
exit_ip: 1.2.3.4
country: DE
city: berlin
```

### Check or refresh a connection

```sh
sudo mystvpn status
```

Example output:

```text
Connected:   yes
IP address:  1.2.3.4
IP type:     residential
Country:     DE (Germany)
City:        berlin
Duration:    1h23m45s
```

Status reads local state without making an API request; it is not a live
connectivity check. With no active session, it prints `Connected:  no`.

To reconnect using the selected profile:

```sh
sudo mystvpn refresh
```

Refresh reuses the saved WireGuard keypair and prints the new connection
metadata. It requires an active session.

### Disconnect or sign out

```sh
sudo mystvpn disconnect
```

Disconnect closes the remote connection, brings down the local WireGuard
tunnel, and removes the managed configuration and active session state.

To also remove your stored authentication tokens:

```sh
sudo mystvpn logout
```

Logout disconnects an active tunnel locally and remotely before removing tokens.

## Updating

### Update with the installer

Rerun the [quick start installation command](#quick-start) to install the latest
release. On apt-based systems, it upgrades the Debian package; for standalone
installations, it replaces the binary in the installation directory.

If you used `MYSTVPN_INSTALL_DIR`, use the same setting again when updating
(see [Custom installation directory](#custom-installation-directory)). The
installer chooses its method on each run rather than detecting how you
previously installed the program.

Check the installed version afterward:

```sh
mystvpn version
```

### Update from the APT repository

If you configured the [APT repository](#install-from-the-apt-repository), update
the package with:

```sh
sudo apt update
sudo apt install --only-upgrade mystvpn
```

### Update an Arch Linux package

With the [pacman repository](#install-from-the-arch-linux-repository) configured:

```sh
sudo pacman -Syu
```

For a manually installed Arch package, download the newer `.pkg.tar.zst`, verify
its checksum, and install it with `sudo pacman -U ./<downloaded-filename>`.
Use pacman for packaged installations; the automatic installer uses the standalone
binary on Arch.

### Update a manually installed Debian package

Download the newer `.deb` from
[GitHub Releases](https://github.com/mysteriumnetwork/mysteriumvpncli/releases)
and run `sudo apt install ./<downloaded-filename>.deb` with its actual filename.
You can also use the automatic installer.

### Switching from standalone to a Debian package

An older `/usr/local/bin/mystvpn` can take precedence over the packaged
`/usr/bin/mystvpn`. The installer warns about this but leaves the old file in place.

After installing the Debian package, remove the previous standalone binary:

```sh
sudo rm /usr/local/bin/mystvpn
hash -r
mystvpn version
```

If you used a custom directory, remove that old copy instead. Use
`command -v mystvpn` to check which executable your shell finds.

## Advanced setup

### Custom installation directory

Set `MYSTVPN_INSTALL_DIR` to an absolute path:

```sh
curl -fsSL https://github.com/mysteriumnetwork/mysteriumvpncli/releases/latest/download/install.sh | MYSTVPN_INSTALL_DIR="$HOME/.local/bin" bash
```

This selects standalone installation even on apt-based systems. Add the
directory to your `PATH` or invoke the binary by its full path. If sudo does
not search your custom directory, use the full path for every command, for example:

```sh
sudo "$HOME/.local/bin/mystvpn" auth
sudo "$HOME/.local/bin/mystvpn" connect --country DE --ip-type residential
```

A writable installation directory avoids needing root to copy the binary,
but installing system dependencies and managing the VPN can still require privileges.

### Dependencies

All installation methods require a Linux kernel with WireGuard support.
The installer does not change or upgrade the kernel.

| Purpose | Required tools or packages |
| --- | --- |
| WireGuard tunnel | `wireguard-tools` (`wg` and `wg-quick`) |
| Network configuration | `iproute2` (called `iproute` on some distributions) and `sysctl` from `procps` / `procps-ng` |
| DNS configuration | `resolvconf` or `openresolv` |
| Routing rules | `nftables` or `iptables` |
| HTTPS downloads | `curl` and CA certificates |
| Standalone archive installation | Bash, `tar`, `gzip`, and `coreutils` |

The Debian and Arch packages declare their runtime dependencies so apt or pacman
can install them.
For standalone installation, the installer checks for required commands and
installs missing packages using `apt-get`, `dnf`, `yum`, `pacman`, or `zypper`.
On other distributions, install missing dependencies manually and rerun it.
Bash and curl must already be available to run the installation command.

## Security

- Authentication uses a browser approval URL; the CLI does not open the browser
  automatically. Access and refresh tokens are saved in owner-only files in the
  current user's configuration directory, along with pending activation state.
- Access tokens are attached automatically to API calls. An unauthorized response
  triggers one refresh-token exchange and one retry.
- The app-owned WireGuard keypair, active session, and generated configuration
  have owner-only permissions. Connection replacements and refreshes reuse the
  keypair and managed configuration path.
- WireGuard private keys and authentication tokens are never included in normal
  command output or debug HTTP logs.
- The generated WireGuard configuration contains the private key. Do not copy it
  or make it accessible to other users.
- Refresh and disconnect accept only WireGuard configuration paths managed by
  `mystvpn`.

## Development

### Build from source

Go 1.27 or later is required. From the repository root:

```sh
go build ./cmd/mystvpn
```

This creates `./mystvpn`. Running it on Linux requires the same runtime
dependencies and privileges as a release build.

Run from source with `go run ./cmd/mystvpn <command>`, for example:

```sh
MYSTVPN_DEBUG=true go run ./cmd/mystvpn status
```

Pass the package directory so Go compiles all CLI files. Running only
`cmd/mystvpn/main.go` omits the other files and fails with undefined-symbol errors.

See [domain discovery and failover](docs/failover.md) for fallback and cache behavior.

### Run tests

```sh
go test ./...
```

The Go test suite uses local mock APIs and a fake WireGuard runner. It does not
contact external services or modify real network interfaces.

Installer and Debian packaging checks are also available:

```sh
python3 test/install_test.py
python3 test/package_deb_test.py
```

### CI and releases

GitHub Actions runs Go tests with the race detector, shell checks, and installer
and packaging tests for every pull request. Pushing any tag runs those checks,
then builds Linux binaries for amd64, arm32 (ARMv7), and arm64 with CGO disabled.
The tag is embedded in `mystvpn version`.

The x86_64 Arch job uses `makepkg` to package the tested static amd64 binary
without modifying it, then installs the package in Arch Linux and checks its
embedded version.

After all builds succeed, CI publishes release archives, Debian and Arch packages,
and their `.sha256` files. New releases remain drafts until all assets have been
uploaded. The installer downloads packages from the latest release.

Each tagged workflow also provides a `mystvpn-linux-<architecture>` artifact
containing the archive, matching Debian package, and checksums. Extract an
archive with `tar -xzf mystvpn-linux-<architecture>.tar.gz` to preserve the
executable's permissions. A separate `mystvpn-linux-arch-x86_64` artifact contains
the Arch package and its checksum.

Debian package versions use the release tag, stripping an optional leading `v`
for compatibility, and use `~` for prerelease separators.

### Update notification failover

The CLI update notifier uses the same discovery configuration and domain
availability cache as API requests. Its public release requests do not attach
VPN API credentials. DNS/TCP dialing and each request attempt have a 500 ms
timeout. A 2-second overall cap covers discovery and fallback attempts.
Unavailable checks skip silently.

Automatic failover requires discovery to publish a working replacement for
`api.github.com` serving the same release metadata API paths.
`repository.mysterium.network` is an optional APT and pacman distribution
channel and is not required for CLI authentication, connection, or update
notifications.
