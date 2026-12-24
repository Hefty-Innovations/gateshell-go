#!/usr/bin/env sh
# install-agent.sh — installer for gateshell-agent.
# (Served as https://gateshell.com/dl/v2/install-agent.sh; go/install.sh in the
# gateshell-go repo is the same file.)
#
# Install (secrets are read from files, never from the command line -- argv
# is readable by every local user via ps / /proc/<pid>/cmdline):
#
#   umask 077
#   printf '%s\n' '<PAIRING_TOKEN>' > ~/.gateshell-token
#   curl -fsSLo install-agent.sh https://gateshell.com/dl/v2/install-agent.sh
#   sudo sh install-agent.sh --token-file ~/.gateshell-token
#   rm -f ~/.gateshell-token install-agent.sh
#
# Uninstall:
#
#   curl -fsSL https://gateshell.com/dl/v2/install-agent.sh | sudo sh -s -- --uninstall
#
# Options:
#   --token-file PATH             pairing token (first line of PATH)
#   --push-relay-token-file PATH  push-relay token; enables Apple Push alerts
#   --listen-addr HOST:PORT       default 127.0.0.1:8443 (must be loopback)
#   --allow-non-loopback          permit a non-loopback --listen-addr (the API
#                                 is plain HTTP: only behind your own TLS/VPN)
#   --version vX.Y.Z              release to install (default: latest)
#   --uninstall
# The tokens may instead come from the GATESHELL_AGENT_PAIRING_TOKEN /
# GATESHELL_AGENT_PUSH_RELAY_TOKEN environment variables (e.g. with
# `sudo --preserve-env=...`). The old --token / --push-relay-token flags
# still work but print a warning, because they expose the secret in argv.
#
# What install does:
#   1. Detects OS/arch, downloads the matching release binary AND the
#      release's checksums.txt, and refuses to install unless the binary's
#      SHA-256 matches.
#   2. Installs it to /usr/local/bin/gateshell-agent.
#   3. Writes /var/lib/gateshell-agent/config.json (owned by the service
#      user, which persists app-driven changes there) and the secrets file
#      /etc/gateshell-agent/gateshell-agent.env (root:gateshell-agent 0640 in
#      a root-owned directory: readable, never writable, by the service).
#   4. Installs (from the copy embedded below -- nothing else is fetched),
#      enables and (re)starts the systemd unit.
#
# Idempotent: safe to re-run (e.g. to upgrade, or to rotate the token).
# Re-running replaces the binary and config, then restarts the service.
#
# What --uninstall does: stops + disables the service, then removes the
# systemd unit, binary, config/data directories, and the service user.
# Idempotent — safe to run even if the agent was never installed (each step
# no-ops if its target doesn't exist).
#
# NOTE: this script targets systemd-based Linux distros, matching the
# agent's primary deployment target (see deploy/gateshell-agent.service).
# macOS / non-systemd Linux users should build from source and run the
# binary directly (`gateshell-agent serve`) or manage it with their own
# supervisor (launchd, runit, etc.) -- this installer intentionally does
# not attempt to cover those cases.
#
# NOTE for maintainers: the GateShell app pins the SHA-256 of this exact
# file (AgentInstaller.installerSHA256 in the iOS app) and refuses to run
# anything else. Any edit here must ship together with an app update that
# bumps that constant, or older app builds will refuse to install.

set -eu
# Everything this script creates is private unless explicitly widened.
umask 077

# ---- defaults (overridable via flags) --------------------------------
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/gateshell-agent"
DATA_DIR="/var/lib/gateshell-agent"
SERVICE_USER="gateshell-agent"
SERVICE_FILE="/etc/systemd/system/gateshell-agent.service"
REPO="Hefty-Innovations/gateshell-go" # binaries published via GitHub Releases
TOKEN="${GATESHELL_AGENT_PAIRING_TOKEN:-}"
PUSH_RELAY_TOKEN="${GATESHELL_AGENT_PUSH_RELAY_TOKEN:-}"
LISTEN_ADDR="127.0.0.1:8443"
ALLOW_NON_LOOPBACK=0
VERSION="latest"
UNINSTALL=0

# Reads the first line of a secret file without the secret ever appearing in
# any process's argv (head/tr read it through a pipe).
read_secret_file() {
	if [ ! -f "$1" ] || [ ! -r "$1" ]; then
		echo "error: cannot read secret file: $1" >&2
		exit 1
	fi
	head -n 1 "$1" | tr -d '\r\n\t '
}

# Tokens are written into a systemd EnvironmentFile, so restrict them to a
# charset that cannot break out of a KEY=value line (covers hex, base32 and
# base64 tokens). The value itself is never echoed.
validate_secret() {
	case "$2" in
	"" | *[!A-Za-z0-9._~+/=-]*)
		echo "error: $1 must be non-empty and contain only A-Z a-z 0-9 . _ ~ + / = -" >&2
		exit 1
		;;
	esac
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	else
		echo "error: need sha256sum or shasum to verify downloads" >&2
		return 1
	fi
}

# HTTPS only, including across redirects (GitHub release downloads redirect).
fetch() {
	curl -fsSL --proto '=https' --tlsv1.2 "$1" -o "$2"
}

# ---- arg parsing -------------------------------------------------------
while [ $# -gt 0 ]; do
	case "$1" in
	--token)
		echo "warning: --token exposes the pairing token to other local users via ps; use --token-file" >&2
		TOKEN="$2"
		shift 2
		;;
	--token-file)
		TOKEN="$(read_secret_file "$2")"
		shift 2
		;;
	--push-relay-token)
		echo "warning: --push-relay-token exposes the token to other local users via ps; use --push-relay-token-file" >&2
		PUSH_RELAY_TOKEN="$2"
		shift 2
		;;
	--push-relay-token-file)
		PUSH_RELAY_TOKEN="$(read_secret_file "$2")"
		shift 2
		;;
	--listen-addr)
		LISTEN_ADDR="$2"
		shift 2
		;;
	--allow-non-loopback)
		ALLOW_NON_LOOPBACK=1
		shift
		;;
	--version)
		VERSION="$2"
		shift 2
		;;
	--uninstall)
		UNINSTALL=1
		shift
		;;
	*)
		echo "unknown argument: $1" >&2
		exit 1
		;;
	esac
done

# ---- privilege check (both paths need it) ---------------------------------
if [ "$(id -u)" -ne 0 ]; then
	echo "error: this script must be run as root (it manages a systemd unit and a service user)" >&2
	exit 1
fi

# ---- uninstall path ---------------------------------------------------
if [ "$UNINSTALL" -eq 1 ]; then
	echo "==> Uninstalling gateshell-agent"

	if command -v systemctl >/dev/null 2>&1; then
		systemctl stop gateshell-agent 2>/dev/null || true
		systemctl disable gateshell-agent 2>/dev/null || true
	fi

	if [ -f "$SERVICE_FILE" ]; then
		rm -f "$SERVICE_FILE"
		command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null || true
		echo "==> Removed ${SERVICE_FILE}"
	fi

	if [ -f "${INSTALL_DIR}/gateshell-agent" ]; then
		rm -f "${INSTALL_DIR}/gateshell-agent"
		echo "==> Removed ${INSTALL_DIR}/gateshell-agent"
	fi

	if [ -d "$CONFIG_DIR" ]; then
		rm -rf "$CONFIG_DIR"
		echo "==> Removed ${CONFIG_DIR}"
	fi

	if [ -d "$DATA_DIR" ]; then
		rm -rf "$DATA_DIR"
		rm -rf /var/spool/gateshell-agent
		echo "==> Removed ${DATA_DIR}"
	fi

	if id "$SERVICE_USER" >/dev/null 2>&1; then
		userdel "$SERVICE_USER" 2>/dev/null || true
		echo "==> Removed system user '$SERVICE_USER'"
	fi

	echo "==> gateshell-agent uninstalled."
	exit 0
fi

# ---- install path -------------------------------------------------------
if [ -z "$TOKEN" ]; then
	echo "error: --token-file <PATH> is required (generate a token with 'gateshell-agent pair' on an existing install, or let the app generate one during setup)" >&2
	exit 1
fi
validate_secret "pairing token" "$TOKEN"
if [ -n "$PUSH_RELAY_TOKEN" ]; then
	validate_secret "push relay token" "$PUSH_RELAY_TOKEN"
fi

# listen_addr goes into JSON and must stay loopback unless explicitly
# overridden (the agent itself refuses a non-loopback bind otherwise).
case "$LISTEN_ADDR" in
*[!]A-Za-z0-9.:[-]*)
	echo "error: invalid --listen-addr: $LISTEN_ADDR" >&2
	exit 1
	;;
esac
case "$LISTEN_ADDR" in
127.*:* | localhost:* | "[::1]":*) ;;
*)
	if [ "$ALLOW_NON_LOOPBACK" -ne 1 ]; then
		echo "error: --listen-addr $LISTEN_ADDR is not a loopback address. The agent API is plain HTTP;" >&2
		echo "       reach it over SSH instead, or pass --allow-non-loopback if you front it with your own TLS/VPN." >&2
		exit 1
	fi
	echo "warning: binding the agent API to non-loopback address $LISTEN_ADDR (plain HTTP)" >&2
	;;
esac
case "$VERSION" in
latest | v[0-9]*) ;;
*)
	echo "error: --version must look like vX.Y.Z (or 'latest')" >&2
	exit 1
	;;
esac
case "$VERSION" in
*[!A-Za-z0-9._-]*)
	echo "error: invalid --version" >&2
	exit 1
	;;
esac

# ---- OS/arch detection ---------------------------------------------------
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
linux) ;;
darwin) ;;
*)
	echo "error: unsupported OS: $OS (gateshell-agent targets Linux servers; macOS is supported for local dev only)" >&2
	exit 1
	;;
esac

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
x86_64 | amd64) ARCH="amd64" ;;
aarch64 | arm64) ARCH="arm64" ;;
*)
	echo "error: unsupported architecture: $ARCH_RAW" >&2
	exit 1
	;;
esac

if [ "$VERSION" = "latest" ]; then
	DOWNLOAD_BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
	DOWNLOAD_BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
ASSET="gateshell-agent-${OS}-${ARCH}"
BINARY_URL="${DOWNLOAD_BASE_URL}/${ASSET}"
CHECKSUMS_URL="${DOWNLOAD_BASE_URL}/checksums.txt"
echo "==> Installing gateshell-agent ${VERSION} for ${OS}/${ARCH}"
echo "    (source: ${BINARY_URL})"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
trap 'exit 1' INT TERM

# ---- download + verify binary ---------------------------------------------
# checksums.txt is GoReleaser's output for the same release
# (`<sha256>  <asset>` per line, see .goreleaser.yaml). This catches a
# corrupted or swapped download. The checksums file itself is signed in CI
# (cosign keyless, GitHub OIDC); when cosign is installed that signature is
# checked too, which is what ties the release to this repository's workflow.
# Set GATESHELL_REQUIRE_SIGNATURE=1 to refuse installs that can't be verified.
echo "==> Downloading binary and checksums"
fetch "$CHECKSUMS_URL" "$WORK_DIR/checksums.txt"
if command -v cosign >/dev/null 2>&1; then
	if fetch "${CHECKSUMS_URL}.sigstore.json" "$WORK_DIR/checksums.txt.sigstore.json" 2>/dev/null; then
		echo "==> Verifying release signature"
		if ! cosign verify-blob \
			--bundle "$WORK_DIR/checksums.txt.sigstore.json" \
			--certificate-identity-regexp "^https://github.com/${REPO}/\.github/workflows/release\.yml@refs/tags/v" \
			--certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
			"$WORK_DIR/checksums.txt" >/dev/null 2>&1; then
			echo "error: checksums.txt signature does not verify; refusing to install" >&2
			exit 1
		fi
	elif [ "${GATESHELL_REQUIRE_SIGNATURE:-0}" = "1" ]; then
		echo "error: release has no checksums.txt signature and GATESHELL_REQUIRE_SIGNATURE=1" >&2
		exit 1
	else
		echo "warning: release predates signed checksums; verified by SHA-256 only" >&2
	fi
elif [ "${GATESHELL_REQUIRE_SIGNATURE:-0}" = "1" ]; then
	echo "error: GATESHELL_REQUIRE_SIGNATURE=1 but cosign is not installed" >&2
	exit 1
fi
fetch "$BINARY_URL" "$WORK_DIR/$ASSET"
EXPECTED="$(awk -v f="$ASSET" '$2 == f || $2 == ("*" f) {print $1}' "$WORK_DIR/checksums.txt")"
case "$EXPECTED" in
"" | *[!0-9a-f]*)
	echo "error: no SHA-256 for ${ASSET} in the release's checksums.txt; refusing to install" >&2
	exit 1
	;;
esac
if [ "${#EXPECTED}" -ne 64 ]; then
	echo "error: malformed checksum entry for ${ASSET}; refusing to install" >&2
	exit 1
fi
ACTUAL="$(sha256_of "$WORK_DIR/$ASSET")"
if [ "$ACTUAL" != "$EXPECTED" ]; then
	echo "error: SHA-256 mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL}); refusing to install" >&2
	exit 1
fi
echo "==> Verified SHA-256 ${ACTUAL}"

# ---- service user (idempotent: only create if missing) --------------------
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
	echo "==> Creating system user '$SERVICE_USER'"
	useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# ---- install binary (same-filesystem rename, so the swap is atomic) -------
cp "$WORK_DIR/$ASSET" "${INSTALL_DIR}/.gateshell-agent.new"
chown root:root "${INSTALL_DIR}/.gateshell-agent.new" 2>/dev/null || true
chmod 755 "${INSTALL_DIR}/.gateshell-agent.new"
mv -f "${INSTALL_DIR}/.gateshell-agent.new" "${INSTALL_DIR}/gateshell-agent"
echo "==> Installed ${INSTALL_DIR}/gateshell-agent"

# ---- directories --------------------------------------------------------
# CONFIG_DIR holds only the secrets file and is root-owned: the service can
# enter it (group) and read the env file, but cannot create, replace or
# delete anything in it. DATA_DIR is the service's own writable state
# (database, push-token store, and config.json, which the runtime API
# persists to with a temp-file+rename write).
mkdir -p "$CONFIG_DIR" "$DATA_DIR"
chown root:"$SERVICE_USER" "$CONFIG_DIR"
chmod 750 "$CONFIG_DIR"
chown "$SERVICE_USER":"$SERVICE_USER" "$DATA_DIR"
chmod 700 "$DATA_DIR"
# Drop-box for `gateshell-agent run-job`: any user's cron job may add its
# result, only the agent may list them.
install -d -m 755 /var/spool/gateshell-agent
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 1733 /var/spool/gateshell-agent/jobs
# Earlier installers kept a service-writable config.json in CONFIG_DIR.
rm -f "${CONFIG_DIR}/config.json" "${CONFIG_DIR}/config.json.tmp"

# ---- config file (idempotent: overwritten on every run) --------------
CONFIG_FILE="${DATA_DIR}/config.json"
ALLOW_JSON=""
if [ "$ALLOW_NON_LOOPBACK" -eq 1 ]; then
	ALLOW_JSON='
  "allow_non_loopback": true,'
fi
SERVER_NAME="$(hostname | tr -cd 'A-Za-z0-9._-')"
cat >"$CONFIG_FILE" <<EOF
{
  "listen_addr": "${LISTEN_ADDR}",${ALLOW_JSON}
  "db_path": "${DATA_DIR}/gateshell-agent.db",
  "poll_interval": "5m",
  "server_name": "${SERVER_NAME:-gateshell-agent}"
}
EOF
chown "$SERVICE_USER":"$SERVICE_USER" "$CONFIG_FILE"
chmod 600 "$CONFIG_FILE"
echo "==> Wrote ${CONFIG_FILE}"

# ---- env file (secrets live here, not in the JSON config or unit file) ----
# Written to a private (0600, umask 077) temp file in the same directory,
# permissions fixed, then renamed into place: the secret is never readable
# by anyone but root at any point, and printf is a shell builtin, so the
# tokens never appear in any process's argv.
ENV_FILE="${CONFIG_DIR}/gateshell-agent.env"
ENV_TMP="$(mktemp "${CONFIG_DIR}/.gateshell-agent.env.XXXXXX")"
printf 'GATESHELL_AGENT_PAIRING_TOKEN=%s\n' "$TOKEN" >"$ENV_TMP"
# Enables APNs delivery via the push relay. Only written when supplied:
# an empty GATESHELL_AGENT_PUSH_RELAY_TOKEN= line would be indistinguishable
# from unset to the agent anyway, and omitting it keeps the file honest
# about what is actually configured.
if [ -n "$PUSH_RELAY_TOKEN" ]; then
	printf 'GATESHELL_AGENT_PUSH_RELAY_TOKEN=%s\n' "$PUSH_RELAY_TOKEN" >>"$ENV_TMP"
fi
chown root:"$SERVICE_USER" "$ENV_TMP"
chmod 640 "$ENV_TMP"
mv -f "$ENV_TMP" "$ENV_FILE"
echo "==> Wrote ${ENV_FILE} (root:${SERVICE_USER}, mode 640)"

# ---- systemd unit (idempotent: overwritten on every run) ----------------
# Embedded rather than downloaded so the unit is covered by whatever
# integrity check covered this script. Keep in sync with
# deploy/gateshell-agent.service (a Go test enforces it).
cat >"$SERVICE_FILE" <<'GATESHELL_UNIT'
[Unit]
Description=GateShell Agent — optional self-hosted metrics + alerting sidecar
Documentation=https://gateshell.com/agent
After=network-online.target
Wants=network-online.target

# NOTE: install.sh embeds a copy of this unit (so curl|sh installs never
# fetch an unverified unit file); cmd/gateshell-agent's deploy sync test
# fails if the two drift apart. Edit both together.

[Service]
Type=simple
User=gateshell-agent
Group=gateshell-agent

# EnvironmentFile carries the pairing token and any other secrets so they
# never appear in `systemctl status` / `ps` output. install.sh writes it
# root:gateshell-agent mode 0640 inside the root-owned /etc/gateshell-agent,
# so the service can read its credentials but never rewrite them.
EnvironmentFile=/etc/gateshell-agent/gateshell-agent.env

# config.json lives in the service's own state directory rather than /etc:
# PATCH /api/v1/config and /api/v1/alerts persist to it via an atomic
# temp-file+rename write (see config.SavePollInterval), which needs write
# access to the containing directory. Keeping it here lets /etc stay
# read-only to the service.
ExecStart=/usr/local/bin/gateshell-agent serve --config /var/lib/gateshell-agent/config.json
Restart=on-failure
RestartSec=5s

# Hardening. Loosen ProtectSystem/ReadWritePaths if DBPath lives outside
# /var/lib/gateshell-agent.
#
# What the service legitimately needs: read /proc and /sys, statfs(),
# exec read-only status tools (systemctl, docker, crontab, pm2, apt-get -s,
# dnf, ss, sshd -T, ufw, firewall-cmd, nft), talk to systemd/D-Bus and the
# Docker socket (AF_UNIX), list sockets/firewall rules (AF_NETLINK, used by
# ss/nft and Go's interface listing) and reach the push relay (AF_INET/6).
# Nothing below takes any of that away.
#
# Mosh is unaffected: `gateshell-agent mosh-server` is never spawned by this
# service -- the app launches it over SSH as the logged-in user, outside
# this unit, so the user's shell does not inherit any of these restrictions.
#
# MemoryDenyWriteExecute is deliberately NOT set: it would be inherited by
# the status tools this service execs, and `pm2 jlist` runs Node.js, whose
# V8 JIT needs writable+executable mappings (the Go binary itself would be
# fine). Re-evaluate if the pm2 collector is ever dropped.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/gateshell-agent
UMask=0077
CapabilityBoundingSet=
AmbientCapabilities=
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectHostname=true
ProtectClock=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
GATESHELL_UNIT
chmod 644 "$SERVICE_FILE"
echo "==> Installed ${SERVICE_FILE}"

systemctl daemon-reload
systemctl enable gateshell-agent
systemctl restart gateshell-agent

echo "==> gateshell-agent installed and running."
echo "    Check status with: systemctl status gateshell-agent"
echo "    Tail logs with:    journalctl -u gateshell-agent -f"
