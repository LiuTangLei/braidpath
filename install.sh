#!/bin/sh
# BraidPath installer. POSIX sh: works with dash, BusyBox ash and macOS sh.
# SPDX-License-Identifier: Apache-2.0
set -eu

REPO=https://github.com/LiuTangLei/braidpath
API=https://api.github.com/repos/LiuTangLei/braidpath/releases/latest
operation=install
version=
local_file=
expected_hash=
architecture=
prefix=
component=braidpath
service=
dry_run=0
self_test=0
work=
staged=
run_stage=
created_bin=
lock=
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }
has() { command -v "$1" >/dev/null 2>&1; }
cleanup() {
    [ -z "$staged" ] || rm -f "$staged"
    [ -z "$run_stage" ] || rm -f "$run_stage"
    if [ -n "$created_bin" ]; then rmdir "$created_bin" 2>/dev/null || true; fi
    [ -z "$work" ] || rm -rf "$work"
    [ -z "$lock" ] || rmdir "$lock"
}
trap cleanup 0
trap 'exit 130' INT
trap 'exit 143' TERM
usage() {
    cat <<'HELP'
Usage: sh install.sh [options]
  --component NAME      braidpath (default), chromium or caddy
  --version vX.Y.Z      Install a specific release (default: latest stable)
  --local FILE          Use a trusted local binary or named component .tar.gz
  --sha256 HEX          Expected SHA-256 for --local (downloads always verify)
  --prefix DIR          Install into DIR/bin (user default: $HOME/.local/bin)
  --arch ARCH           amd64, arm64, 386, armv7 or armv6
  --service MODE        none (default), auto, systemd, openrc, procd, rc, launchd
  --self-test           Test braidpath or chromium on loopback before replacement
  --check               Show installed and latest stable version; change nothing
  --remove              Remove installed program/service; retain all config/keys
  --dry-run             Print the plan without downloads or system changes
  --print-target        Print the detected release asset name and exit
  -h, --help            Show help

First install: no startup service unless requested. Run braidpath self-test.
Re-run with the same prefix and component to upgrade. Config and keys are kept.
Caddy and Chromium: Linux amd64/arm64 and macOS arm64. No service integration.
  sh install.sh --component caddy       # installs braidpath-caddy, never caddy
  sh install.sh --component chromium    # installs braidpath-chromium
Windows: use install.ps1. No automatic package-manager or firewall changes.
HELP
}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version|--local|--sha256|--prefix|--arch|--service|--component)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then fail "Missing value for $1"; fi
            case "$1" in
                --version) version=$2;; --local) local_file=$2;; --sha256) expected_hash=$2;;
                --component) component=$2;; --prefix) prefix=$2;; --arch) architecture=$2;; --service) service=$2;;
            esac
            shift 2;;
        --check|--remove|--print-target)
            [ "$operation" = install ] || fail 'Choose only one operation'
            operation=${1#--}; shift;;
        --dry-run) dry_run=1; shift;;
        --self-test) self_test=1; shift;;
        -h|--help) usage; exit 0;;
        *) fail "Unknown option: $1";;
    esac
done
[ -z "$version" ] || [ -z "$local_file" ] || fail '--version and --local are mutually exclusive'
[ -z "$expected_hash" ] || [ -n "$local_file" ] || fail '--sha256 requires --local'
if [ "$self_test" = 1 ]; then
    [ "$operation" = install ] || fail '--self-test requires an install or upgrade'
    [ "$component" != caddy ] || fail '--self-test is available for braidpath and chromium'
fi
if [ "$operation" = print-target ]; then
    [ -z "$local_file" ] || fail '--print-target cannot be used with --local'
elif [ "$operation" != install ]; then
    [ -z "$version$local_file$expected_hash" ] || fail 'Install options cannot be used with this operation'
fi
validate_version() {
    case "$1" in v[0-9]*) ;; *) fail "Invalid release version: $1";; esac
    case "$1" in *[!a-zA-Z0-9._-]*) fail 'Invalid characters in release version';; esac
}
[ -z "$version" ] || validate_version "$version"
if [ -n "$expected_hash" ]; then
    [ "${#expected_hash}" -eq 64 ] || fail 'SHA-256 must contain 64 hexadecimal characters'
    case "$expected_hash" in *[!a-fA-F0-9]*) fail 'Invalid SHA-256';; esac
    expected_hash=$(printf '%s' "$expected_hash" | tr 'A-F' 'a-f')
fi
case "$(uname -s)" in
    Linux) os=linux;; Darwin) os=darwin;; FreeBSD) os=freebsd;;
    MINGW*|MSYS*|CYGWIN*) fail 'Use install.ps1 in Windows PowerShell';;
    *) fail 'Supported systems: Linux, macOS, FreeBSD; Windows uses install.ps1';;
esac
if [ -z "$architecture" ]; then
    case "$(uname -m)" in
        x86_64|amd64) architecture=amd64;;
        aarch64|arm64) architecture=arm64;;
        i386|i486|i586|i686|x86) architecture=386;;
        armv7*|armv8l) architecture=armv7;;
        armv6*) architecture=armv6;;
        *) fail "No release target for $(uname -m). See scripts/release-targets.json for supported platforms.";;
    esac
    # Select the userspace ABI, which can differ from the running Linux kernel.
    if [ "$os" = linux ]; then
        bits=$(getconf LONG_BIT 2>/dev/null || true)
        if [ -z "$bits" ] && has od; then
            class=$(od -An -t u1 -j 4 -N 1 /bin/sh | tr -d ' ')
            [ "$class" != 1 ] || bits=32
        fi
        if [ "$bits" = 32 ]; then
            case "$architecture" in amd64) architecture=386;; arm64) architecture=armv7;; esac
        fi
    elif [ "$os" = darwin ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
        architecture=arm64
    fi
fi
case "$os/$architecture" in
    linux/amd64|linux/arm64|linux/386|linux/armv7|linux/armv6|darwin/amd64|darwin/arm64|freebsd/amd64) ;;
    *) fail "No supported release asset for $os/$architecture";;
esac
platform=$os-$architecture
case "$component" in
    braidpath) program=braidpath; member=braidpath;;
    chromium|caddy)
        case "$platform" in
            linux-amd64|linux-arm64|darwin-arm64) ;;
            *) fail "No $component package for $platform. Use --component braidpath or build from source.";;
        esac
        case "$service" in ''|none) ;; *) fail "Use --service none with --component $component";; esac
        program=braidpath-$component
        member=$program
        [ "$component" != caddy ] || member=caddy
        if [ -n "$local_file" ]; then
            file=${local_file##*/}
            release=${file#"$program-"}
            version=v${release%"-$platform.tar.gz"}
            validate_version "$version"
            [ "$file" = "$program-${version#v}-$platform.tar.gz" ] || fail "Expected $program-VERSION-$platform.tar.gz"
        fi;;
    *) fail "Unknown component: $component. Choose braidpath, chromium or caddy.";;
esac
asset_name() {
    if [ "$component" = braidpath ]; then asset=$program-$platform
    else release=${version#v}; asset=$program-${release:-VERSION}-$platform.tar.gz
    fi
}
asset_name
if [ "$operation" = print-target ] && { [ "$component" = braidpath ] || [ -n "$version" ] || [ "$dry_run" = 1 ]; }; then
    say "$asset"; exit 0
fi
custom_prefix=0
if [ -n "$prefix" ]; then custom_prefix=1
elif [ "$os" = darwin ] || [ "$(id -u)" != 0 ]; then prefix=$HOME/.local
else prefix=/usr/local
fi
case "$prefix" in /*) ;; *) fail '--prefix must be an absolute path';; esac
prefix=${prefix%/}
[ -n "$prefix" ] || fail 'The filesystem root is not an installation prefix'
binary=$prefix/bin/$program
metadata=$prefix/lib/$program
receipt=$metadata/installed
if [ -z "$service" ]; then
    service=none
    # A default upgrade/removal should keep the previously chosen manager.
    if [ "$component" = braidpath ] && [ -f "$receipt" ]; then service=$(sed -n '2p' "$receipt"); fi
fi
if [ "$service" = auto ]; then
    service=none
    if [ "$custom_prefix" = 0 ]; then
        if [ "$os" = darwin ] && [ "$(id -u)" != 0 ]; then service=launchd
        elif [ "$(id -u)" = 0 ]; then
            if [ "$os" = freebsd ]; then service=rc
            elif [ -d /run/systemd/system ] && has systemctl; then service=systemd
            elif [ -r /etc/rc.common ] && has ubus; then service=procd
            elif has rc-service; then service=openrc
            fi
        fi
    fi
fi
case "$os/$service" in
    */none|linux/systemd|linux/openrc|linux/procd|freebsd/rc|darwin/launchd) ;;
    *) fail "Service manager $service is not supported on $os";;
esac
wrapper=$prefix/libexec/braidpath-run
if [ "$service" = launchd ]; then
    config=$HOME/.config/braidpath
    state=$HOME/.local/share/braidpath
    unit=$HOME/Library/LaunchAgents/org.braidpath.plist
elif [ "$service" = none ]; then
    config=$prefix/etc/$program
    state=$prefix/var/lib/$program
    unit=
else
    config=/etc/braidpath
    state=/var/lib/braidpath
    case "$service" in
        systemd) unit=/etc/systemd/system/braidpath.service;;
        openrc|procd) unit=/etc/init.d/braidpath;;
        rc) config=/usr/local/etc/braidpath; state=/var/db/braidpath; unit=/usr/local/etc/rc.d/braidpath;;
    esac
fi
# Service formats have different escaping rules; constrain generated service paths.
if [ "$service" != none ]; then
    case "$prefix$config$state$unit" in *[!a-zA-Z0-9_./-]*) fail 'Service paths must use letters, digits, _, ., / or -; use --service none for other paths';; esac
fi
if [ "$dry_run" = 1 ]; then
    if [ "$self_test" = 1 ]; then say 'Test on loopback before installing'; fi
    say "operation=$operation asset=$asset version=${version:-latest} binary=$binary service=$service"
    if [ "$component" = braidpath ]; then say "config=$config/args state=$state"
    elif [ "$component" = caddy ]; then say "example=$config/Caddyfile"
    fi
    exit 0
fi
fetch() {
    if has curl; then
        curl -q --fail --location --silent --show-error --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 "$1" -o "$2"
    elif has wget && wget --help 2>&1 | grep -q -- '--https-only'; then
        wget --https-only --timeout=30 --tries=1 -q -O "$2" "$1"
    else fail 'Install curl or GNU wget with HTTPS support first'
    fi
}
new_work() { work=$(mktemp -d "${TMPDIR:-/tmp}/braidpath-install.XXXXXX"); }
latest() {
    fetch "$API" "$work/release.json" || fail 'Cannot resolve the latest release. Specify --version vX.Y.Z or use --local FILE.'
    version=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$work/release.json")
    validate_version "$version"
}
if [ "$operation" = print-target ]; then
    new_work; latest; asset_name; say "$asset"; exit 0
fi
if [ "$operation" = check ]; then
    new_work; latest
    installed=not-installed
    if [ -x "$binary" ]; then
        if [ "$component" = caddy ]; then
            [ -f "$receipt" ] || fail "Unmanaged $binary"
            installed=$(sed -n '3p' "$receipt")
        else installed=$("$binary" --version)
        fi
    fi
    say "Installed: $installed"
    say "Latest: $version"
    exit 0
fi
if [ "$service" != none ] && [ "$service" != launchd ]; then
    [ "$(id -u)" = 0 ] || fail 'System service installation requires root; use --service none for a user install'
fi
[ "$service" != launchd ] || [ "$(id -u)" != 0 ] || fail 'Run the launchd installer as the login user, without sudo'
if [ "$operation" = remove ] && [ ! -f "$receipt" ]; then fail "No managed $program installation at $prefix"; fi
mkdir -p "$metadata"
mkdir "$metadata/install.lock" 2>/dev/null || fail 'Another installer is running (or a stale install.lock needs inspection)'
lock=$metadata/install.lock
if [ -f "$receipt" ]; then
    [ "$(sed -n '1p' "$receipt")" = 'BraidPath installer v1' ] || fail 'Unrecognized installation receipt'
    if [ "$operation" = install ]; then
        case "$(sed -n '3p' "$receipt")" in
            "$program 1.1."[0-9]*) ;;
            *) fail 'Cannot upgrade this installation in place. Use a separate --prefix and --service none for BraidPath 1.1.x.' ;;
        esac
    fi
    previous_service=$(sed -n '2p' "$receipt")
    [ "$previous_service" = "$service" ] || fail "Existing install uses $previous_service; use --service $previous_service"
elif [ "$operation" = remove ]; then fail "No managed $program installation at $prefix"
elif [ -e "$binary" ] || [ -L "$binary" ]; then fail "Refusing to overwrite unmanaged $binary. Choose a different --prefix."
fi
if [ -n "$unit" ] && [ -e "$unit" ]; then
    grep -q 'Managed by BraidPath installer' "$unit" || fail "Refusing to replace unmanaged $unit"
    grep -Fq "$wrapper" "$unit" || fail "Another installation owns $unit"
fi
if [ "$component" = braidpath ] && [ -e "$wrapper" ]; then
    grep -q 'Managed by BraidPath installer' "$wrapper" || fail "Refusing to replace unmanaged $wrapper"
fi
stop_service() {
    case "$service" in
        systemd) systemctl stop braidpath.service; systemctl disable braidpath.service;;
        openrc) if rc-service braidpath status >/dev/null 2>&1; then rc-service braidpath stop; fi; rc-update del braidpath default >/dev/null 2>&1 || true;;
        procd) /etc/init.d/braidpath stop; /etc/init.d/braidpath disable;;
        rc) if service braidpath onestatus >/dev/null 2>&1; then service braidpath onestop; fi; sysrc -x braidpath_enable >/dev/null 2>&1 || true;;
        launchd) if launchctl print "gui/$(id -u)/org.braidpath" >/dev/null 2>&1; then launchctl bootout "gui/$(id -u)/org.braidpath"; fi;;
    esac
}
if [ "$operation" = remove ]; then
    stop_service
    rm -f "$binary" "$receipt"
    [ "$component" != braidpath ] || rm -f "$wrapper"
    [ -z "$unit" ] || rm -f "$unit"
    [ "$service" != systemd ] || systemctl daemon-reload
    say "Removed $binary. Configuration, credentials and state were retained."
    exit 0
fi
[ "$component" = braidpath ] || has tar || fail 'Install tar to unpack this component'
new_work
if [ -z "$local_file" ] && [ -z "$version" ]; then latest; fi
case "$version" in ''|v1.1.[0-9]*) ;; *) fail 'A BraidPath 1.1.x release is required.';; esac
if [ -n "$local_file" ]; then
    [ -f "$local_file" ] || fail "Not a file: $local_file"
    cat < "$local_file" > "$work/download"
else
    asset_name
    base=$REPO/releases/download/$version
    say "Downloading $asset ($version)..."
    fetch "$base/SHA256SUMS" "$work/SHA256SUMS" || fail "Cannot download $base/SHA256SUMS. Check the release or use --local FILE."
    expected_hash=$(awk -v name="$asset" '$2 == name {print $1}' "$work/SHA256SUMS")
    [ "${#expected_hash}" -eq 64 ] || fail "Missing or duplicate checksum for $asset"
    case "$expected_hash" in *[!a-f0-9]*) fail 'Malformed release checksum';; esac
    fetch "$base/$asset" "$work/download" || fail "Cannot download $base/$asset. Use --local FILE with a verified copy."
fi
if [ -n "$expected_hash" ]; then
    if has sha256sum; then actual_hash=$(sha256sum "$work/download" | awk '{print $1}')
    elif has shasum; then actual_hash=$(shasum -a 256 "$work/download" | awk '{print $1}')
    elif has sha256; then actual_hash=$(sha256 -q "$work/download")
    else fail 'Install sha256sum, shasum or sha256 to verify the download'
    fi
    [ "$actual_hash" = "$expected_hash" ] || fail 'SHA-256 mismatch; installed binary was not changed'
fi
# Extract only known regular payloads to our own files. Never unpack an archive
# directly over an installation, or execute from a possibly noexec /tmp.
if [ ! -d "$prefix/bin" ]; then
    if mkdir "$prefix/bin" 2>/dev/null; then created_bin=$prefix/bin
    elif [ ! -d "$prefix/bin" ]; then fail "Cannot create $prefix/bin. Choose a writable --prefix."
    fi
fi
staged=$(mktemp "$prefix/bin/.$program.XXXXXX")
archive_file() {
    if ! tar -xzOf "$work/download" "${asset%.tar.gz}/$1" > "$2" || [ ! -s "$2" ]; then
        fail "Missing or invalid $1 in $asset"
    fi
}
if [ "$component" = braidpath ]; then
    cp "$work/download" "$staged"
else
    archive_file "$member" "$staged"
    archive_file revision "$work/revision"
    revision=$(cat "$work/revision")
    [ "${#revision}" -eq 40 ] || fail "Missing revision in $asset"
    case "$revision" in *[!a-f0-9]*) fail "Invalid revision in $asset";; esac
fi
chmod 755 "$staged"
if [ "$component" = caddy ]; then
    "$staged" list-modules > "$work/modules" || fail "Cannot run Caddy for $platform"
    for module in braidpath forward_proxy; do
        grep -Fxq "http.handlers.$module" "$work/modules" || fail "Missing Caddy module: $module"
    done
    "$staged" build-info | grep -F "vcs.revision=$revision" >/dev/null || fail 'Caddy build does not match archive revision'
    binary_version="$program ${version#v}"
else
    reported=$("$staged" --version) || fail "Cannot run $asset. Check the OS, architecture and execute permissions on $prefix/bin."
    case "$reported" in 'braidpath 1.1.'[0-9]*) ;; *) fail 'Expected a BraidPath 1.1.x executable';; esac
    [ -z "$version" ] || [ "$reported" = "braidpath ${version#v}" ] || fail 'Binary version does not match release tag'
    binary_version="$program ${reported#braidpath }"
    if [ "$self_test" = 1 ]; then
        say "Testing $binary_version on loopback before installation..."
        "$staged" self-test || fail 'Self-test failed. The installed program and configuration are unchanged.'
    fi
fi

quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
finish_install() {
    # Replace on the destination filesystem; running Unix processes are untouched.
    mv -f "$staged" "$binary"
    staged=
    created_bin=
    printf 'BraidPath installer v1\n%s\n%s\n' "$service" "$binary_version" > "$receipt"
    say "Installed $binary_version at $binary"
    case "$binary_version" in
        'braidpath-caddy '*|*' 1.1.0') ;;
        *) if [ "$self_test" = 0 ]; then say "Local test: $(quote "$binary") self-test"; fi;;
    esac
    if [ "$component" != caddy ] && [ "$service" = none ]; then
        patch=${reported#braidpath 1.1.}
        if [ "${patch%%[!0-9]*}" -ge 3 ]; then
            say "Try a local proxy: $(quote "$binary") local-proxy --port 0"
            say 'Use the printed address in one app. Press Ctrl+C to stop.'
        fi
    fi
    if [ "$(command -v "$program" || true)" != "$binary" ]; then
        say "Use in this shell: export PATH=$(quote "$prefix/bin"):\$PATH"
    fi
}
if [ "$component" = chromium ]; then
    finish_install
    say "Client help: $(quote "$binary") client --webtransport --help"
    exit 0
fi
if [ "$component" = caddy ]; then
    archive_file Caddyfile "$work/Caddyfile"
    (umask 077; mkdir -p "$config/local")
    fresh=0
    if [ ! -e "$config/Caddyfile" ]; then
        (umask 077; set -C; cat "$work/Caddyfile" > "$config/Caddyfile")
        fresh=1
    fi
    if [ ! -e "$config/local/token" ]; then
        token=$(od -An -N 32 -t x1 /dev/urandom | tr -d ' \n')
        [ "${#token}" = 64 ] || fail 'Cannot generate a local token'
        (umask 077; set -C; printf '%s\n' "$token" > "$config/local/token")
    fi
    finish_install
    say "No site was started. Review $config/Caddyfile and keep local/token private."
    if [ "$fresh" = 1 ]; then
        say "Try locally: cd $(quote "$config") && XDG_DATA_HOME=\"\$PWD/local/caddy-data\" XDG_CONFIG_HOME=\"\$PWD/local/caddy-config\" $(quote "$binary") run --config Caddyfile"
    fi
    exit 0
fi

# One argument per line: no shell evaluation of configuration or credentials.
mkdir -p "$prefix/libexec" "$config" "$state"
fresh=0
chmod 700 "$state"
if [ ! -e "$config/args" ]; then
    fresh=1
    (umask 077; set -C; cat > "$config/args" <<ARGS
# Local-only example. One literal argument per line.
mesh-server
--dir
$state/node
--id
node-1
--listen
127.0.0.1:4433
--advertise
127.0.0.1:4433
--relay-ports
44400-44463
--proxy
ARGS
    )
fi
if [ "$service" = systemd ] || [ "$service" = openrc ] || [ "$service" = procd ] || [ "$service" = rc ]; then
    if ! id braidpath >/dev/null 2>&1; then
        if [ "$os" = freebsd ]; then pw useradd braidpath -d "$state" -s /usr/sbin/nologin
        elif has useradd; then useradd --system --home-dir "$state" --shell /sbin/nologin braidpath
        elif has adduser; then adduser -S -D -H -h "$state" -s /sbin/nologin braidpath
        else fail 'Create a dedicated braidpath user before installing the service'
        fi
    fi
    chown braidpath "$state" "$config/args"
fi
# Single quotes are escaped for binary-only custom prefixes.
quoted_binary=$(quote "$binary")
cat > "$work/run" <<RUN
#!/bin/sh
# Managed by BraidPath installer
set -eu
args=\$1
set --
cr=\$(printf '\\r')
while IFS= read -r line || [ -n "\$line" ]; do
    line=\${line%"\$cr"}
    case "\$line" in ''|'#'*) continue;; esac
    set -- "\$@" "\$line"
done < "\$args"
[ "\$#" -gt 0 ] || { echo 'Empty BraidPath argument file' >&2; exit 1; }
exec $quoted_binary "\$@"
RUN
chmod 755 "$work/run"
run_stage=$(mktemp "$prefix/libexec/.braidpath-run.XXXXXX")
cp "$work/run" "$run_stage"
chmod 755 "$run_stage"
mv -f "$run_stage" "$wrapper"
run_stage=
[ -z "$unit" ] || mkdir -p "$(dirname "$unit")"
case "$service" in
    systemd)
        cat > "$unit" <<UNIT
# Managed by BraidPath installer
[Unit]
Description=BraidPath multipath TCP and UDP transport
After=network-online.target
Wants=network-online.target
[Service]
User=braidpath
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
StateDirectory=braidpath
StateDirectoryMode=0700
ExecStart=$wrapper $config/args
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
        ;;
    openrc)
        cat > "$unit" <<UNIT
#!/sbin/openrc-run
# Managed by BraidPath installer
name="BraidPath"
command="$wrapper"
command_args="$config/args"
command_user="braidpath"
command_background=true
pidfile="/run/braidpath.pid"
output_log="/var/log/braidpath.log"
error_log="/var/log/braidpath.log"
depend() { need net; }
UNIT
        chmod 755 "$unit";;
    procd)
        cat > "$unit" <<UNIT
#!/bin/sh /etc/rc.common
# Managed by BraidPath installer
START=95
STOP=10
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command "$wrapper" "$config/args"
    procd_set_param user braidpath
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
UNIT
        chmod 755 "$unit";;
    rc)
        cat > "$unit" <<UNIT
#!/bin/sh
# Managed by BraidPath installer
# PROVIDE: braidpath
# REQUIRE: NETWORKING
# KEYWORD: shutdown
. /etc/rc.subr
name=braidpath
rcvar=braidpath_enable
load_rc_config \$name
: \${braidpath_enable:=NO}
pidfile=/var/run/braidpath.pid
command=/usr/sbin/daemon
command_args="-f -r -P \$pidfile -u braidpath $wrapper $config/args"
run_rc_command "\$1"
UNIT
        chmod 755 "$unit";;
    launchd)
        mkdir -p "$(dirname "$unit")"
        cat > "$unit" <<UNIT
<?xml version="1.0" encoding="UTF-8"?>
<!-- Managed by BraidPath installer -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>org.braidpath</string>
<key>ProgramArguments</key><array><string>$wrapper</string><string>$config/args</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>5</integer>
<key>StandardOutPath</key><string>$state/service.log</string>
<key>StandardErrorPath</key><string>$state/service.log</string>
</dict></plist>
UNIT
        ;;
esac
finish_install
[ "$service" != systemd ] || systemctl daemon-reload
if [ "$fresh" = 1 ]; then
    say "Optional mesh example: $config/args (127.0.0.1:4433). No service was started."
else
    say "Kept $config/args and $state. Restart any running process to use this build."
    if grep -q '^CHANGE_ME:' "$config/args"; then
        say "Replace CHANGE_ME in $config/args with the advertised IP before starting."
        exit 0
    fi
fi
case "$service" in
    systemd)
        if [ "$fresh" = 0 ] && systemctl is-active --quiet braidpath.service; then
            say 'Service is active. Restarting disconnects clients.'
            say 'When ready: systemctl restart braidpath.service'
        else
            say 'Start: systemctl enable --now braidpath.service'
        fi;;
    openrc) say 'Start: rc-update add braidpath default && rc-service braidpath start';;
    procd) say 'Start: /etc/init.d/braidpath enable && /etc/init.d/braidpath start';;
    rc) say 'Start: sysrc braidpath_enable=YES && service braidpath start';;
    launchd) say "Load at login: launchctl bootstrap gui/$(id -u) $unit";;
    none)
        say "Start: $(quote "$wrapper") $(quote "$config/args")"
        if [ "$fresh" = 1 ]; then
            say "In another terminal: $(quote "$binary") proxy-client --connect 127.0.0.1:4433 --connection-key $(quote "$state/node/client-key.json") --dir $(quote "$state/client") --socks5 node-1=127.0.0.1:11080"
        fi;;
esac
