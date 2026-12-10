#!/bin/sh
# Run only inside an authorized disposable cgroup-v2 guest. The caller
# stages the exact byway build and supplies an existing sudo-capable desktop
# account (and, if needed, a terminal for its normal sudo authentication).
set -eu

if [ "${BYWAY_PERSONAL_DISPOSABLE:-}" != 1 ] || [ "$#" != 1 ] || [ "$(id -u)" != 0 ]; then
    echo "usage (disposable guest only): BYWAY_PERSONAL_DISPOSABLE=1 sh $0 DESKTOP_ACCOUNT" >&2
    exit 2
fi

account=$1
case "$account" in
    ''|[!a-zA-Z0-9_]*|*[!a-zA-Z0-9_.-]*) exit 2 ;;
esac
uid=$(id -u "$account")
gid=$(id -g "$account")
[ "$uid" -ne 0 ] && [ "$gid" -ne 0 ]
groups=$(id -G "$account" | tr ' ' '\n' | sort -nu | paste -sd ' ' -)
bin=/usr/local/bin/byway
run=/run/byway-personal
cg=/sys/fs/cgroup/byway-personal
if [ ! -x "$bin" ] || [ ! -x /usr/bin/sudo ]; then
    echo "smoke requires the staged Byway binary and /usr/bin/sudo" >&2
    exit 2
fi
for tool in awk cat chmod chown cp find grep id mkdir mktemp mv paste rm runuser sed sleep sort tr wc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "smoke requires $tool" >&2
        exit 2
    fi
done
for p in "$run" "$cg"; do
    if [ -e "$p" ] || [ -L "$p" ]; then
        echo "refusing to adopt existing $p" >&2
        exit 1
    fi
done

work=$(mktemp -d /run/byway-personal-smoke-XXXXXXXX)
pid=
stop_daemon() {
    [ -n "$pid" ] || return 0
    kill -TERM "$pid" 2>/dev/null || :
    i=0
    while kill -0 "$pid" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -ge 60 ]; then
            echo "daemon stop timed out; retaining evidence at $work" >&2
            return 1
        fi
        sleep .1
    done
    stopped=$pid
    pid=
    if wait "$stopped"; then
        return 0
    else
        daemon_rc=$?
        echo "daemon exited with status $daemon_rc; retaining evidence at $work" >&2
        return "$daemon_rc"
    fi
}
cleanup() {
    rc=$?
    trap - EXIT INT TERM
    if ! stop_daemon && [ "$rc" -eq 0 ]; then
        rc=1
    fi
    if [ "$rc" -ne 0 ]; then
        echo "smoke failed; retaining $work" >&2
        if [ -f "$work/daemon.log" ]; then
            cat "$work/daemon.log" >&2
        fi
    else
        rm -rf -- "$work"
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

chmod 0755 "$work"
mkdir -m 0700 "$work/user" "$work/root"
chown "$uid:$gid" "$work/user"
payload=$work/payload
invalid=$work/bad-exec
canary='spaces ; $(not executed) *'
cat >"$payload" <<'EOF'
#!/bin/sh
set -eu
destination=$1
shift
{
    printf 'arg=<%s>\n' "$@"
    printf 'uid=%s\ngid=%s\n' "$(id -u)" "$(id -g)"
    printf 'groups=%s\n' "$(id -G | tr ' ' '\n' | sort -nu | paste -sd ' ' -)"
    printf 'cwd=%s\n' "$PWD"
    printf 'borrowed-env=%s\n' "${BYWAY_SMOKE_LEAK-unset}"
    if [ -e "/proc/$$/fd/9" ]; then
        printf 'borrowed-fd=yes\n'
    else
        printf 'borrowed-fd=no\n'
    fi
    awk '/^(Uid|Gid|NoNewPrivs):/{ print }' "/proc/$$/status"
    cat "/proc/$$/cgroup"
} >"$destination.tmp"
mv -- "$destination.tmp" "$destination"
EOF
printf 'not an executable\n' >"$invalid"
chmod 0755 "$payload" "$invalid"
cat >"$work/config.toml" <<EOF
[protected]
account = "$account"

[protected.apps.record]
argv = ["$payload", "$work/user/configured", "$canary", ""]
policy = "host"

[protected.apps.invalid]
argv = ["$invalid"]
policy = "host"
EOF
chmod 0644 "$work/config.toml"
printf 'must not arrive in payload\n' >"$work/inherited-fd"
BYWAY_SMOKE_LEAK=daemon "$bin" --config "$work/config.toml" \
    >"$work/daemon.log" 2>&1 9<"$work/inherited-fd" &
pid=$!
i=0
while ! grep -q 'personal daemon ready' "$work/daemon.log"; do
    kill -0 "$pid"
    i=$((i + 1))
    [ "$i" -lt 100 ]
    sleep .1
done

as_user() { runuser -u "$account" -- "$bin" "$@"; }
expect_failure() {
    name=$1
    shift
    if "$@" >"$work/$name.log" 2>&1; then
        echo "unexpected success: $name" >&2
        exit 1
    fi
}
verify() {
    file=$1
    want_uid=$2
    want_gid=$3
    want_groups=$4
    i=0
    while [ ! -f "$file" ]; do
        i=$((i + 1))
        [ "$i" -lt 100 ]
        sleep .1
    done
    grep -Fx "arg=<$canary>" "$file"
    grep -Fx 'arg=<>' "$file"
    [ "$(grep -c '^arg=' "$file")" -eq 2 ]
    grep -Fx "uid=$want_uid" "$file"
    grep -Fx "gid=$want_gid" "$file"
    grep -Fx "groups=$want_groups" "$file"
    awk -v uid="$want_uid" -v gid="$want_gid" '
      $1=="Uid:" && NF==5 && $2==uid && $3==uid && $4==uid && $5==uid { u=1 }
      $1=="Gid:" && NF==5 && $2==gid && $3==gid && $4==gid && $5==gid { g=1 }
      $1=="NoNewPrivs:" && $2==1 { n=1 }
      END { exit !(u && g && (uid==0 || n)) }
    ' "$file"
    grep -Fx 'cwd=/' "$file"
    grep -Fx 'borrowed-env=unset' "$file"
    grep -Fx 'borrowed-fd=no' "$file"
    grep -Ex '0::/byway-personal/[0-9a-f]{32}' "$file" >/dev/null
    sed -n 's/^0:://p' "$file" >>"$work/observed-groups"
}

BYWAY_SMOKE_LEAK=caller as_user record
verify "$work/user/configured" "$uid" "$gid" "$groups"
expect_failure configured_override as_user record ignored
expect_failure missing_configured as_user unknown-app
expect_failure explicit_direct as_user --policy direct "$payload"
expect_failure relative_slash as_user --policy host ./payload
expect_failure invalid_ticket_spelling "$bin" --personal-approve fake-token
expect_failure configured_bad_exec as_user invalid
grep -q 'exec-failed' "$work/configured_bad_exec.log"

# This route goes through the real fixed sudo approval-only entrypoint.
BYWAY_SMOKE_LEAK=caller as_user --policy host "$payload" "$work/user/approved" "$canary" ""
verify "$work/user/approved" "$uid" "$gid" "$groups"

# Already-root is the same explicit root authority as sudo byway --policy.
SUDO_UID="$uid" BYWAY_SMOKE_LEAK=caller "$bin" --policy host \
    "$payload" "$work/root/explicit" "$canary" "" 2>"$work/explicit.log"
grep -q 'warning: launching as root' "$work/explicit.log"
verify "$work/root/explicit" 0 0 0
[ "$(sort -u "$work/observed-groups" | wc -l)" -eq 3 ]

cp "$payload" "$work/user/untrusted"
expect_failure root_untrusted "$bin" --policy host "$work/user/untrusted"

# Payloads are detached; wait for removal of only their empty cgroup
# directories rather than killing or migrating anything during the check.
i=0
while find "$cg" -mindepth 1 -maxdepth 1 -type d | grep -q .; do
    i=$((i + 1))
    [ "$i" -lt 60 ]
    sleep .1
done
stop_daemon
[ ! -e "$run" ] && [ ! -e "$cg" ]
expect_failure daemon_stopped as_user record
echo "personal CLI smoke passed"
