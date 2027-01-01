#!/bin/sh
set -eu

RW_DIR="${OPENROS_RW_DIR:-/rw}"

mkdir -p \
    "/run/openros-ssh/admin/.ssh" \
    "/etc/openros/packages.d" \
    "$RW_DIR/etc/openros" \
    "$RW_DIR/etc/dropbear" \
    "$RW_DIR/files" \
    "$RW_DIR/packages" \
    "$RW_DIR/upgrade"

# /etc is writable but ephemeral in a container; keep Dropbear host keys on /rw.
if [ ! -L /etc/dropbear ]; then
    rm -rf /etc/dropbear
    ln -s "$RW_DIR/etc/dropbear" /etc/dropbear
fi

chmod 1777 "$RW_DIR/files" 2>/dev/null || true
chown -R 1000:1000 /run/openros-ssh/admin 2>/dev/null || true

if [ -f /etc/shells ] && ! grep -qx '/bin/openrosd-ssh-shell' /etc/shells; then
    printf '%s\n' '/bin/openrosd-ssh-shell' >> /etc/shells
fi

# Self-signed WebFig HTTPS certificate (mirrors the appliance image builder).
if [ ! -s /etc/openros/webfig.crt ] || [ ! -s /etc/openros/webfig.key ]; then
    if command -v openssl >/dev/null 2>&1; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
            -subj "/CN=OpenROS-Rust" \
            -keyout /etc/openros/webfig.key \
            -out /etc/openros/webfig.crt >/dev/null 2>&1
        chmod 600 /etc/openros/webfig.key
    fi
fi

# Native Dropbear SSH. Root login and blank passwords are disabled by default.
# Set OPENROS_ENABLE_SSH=0 to run without SSH, or OPENROS_SSH_ALLOW_BLANK=1
# only for a trusted local bootstrap network before setting an admin password.
if [ "${OPENROS_ENABLE_SSH:-1}" = "1" ] && [ -x /sbin/dropbear ]; then
    SSH_KEY="$RW_DIR/etc/dropbear/dropbear_ed25519_host_key"
    if [ ! -s "$SSH_KEY" ] && [ -x /usr/bin/dropbearkey ]; then
        dropbearkey -t ed25519 -f "$SSH_KEY" >/dev/null 2>&1 || true
    fi
    DB_FLAGS="-F -E -R -w -p ${OPENROS_SSH_PORT:-22}"
    if [ ! -f "$RW_DIR/etc/openros/.admin-password-set" ] \
        && [ "${OPENROS_SSH_ALLOW_BLANK:-0}" = "1" ]; then
        DB_FLAGS="$DB_FLAGS -B"
    fi
    /sbin/dropbear $DB_FLAGS >>/run/openros-ssh.log 2>&1 &

    # Setting the admin password makes openrosd kill Dropbear so it can drop -B.
    # Restart it once without blank-password support unless the daemon already did.
    (
        while [ ! -f "$RW_DIR/etc/openros/.admin-password-set" ]; do
            sleep 2
        done
        sleep 2
        if ! ss -ltn 2>/dev/null | grep -q ":${OPENROS_SSH_PORT:-22} "; then
            /sbin/dropbear -F -E -R -w -p "${OPENROS_SSH_PORT:-22}" >>/run/openros-ssh.log 2>&1 &
        fi
    ) &
fi

exec "$@"
