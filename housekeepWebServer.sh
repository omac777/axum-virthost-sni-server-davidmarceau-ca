#!/usr/bin/env bash
# Rebuild and redeploy the Axum SNI static file server.
#
# Safety model: Cargo.toml declares exactly ONE bin target, named
# *-bin-build-wip. No build can therefore write the filename systemd runs.
# The live binary changes only at the 'mv' step below, which is reached only
# if the build succeeded.
set -euo pipefail

DIR=/home/fedora/axum-virthost-sni-server-davidmarceau-ca
BIN=axum-virthost-sni-server-davidmarceau-ca
LIVE="$DIR/target/release/$BIN"
WIP="$DIR/target/release/$BIN-bin-build-wip"
UNIT=axum-virthost-sni-davidmarceau-ca-static.service

source ~/.cargo/env
cd "$DIR"

# 1. Remove any leftover artifact from a previous run. Without this, a failed
#    build below could still find a stale $WIP and promote the wrong binary.
rm -f "$WIP"

# 2. Build while the old binary is still serving. Nothing here can touch $LIVE.
RUSTUP_TOOLCHAIN=nightly \
    RUSTFLAGS="-C opt-level=1 -Z threads=1 -C linker=clang -C link-arg=-fuse-ld=wild" \
    time mitts +nightly build --release -j 8 \
    --config 'profile.release.codegen-units=32' \
    --config 'profile.release.lto=false'

# 3. Refuse to promote anything the build did not actually produce.
test -x "$WIP"
chmod 755 "$WIP"
echo "built: $WIP ($(stat -c %s "$WIP") bytes, $(date -r "$WIP" '+%H:%M:%S'))"

# 4. Keep the previous binary so a bad release is one mv away from being undone.
if [ -e "$LIVE" ]; then
    cp -a "$LIVE" "$LIVE.previous"
    echo "rollback copy: $LIVE.previous"
fi

# 5. Atomic swap. mv within one directory replaces the path without ever
#    leaving it missing, and running processes keep their old inode.
sudo systemctl stop "$UNIT"
mv "$WIP" "$LIVE"

# 6. SELinux. -F forces relabeling: without it restorecon skips files marked
#    as admin-customized, which is why the previous run reported "not reset".
sudo semanage fcontext -a -t bin_t "$LIVE"
sudo restorecon -Fv "$LIVE"
ls -Z "$LIVE"

# 7. Restart and verify.
sudo systemctl daemon-reload
sudo systemctl start "$UNIT"
sleep 1
sudo systemctl status "$UNIT" --no-pager
