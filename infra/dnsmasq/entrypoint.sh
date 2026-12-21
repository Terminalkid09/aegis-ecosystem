#!/bin/sh
# WS-N N4 lab resolver: one snippet per rule in the shared directory. dnsmasq
# does not re-read conf-dir on SIGHUP, so the watcher restarts it when the
# directory changes; a bad reload never happens because the Brain runs
# `dnsmasq --test` before installing the snippet.
DIR=/etc/dnsmasq.d/aegis
mkdir -p "$DIR"

start_dnsmasq() {
  dnsmasq --keep-in-foreground \
    --conf-dir="$DIR,*.conf" \
    --listen-address=0.0.0.0 --bind-interfaces --port=53 \
    --no-resolv --no-hosts --server="${DNSMASQ_UPSTREAM:-1.1.1.1}" \
    --pid-file=/tmp/dnsmasq.pid --log-facility=- &
  PID=$!
  sleep 1
}

stamp() {
  # Single ls with inodes: Brain replaces snippets atomically (tmp + rename),
  # so an inode change catches every update without spawning md5sum/cut.
  ls -lai "$DIR" 2>/dev/null
}

LAST=$(stamp)
start_dnsmasq
while :; do
  sleep 2
  if ! kill -0 "$PID" 2>/dev/null; then
    start_dnsmasq
    continue
  fi
  CUR=$(stamp)
  if [ "$CUR" != "$LAST" ]; then
    LAST="$CUR"
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
    start_dnsmasq
  fi
done
