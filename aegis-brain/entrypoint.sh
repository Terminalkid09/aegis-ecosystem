#!/bin/sh
# Entrypoint aegis-brain:
# - Default (immagine, USER aegis): avvio diretto, nessun cambio utente.
# - Solo se il container parte come root (compose user override o volumi legacy
#   root-owned da installazioni precedenti): riassegna i volumi ad aegis e droppa.
set -eu

# Metriche multiprocesso (W0/T1). Il direttorio deve esistere ed essere VUOTO
# a ogni avvio del container: prometheus_client lascia un file mmap per
# processo e i file di un worker di un run precedente continuano a contribuire
# alla scrape, cioe' a contare eventi gia' contati. Pulire qui e' l'unico punto
# in cui la pulizia vale per tutti i worker, prima che ne parta uno.
if [ -n "${PROMETHEUS_MULTIPROC_DIR:-}" ]; then
  mkdir -p "$PROMETHEUS_MULTIPROC_DIR"
  if [ "$(id -u)" = "0" ]; then
    chown aegis:aegis "$PROMETHEUS_MULTIPROC_DIR"
  fi
  rm -f "$PROMETHEUS_MULTIPROC_DIR"/*.db
fi

if [ "$(id -u)" = "0" ]; then
  mkdir -p /app/pki /app/artifacts
  chown -R aegis:aegis /app/pki /app/artifacts
  chmod 700 /app/pki
  exec gosu aegis "$@"
fi

exec "$@"
