#!/bin/sh
# Shared helpers for the local Aegis dashboard port. This file is sourced by
# server-env.sh (first install) and by aegisctl (configure/start), never executed
# directly.

aegisctl_port_in_use() {
    _aegisctl_port="$1"
    case "$_aegisctl_port" in
        ''|*[!0-9]*) return 2 ;;
    esac

    if command -v ss >/dev/null 2>&1; then
        ss -ltnH 2>/dev/null | awk -v p="$_aegisctl_port" '
            { n = split($4, a, ":"); if (a[n] == p) found = 1 }
            END { exit found ? 0 : 1 }
        '
        return $?
    fi

    if command -v netstat >/dev/null 2>&1; then
        netstat -ltn 2>/dev/null | awk -v p="$_aegisctl_port" '
            { n = split($4, a, ":"); if (a[n] == p) found = 1 }
            END { exit found ? 0 : 1 }
        '
        return $?
    fi

    if [ -r /proc/net/tcp ]; then
        _aegisctl_hex="$(printf '%04X' "$_aegisctl_port")"
        awk -v h="$_aegisctl_hex" '
            $4 == "0A" { n = split($2, a, ":"); if (a[n] == h) found = 1 }
            END { exit found ? 0 : 1 }
        ' /proc/net/tcp
        return $?
    fi

    return 1
}

# Print the preferred port when it is free; otherwise the first free port in
# the 3000-3099 dashboard range. Return 1 only when the whole range is busy.
aegisctl_find_free_ui_port() {
    _aegisctl_preferred="${1:-3000}"
    case "$_aegisctl_preferred" in
        ''|*[!0-9]*) _aegisctl_preferred=3000 ;;
    esac

    if ! aegisctl_port_in_use "$_aegisctl_preferred"; then
        printf '%s\n' "$_aegisctl_preferred"
        return 0
    fi

    _aegisctl_candidate=3000
    while [ "$_aegisctl_candidate" -le 3099 ]; do
        if ! aegisctl_port_in_use "$_aegisctl_candidate"; then
            printf '%s\n' "$_aegisctl_candidate"
            return 0
        fi
        _aegisctl_candidate=$((_aegisctl_candidate + 1))
    done

    return 1
}

aegisctl_get_env() {
    _aegisctl_key="$1"
    _aegisctl_file="$2"
    [ -s "$_aegisctl_file" ] || return 0
    sed -n "s/^${_aegisctl_key}=//p" "$_aegisctl_file" | head -n 1
}

aegisctl_set_env() {
    _aegisctl_key="$1"
    _aegisctl_value="$2"
    _aegisctl_file="$3"
    _aegisctl_tmp="${_aegisctl_file}.aegisctl.$$"
    # Pass the value through the environment, not through sed/awk -v: URLs,
    # tokens and passwords can contain |, &, backslashes or quotes.
    AEGISCTL_SET_VALUE="$_aegisctl_value" awk -v key="$_aegisctl_key" '
        BEGIN { pattern = "^" key "="; value = ENVIRON["AEGISCTL_SET_VALUE"] }
        $0 ~ pattern { print key "=" value; done = 1; next }
        { print }
        END { if (!done) print key "=" value }
    ' "$_aegisctl_file" > "$_aegisctl_tmp" || return 1
    chmod --reference="$_aegisctl_file" "$_aegisctl_tmp" 2>/dev/null \
        || chmod 0600 "$_aegisctl_tmp"
    mv "$_aegisctl_tmp" "$_aegisctl_file"
}

# Add origins to ALLOWED_ORIGINS without discarding operator-defined entries.
aegisctl_add_origins() {
    _aegisctl_file="$1"
    shift
    _aegisctl_origins="$(aegisctl_get_env ALLOWED_ORIGINS "$_aegisctl_file")"
    for _aegisctl_origin in "$@"; do
        [ -n "$_aegisctl_origin" ] || continue
        case ",$_aegisctl_origins," in
            *",$_aegisctl_origin,"*) ;;
            *) _aegisctl_origins="${_aegisctl_origins:+$_aegisctl_origins,}$_aegisctl_origin" ;;
        esac
    done
    aegisctl_set_env ALLOWED_ORIGINS "$_aegisctl_origins" "$_aegisctl_file"
}
