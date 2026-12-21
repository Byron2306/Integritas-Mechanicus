#!/usr/bin/env bash
# arda_ringbuf_daemon.sh -- ARDA GEN18 Wave 1 live audit ringbuf pipeline (systemd ExecStart).
#
#   arda_ringbuf_reader --map-path <pin>  |  arda_ringbuf_consumer.py consume-stream --archive-dir <dir>
#
# - pipefail semantics: a failure of either side fails the unit (Restart=on-failure).
# - Forwards SIGTERM/SIGINT/SIGHUP to the reader first; the reader drains the ring buffer,
#   exits 0 and closes stdout; the consumer then sees EOF, flushes its batch, appends the
#   stream receipt and exits. Both children are always waited for.
# - Never loads BPF and never creates pins; it only reads the pinned ring buffer.
set -uo pipefail

LIBEXEC="${ARDA_WAVE1_LIBEXEC:-/usr/local/libexec/arda/foedus/gen18}"
READER="${ARDA_RINGBUF_READER:-${LIBEXEC}/arda_ringbuf_reader}"
CONSUMER="${ARDA_RINGBUF_CONSUMER:-${LIBEXEC}/arda_ringbuf_consumer.py}"
MAP_PATH="${ARDA_AUDIT_RINGBUF_MAP:-/sys/fs/bpf/arda/arda_audit_ringbuf}"
ARCHIVE_DIR="${ARDA_AUDIT_ARCHIVE_DIR:-/var/lib/arda/foedus/archive}"
POLL_MS="${ARDA_RINGBUF_POLL_MS:-200}"
STATE_DIR="${ARDA_RINGBUF_STATE_DIR:-}"   # optional: reader status + consumer summary
PYTHON="${ARDA_PYTHON:-/usr/bin/python3}"

# Belt and braces: the consumer also resolves this directory itself.
export PYTHONPATH="/usr/local/libexec/arda/foedus${PYTHONPATH:+:${PYTHONPATH}}"
export PYTHONDONTWRITEBYTECODE=1

READER_ARGS=(--map-path "${MAP_PATH}" --poll-ms "${POLL_MS}")
CONSUMER_ARGS=(consume-stream --archive-dir "${ARCHIVE_DIR}")
if [ -n "${STATE_DIR}" ]; then
  mkdir -p "${STATE_DIR}"
  READER_ARGS+=(--status-file "${STATE_DIR}/reader-status.json")
  CONSUMER_ARGS+=(--summary-file "${STATE_DIR}/consumer-summary.json")
fi
# Test/offline hook: stream a fixture file instead of the pinned map (never used by the unit).
if [ -n "${ARDA_RINGBUF_FIXTURE:-}" ]; then
  READER_ARGS=(--fixture "${ARDA_RINGBUF_FIXTURE}")
fi

READER_PID=""
CONSUMER_PID=""
STOP_SIG=""

forward_stop() {
  STOP_SIG="${1}"
  echo "arda_ringbuf_daemon: received SIG${1}; stopping reader, consumer drains pipe" >&2
  if [ -n "${READER_PID}" ] && kill -0 "${READER_PID}" 2>/dev/null; then
    kill -TERM "${READER_PID}" 2>/dev/null || true
  elif [ -n "${CONSUMER_PID}" ] && kill -0 "${CONSUMER_PID}" 2>/dev/null; then
    kill -TERM "${CONSUMER_PID}" 2>/dev/null || true
  fi
}
trap 'forward_stop TERM' TERM
trap 'forward_stop INT' INT
trap 'forward_stop HUP' HUP

[ -x "${READER}" ] || { echo "arda_ringbuf_daemon: reader not executable: ${READER}" >&2; exit 1; }
[ -r "${CONSUMER}" ] || { echo "arda_ringbuf_daemon: consumer not readable: ${CONSUMER}" >&2; exit 1; }

echo "arda_ringbuf_daemon: start reader=${READER} map=${MAP_PATH} archive=${ARCHIVE_DIR}" >&2

# NOTE: bash closes coproc fds in asynchronous commands; a private FIFO carries reader stdout to the consumer.
FIFO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/arda-ringbuf-daemon.XXXXXX")"
FIFO="$FIFO_DIR/records.fifo"
mkfifo -m 0600 "$FIFO"

"${READER}" "${READER_ARGS[@]}" > "$FIFO" &
READER_PID=$!

"${PYTHON}" -u -B "${CONSUMER}" "${CONSUMER_ARGS[@]}" < "$FIFO" &
CONSUMER_PID=$!

READER_RC=""
CONSUMER_RC=""
while :; do
  if [ -z "${READER_RC}" ]; then
    if wait "${READER_PID}"; then READER_RC=0; else READER_RC=$?; fi
    if [ "${READER_RC}" -gt 128 ] && kill -0 "${READER_PID}" 2>/dev/null; then READER_RC=""; continue; fi
  fi
  if [ -z "${CONSUMER_RC}" ]; then
    if wait "${CONSUMER_PID}"; then CONSUMER_RC=0; else CONSUMER_RC=$?; fi
    if [ "${CONSUMER_RC}" -gt 128 ] && kill -0 "${CONSUMER_PID}" 2>/dev/null; then CONSUMER_RC=""; continue; fi
  fi
  [ -n "${READER_RC}" ] && [ -n "${CONSUMER_RC}" ] && break
  if [ -n "${CONSUMER_RC}" ] && [ -z "${READER_RC}" ]; then
    # consumer exited first: stop the reader and collect its status
    kill -TERM "${READER_PID}" 2>/dev/null || true
  fi
done

rm -rf "$FIFO_DIR"

echo "arda_ringbuf_daemon: exit reader_rc=${READER_RC} consumer_rc=${CONSUMER_RC} stop_signal=${STOP_SIG:-none}" >&2

if [ -n "${STOP_SIG}" ]; then
  # Clean shutdown requested by systemd/operator: success if both sides exited cleanly.
  if { [ "${READER_RC}" -eq 0 ] || [ "${READER_RC}" -eq 143 ]; } && [ "${CONSUMER_RC}" -eq 0 ]; then
    exit 0
  fi
fi
if [ "${READER_RC}" -ne 0 ]; then exit "${READER_RC}"; fi
exit "${CONSUMER_RC}"
