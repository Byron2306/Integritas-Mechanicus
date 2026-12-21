// SPDX-License-Identifier: GPL-2.0-only
/*
 * arda_ringbuf_reader.c -- ARDA GEN18 Wave 1 userspace reader for the pinned
 * BPF ring buffer /sys/fs/bpf/arda/arda_audit_ringbuf.
 *
 * Emits raw 96-byte struct arda_audit_event_v1 records on stdout (binary),
 * byte-compatible with arda_ringbuf_consumer.py's decoder ("<5Q10I16s").
 *
 * Modes:
 *   (default)            read pinned map (--map-path PATH, default
 *                        /sys/fs/bpf/arda/arda_audit_ringbuf), poll and stream.
 *   --fixture FILE       offline: validate and stream 96-byte records from FILE
 *                        ("-" = stdin). Never touches /sys/fs/bpf.
 *   --self-test          offline: ABI size/offset checks + fixture round trip
 *                        through an internal pipe. Never touches /sys/fs/bpf.
 *
 * Options: --poll-ms N (default 200), --max-records N (exit after N records),
 *          --status-file PATH (write JSON counters on exit), --quiet.
 *
 * Exit codes: 0 clean (incl. SIGTERM/SIGINT/SIGPIPE shutdown), 2 usage,
 *             3 map open / ring buffer setup failure, 4 bad record size,
 *             5 I/O error, 6 self-test failure.
 *
 * This program only READS an already pinned ring buffer; it never loads BPF
 * programs and never creates pins.
 */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ARDA_AUDIT_EVENT_SIZE 96
#define ARDA_AUDIT_ABI_VERSION 1
#define DEFAULT_MAP_PATH "/sys/fs/bpf/arda/arda_audit_ringbuf"

/* Exact ABI parity with bpf/arda_physical_lsm.foedus-gen18.c (little-endian x86_64). */
struct arda_audit_event_v1 {
	uint64_t ts_boottime_ns;
	uint64_t seq;
	uint64_t cgroup_id;
	uint64_t generation;
	uint64_t inode;
	uint32_t dev;
	uint32_t cpu;
	uint32_t pid;
	uint32_t tgid;
	uint32_t uid;
	uint32_t hook_source;
	uint32_t enforcement_mode;
	uint32_t deny_reason;
	uint32_t abi_version;
	uint32_t flags;
	char comm[16];
};

_Static_assert(sizeof(struct arda_audit_event_v1) == 96, "arda_audit_event_v1 ABI drift");
_Static_assert(_Alignof(struct arda_audit_event_v1) == 8, "arda_audit_event_v1 alignment drift");
_Static_assert(offsetof(struct arda_audit_event_v1, ts_boottime_ns) == 0, "offset ts_boottime_ns");
_Static_assert(offsetof(struct arda_audit_event_v1, seq) == 8, "offset seq");
_Static_assert(offsetof(struct arda_audit_event_v1, cgroup_id) == 16, "offset cgroup_id");
_Static_assert(offsetof(struct arda_audit_event_v1, generation) == 24, "offset generation");
_Static_assert(offsetof(struct arda_audit_event_v1, inode) == 32, "offset inode");
_Static_assert(offsetof(struct arda_audit_event_v1, dev) == 40, "offset dev");
_Static_assert(offsetof(struct arda_audit_event_v1, cpu) == 44, "offset cpu");
_Static_assert(offsetof(struct arda_audit_event_v1, pid) == 48, "offset pid");
_Static_assert(offsetof(struct arda_audit_event_v1, tgid) == 52, "offset tgid");
_Static_assert(offsetof(struct arda_audit_event_v1, uid) == 56, "offset uid");
_Static_assert(offsetof(struct arda_audit_event_v1, hook_source) == 60, "offset hook_source");
_Static_assert(offsetof(struct arda_audit_event_v1, enforcement_mode) == 64, "offset enforcement_mode");
_Static_assert(offsetof(struct arda_audit_event_v1, deny_reason) == 68, "offset deny_reason");
_Static_assert(offsetof(struct arda_audit_event_v1, abi_version) == 72, "offset abi_version");
_Static_assert(offsetof(struct arda_audit_event_v1, flags) == 76, "offset flags");
_Static_assert(offsetof(struct arda_audit_event_v1, comm) == 80, "offset comm");
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__)
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "reader assumes little-endian ABI");
#endif

static volatile sig_atomic_t stop_requested = 0;
static volatile sig_atomic_t stop_signal = 0;

static void on_stop_signal(int sig)
{
	stop_requested = 1;
	stop_signal = sig;
}

struct reader_stats {
	uint64_t records_out;
	uint64_t bytes_out;
	uint64_t bad_size;
	uint64_t bad_abi;
	uint64_t write_errors;
	uint64_t polls;
	int out_fd;
	bool quiet;
	bool pipe_closed;
};

static int write_all(int fd, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, p + off, len - off);
		if (n < 0) {
			if (errno == EINTR && !stop_requested)
				continue;
			return -1;
		}
		if (n == 0) {
			errno = EIO;
			return -1;
		}
		off += (size_t)n;
	}
	return 0;
}

/* Validate one record and forward it verbatim to out_fd. Returns 0, or negative exit code. */
static int emit_record(struct reader_stats *st, const void *data, size_t size)
{
	const struct arda_audit_event_v1 *ev = data;

	if (size != ARDA_AUDIT_EVENT_SIZE || size != sizeof(struct arda_audit_event_v1)) {
		st->bad_size++;
		if (!st->quiet)
			fprintf(stderr, "arda_ringbuf_reader: bad record size %zu (expected %d)\n",
				size, ARDA_AUDIT_EVENT_SIZE);
		return -4;
	}
	if (ev->abi_version != ARDA_AUDIT_ABI_VERSION)
		st->bad_abi++; /* forwarded anyway: consumer rejects/records it; counted here */
	if (write_all(st->out_fd, data, ARDA_AUDIT_EVENT_SIZE) != 0) {
		if (errno == EPIPE) {
			st->pipe_closed = true;
			return -7; /* downstream closed: clean shutdown */
		}
		st->write_errors++;
		if (!st->quiet)
			fprintf(stderr, "arda_ringbuf_reader: write failed: %s\n", strerror(errno));
		return -5;
	}
	st->records_out++;
	st->bytes_out += ARDA_AUDIT_EVENT_SIZE;
	return 0;
}

static int sample_cb(void *ctx, void *data, size_t size)
{
	struct reader_stats *st = ctx;
	int rc = emit_record(st, data, size);

	if (rc == -4)
		return 0; /* skip malformed sample, keep streaming; reported in counters */
	if (rc != 0)
		return rc;
	return 0;
}

static int stream_fixture(struct reader_stats *st, const char *path, uint64_t max_records)
{
	int fd;
	unsigned char buf[ARDA_AUDIT_EVENT_SIZE];

	if (strcmp(path, "-") == 0) {
		fd = STDIN_FILENO;
	} else {
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			fprintf(stderr, "arda_ringbuf_reader: open fixture %s: %s\n", path, strerror(errno));
			return 5;
		}
	}
	for (;;) {
		size_t got = 0;

		if (stop_requested)
			break;
		if (max_records && st->records_out >= max_records)
			break;
		while (got < sizeof(buf)) {
			ssize_t n = read(fd, buf + got, sizeof(buf) - got);
			if (n < 0) {
				if (errno == EINTR && !stop_requested)
					continue;
				if (errno == EINTR)
					break;
				fprintf(stderr, "arda_ringbuf_reader: read fixture: %s\n", strerror(errno));
				if (fd != STDIN_FILENO)
					close(fd);
				return 5;
			}
			if (n == 0)
				break;
			got += (size_t)n;
		}
		if (got == 0)
			break;
		if (got != sizeof(buf)) {
			st->bad_size++;
			fprintf(stderr, "arda_ringbuf_reader: fixture truncated tail of %zu bytes\n", got);
			if (fd != STDIN_FILENO)
				close(fd);
			return 4;
		}
		int rc = emit_record(st, buf, got);
		if (rc == -7)
			break;
		if (rc != 0) {
			if (fd != STDIN_FILENO)
				close(fd);
			return -rc;
		}
	}
	if (fd != STDIN_FILENO)
		close(fd);
	return 0;
}

static void fill_self_test_record(struct arda_audit_event_v1 *ev, uint64_t i)
{
	memset(ev, 0, sizeof(*ev));
	ev->ts_boottime_ns = 1000000000ULL + i * 1000ULL;
	ev->seq = i + 1;
	ev->cgroup_id = 4242;
	ev->generation = 16;
	ev->inode = 1000 + i;
	ev->dev = 0x0801;
	ev->cpu = (uint32_t)(i % 4);
	ev->pid = 100 + (uint32_t)i;
	ev->tgid = 100 + (uint32_t)i;
	ev->uid = 1000;
	ev->hook_source = 1 + (uint32_t)(i % 4);
	ev->enforcement_mode = 3;
	ev->deny_reason = 0;
	ev->abi_version = ARDA_AUDIT_ABI_VERSION;
	ev->flags = 3;
	memcpy(ev->comm, "selftest", 8);
}

static int run_self_test(void)
{
	int fails = 0;
	int p[2];
	const int nrec = 7;
	unsigned char back[ARDA_AUDIT_EVENT_SIZE * 8];
	size_t got = 0;

	printf("{\n");
	printf("  \"schema\": \"arda.gen18.wave1.ringbuf_reader_self_test.v1\",\n");
	printf("  \"sizeof_arda_audit_event_v1\": %zu,\n", sizeof(struct arda_audit_event_v1));
	printf("  \"alignof_arda_audit_event_v1\": %zu,\n", _Alignof(struct arda_audit_event_v1));
	printf("  \"static_asserts\": \"PASS (size==96, align==8, 16 field offsets, little-endian)\",\n");
	printf("  \"offsets\": {\"ts_boottime_ns\": %zu, \"seq\": %zu, \"cgroup_id\": %zu, \"generation\": %zu, "
	       "\"inode\": %zu, \"dev\": %zu, \"cpu\": %zu, \"pid\": %zu, \"tgid\": %zu, \"uid\": %zu, "
	       "\"hook_source\": %zu, \"enforcement_mode\": %zu, \"deny_reason\": %zu, \"abi_version\": %zu, "
	       "\"flags\": %zu, \"comm\": %zu},\n",
	       offsetof(struct arda_audit_event_v1, ts_boottime_ns), offsetof(struct arda_audit_event_v1, seq),
	       offsetof(struct arda_audit_event_v1, cgroup_id), offsetof(struct arda_audit_event_v1, generation),
	       offsetof(struct arda_audit_event_v1, inode), offsetof(struct arda_audit_event_v1, dev),
	       offsetof(struct arda_audit_event_v1, cpu), offsetof(struct arda_audit_event_v1, pid),
	       offsetof(struct arda_audit_event_v1, tgid), offsetof(struct arda_audit_event_v1, uid),
	       offsetof(struct arda_audit_event_v1, hook_source),
	       offsetof(struct arda_audit_event_v1, enforcement_mode),
	       offsetof(struct arda_audit_event_v1, deny_reason), offsetof(struct arda_audit_event_v1, abi_version),
	       offsetof(struct arda_audit_event_v1, flags), offsetof(struct arda_audit_event_v1, comm));
	printf("  \"libbpf_linked\": true,\n");
	printf("  \"touches_sys_fs_bpf\": false,\n");

	if (sizeof(struct arda_audit_event_v1) != ARDA_AUDIT_EVENT_SIZE)
		fails++;

	/* Round trip: emit records into a pipe, read them back, compare bytes. */
	if (pipe(p) != 0) {
		fails++;
	} else {
		struct reader_stats st;
		memset(&st, 0, sizeof(st));
		st.out_fd = p[1];
		st.quiet = true;
		for (int i = 0; i < nrec; i++) {
			struct arda_audit_event_v1 ev;
			fill_self_test_record(&ev, (uint64_t)i);
			if (emit_record(&st, &ev, sizeof(ev)) != 0)
				fails++;
		}
		/* Wrong-size sample must be rejected and not forwarded. */
		{
			struct arda_audit_event_v1 ev;
			fill_self_test_record(&ev, 99);
			if (emit_record(&st, &ev, sizeof(ev) - 1) != -4)
				fails++;
			if (st.bad_size != 1)
				fails++;
		}
		close(p[1]);
		while (got < sizeof(back)) {
			ssize_t n = read(p[0], back + got, sizeof(back) - got);
			if (n <= 0)
				break;
			got += (size_t)n;
		}
		close(p[0]);
		if (got != (size_t)nrec * ARDA_AUDIT_EVENT_SIZE || st.records_out != (uint64_t)nrec)
			fails++;
		for (int i = 0; i < nrec && got == (size_t)nrec * ARDA_AUDIT_EVENT_SIZE; i++) {
			struct arda_audit_event_v1 ev;
			fill_self_test_record(&ev, (uint64_t)i);
			if (memcmp(&ev, back + (size_t)i * ARDA_AUDIT_EVENT_SIZE, ARDA_AUDIT_EVENT_SIZE) != 0)
				fails++;
		}
		printf("  \"pipe_round_trip_records\": %" PRIu64 ",\n", st.records_out);
		printf("  \"pipe_round_trip_bytes\": %zu,\n", got);
		printf("  \"wrong_size_rejected\": %s,\n", st.bad_size == 1 ? "true" : "false");
	}
	printf("  \"failures\": %d,\n", fails);
	printf("  \"ok\": %s\n}\n", fails == 0 ? "true" : "false");
	return fails == 0 ? 0 : 6;
}

static void write_status(const char *path, const struct reader_stats *st, const char *mode, int rc)
{
	char tmp[4096];
	FILE *f;

	if (!path)
		return;
	if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp))
		return;
	f = fopen(tmp, "we");
	if (!f)
		return;
	fprintf(f,
		"{\"schema\":\"arda.gen18.wave1.ringbuf_reader_status.v1\",\"mode\":\"%s\","
		"\"records_out\":%" PRIu64 ",\"bytes_out\":%" PRIu64 ",\"bad_size\":%" PRIu64 ","
		"\"bad_abi\":%" PRIu64 ",\"write_errors\":%" PRIu64 ",\"polls\":%" PRIu64 ","
		"\"stop_signal\":%d,\"pipe_closed\":%s,\"exit_code\":%d}\n",
		mode, st->records_out, st->bytes_out, st->bad_size, st->bad_abi, st->write_errors,
		st->polls, (int)stop_signal, st->pipe_closed ? "true" : "false", rc);
	fflush(f);
	fsync(fileno(f));
	fclose(f);
	if (rename(tmp, path) != 0)
		unlink(tmp);
}

static void usage(FILE *f)
{
	fprintf(f,
		"usage: arda_ringbuf_reader [--map-path PATH] [--poll-ms N] [--max-records N] [--status-file PATH] [--quiet]\n"
		"       arda_ringbuf_reader --fixture FILE [--max-records N] [--status-file PATH]\n"
		"       arda_ringbuf_reader --self-test\n");
}

int main(int argc, char **argv)
{
	const char *map_path = DEFAULT_MAP_PATH;
	const char *fixture = NULL;
	const char *status_file = NULL;
	const char *mode = "live";
	int poll_ms = 200;
	uint64_t max_records = 0;
	bool self_test = false;
	struct reader_stats st;
	struct sigaction sa;
	int rc = 0;

	memset(&st, 0, sizeof(st));
	st.out_fd = STDOUT_FILENO;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];
		if (!strcmp(a, "--map-path") && i + 1 < argc) {
			map_path = argv[++i];
		} else if (!strcmp(a, "--poll-ms") && i + 1 < argc) {
			poll_ms = atoi(argv[++i]);
			if (poll_ms < 1 || poll_ms > 60000) {
				fprintf(stderr, "arda_ringbuf_reader: --poll-ms must be 1..60000\n");
				return 2;
			}
		} else if (!strcmp(a, "--max-records") && i + 1 < argc) {
			max_records = strtoull(argv[++i], NULL, 10);
		} else if (!strcmp(a, "--status-file") && i + 1 < argc) {
			status_file = argv[++i];
		} else if (!strcmp(a, "--fixture") && i + 1 < argc) {
			fixture = argv[++i];
			mode = "fixture";
		} else if (!strcmp(a, "--self-test")) {
			self_test = true;
		} else if (!strcmp(a, "--quiet")) {
			st.quiet = true;
		} else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
			usage(stdout);
			return 0;
		} else {
			usage(stderr);
			return 2;
		}
	}

	if (self_test)
		return run_self_test();

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_stop_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; /* no SA_RESTART: poll/read wake with EINTR */
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN); /* detect EPIPE on write instead */

	if (fixture) {
		rc = stream_fixture(&st, fixture, max_records);
	} else {
		int map_fd = bpf_obj_get(map_path);
		struct ring_buffer *rb;

		if (map_fd < 0) {
			fprintf(stderr, "arda_ringbuf_reader: cannot open pinned ringbuf %s: %s\n",
				map_path, strerror(errno));
			write_status(status_file, &st, mode, 3);
			return 3;
		}
		rb = ring_buffer__new(map_fd, sample_cb, &st, NULL);
		if (!rb) {
			fprintf(stderr, "arda_ringbuf_reader: ring_buffer__new failed: %s\n", strerror(errno));
			close(map_fd);
			write_status(status_file, &st, mode, 3);
			return 3;
		}
		if (!st.quiet)
			fprintf(stderr, "arda_ringbuf_reader: streaming %s poll_ms=%d\n", map_path, poll_ms);
		while (!stop_requested) {
			int n;

			if (max_records && st.records_out >= max_records)
				break;
			n = ring_buffer__poll(rb, poll_ms);
			st.polls++;
			if (n < 0) {
				if (n == -EINTR)
					continue; /* loop re-checks stop_requested */
				if (st.pipe_closed)
					break;
				fprintf(stderr, "arda_ringbuf_reader: poll error: %s\n", strerror(-n));
				rc = 5;
				break;
			}
		}
		/* Drain records committed before shutdown so nothing buffered is lost. */
		if (rc == 0 && !st.pipe_closed) {
			int n = ring_buffer__consume(rb);
			if (n < 0 && !st.pipe_closed && n != -EINTR)
				fprintf(stderr, "arda_ringbuf_reader: final drain: %s\n", strerror(-n));
		}
		ring_buffer__free(rb);
		close(map_fd);
	}

	fflush(stdout);
	if (!st.quiet)
		fprintf(stderr,
			"arda_ringbuf_reader: exit mode=%s records_out=%" PRIu64 " bad_size=%" PRIu64
			" bad_abi=%" PRIu64 " stop_signal=%d pipe_closed=%d rc=%d\n",
			mode, st.records_out, st.bad_size, st.bad_abi, (int)stop_signal,
			(int)st.pipe_closed, rc);
	write_status(status_file, &st, mode, rc);
	return rc;
}
