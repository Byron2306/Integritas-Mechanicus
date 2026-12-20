/*
 * sophia-sentinel.c — Minimal, auditable fs-verity-measured runtime for FOEDUS principal 1 (Sophia).
 *
 * Completely isolated from ARDA ring0 (cgroup 3260/3303) and normal user sessions.
 * Modes:
 *   --probe                     Print JSON identity/cgroup proof and exit 0.
 *   --daemon [--heartbeat PATH] [--interval SEC]
 *                               Write periodic JSON heartbeat and wait cleanly for SIGTERM/SIGINT.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int read_cgroup_rel(char *buf, size_t sz) {
    FILE *f = fopen("/proc/self/cgroup", "r");
    if (!f) {
        snprintf(buf, sz, "unknown");
        return -1;
    }
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "0::", 3) == 0) {
            char *p = line + 3;
            size_t len = strcspn(p, "\r\n");
            if (len >= sz) len = sz - 1;
            memcpy(buf, p, len);
            buf[len] = '\0';
            found = 1;
            break;
        }
    }
    fclose(f);
    if (!found) {
        snprintf(buf, sz, "unknown");
        return -1;
    }
    return 0;
}

static unsigned long long read_cgroup_id(const char *rel) {
    char full[768];
    struct stat st;
    if (!rel || rel[0] != '/') return 0;
    snprintf(full, sizeof(full), "/sys/fs/cgroup%s", rel);
    if (stat(full, &st) != 0) return 0;
    return (unsigned long long)st.st_ino;
}

static void write_json(FILE *out, const char *mode, const char *cg_rel, unsigned long long cg_id) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    fprintf(out,
            "{\"schema\":\"arda.foedus.sophia_sentinel.v1\",\"principal\":\"sophia\","
            "\"principal_id\":1,\"mode\":\"%s\",\"status\":\"admitted\","
            "\"pid\":%ld,\"uid\":%lu,\"euid\":%lu,\"gid\":%lu,"
            "\"cgroup_path\":\"%s\",\"cgroup_id\":%llu,\"unix_ts\":%lld}\n",
            mode, (long)getpid(), (unsigned long)getuid(), (unsigned long)geteuid(),
            (unsigned long)getgid(), cg_rel, cg_id, (long long)ts.tv_sec);
}

static int write_heartbeat(const char *path, const char *cg_rel, unsigned long long cg_id) {
    if (!path || !path[0]) return 0;
    char tmp[512];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp)) {
        return -1;
    }
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    write_json(f, "daemon", cg_rel, cg_id);
    if (fclose(f) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    int daemon_mode = 0;
    int probe_mode = 0;
    const char *heartbeat_path = "/run/arda-sophia/heartbeat.json";
    int interval = 30;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = 1;
        } else if (strcmp(argv[i], "--probe") == 0) {
            probe_mode = 1;
        } else if (strcmp(argv[i], "--heartbeat") == 0 && i + 1 < argc) {
            heartbeat_path = argv[++i];
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            interval = atoi(argv[++i]);
            if (interval < 1) interval = 1;
            if (interval > 3600) interval = 3600;
        } else {
            fprintf(stderr, "usage: %s [--probe | --daemon [--heartbeat PATH] [--interval SEC]]\n", argv[0]);
            return 2;
        }
    }

    if (!daemon_mode && !probe_mode) {
        probe_mode = 1;
    }

    char cg_rel[512];
    read_cgroup_rel(cg_rel, sizeof(cg_rel));
    unsigned long long cg_id = read_cgroup_id(cg_rel);

    if (probe_mode) {
        write_json(stdout, "probe", cg_rel, cg_id);
        return 0;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    while (!g_stop) {
        (void)write_heartbeat(heartbeat_path, cg_rel, cg_id);
        struct timespec req = { .tv_sec = interval, .tv_nsec = 0 };
        while (!g_stop && nanosleep(&req, &req) == -1 && errno == EINTR) {
            /* interrupted by signal; loop checks g_stop */
        }
    }
    return 0;
}
