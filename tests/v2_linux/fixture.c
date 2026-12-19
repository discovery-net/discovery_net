/*
 * Fixed, finite Linux resource probes. No input parser, plugins, external
 * connections or user programs. Run only via the opt-in containment tests.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/capability.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { FAILED = 1, FILE_LIMIT = 40, SPACE_LIMIT = 41, INODE_LIMIT = 42 };
static const char block[4096] = {1};

static bool isolated_network(void) {
    /* Query the namespace's own interface list. Never connect or send data. */
    struct ifaddrs *all = NULL;
    if (getifaddrs(&all) != 0) return false;
    bool ok = true;
    for (struct ifaddrs *p = all; p; p = p->ifa_next)
        if (strcmp(p->ifa_name, "lo") != 0) ok = false;
    freeifaddrs(all);
    return ok;
}

static bool no_capabilities(void) {
    struct __user_cap_header_struct header = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {0};
    if (syscall(SYS_capget, &header, caps)) return false;
    for (int i = 0; i < 2; ++i)
        if (caps[i].effective || caps[i].permitted || caps[i].inheritable) return false;
    return true;
}

static bool isolation(const char *role, const char *private_store) {
    bool compiler = !strcmp(role, "source");
    const char *own = compiler ? "/source" : "/target";
    const char *other = compiler ? "/target" : "/source";
    if (getpid() > 3 || !isolated_network() || !no_capabilities()) return false;
    if (getenv("DN_V2_TEST_CANARY") || access(other, F_OK) == 0 ||
        access(private_store, F_OK) == 0 || access("/etc", F_OK) == 0 ||
        access("/proc", F_OK) == 0 || access("/sys", F_OK) == 0) return false;
    if (open(own, O_WRONLY) != -1 || errno != EROFS) return false;
    if (open("/forbidden", O_CREAT | O_WRONLY, 0600) != -1) return false;
    char input[16] = {0};
    int fd = open(own, O_RDONLY);
    if (fd < 0 || read(fd, input, sizeof(input)) != 6 || close(fd)) return false;
    return strcmp(input, role) == 0;
}

static int files(bool inodes, bool single) {
    const char *dirs[] = {".", "tmp", "out", "home"};
    signal(SIGXFSZ, SIG_IGN);
    for (int i = 0; i < (inodes ? 130 : 9); i++) {
        char name[64];
        snprintf(name, sizeof(name), "%s/f%d", dirs[i % 4], i);
        int fd = open(name, O_CREAT | O_WRONLY | O_EXCL, 0600);
        if (fd < 0) return (inodes && errno == ENOSPC) ? INODE_LIMIT : FAILED;
        for (int j = 0; !inodes && j < (single ? 257 : 256); j++) {
            if (write(fd, block, sizeof(block)) == sizeof(block)) continue;
            if (single && errno == EFBIG) return FILE_LIMIT;
            if (!single && errno == ENOSPC) return SPACE_LIMIT;
            return FAILED;
        }
        if (close(fd) || single) return FAILED;
    }
    return FAILED;
}

static int children(bool many) {
    /* Each child terminates even without intervention. No recursive forks. */
    for (int i = 0; i < (many ? 15 : 1); i++) {
        pid_t child = fork();
        if (child < 0) return FAILED;
        if (child == 0) {
            sleep(6);
            _exit(0);
        }
    }
    if (close(open("started", O_WRONLY | O_CREAT | O_EXCL, 0600))) return FAILED;
    sleep(6);
    return FAILED;
}

static int memory(void) {
    size_t size = 72 * 1024 * 1024;
    volatile char *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return FAILED;
    for (size_t i = 0; i < size; i += 4096) p[i] = 1;
    return FAILED;
}

int main(int argc, char **argv) {
    if (argc != 4 || !isolation(argv[1], argv[3])) return FAILED;
    const char *test = argv[2];
    if (!strcmp(test, "file")) return files(false, true);
    if (!strcmp(test, "space")) return files(false, false);
    if (!strcmp(test, "inodes")) return files(true, false);
    if (!strcmp(test, "sleep")) return children(false);
    if (!strcmp(test, "pids")) return children(true);
    if (!strcmp(test, "memory")) return memory();
    if (!strcmp(test, "cpu")) {
        while (clock() < CLOCKS_PER_SEC * 4 / 5) {}
        return FAILED;
    }
    if (!strcmp(test, "output")) {
        for (int i = 0; i < 12; i++) {
            if (write(1, block, sizeof(block)) != sizeof(block)) return FAILED;
            if (write(2, block, sizeof(block)) != sizeof(block)) return FAILED;
        }
        return FAILED;
    }
    if (!strcmp(test, "fifo")) return mkfifo("out/receipt", 0600);
    if (!strcmp(test, "missing")) return 0;
    if (strcmp(test, "isolation")) return FAILED;
    int fd = open("out/receipt", O_WRONLY | O_CREAT | O_EXCL, 0600);
    return fd < 0 || write(fd, "ok", 2) != 2 || close(fd);
}
