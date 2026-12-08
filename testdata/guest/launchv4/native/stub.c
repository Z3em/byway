#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* 3: anchored group, 4: native image, 5: private duplex gate.
 * Invoked only by the fixture daemon, with a closed FD table past 5.
 * No pending process opens an application socket. */
static void check(int ok) { if (!ok) _exit(125); }
/* Distinguish an exhausted wait from an explicitly rejected queued token. */
static void expired(void) {
    char token;
    _exit(recv(5, &token, 1, MSG_DONTWAIT) == 1 && token == 'C' ? 124 : 123);
}

static unsigned number(const char *s) {
    char *end;
    errno = 0;
    unsigned long n = strtoul(s, &end, 10);
    check(!errno && end != s && !*end && n && n < UINT32_MAX);
    return n;
}

int main(int argc, char **argv) {
    check(argc == 7 && getuid() == 0 && geteuid() == 0 && close(6) == 0);
    unsigned uid = number(argv[1]), gid = number(argv[2]), capmax = number(argv[3]);
    check(capmax < 64);
    char *end;
    long long deadline = strtoll(argv[4], &end, 10);
    check(!*end && deadline > 0);
    char buf[256];
    /* No drop (and thus no same-account stop) before the daemon confirms
     * that it holds the clone-created exact task handle. */
    check(read(5, buf, 1) == 1 && buf[0] == 'B');
    struct statfs fs;
    check(fstatfs(3, &fs) == 0 && fs.f_type == CGROUP2_SUPER_MAGIC);
    int fd = openat(3, "cgroup.procs", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    check(fd >= 0 && write(fd, "0\n", 2) == 2 && close(fd) == 0);
    check(close(3) == 0);
    fd = open("/proc/self/cgroup", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    ssize_t n = read(fd, buf, sizeof buf);
    check(fd >= 0 && n > 0 && close(fd) == 0);
    if ((size_t)n != strlen(argv[5]) || memcmp(buf, argv[5], n)) _exit(127);
    check(fcntl(4, F_SETFD, FD_CLOEXEC) == 0 && fcntl(5, F_SETFD, FD_CLOEXEC) == 0);
    check(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0);
    check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    check(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == 0);
    for (unsigned i = 0; i <= capmax; ++i)
        check(prctl(PR_CAPBSET_DROP, i, 0, 0, 0) == 0);
    check(setgroups(0, NULL) == 0 && setresgid(gid, gid, gid) == 0 &&
          setresuid(uid, uid, uid) == 0);
    /* A root-owned kernel setting is checked by the daemon before spawn:
     * the kernel must not make the task dumpable during either ID change. */
    check(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0);
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct caps[2] = {{0}};
    check(syscall(SYS_capset, &h, caps) == 0 && syscall(SYS_capget, &h, caps) == 0);
    for (unsigned i = 0; i < 2; ++i)
        check(!(caps[i].effective | caps[i].permitted | caps[i].inheritable));
    for (unsigned i = 0; i <= capmax; ++i)
        check(prctl(PR_CAPBSET_READ, i, 0, 0, 0) == 0 &&
              prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, i, 0, 0) == 0);
    uid_t ur, ue, us;
    gid_t gr, ge, gs;
    check(getresuid(&ur, &ue, &us) == 0 && ur == uid && ue == uid && us == uid &&
          getresgid(&gr, &ge, &gs) == 0 && gr == gid && ge == gid && gs == gid &&
          (unsigned)syscall(SYS_setfsuid, -1) == uid &&
          (unsigned)syscall(SYS_setfsgid, -1) == gid && getgroups(0, NULL) == 0 &&
          prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    check(write(5, "P", 1) == 1);
    struct timespec now, wait;
    for (;;) {
        check(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
        long long remain = deadline - (now.tv_sec * 1000000000LL + now.tv_nsec);
        if (remain <= 0) expired();
        wait.tv_sec = remain / 1000000000LL;
        wait.tv_nsec = remain % 1000000000LL;
        struct pollfd gate = {5, POLLIN, 0};
        int ready = ppoll(&gate, 1, &wait, NULL);
        if (ready == 0) expired();
        if (ready < 0 && errno == EINTR) continue;
        check(ready == 1 && (gate.revents & POLLIN));
        break;
    }
    /* EOF without a token is a refusal even when the daemon was killed. */
    check(read(5, buf, 1) == 1 && buf[0] == 'C');
    check(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    if (now.tv_sec * 1000000000LL + now.tv_nsec >= deadline) _exit(124);
    char *const args[] = {argv[6], NULL};
    char *const env[] = {NULL};
    syscall(SYS_execveat, 4, "", args, env, AT_EMPTY_PATH);
    _exit(126);
}
