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

static void check(int ok) { if (!ok) _exit(125); }
static void token(char want, int64_t deadline) {
    for (;;) {
        struct timespec now;
        check(clock_gettime(CLOCK_MONOTONIC,&now)==0);
        int64_t left=deadline-(now.tv_sec*INT64_C(1000000000)+now.tv_nsec);
        if (left<=0) _exit(124);
        struct timespec wait={left/1000000000,left%1000000000};
        struct pollfd gate={5,POLLIN,0};
        int r=ppoll(&gate,1,&wait,NULL);
        if (!r) _exit(124);
        if (r<0 && errno==EINTR) continue;
        char ch;
        check(r==1 && (gate.revents&POLLIN) &&
              recv(5,&ch,1,MSG_DONTWAIT|MSG_TRUNC)==1 && ch==want);
        check(clock_gettime(CLOCK_MONOTONIC,&now)==0);
        if (now.tv_sec*INT64_C(1000000000)+now.tv_nsec>=deadline) _exit(124);
        return;
    }
}

int main(int argc,char **argv,char **env) {
    /* FDs 0..2 are /dev/null, 3 cgroup anchor, 4 inert read-only pinned
       probe, 5 private gate, 6 pinned stub execution handle. */
#if defined(BYWAY_V10) || defined(BYWAY_V11)
    check(argc==4 && !env[0] && getuid()==0 && geteuid()==0 &&
#else
    check(argc==5 && !env[0] && getuid()==0 && geteuid()==0 &&
#endif
          syscall(SYS_close_range,6u,~0u,0u)==0);
    char *end;
    long capmax=strtol(argv[1],&end,10);
    check(!*end && capmax>=0 && capmax<64);
    int64_t deadline=strtoll(argv[2],&end,10);
    check(!*end && deadline>0);
    token('B',deadline);
    struct statfs fs;
    check(fstatfs(3,&fs)==0 && fs.f_type==CGROUP2_SUPER_MAGIC);
    int fd=openat(3,"cgroup.procs",O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    check(fd>=0 && write(fd,"0\n",2)==2 && close(fd)==0 && close(3)==0);
    char buf[256];
    fd=open("/proc/self/cgroup",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    check(fd==3);
    ssize_t n=read(fd,buf,sizeof buf);
    check(n>0 && close(fd)==0);
    if ((size_t)n!=strlen(argv[3]) || memcmp(buf,argv[3],n)) _exit(127);
    check(send(5,"P",1,MSG_NOSIGNAL)==1);
    token('C',deadline);
    check(close(5)==0 && fcntl(4,F_SETFD,FD_CLOEXEC)==0);

    /* No control or privileged handles remain at the ID transition. The
       only non-stdio descriptor is the read-only, unprivileged image. */
    check(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0);
    check(prctl(PR_SET_KEEPCAPS,0,0,0,0)==0);
    check(prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0)==0);
    for (long i=0;i<=capmax;++i) check(prctl(PR_CAPBSET_DROP,i,0,0,0)==0);
    check(setgroups(0,NULL)==0 && setresgid(1000,1000,1000)==0 &&
          setresuid(1000,1000,1000)==0);
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct caps[2]={{0}};
    check(syscall(SYS_capset,&h,caps)==0 && syscall(SYS_capget,&h,caps)==0);
    for (unsigned i=0;i<2;++i)
        check(!(caps[i].effective|caps[i].permitted|caps[i].inheritable));
    check(getgroups(0,NULL)==0 && getuid()==1000 && geteuid()==1000 &&
          getgid()==1000 && getegid()==1000 && prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);
#if defined(BYWAY_V11)
    check(chdir("/")==0);
    char *const args[]={"/mnt/v11-workflow",NULL};
#elif defined(BYWAY_V10)
    check(chdir("/")==0);
    char *const args[]={"/mnt/v10-workflow",NULL};
#else
    if (!strcmp(argv[4],"fail")) _exit(126); /* fixed guest test injection */
    check(!strcmp(argv[4],"probe") && chdir("/")==0);
    char *const args[]={"/mnt/v7-probe",NULL};
#endif
    char *const profile[]={"XDG_RUNTIME_DIR=/run/user/1000","WAYLAND_DISPLAY=wayland-0",NULL};
    syscall(SYS_execveat,4,"",args,profile,AT_EMPTY_PATH);
    _exit(126);
}
