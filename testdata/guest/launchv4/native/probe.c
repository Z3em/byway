#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void check(int ok) { if (!ok) _exit(120); }
static void identity(char *membership, size_t size) {
    uid_t u, e, s;
    gid_t g, f, h;
    check(getresuid(&u,&e,&s) == 0 && u && u == e && u == s &&
          u == (uid_t)syscall(SYS_setfsuid, -1) &&
          getresgid(&g,&f,&h) == 0 && g && g == f && g == h &&
          g == (gid_t)syscall(SYS_setfsgid, -1) &&
          getgroups(0,NULL) == 0 && prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0) == 1);
    struct __user_cap_header_struct cap = {_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct val[2] = {{0}};
    check(syscall(SYS_capget,&cap,val) == 0);
    for (int i=0;i<2;++i)
        check(!(val[i].effective|val[i].inheritable|val[i].permitted));
    for (int i=0;i<64;++i) {
        int b=prctl(PR_CAPBSET_READ,i,0,0,0);
        if (b < 0 && errno == EINVAL) break;
        check(b == 0 && prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_IS_SET,i,0,0) == 0);
    }
    /* With 0,1,2 bound to /dev/null, lowest available FD must be 3. */
    int fd=open("/proc/self/cgroup",O_RDONLY|O_CLOEXEC);
    check(fd == 3);
    ssize_t n=read(fd,membership,size-1);
    check(n > 0 && close(fd) == 0);
    membership[n]=0;
    check(!strncmp(membership,"0::/byway-dualstack.",20));
}

static void traffic(int epoch) {
    const char *dst[] = {"192.0.2.99","::ffff:192.0.2.99","2001:db8:99::1"};
    for (int tcp=0;tcp<=1;++tcp) {
        for (int kind=0;kind<3;++kind) {
            unsigned port=39600+epoch*6+tcp*3+kind;
            int family=kind==0?AF_INET:AF_INET6;
            int fd=socket(family,(tcp?SOCK_STREAM:SOCK_DGRAM)|SOCK_CLOEXEC,0);
            struct timeval timeout={1,0};
            check(fd>=0 && setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout)==0 &&
                  setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof timeout)==0);
            struct sockaddr_in v4 = {.sin_family=AF_INET,.sin_port=htons(port)};
            struct sockaddr_in6 v6 = {.sin6_family=AF_INET6,.sin6_port=htons(port)};
            check(inet_pton(family,dst[kind],kind==0?(void *)&v4.sin_addr:(void *)&v6.sin6_addr)==1);
            check(connect(fd,kind==0?(struct sockaddr *)&v4:(struct sockaddr *)&v6,
                          kind==0?sizeof v4:sizeof v6)==0);
            char msg[40];
            int n=snprintf(msg,sizeof msg,"byway-v4:%u",port);
            check(send(fd,msg,n,MSG_NOSIGNAL)==n);
            if (tcp) check(shutdown(fd,SHUT_WR)==0);
            check(recv(fd,msg,1,0)==1 && msg[0]=='A' && close(fd)==0);
        }
    }
}

#ifndef HOST_PROBE
static void nested(void) {
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);
    struct sockaddr_un addr={.sun_family=AF_UNIX,.sun_path="/run/byway-v4/launch"};
    struct timeval timeout={3,0};
    check(fd>=0 && setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout)==0 &&
          connect(fd,(struct sockaddr *)&addr,sizeof addr)==0);
    check(send(fd,"v1 host-probe",13,MSG_NOSIGNAL)==13);
    char msg[256];
    ssize_t n=recv(fd,msg,sizeof msg-1,0);
    check(n>0 && close(fd)==0);
    msg[n]=0;
    check(strstr(msg,"released=host-probe policy=host")!=NULL);
}
#endif

int main(int argc, char **argv, char **env) {
    (void)argv;
    check(argc==1 && !env[0]);
    char before[256], after[256];
    identity(before,sizeof before);
    const char *suffix=strrchr(before,'/');
    check(suffix!=NULL);
#ifdef HOST_PROBE
    check(!strcmp(suffix,"/host\n"));
    traffic(3);
#else
    if (!strcmp(suffix,"/control\n")) {
        traffic(0);
        return 0;
    }
    check(!strcmp(suffix,"/direct\n"));
    traffic(1);
    pid_t pid=fork();
    check(pid>=0);
    if (!pid) {
        identity(after,sizeof after);
        check(!strcmp(before,after));
        traffic(2);
        _exit(0);
    }
    int status;
    check(waitpid(pid,&status,0)==pid && status==0);
    nested();
    identity(after,sizeof after);
    check(!strcmp(before,after)); /* selected child did not move its caller */
    traffic(4);
#endif
    (void)after;
    return 0;
}
