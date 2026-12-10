#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void check(int ok) { if (!ok) _exit(120); }
static int64_t now(void) {
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return t.tv_sec * INT64_C(1000) + t.tv_nsec / 1000000;
}

#ifndef ID_CHECK
#define ID_CHECK(stage, ok) check(ok)
#endif
static int identity(void) {
    uid_t u, e, s;
    gid_t g, f, h;
    ID_CHECK(100,getresuid(&u,&e,&s) == 0 && u == 1000 && u == e && u == s);
    ID_CHECK(101,u == (uid_t)syscall(SYS_setfsuid, -1));
    ID_CHECK(102,getresgid(&g,&f,&h) == 0 && g == 1000 && g == f && g == h);
    ID_CHECK(103,g == (gid_t)syscall(SYS_setfsgid, -1));
    ID_CHECK(104,getgroups(0,NULL) == 0);
    ID_CHECK(105,prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0) == 1);
    struct __user_cap_header_struct cap = {_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct val[2] = {{0}};
    ID_CHECK(106,syscall(SYS_capget,&cap,val) == 0);
    for (int i=0;i<2;++i)
        ID_CHECK(107,!(val[i].effective|val[i].inheritable|val[i].permitted));
    for (int i=0;i<64;++i) {
        int b=prctl(PR_CAPBSET_READ,i,0,0,0);
        if (b < 0 && errno == EINVAL) break;
        ID_CHECK(108,b == 0);
        ID_CHECK(109,prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_IS_SET,i,0,0) == 0);
    }
    struct stat expected, st;
    ID_CHECK(110,stat("/dev/null", &expected) == 0);
    for (int i=0;i<3;++i)
        ID_CHECK(111,fstat(i, &st) == 0 && S_ISCHR(st.st_mode) && st.st_rdev == expected.st_rdev);
    /* No inherited descriptor survives exec except the fixed null stdio.
       /proc/self/fd is opened only for this check, as the dropped process. */
    int fd=open("/proc/self/fd",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    ID_CHECK(112,fd == 3);
    char listing[512];
    long n=syscall(SYS_getdents64,fd,listing,sizeof listing);
    ID_CHECK(240,n>=0);
    int entries=0;
    for (long i=0;i<n;) {
        uint16_t len;
        ID_CHECK(113,n-i >= 20);
        memcpy(&len,listing+i+16,2);
        ID_CHECK(113,len >= 20 && len <= n-i && memchr(listing+i+19,0,len-19));
        const char *name=listing+i+19;
        ID_CHECK(114,!strcmp(name,".") || !strcmp(name,"..") ||
              (strlen(name)==1 && name[0]>='0' && name[0]<='3'));
        ++entries;
        i+=len;
    }
    ID_CHECK(115,entries==6);
    ID_CHECK(241,syscall(SYS_getdents64,fd,listing,sizeof listing)==0);
    ID_CHECK(242,close(fd)==0);
    char membership[256];
    fd=open("/proc/self/cgroup",O_RDONLY|O_CLOEXEC);
    ID_CHECK(116,fd==3);
    n=read(fd,membership,sizeof membership-1);
    ID_CHECK(117,n>0 && n<(long)sizeof membership-1);
    ID_CHECK(243,close(fd)==0);
    membership[n]=0;
#if defined(BYWAY_V10) || defined(BYWAY_V11)
    const char prefix[]="0::/byway-v9.";
#ifdef BYWAY_V11
    // The guest witness launches the same image ordinarily without an
    // admission or policy placement. It independently verifies membership.
    if (strncmp(membership,prefix,sizeof prefix-1)) {
        ID_CHECK(118,!strncmp(membership,"0::/",4) && !strstr(membership,"/byway"));
        return 0;
    }
#endif
    ID_CHECK(118,!strncmp(membership,prefix,sizeof prefix-1));
    const char *nonce=membership+sizeof prefix-1;
    ID_CHECK(121,strspn(nonce,"0123456789abcdef")==32 && !strcmp(nonce+32,"/direct\n"));
    return 1;
#else
    ID_CHECK(118,!strncmp(membership,"0::/byway-dualstack.",20));
    const char *suffix=strrchr(membership,'/');
    ID_CHECK(121,suffix && (!strcmp(suffix,"/direct\n") || !strcmp(suffix,"/control\n")));
    return !strcmp(suffix,"/direct\n");
#endif
}

static void traffic(void) {
    const char *dst[] = {"192.0.2.99","::ffff:192.0.2.99","2001:db8:99::1"};
    for (int tcp=0;tcp<=1;++tcp) {
        for (int kind=0;kind<3;++kind) {
            unsigned port=39660+tcp*3+kind;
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
            int n=snprintf(msg,sizeof msg,"byway-v7:%u",port);
            check(send(fd,msg,n,MSG_NOSIGNAL)==n);
            if (tcp) check(shutdown(fd,SHUT_WR)==0);
            check(recv(fd,msg,1,0)==1 && msg[0]=='A' && close(fd)==0);
        }
    }
}

/* Deliberately small Linux/amd64 Wayland client. Core and stable xdg-shell
   version 1 only: registry, shm, and one toplevel. No toolkit, dynamic
   library, session discovery, fallback display, or server-supplied FDs. */
enum { DISPLAY=1, REGISTRY, COMPOSITOR, SHM, WM, SURFACE, XDG, TOP, POOL, BUFFER };
static int wl;
static void request(uint32_t object, uint32_t opcode, const void *body, size_t n, int fd) {
    uint32_t header[2]={object, (uint32_t)(n+8)<<16 | opcode};
    struct iovec vec[]={{header,8},{(void *)body,n}};
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } control={0};
    struct msghdr m={.msg_iov=vec,.msg_iovlen=n?2:1};
    if (fd>=0) {
        m.msg_control=control.data;
        m.msg_controllen=sizeof control.data;
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);
        c->cmsg_level=SOL_SOCKET;
        c->cmsg_type=SCM_RIGHTS;
        c->cmsg_len=CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(c),&fd,sizeof fd);
    }
    check(sendmsg(wl,&m,MSG_NOSIGNAL)==(ssize_t)(n+8));
}
#define MSG(o,op,...) do { uint32_t vals[]={__VA_ARGS__}; request(o,op,vals,sizeof vals,-1); } while (0)
static void string_request(uint32_t o,uint32_t op,uint32_t prefix,const char *s,uint32_t id) {
    uint32_t body[24]={0};
    size_t i=id?1:0, n=strlen(s)+1;
    check(n<=64);
    if (id) body[0]=prefix;
    body[i++]=n;
    memcpy(body+i,s,n);
    i+=(n+3)/4;
    if (id) { body[i++]=1; body[i++]=id; }
    request(o,op,body,i*4,-1);
}
static void read_exact(void *out,size_t bytes,int64_t until) {
    for (size_t off=0;off<bytes;) {
        int64_t left=until-now();
        check(left>0);
        struct pollfd p={wl,POLLIN,0};
        check(poll(&p,1,(int)left)==1 && (p.revents&POLLIN));
        ssize_t n=recv(wl,(char *)out+off,bytes-off,MSG_DONTWAIT);
        check(n>0);
        off+=n;
    }
}
static unsigned globals;
static int event(int64_t until,uint32_t *serial) {
    uint32_t h[2], b[1024]={0};
    read_exact(h,8,until);
    unsigned n=h[1]>>16, op=h[1]&65535;
    check(n>=8 && n<=sizeof b+8 && n%4==0);
    read_exact(b,n-8,until);
    check(h[0]!=DISPLAY || op!=0); /* wl_display.error */
    if (h[0]==REGISTRY && op==0) {
        check(n>=24 && b[1]>0 && b[1]<=n-20 && !((char *)(b+2))[b[1]-1]);
        const char *name=(const char *)(b+2);
        uint32_t id=!strcmp(name,"wl_compositor")?COMPOSITOR:
                    !strcmp(name,"wl_shm")?SHM:!strcmp(name,"xdg_wm_base")?WM:0;
        if (id && !(globals&(1u<<id))) {
            string_request(REGISTRY,0,b[0],name,id);
            globals|=1u<<id;
        }
    }
    if (h[0]==WM && op==0) { check(n==12); MSG(WM,3,b[0]); }
    if (h[0]==TOP && op==1) return -1;
    if (h[0]==XDG && op==0) { check(n==12); *serial=b[0]; return 1; }
    return 0;
}
static void attach(uint32_t serial) {
    MSG(XDG,4,serial);
    MSG(SURFACE,1,BUFFER,0,0);
    MSG(SURFACE,2,0,0,440,230);
    request(SURFACE,6,NULL,0,-1);
}
static void surface(int direct) {
    const char path[]="/run/user/1000/wayland-0";
    struct stat st;
    check(lstat(path,&st)==0 && S_ISSOCK(st.st_mode) && st.st_uid==1000 && st.st_gid==1000);
    struct sockaddr_un a={.sun_family=AF_UNIX,.sun_path="/run/user/1000/wayland-0"};
    struct timeval send_timeout={1,0};
    wl=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    check(wl==3 && connect(wl,(struct sockaddr *)&a,sizeof a)==0);
    struct ucred peer;
    socklen_t len=sizeof peer;
    check(getsockopt(wl,SOL_SOCKET,SO_PEERCRED,&peer,&len)==0 &&
          len==sizeof peer && peer.uid==1000 && peer.gid==1000);
    check(setsockopt(wl,SOL_SOCKET,SO_SNDTIMEO,&send_timeout,sizeof send_timeout)==0 &&
          fcntl(wl,F_SETFL,0)==0);
    MSG(DISPLAY,1,REGISTRY);
    int64_t until=now()+2500;
    uint32_t serial=0;
    while (globals!=((1u<<COMPOSITOR)|(1u<<SHM)|(1u<<WM)))
        check(event(until,&serial)==0);
    MSG(COMPOSITOR,0,SURFACE);
    MSG(WM,2,XDG,SURFACE);
    MSG(XDG,1,TOP);
    string_request(TOP,2,0,direct?"BYWAY V7 DIRECT — PERMIT PROBE":"BYWAY V7 ORDINARY BASELINE",0);
    string_request(TOP,3,0,"byway-v7-probe",0);
    MSG(TOP,7,440,230);
    MSG(TOP,8,440,230);
    request(SURFACE,6,NULL,0,-1);
    int got;
    while (!(got=event(until,&serial))) {}
    check(got==1);
    int fd=syscall(SYS_memfd_create,"byway-v7-pixels",MFD_CLOEXEC);
    enum { W=440,H=230, SIZE=W*H*4 };
    check(fd==4 && ftruncate(fd,SIZE)==0);
    uint32_t *pixels=mmap(NULL,SIZE,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    check(pixels!=MAP_FAILED);
    for (unsigned y=0;y<H;++y)
        for (unsigned x=0;x<W;++x)
            // Alternating thick bars form a clear screen-readback signature.
            pixels[y*W+x]=(x/55+y/46)%2?0x00ffca28:direct?0x005500a0:0x00007670;
    check(munmap(pixels,SIZE)==0);
    uint32_t pool[]={POOL,SIZE};
    request(SHM,0,pool,sizeof pool,fd);
    check(close(fd)==0);
    MSG(POOL,0,BUFFER,0,W,H,W*4,1); /* WL_SHM_FORMAT_XRGB8888 */
    request(POOL,1,NULL,0,-1);
    attach(serial);
}
int main(int argc,char **argv,char **env) {
    check(argc==1 && !strcmp(argv[0],"/mnt/v7-probe") &&
          env[0] && !strcmp(env[0],"XDG_RUNTIME_DIR=/run/user/1000") &&
          env[1] && !strcmp(env[1],"WAYLAND_DISPLAY=wayland-0") && !env[2]);
    int direct=identity();
    surface(direct);
    traffic();
    int64_t until=now()+(direct?15000:4500);
    while (now()<until) {
        struct pollfd p={wl,POLLIN,0};
        int left=(int)(until-now());
        int n=poll(&p,1,left>0?left:0);
        check(n>=0);
        if (!n) break;
        uint32_t serial;
        int r=event(until,&serial);
        if (r<0) break;
        if (r==1) attach(serial);
    }
    check(close(wl)==0);
    return 0;
}
