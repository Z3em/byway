/* Host-safe native gate smoke. Never runs the privileged stub's main. */
#define main unused_stub_main
#include "stub.c"
#undef main
#include <stdio.h>
#include <sys/wait.h>

static int64_t clock_ns(void) {
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC,&t)==0);
    return t.tv_sec*INT64_C(1000000000)+t.tv_nsec;
}

int main(void) {
    const struct { const char *packet; int expired, code; } rows[]={
        {"C",0,0},{"P",0,125},{"CC",0,125},{NULL,0,125},
        {"C",1,124}
    };
    for (unsigned i=0;i<sizeof rows/sizeof rows[0];++i) {
        int pair[2];
        check(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)==0);
        /* Reserve descriptor 5 if socketpair did not select it. */
        check(pair[0]!=5 && pair[1]!=5);
        const char *msg=rows[i].packet;
        if (msg) check(send(pair[0],msg,strlen(msg),MSG_NOSIGNAL)==(ssize_t)strlen(msg));
        check(close(pair[0])==0); /* queued permit may survive writer close */
        pid_t pid=fork();
        check(pid>=0);
        if (!pid) {
            check(dup2(pair[1],5)==5 && close(pair[1])==0);
            token('C',clock_ns()+(rows[i].expired?-1:INT64_C(1000000000)));
            _exit(0);
        }
        check(close(pair[1])==0);
        int status;
        check(waitpid(pid,&status,0)==pid && WIFEXITED(status));
        if (WEXITSTATUS(status)!=rows[i].code) {
            fprintf(stderr,"native gate case %u: got %d expected %d\n",i,WEXITSTATUS(status),rows[i].code);
            return 1;
        }
    }
    puts("v7 native gate: permit, wrong token, oversized record, EOF, expired permit passed");
    return 0;
}
