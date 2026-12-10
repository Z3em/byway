#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argv;
    int rc=1;
    if (argc!=1 || getuid()!=1000 || geteuid()!=1000 || getgid()!=1000 || getegid()!=1000)
        return rc;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return rc;
    struct sockaddr_un a={.sun_family=AF_UNIX,.sun_path="/run/byway-v11/launch"};
    struct ucred peer;
    socklen_t len=sizeof peer;
    const char request[]="v11 35b186ce";
    if (connect(fd,(const struct sockaddr *)&a,sizeof a)!=0 ||
        getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len)!=0 || len!=sizeof peer || peer.uid!=0 || peer.gid!=0 ||
        send(fd,request,sizeof request-1,MSG_DONTWAIT|MSG_NOSIGNAL)!=(ssize_t)(sizeof request-1))
        goto out;
    struct pollfd p={fd,POLLIN,0};
    if (poll(&p,1,4000)!=1 || !(p.revents&POLLIN)) goto out;
    char reply[16];
    struct iovec iov={.iov_base=reply,.iov_len=sizeof reply};
    struct msghdr m={.msg_iov=&iov,.msg_iovlen=1};
    ssize_t n=recvmsg(fd,&m,MSG_DONTWAIT);
    if (n==6 && !m.msg_flags && !memcmp(reply,"permit",6)) rc=0;
out:
    close(fd);
    if (rc) fputs("Byway launch not confirmed; no retry or fallback\n",stderr);
    return rc;
}
