/* Only compiled into offline media. Reuse the native dropped-context
   checks, without calling or retaining the old probe's entry point. */
#define main historical_probe
#define ID_CHECK(stage, ok) do { if (!(ok)) _exit(stage); } while (0)
#include "probe.c"
#undef ID_CHECK
#undef main
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>

static char *const curl_args[] = {
    "/usr/bin/curl", "-q", "--ipv4", "--http1.1", "--proto", "=http",
    "--proxy", "", "--noproxy", "*", "--max-redirs", "0", "--retry", "0",
    "--connect-timeout", "2", "--max-time", "6", "--max-filesize", "64",
    "--fail", "--silent", "--user-agent", "byway-v8", "--write-out", "%{http_code}",
    "--", "http://192.0.2.99:39666/byway-v8", NULL
};
static char *const curl_env[] = {"LC_ALL=C", NULL};
static char *const gui_env[] = {
    "XDG_RUNTIME_DIR=/run/user/1000", "WAYLAND_DISPLAY=wayland-0",
    "GDK_BACKEND=wayland", "LC_ALL=C", NULL
};

enum {
    WORKFLOW_SETUP=230, APP_EXEC_MISSING, APP_EXEC_FAILED, APP_SIGNALED, APP_TIMEOUT,
    WORKFLOW_CLOCK, WORKFLOW_FORK, WORKFLOW_WAIT, WORKFLOW_KILL, WORKFLOW_REAP
};

static int64_t workflow_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) _exit(WORKFLOW_CLOCK);
    return t.tv_sec * INT64_C(1000) + t.tv_nsec / 1000000;
}

/* Preserve curl's documented 1..99 codes without retaining any app output. */
static int supervise(char *const args[], char *const env[], int output, int ms) {
    pid_t parent=getpid(), pid=fork();
    if (pid<0) _exit(WORKFLOW_FORK);
    if (!pid) {
        /* Covers wrapper death, including death before this child is scheduled.
           Not a process-tree cleanup claim. */
        if (prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)!=0 || getppid()!=parent)
            _exit(WORKFLOW_SETUP);
        if (output>=0) {
            struct rlimit size={64,64};
            if (setrlimit(RLIMIT_FSIZE,&size)!=0 || dup2(output,1)!=1 || close(output)!=0)
                _exit(WORKFLOW_SETUP);
        }
        execve(args[0],args,env);
        _exit(errno==ENOENT?APP_EXEC_MISSING:APP_EXEC_FAILED);
    }
    int status, killed=0;
    int64_t end=workflow_now()+ms;
    for (;;) {
        pid_t got=waitpid(pid,&status,WNOHANG);
        if (got==pid) return killed?APP_TIMEOUT:WIFEXITED(status)?WEXITSTATUS(status):APP_SIGNALED;
        if (!(got==0 || (got<0 && errno==EINTR))) _exit(WORKFLOW_WAIT);
        if (workflow_now()>=end) {
            if (killed) _exit(WORKFLOW_REAP);
            if (!(kill(pid,SIGKILL)==0 || errno==ESRCH)) _exit(WORKFLOW_KILL);
            killed=1;
            end=workflow_now()+1000;
        }
        struct timespec delay={0,10000000};
        nanosleep(&delay,NULL);
    }
}

static int verified(const char *data, ssize_t len) {
    const char expected[]="byway-v8 offline fixture\n200";
    return len==(ssize_t)sizeof expected-1 && !memcmp(data,expected,sizeof expected-1);
}

#ifndef WORKFLOW_MAIN
#define WORKFLOW_MAIN main
#endif
int WORKFLOW_MAIN(int argc,char **argv,char **env) {
#if defined(BYWAY_V11)
    if (!(argc==1 && !strcmp(argv[0],"/mnt/v11-workflow") &&
#elif defined(BYWAY_V10)
    if (!(argc==1 && !strcmp(argv[0],"/mnt/v10-workflow") &&
#else
    if (!(argc==1 && !strcmp(argv[0],"/mnt/v7-probe") &&
#endif
          env[0] && !strcmp(env[0],"XDG_RUNTIME_DIR=/run/user/1000") &&
          env[1] && !strcmp(env[1],"WAYLAND_DISPLAY=wayland-0") && !env[2]))
        return 119;
    int direct=identity();
    int fd=syscall(SYS_memfd_create,"byway-v8-body",MFD_CLOEXEC);
    if (fd!=3) return WORKFLOW_SETUP;
    int curl=supervise(curl_args,curl_env,fd,7000);
    if (curl) return curl>0 && curl<100?130+curl:curl;
    char data[65];
    ssize_t len=pread(fd,data,sizeof data,0);
    if (!(close(fd)==0 && verified(data,len))) return 125;
    char *const dialog[] = {
        "/usr/bin/zenity", "--info", "--title=Download complete",
#ifdef BYWAY_V11
        direct?"--text=Byway V11 direct: verified offline download":
               "--text=Byway V11 ordinary: verified offline download",
#else
        direct?"--text=Byway V8 direct: verified offline download":
               "--text=Byway V8 ordinary: verified offline download",
#endif
        "--no-markup", NULL
    };
    /* Operator acknowledges each independently captured dialog. */
    return supervise(dialog,gui_env,-1,direct?12000:9000)==0?0:127;
}
