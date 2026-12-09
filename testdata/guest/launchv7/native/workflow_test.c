/* Host-only deterministic checks. Never open a socket or exec the apps. */
#define WORKFLOW_MAIN fixture_workflow
#include "workflow.c"

int main(int argc,char **argv) {
    if (argc==2) {
        if (!strcmp(argv[1],"ok")) return 0;
        if (!strcmp(argv[1],"bad")) return 1;
        if (!strcmp(argv[1],"stall")) for (;;) pause();
        return 2;
    }
    const char good[]="byway-v8 offline fixture\n200";
    const char bad_status[]="byway-v8 offline fixture\n302";
    const char bad_body[]="byway-v8 ONLINE  fixture\n200";
    char *wrong_argv[]={"/mnt/not-the-probe",NULL};
    char *empty_env[]={NULL};
    check(fixture_workflow(1,wrong_argv,empty_env)==119);
    check(verified(good,sizeof good-1) && !verified(good,sizeof good) &&
          !verified(good,sizeof good-2) && !verified(good,-1) &&
          !verified(bad_status,sizeof bad_status-1) && !verified(bad_body,sizeof bad_body-1));
    char *const env[]={NULL};
    char *const ok[]={"/proc/self/exe","ok",NULL};
    char *const bad[]={"/proc/self/exe","bad",NULL};
    char *const stall[]={"/proc/self/exe","stall",NULL};
    char *const missing[]={"/proc/self/byway-v8-nonexistent",NULL};
    check(supervise(ok,env,-1,1000)==0);
    check(supervise(bad,env,-1,1000)==1);
    check(supervise(stall,env,-1,40)==APP_TIMEOUT);
    check(supervise(missing,env,-1,1000)==APP_EXEC_MISSING);
    int status;
    check(waitpid(-1,&status,WNOHANG)==-1 && errno==ECHILD);
    return 0;
}
