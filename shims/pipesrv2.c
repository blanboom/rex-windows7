#include <windows.h>
#include <stdio.h>
// pipesrv2: rex-style server - create pipe, NO ConnectNamedPipe, post overlapped read on listening instance, IOCP
int main(int argc,char**argv){
    char path[256]; snprintf(path,sizeof(path),"\\\\.\\pipe\\%s",argc>1?argv[1]:"repro2");
    DWORD msgmode=(argc>2&&argv[2][0]=='m')?(PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE):(PIPE_TYPE_BYTE|PIPE_READMODE_BYTE);
    HANDLE iocp=CreateIoCompletionPort(INVALID_HANDLE_VALUE,NULL,0,0);
    HANDLE p=CreateNamedPipeA(path,PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,msgmode|PIPE_WAIT,64,4096,4096,0,NULL);
    if(p==INVALID_HANDLE_VALUE){printf("create err %lu\n",GetLastError());return 1;}
    CreateIoCompletionPort(p,iocp,1,0);
    OVERLAPPED ov={0}; ov.hEvent=CreateEvent(NULL,TRUE,FALSE,NULL);
    char buf[512]; DWORD rd;
    BOOL r=ReadFile(p,buf,sizeof(buf),&rd,&ov);
    DWORD e=GetLastError();
    printf("preread r=%d err=%lu (%s)\n",r,e,e==997?"PENDING":e==536?"LISTENING-ERR":"other");
    printf("READY\n"); fflush(stdout);
    DWORD n; ULONG_PTR key; OVERLAPPED *po;
    int i;
    for(i=0;i<6;i++){
        BOOL g=GetQueuedCompletionStatus(iocp,&n,&key,&po,10000);
        DWORD ge=GetLastError();
        printf("gqcs=%d err=%lu n=%lu\n",g,ge,(unsigned long)n); fflush(stdout);
        if(g&&n>0){
            DWORD got=0; GetOverlappedResult(p,&ov,&got,FALSE);
            if(got){buf[got<511?got:511]=0;printf("READ-DATA %lu: %s\n",got,buf);fflush(stdout);}
        }
        // repost read
        if(g){ r=ReadFile(p,buf,sizeof(buf),&rd,&ov); printf("repost r=%d err=%lu\n",r,GetLastError()); fflush(stdout);}
    }
    return 0;
}
