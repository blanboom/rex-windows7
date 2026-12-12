#include <windows.h>
#include <stdio.h>
// pipe server reproducer: overlapped pipe + IOCP + ConnectNamedPipe
int main(int argc,char**argv){
    const char *name=argc>1?argv[1]:"reprotest";
    char path[256]; snprintf(path,sizeof(path),"\\\\.\\pipe\\%s",name);
    HANDLE iocp=CreateIoCompletionPort(INVALID_HANDLE_VALUE,NULL,0,0);
    HANDLE p=CreateNamedPipeA(path,PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,4,4096,4096,0,NULL);
    if(p==INVALID_HANDLE_VALUE){printf("create err %lu\n",GetLastError());return 1;}
    CreateIoCompletionPort(p,iocp,1,0);
    OVERLAPPED ov={0}; ov.hEvent=CreateEvent(NULL,TRUE,FALSE,NULL);
    BOOL c=ConnectNamedPipe(p,&ov);
    DWORD e=GetLastError();
    printf("cnn=%d err=%lu (%s)\n",c,e,e==ERROR_IO_PENDING?"PENDING":e==ERROR_PIPE_CONNECTED?"CONNECTED":"other");
    printf("READY\n"); fflush(stdout);
    DWORD n; ULONG_PTR key; OVERLAPPED *po;
    for(int i=0;i<8;i++){
        BOOL g=GetQueuedCompletionStatus(iocp,&n,&key,&po,15000);
        printf("gqcs=%d err=%lu key=%lu n=%lu\n",g,GetLastError(),(unsigned long)key,(unsigned long)n);
        fflush(stdout);
        if(g){
            char buf[512]; DWORD r;
            if(ReadFile(p,buf,sizeof(buf)-1,&r,NULL)){buf[r]=0;printf("READ %lu: %s\n",r,buf);}
            else printf("read err %lu\n",GetLastError());
            fflush(stdout);
        }
    }
    return 0;
}
