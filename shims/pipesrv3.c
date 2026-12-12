#include <windows.h>
#include <stdio.h>
// pipesrv3: TWO instances same name, ConnectNamedPipe only on SECOND. Which instance does the client hit?
int main(int argc,char**argv){
    char path[256]; snprintf(path,sizeof(path),"\\\\.\\pipe\\%s",argc>1?argv[1]:"repro3");
    HANDLE iocp=CreateIoCompletionPort(INVALID_HANDLE_VALUE,NULL,0,0);
    HANDLE p1=CreateNamedPipeA(path,PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,64,4096,4096,0,NULL);
    HANDLE p2=CreateNamedPipeA(path,PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,64,4096,4096,0,NULL);
    if(p1==INVALID_HANDLE_VALUE||p2==INVALID_HANDLE_VALUE){printf("create err %lu\n",GetLastError());return 1;}
    CreateIoCompletionPort(p2,iocp,2,0);
    OVERLAPPED ov={0}; ov.hEvent=CreateEvent(NULL,TRUE,FALSE,NULL);
    BOOL c=ConnectNamedPipe(p2,&ov);
    printf("cnn2 r=%d err=%lu READY\n",c,GetLastError()); fflush(stdout);
    DWORD n; ULONG_PTR key; OVERLAPPED *po;
    int i;
    for(i=0;i<4;i++){
        BOOL g=GetQueuedCompletionStatus(iocp,&n,&key,&po,12000);
        printf("gqcs=%d err=%lu key=%lu\n",g,GetLastError(),(unsigned long)key); fflush(stdout);
        if(g)break;
    }
    return 0;
}
