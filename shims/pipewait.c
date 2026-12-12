#include <windows.h>
#include <stdio.h>
int main(int argc,char**argv){
    char path[256]; snprintf(path,sizeof(path),"\\\\.\\pipe\\%s",argc>1?argv[1]:"reprow");
    HANDLE p=CreateNamedPipeA(path,PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,4,4096,4096,0,NULL);
    if(p==INVALID_HANDLE_VALUE){printf("create err %lu\n",GetLastError());return 1;}
    printf("READY pid=%lu\n",GetCurrentProcessId()); fflush(stdout);
    // test 1: wait directly on the pipe server handle (no ConnectNamedPipe)
    DWORD w=WaitForSingleObject(p,20000);
    printf("wait-direct result=%lu (0=signaled,102=timeout) err=%lu\n",w,GetLastError()); fflush(stdout);
    if(w==0){
        char buf[64]; DWORD r;
        if(ReadFile(p,buf,sizeof(buf)-1,&r,NULL)){buf[r]=0;printf("READ %lu: %s\n",r,buf);}else printf("read err %lu\n",GetLastError());
    }
    return 0;
}
