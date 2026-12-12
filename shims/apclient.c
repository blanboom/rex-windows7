#include <windows.h>
#include <stdio.h>
int main(int argc,char**argv){
    if(argc<2){printf("usage: apclient <pipename> [msg]\n");return 2;}
    char path[256]; snprintf(path,sizeof(path),"\\\\.\\pipe\\%s",argv[1]);
    DWORD t0=GetTickCount();
    HANDLE h=INVALID_HANDLE_VALUE; int tries=0;
    while(GetTickCount()-t0<15000){
        h=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
        if(h!=INVALID_HANDLE_VALUE)break;
        DWORD e=GetLastError();
        if(tries==0||tries%20==0)printf("open err %lu\n",e);
        if(e!=ERROR_PIPE_BUSY&&e!=ERROR_FILE_NOT_FOUND){tries++;Sleep(50);continue;}
        WaitNamedPipeA(path,200); tries++;
    }
    if(h==INVALID_HANDLE_VALUE){printf("OPEN FAILED final err=%lu\n",GetLastError());return 3;}
    printf("OPENED ok\n");
    const char *msg=argc>2?argv[2]:"{\"prompt\":\"test-q: \",\"kind\":\"secret\",\"pid\":1}";
    DWORD w; if(!WriteFile(h,msg,(DWORD)strlen(msg),&w,NULL)){printf("write err %lu\n",GetLastError());return 4;}
    printf("WROTE %lu\n",w);
    char buf[1024]; DWORD r;
    DWORD t1=GetTickCount();
    while(GetTickCount()-t1<15000){
        DWORD avail=0;
        if(!PeekNamedPipe(h,NULL,0,NULL,&avail,NULL)){printf("peek err %lu\n",GetLastError());break;}
        if(avail){ if(!ReadFile(h,buf,sizeof(buf)-1,&r,NULL)){printf("read err %lu\n",GetLastError());break;} buf[r]=0; printf("REPLY %lu: %s\n",r,buf); break; }
        Sleep(100);
    }
    CloseHandle(h);
    return 0;
}
