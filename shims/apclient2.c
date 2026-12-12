#include <windows.h>
#include <stdio.h>
int main(int argc,char**argv){
    if(argc<2){printf("usage: apclient2 <pipename>\n");return 2;}
    char path[256]; snprintf(path,sizeof(path),"\\.\pipe\%s",argv[1]);
    HANDLE h=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,NULL);
    if(h==INVALID_HANDLE_VALUE){printf("open err %lu\n",GetLastError());return 3;}
    printf("OPENED-OVL ok\n");
    OVERLAPPED ov={0}; ov.hEvent=CreateEvent(NULL,TRUE,FALSE,NULL);
    const char *msg="{\"prompt\":\"ovl-q: \",\"kind\":\"secret\",\"pid\":1}";
    DWORD w; BOOL wr=WriteFile(h,msg,(DWORD)strlen(msg),&w,&ov);
    DWORD e=GetLastError();
    printf("wr=%d err=%lu\n",wr,e);
    WaitForSingleObject(ov.hEvent,3000);
    GetOverlappedResult(h,&ov,&w,FALSE); printf("WROTE %lu\n",w);
    char buf[1024]; DWORD r; OVERLAPPED ov2={0}; ov2.hEvent=CreateEvent(NULL,TRUE,FALSE,NULL);
    if(!ReadFile(h,buf,sizeof(buf)-1,&r,&ov2)){
        if(GetLastError()==ERROR_IO_PENDING){
            DWORD we=WaitForSingleObject(ov2.hEvent,10000);
            printf("read wait=%lu\n",we);
            if(we==0&&GetOverlappedResult(h,&ov2,&r,FALSE)){buf[r]=0;printf("REPLY %lu: %s\n",r,buf);}
        } else printf("read err %lu\n",GetLastError());
    } else {buf[r]=0;printf("REPLY %lu: %s\n",r,buf);}
    return 0;
}
