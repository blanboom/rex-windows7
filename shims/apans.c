#include <windows.h>
#include <stdio.h>
int main(int argc,char**argv){
    if(argc<3){printf("usage: apans <mode c> <pipe> [msg]\n");return 2;}
    char path[300];
    path[0]=92;path[1]=46;path[2]=92;memcpy(path+3,"pipe",4);path[7]=92;path[8]=0;
    strcat(path,argv[2]);
    if(argv[1][0]=='c'){
        HANDLE h=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
        if(h==INVALID_HANDLE_VALUE){printf("open err %lu\n",GetLastError());return 3;}
        const char*msg=argc>3?argv[3]:"{\"answer\":\"RexW7test!42\"}";
        DWORD w; if(!WriteFile(h,msg,(DWORD)strlen(msg),&w,NULL)){printf("wr err %lu\n",GetLastError());return 4;}
        printf("WROTE %lu\n",w);
        char buf[2048];DWORD r;
        DWORD t=GetTickCount();
        while(GetTickCount()-t<8000){
            DWORD a=0;
            if(!PeekNamedPipe(h,NULL,0,NULL,&a,NULL))break;
            if(a){if(ReadFile(h,buf,sizeof buf-1,&r,NULL)){buf[r]=0;printf("REPLY %lu: %s\n",r,buf);}break;}
            Sleep(100);
        }
        CloseHandle(h);
        return 0;
    }
    return 0;
}
