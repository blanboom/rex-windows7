#include <windows.h>
#include <stdio.h>
// pipe client: argv[1]=pipename argv[2]=ovl|sync
int main(int argc,char**argv){
    char path[256]; snprintf(path,sizeof(path),"\\\\.\\pipe\\%s",argv[1]);
    DWORD fl=_stricmp(argv[2],"ovl")==0?FILE_FLAG_OVERLAPPED:0;
    HANDLE h=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,fl,NULL);
    if(h==INVALID_HANDLE_VALUE){printf("open err %lu\n",GetLastError());return 3;}
    printf("OPENED (%s)\n",argv[2]);
    Sleep(500);
    DWORD w; WriteFile(h,"hello",5,&w,NULL);
    printf("WROTE\n");
    return 0;
}
