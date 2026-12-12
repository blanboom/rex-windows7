#include <windows.h>
static int has(const char*s,const char*sub){int i,j;for(i=0;s[i];i++){for(j=0;sub[j]&&s[i+j]==sub[j];j++);if(!sub[j])return 1;}return 0;}
static BOOL CALLBACK cb(HWND h,LPARAM l){
    char t[256]; GetWindowTextA(h,t,255);
    if(has(t,"rex-server.exe")||has(t,"cmd.exe"))ShowWindow(h,SW_MINIMIZE);
    return TRUE;
}
void start(void){EnumWindows(cb,0);ExitProcess(0);}
