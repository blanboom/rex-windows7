#include <windows.h>
static HWND g_h;
static int has(const char*s,const char*sub){int i,j;for(i=0;s[i];i++){for(j=0;sub[j]&&s[i+j]==sub[j];j++);if(!sub[j])return 1;}return 0;}
static BOOL CALLBACK cb(HWND h,LPARAM l){
    char t[256]; GetWindowTextA(h,t,255);
    if(has(t,"Rex")&&IsWindowVisible(h)){g_h=h;return FALSE;}
    return TRUE;
}
void start(void){
    EnumWindows(cb,0);
    if(!g_h)ExitProcess(2);
    LPWSTR c=GetCommandLineW();
    while(*c&&*c!=L' ')c++;while(*c==L' ')c++;
    if(!*c)ExitProcess(3);
    SetForegroundWindow(g_h);BringWindowToTop(g_h);Sleep(300);
    for(int i=0;c[i];i++){
        PostMessageW(g_h,WM_CHAR,c[i],1);
        Sleep(80);
    }
    ExitProcess(0);
}
