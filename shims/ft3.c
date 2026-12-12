#include <windows.h>
static HWND g_h;
static int has(const char*s,const char*sub){int i,j;for(i=0;s[i];i++){for(j=0;sub[j]&&s[i+j]==sub[j];j++);if(!sub[j])return 1;}return 0;}
static BOOL CALLBACK cb(HWND h,LPARAM l){
    char t[256]; GetWindowTextA(h,t,255);
    if(has(t,"Rex")&&IsWindowVisible(h)){g_h=h;return FALSE;}
    return TRUE;
}
static void zero(INPUT*in){int i;for(i=0;i<(int)sizeof(INPUT);i++)((char*)in)[i]=0;}
static void vk(WORD k){
    INPUT in; zero(&in);
    in.type=INPUT_KEYBOARD; in.ki.wVk=k;
    SendInput(1,&in,sizeof in);
    Sleep(35);
    in.ki.dwFlags=KEYEVENTF_KEYUP;
    SendInput(1,&in,sizeof in);
    Sleep(35);
}
static void uni(WCHAR c){
    INPUT in; zero(&in);
    in.type=INPUT_KEYBOARD; in.ki.wScan=c; in.ki.dwFlags=KEYEVENTF_UNICODE;
    SendInput(1,&in,sizeof in);
    Sleep(30);
    in.ki.dwFlags|=KEYEVENTF_KEYUP;
    SendInput(1,&in,sizeof in);
    Sleep(30);
}
static int wlen(WCHAR*s){int n=0;while(s[n])n++;return n;}
void start(void){
    LPWSTR cmdline=GetCommandLineW();
    while(*cmdline && *cmdline!=L' ')cmdline++;
    while(*cmdline==L' ')cmdline++;
    if(!*cmdline){ExitProcess(1);}
    EnumWindows(cb,0);
    if(!g_h)ExitProcess(2);
    DWORD me=GetCurrentThreadId();
    DWORD tgt=GetWindowThreadProcessId(g_h,0);
    DWORD fg=GetWindowThreadProcessId(GetForegroundWindow(),0);
    AttachThreadInput(me,tgt,TRUE);
    if(fg&&fg!=me)AttachThreadInput(me,fg,TRUE);
    SetForegroundWindow(g_h);
    BringWindowToTop(g_h);
    Sleep(400);
    /* clear: End then many backspaces */
    vk(VK_END);
    for(int i=0;i<30;i++)vk(VK_BACK);
    Sleep(150);
    for(int i=0;i<wlen(cmdline);i++)uni(cmdline[i]);
    Sleep(200);
    vk(VK_RETURN);
    AttachThreadInput(me,tgt,FALSE);
    ExitProcess(0);
}
