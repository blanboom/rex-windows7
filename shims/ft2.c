#include <windows.h>
static HWND g_h;
static int has(const char*s,const char*sub){int i,j;for(i=0;s[i];i++){for(j=0;sub[j]&&s[i+j]==sub[j];j++);if(!sub[j])return 1;}return 0;}
static BOOL CALLBACK cb(HWND h,LPARAM l){
    char t[256]; GetWindowTextA(h,t,255);
    if(has(t,"Rex")&&IsWindowVisible(h)){g_h=h;return FALSE;}
    return TRUE;
}
static void zero(INPUT*in,int n){int i;for(i=0;i<(int)(sizeof(INPUT)*n);i++)((char*)in)[i]=0;}
static void vk(WORD k,int up){
    INPUT in; zero(&in,1);
    in.type=INPUT_KEYBOARD; in.ki.wVk=k; in.ki.dwFlags=up?KEYEVENTF_KEYUP:0;
    SendInput(1,&in,sizeof in);
}
static void uni(WCHAR c,int up){
    INPUT in; zero(&in,1);
    in.type=INPUT_KEYBOARD; in.ki.wScan=c; in.ki.dwFlags=KEYEVENTF_UNICODE|(up?KEYEVENTF_KEYUP:0);
    SendInput(1,&in,sizeof in);
}
static int wlen(WCHAR*s){int n=0;while(s[n])n++;return n;}
void start(void){
    LPWSTR cmdline=GetCommandLineW();
    while(*cmdline && *cmdline!=L' ')cmdline++;
    while(*cmdline==L' ')cmdline++;
    if(!*cmdline){ExitProcess(1);}
    EnumWindows(cb,0);
    if(!g_h)ExitProcess(2);
    DWORD fg=GetWindowThreadProcessId(GetForegroundWindow(),0);
    DWORD me=GetCurrentThreadId();
    DWORD tgt=GetWindowThreadProcessId(g_h,0);
    AttachThreadInput(me,tgt,TRUE);
    if(fg)AttachThreadInput(me,fg,TRUE);
    SetForegroundWindow(g_h);
    BringWindowToTop(g_h);
    AttachThreadInput(me,tgt,FALSE);
    if(fg)AttachThreadInput(me,fg,FALSE);
    Sleep(500);
    /* ctrl+a to select existing */
    vk(VK_CONTROL,0);Sleep(40);vk('A',0);Sleep(40);vk('A',1);Sleep(40);vk(VK_CONTROL,1);
    Sleep(150);
    for(int i=0;i<wlen(cmdline);i++){uni(cmdline[i],0);Sleep(30);uni(cmdline[i],1);Sleep(30);}
    Sleep(200);
    vk(VK_RETURN,0);Sleep(60);vk(VK_RETURN,1);
    Sleep(300);
    ExitProcess(0);
}
