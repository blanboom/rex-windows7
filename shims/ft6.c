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
    SendInput(1,&in,sizeof in);Sleep(60);
    in.ki.dwFlags=KEYEVENTF_KEYUP;SendInput(1,&in,sizeof in);Sleep(60);
}
static void uni(WCHAR c){
    INPUT in; zero(&in);
    in.type=INPUT_KEYBOARD; in.ki.wScan=c; in.ki.dwFlags=KEYEVENTF_UNICODE;
    SendInput(1,&in,sizeof in);Sleep(110);
    in.ki.dwFlags|=KEYEVENTF_KEYUP;SendInput(1,&in,sizeof in);Sleep(110);
}
static int wlen(WCHAR*s){int n=0;while(s[n])n++;return n;}
/* ft6 x y text — click, End, 20xBackspace, type slow — NO enter */
void start(void){
    LPWSTR c=GetCommandLineW();
    while(*c&&*c!=L' ')c++;while(*c==L' ')c++;
    int x=0,y=0;
    while(*c&&*c!=L' '){x=x*10+(*c-48);c++;}
    while(*c==L' ')c++;
    while(*c&&*c!=L' '){y=y*10+(*c-48);c++;}
    while(*c==L' ')c++;
    if(!x||!y||!*c)ExitProcess(2);
    EnumWindows(cb,0);
    if(g_h){
        DWORD me=GetCurrentThreadId(),tgt=GetWindowThreadProcessId(g_h,0);
        AttachThreadInput(me,tgt,TRUE);
        SetForegroundWindow(g_h);BringWindowToTop(g_h);Sleep(300);
    }
    INPUT in; zero(&in);
    SetCursorPos(x,y);Sleep(200);
    in.type=INPUT_MOUSE;in.mi.dwFlags=MOUSEEVENTF_LEFTDOWN;
    SendInput(1,&in,sizeof in);Sleep(130);
    in.mi.dwFlags=MOUSEEVENTF_LEFTUP;SendInput(1,&in,sizeof in);
    Sleep(400);
    vk(VK_END);
    for(int i=0;i<20;i++)vk(VK_BACK);
    Sleep(200);
    for(int i=0;i<wlen(c);i++)uni(c[i]);
    ExitProcess(0);
}
