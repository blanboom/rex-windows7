#include <windows.h>
static HWND g_h;
static int has(const char*s,const char*sub){int i,j;for(i=0;s[i];i++){for(j=0;sub[j]&&s[i+j]==sub[j];j++);if(!sub[j])return 1;}return 0;}
static BOOL CALLBACK cb(HWND h,LPARAM l){
    char t[256]; GetWindowTextA(h,t,255);
    if(has(t,"Rex")&&IsWindowVisible(h)){g_h=h;return FALSE;}
    return TRUE;
}
static void zero(INPUT*in){int i;for(i=0;i<(int)sizeof(INPUT);i++)((char*)in)[i]=0;}
void start(void){
    EnumWindows(cb,0);
    if(!g_h)ExitProcess(2);
    DWORD me=GetCurrentThreadId(),tgt=GetWindowThreadProcessId(g_h,0);
    AttachThreadInput(me,tgt,TRUE);
    SetForegroundWindow(g_h);BringWindowToTop(g_h);Sleep(400);
    INPUT in; zero(&in);
    in.type=INPUT_KEYBOARD; in.ki.wVk=VK_RETURN;
    SendInput(1,&in,sizeof in);Sleep(80);
    in.ki.dwFlags=KEYEVENTF_KEYUP;SendInput(1,&in,sizeof in);
    Sleep(200);
    AttachThreadInput(me,tgt,FALSE);
    ExitProcess(0);
}
