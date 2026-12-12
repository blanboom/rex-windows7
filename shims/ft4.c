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
    SendInput(1,&in,sizeof in);Sleep(35);
    in.ki.dwFlags=KEYEVENTF_KEYUP;SendInput(1,&in,sizeof in);Sleep(35);
}
static void uni(WCHAR c){
    INPUT in; zero(&in);
    in.type=INPUT_KEYBOARD; in.ki.wScan=c; in.ki.dwFlags=KEYEVENTF_UNICODE;
    SendInput(1,&in,sizeof in);Sleep(30);
    in.ki.dwFlags|=KEYEVENTF_KEYUP;SendInput(1,&in,sizeof in);Sleep(30);
}
static void click(int x,int y){
    INPUT in; zero(&in);
    SetCursorPos(x,y);Sleep(120);
    in.type=INPUT_MOUSE;in.mi.dwFlags=MOUSEEVENTF_LEFTDOWN;
    SendInput(1,&in,sizeof in);Sleep(120);
    in.mi.dwFlags=MOUSEEVENTF_LEFTUP;
    SendInput(1,&in,sizeof in);Sleep(150);
}
static int wlen(WCHAR*s){int n=0;while(s[n])n++;return n;}
/* args: text fieldx fieldy btnx btny */
void start(void){
    LPWSTR c=GetCommandLineW();
    while(*c&&*c!=L' ')c++;while(*c==L' ')c++;
    if(!*c)ExitProcess(1);
    WCHAR*args[5]={0};int na=0;
    while(*c&&na<5){args[na++]=c;while(*c&&*c!=L' ')c++;if(*c){*c=0;c++;}while(*c==L' ')c++;}
    if(na<5)ExitProcess(3);
    int fx=0,fy=0,bx=0,by=0;for(int i=0;args[1][i];i++)fx=fx*10+args[1][i]-48;for(int i=0;args[2][i];i++)fy=fy*10+args[2][i]-48;for(int i=0;args[3][i];i++)bx=bx*10+args[3][i]-48;for(int i=0;args[4][i];i++)by=by*10+args[4][i]-48;
    EnumWindows(cb,0);
    if(!g_h)ExitProcess(2);
    DWORD me=GetCurrentThreadId(),tgt=GetWindowThreadProcessId(g_h,0);
    AttachThreadInput(me,tgt,TRUE);
    SetForegroundWindow(g_h);BringWindowToTop(g_h);Sleep(400);
    click(fx,fy);
    Sleep(200);
    vk(VK_END);
    for(int i=0;i<25;i++)vk(VK_BACK);
    for(int i=0;i<wlen(args[0]);i++)uni(args[0][i]);
    Sleep(250);
    click(bx,by);
    AttachThreadInput(me,tgt,FALSE);
    ExitProcess(0);
}
