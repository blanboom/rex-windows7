#include <windows.h>
static void zero(INPUT*in){int i;for(i=0;i<(int)sizeof(INPUT);i++)((char*)in)[i]=0;}
static void vkraw(WORD k,int up){
    INPUT in; zero(&in);
    in.type=INPUT_KEYBOARD; in.ki.wVk=k; in.ki.dwFlags=up?KEYEVENTF_KEYUP:0;
    SendInput(1,&in,sizeof in);
}
/* usage: pastek clickx clicky — clicks to focus field then ctrl+v */
void start(void){
    LPWSTR c=GetCommandLineW();
    while(*c&&*c!=L' ')c++;while(*c==L' ')c++;
    int x=0,y=0;
    while(*c&&*c!=L' '){x=x*10+(*c-48);c++;}
    while(*c==L' ')c++;
    while(*c&&*c!=L' '){y=y*10+(*c-48);c++;}
    if(!x||!y)ExitProcess(2);
    INPUT in; zero(&in);
    SetCursorPos(x,y);Sleep(150);
    in.type=INPUT_MOUSE;in.mi.dwFlags=MOUSEEVENTF_LEFTDOWN;
    SendInput(1,&in,sizeof in);Sleep(100);
    in.mi.dwFlags=MOUSEEVENTF_LEFTUP;SendInput(1,&in,sizeof in);
    Sleep(300);
    vkraw(VK_CONTROL,0);Sleep(60);
    vkraw('V',0);Sleep(60);
    vkraw('V',1);Sleep(60);
    vkraw(VK_CONTROL,1);
    ExitProcess(0);
}
