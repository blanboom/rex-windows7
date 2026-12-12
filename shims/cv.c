#include <windows.h>
static void zero(INPUT*in){int i;for(i=0;i<(int)sizeof(INPUT);i++)((char*)in)[i]=0;}
static void vk(WORD k,int up){
    INPUT in; zero(&in);
    in.type=INPUT_KEYBOARD; in.ki.wVk=k; in.ki.dwFlags=up?KEYEVENTF_KEYUP:0;
    SendInput(1,&in,sizeof in);
}
void start(void){
    vk(VK_CONTROL,0);Sleep(70);
    vk('V',0);Sleep(70);
    vk('V',1);Sleep(70);
    vk(VK_CONTROL,1);
    ExitProcess(0);
}
