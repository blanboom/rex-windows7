#include <windows.h>
void start(void){
    INPUT in[2]; int i;
    for(i=0;i<(int)(sizeof in);i++)((char*)in)[i]=0;
    in[0].type=INPUT_KEYBOARD; in[0].ki.wVk=VK_RETURN;
    in[1].type=INPUT_KEYBOARD; in[1].ki.wVk=VK_RETURN; in[1].ki.dwFlags=KEYEVENTF_KEYUP;
    SendInput(2,in,sizeof(INPUT));
    ExitProcess(0);
}
