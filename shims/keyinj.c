#include <windows.h>
static void uni(WCHAR c,int up){
    INPUT in; int i;
    for(i=0;i<(int)sizeof in;i++)((char*)&in)[i]=0;
    in.type=INPUT_KEYBOARD; in.ki.wScan=c; in.ki.dwFlags=KEYEVENTF_UNICODE|(up?KEYEVENTF_KEYUP:0);
    SendInput(1,&in,sizeof in);
}
static int wlen(WCHAR*s){int n=0;while(s[n])n++;return n;}
void start(void){
    LPWSTR cmdline=GetCommandLineW();
    /* skip argv[0] token */
    while(*cmdline && *cmdline!=L' ')cmdline++;
    while(*cmdline==L' ')cmdline++;
    if(!*cmdline){ExitProcess(1);}
    Sleep(300);
    for(int i=0;i<wlen(cmdline);i++){uni(cmdline[i],0);Sleep(25);uni(cmdline[i],1);Sleep(25);}
    ExitProcess(0);
}
