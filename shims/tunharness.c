#include <windows.h>
#include <stdio.h>
#include <string.h>
// tunharness: spawn rex-server ssh-tunnel with pipes, read prompt, send answer, watch result
int main(int argc,char**argv){
    const char *target=argc>1?argv[1]:"ssh://rextest@10.0.2.2";
    char cmd[512];
    snprintf(cmd,sizeof(cmd),"\"C:\\Users\\rex\\AppData\\Local\\Superlogical\\Rex\\bin\\rex-server.exe\" __internal ssh-tunnel %s",target);
    HANDLE rIn,wIn,rOut,wOut;
    SECURITY_ATTRIBUTES sa={sizeof(sa),NULL,TRUE};
    CreatePipe(&rIn,&wIn,&sa,0); SetHandleInformation(wIn,HANDLE_FLAG_INHERIT,0);
    CreatePipe(&rOut,&wOut,&sa,0); SetHandleInformation(rOut,HANDLE_FLAG_INHERIT,0);
    STARTUPINFOA si={sizeof(si)}; si.dwFlags=STARTF_USESTDHANDLES;
    si.hStdInput=rIn; si.hStdOutput=wOut; si.hStdError=wOut;
    PROCESS_INFORMATION pi;
    if(!CreateProcessA(NULL,cmd,NULL,NULL,TRUE,0,NULL,NULL,&si,&pi)){printf("spawn err %lu\n",GetLastError());return 1;}
    CloseHandle(rIn); CloseHandle(wOut);
    printf("TUNNEL PID %lu\n",pi.dwProcessId); fflush(stdout);
    char buf[4096]; int bl=0; DWORD rd;
    int sent=0; int iter=0;
    while(iter++<240){
        DWORD av=0; PeekNamedPipe(rOut,NULL,0,NULL,&av,NULL);
        if(av){ if(ReadFile(rOut,buf+bl,sizeof(buf)-bl-1,&rd,NULL)){bl+=rd;buf[bl]=0;
            printf("OUT+ %s",buf+bl-rd); fflush(stdout);} }
        if(!sent&&strstr(buf,"\"type\":\"prompt\"")){
            Sleep(300);
            const char *ans="{\"type\":\"answer\",\"id\":\"1\",\"text\":\"RexW7test!42\"}\n";
            DWORD w; WriteFile(wIn,ans,(DWORD)strlen(ans),&w,NULL);
            printf(">>> ANSWER-SENT\n"); fflush(stdout); sent=1;
        }
        if(strstr(buf,"\"type\":\"exit\""))break;
        if(strstr(buf,"server start")||strstr(buf,"ready")){}
        Sleep(250);
    }
    printf("DONE sent=%d\n",sent);
    TerminateProcess(pi.hProcess,0);
    return 0;
}
