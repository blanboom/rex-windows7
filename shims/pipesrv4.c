#include <windows.h>
#include <stdio.h>
#include <winternl.h>
typedef NTSTATUS (NTAPI *NTCNPF)(PHANDLE,ULONG,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,ULONG,ULONG,ULONG,ULONG,ULONG,ULONG,ULONG,ULONG,ULONG,PLARGE_INTEGER);
#define SYNC_ONLY 0x00100000
#define GENRW_SYNC 0xc0100000
static HANDLE mkpipe(NTCNPF fn, const WCHAR *wname, ULONG access, ULONG cd){
    UNICODE_STRING us; us.Buffer=(PWSTR)wname; us.Length=(USHORT)(lstrlenW(wname)*2); us.MaximumLength=us.Length;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa,&us,OBJ_CASE_INSENSITIVE,NULL,NULL);
    IO_STATUS_BLOCK iosb; LARGE_INTEGER to; to.QuadPart=-50000000ll;
    HANDLE h=NULL;
    // share=3 cd=FILE_CREATE(2) co=0 type=1(msg) rmode=1(msg) cmode=0 maxinst=-1 quotas 4096
    NTSTATUS r=fn(&h,access,&oa,&iosb,3,cd,0,2,0,0,0xffffffff,0,0,&to);
    printf("ntcnpf acc=%lx r=%lx h=%p iosb=%lx\n",access,(unsigned long)r,h,(unsigned long)iosb.Status); fflush(stdout);
    if(r)return NULL;
    return h;
}
int main(int argc,char**argv){
    HMODULE nt=LoadLibraryA("ntdll.dll");
    NTCNPF fn=(NTCNPF)GetProcAddress(nt,"NtCreateNamedPipeFile");
    WCHAR wn[256]; wsprintfW(wn,L"\\Device\\NamedPipe\\%S",argc>1?argv[1]:"repro4");
    HANDLE p1=mkpipe(fn,wn,SYNC_ONLY,2);
    { char cp2[256]; cp2[0]=92;cp2[1]=92;cp2[2]='.';cp2[3]=92;
      { int j; char *q=cp2+4; const char *pp="pipe"; for(j=0;pp[j];j++)*q++=pp[j]; *q++=92;
        { const char *a=argc>1?argv[1]:"repro4"; for(j=0;a[j];j++)*q++=a[j]; *q=0; } }
      HANDLE dc=CreateFileA(cp2,GENERIC_READ|GENERIC_WRITE,0,NULL,OPEN_EXISTING,0,NULL);
      printf("dummy-open h=%p err=%lu\n",dc,GetLastError()); fflush(stdout);
      if(dc!=INVALID_HANDLE_VALUE){ CloseHandle(dc); printf("dummy-closed\n"); fflush(stdout); }
    }
    HANDLE p2=mkpipe(fn,wn,GENRW_SYNC,1);
    if(!p1||!p2){printf("create fail\n");return 1;}
    HANDLE iocp=CreateIoCompletionPort(INVALID_HANDLE_VALUE,NULL,0,0);
    CreateIoCompletionPort(p2,iocp,2,0);
    OVERLAPPED ov={0}; ov.hEvent=CreateEvent(NULL,TRUE,FALSE,NULL);
    BOOL c=ConnectNamedPipe(p2,&ov);
    printf("cnn2 r=%d err=%lu READY\n",c,GetLastError()); fflush(stdout);
    DWORD n; ULONG_PTR key; OVERLAPPED *po;
    int i;
    for(i=0;i<4;i++){
        BOOL g=GetQueuedCompletionStatus(iocp,&n,&key,&po,10000);
        printf("gqcs=%d err=%lu key=%lu\n",g,GetLastError(),(unsigned long)key); fflush(stdout);
        if(g)break;
    }
    return 0;
}
