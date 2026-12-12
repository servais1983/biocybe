/* BioCybe native inventory and Defender sensor. No command channel.
   Build instructions and permissions are in docs/PILOT.md. */
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winevt.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdint.h>
#include <wchar.h>
#include <shlobj.h>

static const wchar_t service_name[] = L"BioCybeSensor";
static SERVICE_STATUS_HANDLE control;
static SERVICE_STATUS status;
static HANDLE stop_event;

static uint64_t epoch(uint64_t stamp) {
    return stamp < 116444736000000000ULL ? 0 : (stamp - 116444736000000000ULL) / 10000000ULL;
}
static uint64_t clock_seconds(void) {
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    return epoch(((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime);
}
static int safe_name(const wchar_t *s, size_t min, size_t max, int token) {
    size_t n=wcslen(s);
    if(n < min || n > max) return 0;
    for(size_t i=0;i<n;++i) {
        wchar_t c=s[i];
        if ((c>=L'a'&&c<=L'z') || (c>=L'A'&&c<=L'Z') || (c>=L'0'&&c<=L'9')) continue;
        if ((i || token) && (c==L'-' || c==L'_' || (!token && c==L'.'))) continue;
        return 0;
    }
    return 1;
}

/* Return at most 32 recent Defender detections, newest first. Only the time
   and the local event record number leave this host. */
static int recent(char *dst,size_t cap) {
    EVT_HANDLE query=EvtQuery(NULL,L"Microsoft-Windows-Windows Defender/Operational",
       L"*[System[EventID=1116 and TimeCreated[timediff(@SystemTime) <= 600000]]]",
       EvtQueryChannelPath|EvtQueryReverseDirection);
    if (!query) return -1;
    EVT_HANDLE ctx=EvtCreateRenderContext(0,NULL,EvtRenderContextSystem);
    int count=0;
    size_t used=0;
    if(!ctx){EvtClose(query);return -1;}
    while(count<32) {
        EVT_HANDLE ev=NULL;
        DWORD n=0,bytes=0,fields=0;
        if(!EvtNext(query,1,&ev,1000,0,&n)) {
            if(GetLastError()!=ERROR_NO_MORE_ITEMS) count=-1;
            break;
        }
        EVT_VARIANT values[512];
        BOOL ok=EvtRender(ctx,ev,EvtRenderEventValues,sizeof(values),values,&bytes,&fields);
        EvtClose(ev);
        if(!ok || fields<=EvtSystemEventRecordId ||
           values[EvtSystemTimeCreated].Type!=EvtVarTypeFileTime ||
           values[EvtSystemEventRecordId].Type!=EvtVarTypeUInt64) {count=-1;break;}
        uint64_t when=epoch(values[EvtSystemTimeCreated].FileTimeVal);
        uint64_t record=values[EvtSystemEventRecordId].UInt64Val;
        int len=snprintf(dst+used,cap-used,
            "%s{\"id\":\"defender-%llu-%llu\",\"time\":%llu,\"kind\":\"defender_1116\","
            "\"level\":\"local\",\"techniques\":[]}",count?",":"",record,when,when);
        if(len<=0 || (size_t)len>=cap-used){count=-1;break;}
        used+=(size_t)len;
        ++count;
    }
    EvtClose(ctx);
    EvtClose(query);
    return count;
}

static int report(void) {
    wchar_t ini[MAX_PATH],host[256],node[65],token[130],path[140],headers[250];
    char events[8192]={0},json[9000];
    MEMORYSTATUSEX memory={0};
    memory.dwLength=sizeof(memory);
    if(FAILED(SHGetFolderPathW(NULL,CSIDL_COMMON_APPDATA,NULL,0,ini)) ||
       wcscat_s(ini,MAX_PATH,L"\\BioCybe\\agent.ini")!=0) return 2;
    if(GetPrivateProfileStringW(L"fleet",L"host",L"",host,256,ini)>=255 ||
       !safe_name(host,1,253,0) || wcschr(host,L'_')) return 2;
    GetPrivateProfileStringW(L"fleet",L"node",L"",node,65,ini);
    if(!safe_name(node,1,63,0)) return 2;
    DWORD port=GetPrivateProfileIntW(L"fleet",L"port",443,ini);
    if(!port||port>65535) return 2;
    int count=recent(events,sizeof(events));
    if(count<0) events[0]=0;
    if(!GlobalMemoryStatusEx(&memory)) return 3;
    int len=snprintf(json,sizeof(json),
        "{\"platform\":\"windows\",\"version\":\"native-1\",\"observed\":%llu,"
        "\"health\":\"%s\",\"metrics\":{\"memory_pct\":%lu,\"uptime_s\":%llu,"
        "\"defender_ok\":%d,\"defender_limit\":%d},\"alerts\":[%s]}",
        clock_seconds(),count<0?"degraded":count?"alert":"ok",memory.dwMemoryLoad,
        GetTickCount64()/1000ULL,count>=0,count==32,events);
    if(len<=0 || len>=(int)sizeof(json)) return 3;
    swprintf(path,140,L"/v1/agents/%ls/report",node);
    GetPrivateProfileStringW(L"fleet",L"token",L"",token,130,ini);
    if(!safe_name(token,40,128,1)) {SecureZeroMemory(token,sizeof(token));return 2;}
    swprintf(headers,250,L"Content-Type: application/json\r\nAuthorization: Bearer %ls\r\n",token);
    SecureZeroMemory(token,sizeof(token));
    HINTERNET session=WinHttpOpen(L"BioCybeSensor/1",WINHTTP_ACCESS_TYPE_NO_PROXY,
                                WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    HINTERNET conn=NULL,req=NULL;
    DWORD policy=WINHTTP_OPTION_REDIRECT_POLICY_NEVER,code=0,sz=sizeof(code);
    int result=4;
    if(!session || !WinHttpSetTimeouts(session,3500,3500,4000,4000)) goto done;
    conn=WinHttpConnect(session,host,(INTERNET_PORT)port,0);
    if(!conn) goto done;
    req=WinHttpOpenRequest(conn,L"POST",path,NULL,WINHTTP_NO_REFERER,
                           WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE);
    if(req && WinHttpSetOption(req,WINHTTP_OPTION_REDIRECT_POLICY,&policy,sizeof(policy)) &&
       WinHttpSendRequest(req,headers,(DWORD)-1,json,(DWORD)len,(DWORD)len,0) &&
       WinHttpReceiveResponse(req,NULL) &&
       WinHttpQueryHeaders(req,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,NULL,&code,&sz,NULL)
       && code>=200 && code<300) result=0;
done:
    SecureZeroMemory(headers,sizeof(headers));
    if(req) WinHttpCloseHandle(req);
    if(conn) WinHttpCloseHandle(conn);
    if(session) WinHttpCloseHandle(session);
    return result;
}

static void state(DWORD current,DWORD error) {
    status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState=current;
    status.dwControlsAccepted=current==SERVICE_RUNNING ? SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN:0;
    status.dwWin32ExitCode=error;
    status.dwWaitHint=current==SERVICE_STOP_PENDING ? 20000:0;
    SetServiceStatus(control,&status);
}
static void WINAPI handler(DWORD event) {
    if(event==SERVICE_CONTROL_STOP || event==SERVICE_CONTROL_SHUTDOWN){
        state(SERVICE_STOP_PENDING,0);
        SetEvent(stop_event);
    }
}
static void WINAPI service_main(DWORD argc,LPWSTR *argv) {
    (void)argc;(void)argv;
    control=RegisterServiceCtrlHandlerW(service_name,handler);
    if(!control) return;
    stop_event=CreateEventW(NULL,TRUE,FALSE,NULL);
    if(!stop_event){state(SERVICE_STOPPED,GetLastError());return;}
    state(SERVICE_RUNNING,0);
    do {
        int result=report();
        if(result==2){CloseHandle(stop_event);state(SERVICE_STOPPED,ERROR_INVALID_DATA);return;}
    } while(WaitForSingleObject(stop_event,60000)==WAIT_TIMEOUT);
    CloseHandle(stop_event);
    state(SERVICE_STOPPED,0);
}
int wmain(int argc,wchar_t **argv) {
    if(argc==2 && !wcscmp(argv[1],L"--once")) return report();
    if(argc!=1) return 2;
    SERVICE_TABLE_ENTRYW services[]={{(LPWSTR)service_name,service_main},{NULL,NULL}};
    return StartServiceCtrlDispatcherW(services)?0:1;
}
