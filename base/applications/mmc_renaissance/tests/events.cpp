// Orosi: Event Viewer host checks against independent readbacks. Each capability the host shows
// (filter, more than 128 records, event XML, custom views, saved logs) is compared with what
// EvtQuery/EvtRender return when called directly in this test.
#include "console.hpp"
#include "evtmodel.hpp"
#include <winevt.h>
#include <iostream>
#include <set>

using namespace orosi;

namespace {

int checks=0,failures=0;

void check(bool ok,const Text& what){
    ++checks;if(ok){std::wcout<<L"PASS "<<what<<L"\n";return;}
    ++failures;std::wcout<<L"FAIL "<<what<<L"\n";
}

const wchar_t* SOURCE=L"OrosiEvtHostTest";
constexpr int PER_LEVEL=100;   // 100 errors, 100 warnings, 100 information: 300 records, more than the old 128

struct H{EVT_HANDLE p{};~H(){if(p)EvtClose(p);}};

// Direct readback: the record ids a query returns, and the XML of one of them
std::set<ULONGLONG> directIds(const Text& path,const Text& xpath,bool file){
    std::set<ULONGLONG> ids;
    H q{EvtQuery(nullptr,path.c_str(),xpath.c_str(),file?EvtQueryFilePath:EvtQueryChannelPath)};
    if(!q.p)return ids;
    H ctx{EvtCreateRenderContext(0,nullptr,EvtRenderContextSystem)};
    for(;;){
        EVT_HANDLE e=nullptr;DWORD n=0;
        if(!EvtNext(q.p,1,&e,2000,0,&n)||n!=1)break;
        DWORD used=0,count=0;EvtRender(ctx.p,e,EvtRenderEventValues,0,nullptr,&used,&count);
        std::vector<BYTE> buffer(used?used:1);auto v=reinterpret_cast<EVT_VARIANT*>(buffer.data());
        if(used&&EvtRender(ctx.p,e,EvtRenderEventValues,used,v,&used,&count)&&count>EvtSystemEventRecordId)ids.insert(v[EvtSystemEventRecordId].UInt64Val);
        EvtClose(e);
    }
    return ids;
}

std::set<ULONGLONG> rowIds(const Rows& rows){
    std::set<ULONGLONG> ids;
    for(auto& r:rows)if(r.identity.size()>=sizeof(ULONGLONG)){ULONGLONG id=0;memcpy(&id,r.identity.data(),sizeof(id));ids.insert(id);}
    return ids;
}

DWORD firstRejected=0;int rejected=0;
int writeEvents(){int written=0;
    HANDLE source=RegisterEventSourceW(nullptr,SOURCE);
    if(!source)throw Failure{L"Register the test event source",GetLastError(),false};
    const wchar_t* text[1]={L"Orosi Event Viewer host test"};
    for(int i=0;i<PER_LEVEL;++i)for(WORD type:{EVENTLOG_ERROR_TYPE,EVENTLOG_WARNING_TYPE,EVENTLOG_INFORMATION_TYPE}){
        if(ReportEventW(source,type,0,0x40000000u+WORD(i),nullptr,1,0,text,nullptr))++written;else{if(!rejected)firstRejected=GetLastError();++rejected;}
        Sleep(30);   // one event per 30 ms: the eventlog write limiter (burst 200, 50/s sustained) is deliberate, stay below it
    }
    DeregisterEventSource(source);return written;
}

Text providerFilter(){return Text(L"*[System[Provider[@Name='")+SOURCE+L"']]]";}

bool waitFor(size_t want,const Text& xpath){
    for(DWORD start=GetTickCount();GetTickCount()-start<30000;Sleep(250))if(directIds(L"Application",xpath,false).size()>=want)return true;
    return false;
}

Text tempFile(const wchar_t* tag){
    wchar_t dir[MAX_PATH]{};GetTempPathW(MAX_PATH,dir);
    Text path=Text(dir)+L"evthost-"+tag+L"-"+std::to_wstring(GetCurrentProcessId())+L".evtx";DeleteFileW(path.c_str());return path;
}

}

int wmain(){
    try{
        const auto never=[]{return false;};
        const int reported=writeEvents();
        const Text all=providerFilter();
        // the eventlog rate limiter drops bursts on purpose (denial-of-service guard); paced writes must all be accepted
        std::wcout<<L"PLATFORM evt-eventlog-burst-quota: accepted "<<reported<<L" of "<<3*PER_LEVEL<<L", first error "<<firstRejected<<L"\n";
        check(reported==3*PER_LEVEL,L"ReportEvent accepted all "+std::to_wstring(3*PER_LEVEL)+L" paced events (accepted "+std::to_wstring(reported)+L", first error "+std::to_wstring(firstRejected)+L")");
        const bool storedAll=waitFor(size_t(reported),all);
        auto direct=directIds(L"Application",all,false);
        check(storedAll,L"the event log service stored every accepted event (stored "+std::to_wstring(direct.size())+L" of "+std::to_wstring(reported)+L"): a shortfall is an eventlog service loss, not a host defect");
        check(direct.size()>128,L"the test set is larger than the old 128-record cap ("+std::to_wstring(direct.size())+L")");

        // 1. more than 128 records, same set as a direct query
        Target t;t.channel=L"Application";t.xpath=all;
        auto rows=inspect(Module::Events,t,never);
        check(rows.size()==direct.size()&&rows.size()>128,L"the list holds every stored record, beyond 128 (got "+std::to_wstring(rows.size())+L", direct "+std::to_wstring(direct.size())+L")");
        check(rowIds(rows)==direct,L"the record ids equal a direct EvtQuery");

        // 2. filter: errors only
        Text errors=Text(L"*[System[(Level=2) and Provider[@Name='")+SOURCE+L"']]]";
        t.xpath=errors;auto errRows=inspect(Module::Events,t,never);auto errDirect=directIds(L"Application",errors,false);
        check(!errDirect.empty()&&rowIds(errRows)==errDirect,L"the Error filter returns the errors a direct query returns ("+std::to_wstring(errDirect.size())+L")");

        // 3. Details XML against a direct render of the same record
        t.xpath=all;
        if(!rows.empty()){
            auto xml=eventXml(t,rows[0]);ULONGLONG id=0;memcpy(&id,rows[0].identity.data(),sizeof(id));
            Text tag=L"<EventRecordID>"+std::to_wstring(id)+L"</EventRecordID>";
            check(xml.find(tag)!=Text::npos&&xml.find(SOURCE)!=Text::npos&&xml.find(L"\r\n")!=Text::npos,L"the XML pane shows the record (indented) and names its source");
            H q{EvtQuery(nullptr,L"Application",(L"*[System[EventRecordID="+std::to_wstring(id)+L"]]").c_str(),EvtQueryChannelPath)};
            EVT_HANDLE e=nullptr;DWORD n=0;DWORD used=0,cnt=0;Text raw;
            if(q.p&&EvtNext(q.p,1,&e,2000,0,&n)&&n==1){EvtRender(nullptr,e,EvtRenderEventXml,0,nullptr,&used,&cnt);raw.assign(used/sizeof(wchar_t)+1,L'\0');
                if(EvtRender(nullptr,e,EvtRenderEventXml,used,raw.data(),&used,&cnt))raw.resize(wcslen(raw.c_str()));EvtClose(e);}
            check(raw.find(tag)!=Text::npos,L"a direct EvtRender of the record holds the same EventRecordID");
        }

        // 4. custom view over the same events
        evt::View view;view.name=Text(L"OrosiHostTest")+std::to_wstring(GetCurrentProcessId());view.channels={L"Application"};view.filter.sources={SOURCE};
        auto dir=customViewsDir();
        for(size_t pos=dir.find(L'\\',3);pos!=Text::npos;pos=dir.find(L'\\',pos+1))CreateDirectoryW(dir.substr(0,pos).c_str(),nullptr);
        check(evt::save_view(dir,view),L"the custom view is saved");
        auto names=customViewNames();
        check(std::find(names.begin(),names.end(),view.name)!=names.end(),L"the custom view is listed in the tree");
        Target tv;tv.channel=L"view:"+view.name;
        auto vRows=inspect(Module::Events,tv,never);
        check(rowIds(vRows)==direct,L"the custom view lists the same records as a direct query");
        if(!vRows.empty())check(eventXml(tv,vRows[0]).find(L"<EventRecordID>")!=Text::npos,L"event details work from inside a custom view");
        DeleteFileW((dir+L"\\"+view.name+L".xml").c_str());

        // 5. saved log: exported by a direct EvtExportLog, opened as the /l: target
        auto saved=tempFile(L"saved");
        check(EvtExportLog(nullptr,L"Application",all.c_str(),saved.c_str(),EvtExportLogChannelPath|EvtExportLogOverwrite)!=FALSE,L"the test log is exported directly");
        Target tl;tl.channel=saved;tl.logFile=true;
        auto lRows=inspect(Module::Events,tl,never);
        auto lDirect=directIds(saved,L"*",true);
        check(rowIds(lRows)==lDirect&&lDirect==direct,L"the saved .evtx lists the records a direct file query returns, and they are the source set");
        if(!lRows.empty())check(eventXml(tl,lRows[0]).find(L"<EventRecordID>")!=Text::npos,L"event details work in a saved log");
        // Save Filtered Log File round trip through the model
        auto filtered=tempFile(L"filtered");
        check(evt::export_log(L"Application",errors,filtered),L"the model exports the Error filter");
        check(directIds(filtered,L"*",true)==errDirect,L"the exported filtered file holds exactly the errors");
        DeleteFileW(saved.c_str());DeleteFileW(filtered.c_str());
    }catch(const Failure& f){std::wcout<<L"FAIL exception: "<<describe(f)<<L"\n";++failures;}
    std::wcout<<L"EVENTS-TESTS: "<<checks<<L" checks, "<<failures<<L" failures\n";
    return failures?1:0;
}
