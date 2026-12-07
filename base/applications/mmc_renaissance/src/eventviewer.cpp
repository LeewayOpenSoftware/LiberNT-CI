// Orosi: Event Viewer operations (Filter Current Log, Log Properties, Clear Log, Save Filtered Log File,
// event XML) over the evtmodel library. C++20; the dialogs are resources 10 and 11 of console.rc.
#include "console.hpp"
#include "evtmodel.hpp"
#include <commdlg.h>
#include <cwctype>
#include <map>
#include <algorithm>

namespace orosi {
namespace {

Text field(HWND d,int id){wchar_t b[1024]{};GetDlgItemTextW(d,id,b,1024);return b;}

std::vector<Text> split(const Text& s){
    std::vector<Text> out;size_t i=0;
    while(i<=s.size()){size_t j=s.find(L',',i);if(j==Text::npos)j=s.size();
        size_t a=i,b=j;while(a<b&&iswspace(s[a]))++a;while(b>a&&iswspace(s[b-1]))--b;
        if(b>a)out.emplace_back(s.substr(a,b-a));i=j+1;}
    return out;
}

// What the dialog showed last, per channel, so reopening it starts from the active filter
std::map<Text,orosi::evt::Filter>& remembered(){static std::map<Text,orosi::evt::Filter> m;return m;}

struct FilterState{Target* target;};

INT_PTR CALLBACK filterProc(HWND h,UINT m,WPARAM wp,LPARAM lp){
    using orosi::evt::Filter;using orosi::evt::TimeRange;
    if(m==WM_INITDIALOG){
        SetWindowLongPtrW(h,DWLP_USER,lp);auto* st=reinterpret_cast<FilterState*>(lp);
        for(const wchar_t* s:{L"Any time",L"Last hour",L"Last 12 hours",L"Last 24 hours",L"Last 7 days",L"Last 30 days"})
            SendDlgItemMessageW(h,112,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(s));
        Filter f;auto it=remembered().find(st->target->channel);
        if(it!=remembered().end()&&orosi::evt::to_xpath(it->second)==st->target->xpath)f=it->second;
        for(unsigned level=1;level<=5;++level)CheckDlgButton(h,100+level,(f.levels&(1u<<level))?BST_CHECKED:BST_UNCHECKED);
        SendDlgItemMessageW(h,112,CB_SETCURSEL,static_cast<WPARAM>(f.time),0);
        Text sources;for(auto& s:f.sources)sources+=(sources.empty()?L"":L", ")+s;SetDlgItemTextW(h,110,sources.c_str());
        SetDlgItemTextW(h,111,f.event_ids.c_str());
        if(f.keywords){wchar_t k[32];swprintf_s(k,L"%I64x",static_cast<unsigned long long>(f.keywords));SetDlgItemTextW(h,113,k);}
        Text tasks;for(auto t:f.tasks)tasks+=(tasks.empty()?L"":L", ")+std::to_wstring(t);SetDlgItemTextW(h,114,tasks.c_str());
        return TRUE;}
    if(m==WM_COMMAND){
        switch(LOWORD(wp)){
        case 115:
            for(int i=101;i<=105;++i)CheckDlgButton(h,i,BST_UNCHECKED);
            SendDlgItemMessageW(h,112,CB_SETCURSEL,0,0);for(int i=110;i<=114;++i)if(i!=112)SetDlgItemTextW(h,i,L"");
            return TRUE;
        case IDOK:{
            auto* st=reinterpret_cast<FilterState*>(GetWindowLongPtrW(h,DWLP_USER));Filter f;
            for(unsigned level=1;level<=5;++level)if(IsDlgButtonChecked(h,100+level)==BST_CHECKED)f.levels|=1u<<level;
            auto sel=SendDlgItemMessageW(h,112,CB_GETCURSEL,0,0);f.time=static_cast<TimeRange>(sel<0?0:sel);
            f.sources=split(field(h,110));f.event_ids=field(h,111);
            std::vector<std::pair<unsigned,unsigned>> include;std::vector<unsigned> exclude;
            if(!orosi::evt::parse_event_ids(f.event_ids,include,exclude)){
                MessageBoxW(h,L"Event IDs are numbers up to 65535, separated by commas; use a-b for a range and -n to exclude one.",L"Filter Current Log",MB_ICONWARNING);return TRUE;}
            auto kw=field(h,113);if(!kw.empty()){wchar_t* end=nullptr;f.keywords=wcstoull(kw.c_str(),&end,16);
                if(*end){MessageBoxW(h,L"Keywords are a hexadecimal mask.",L"Filter Current Log",MB_ICONWARNING);return TRUE;}}
            for(auto& t:split(field(h,114))){wchar_t* end=nullptr;auto v=wcstoul(t.c_str(),&end,10);
                if(*end){MessageBoxW(h,L"Task categories are numbers separated by commas.",L"Filter Current Log",MB_ICONWARNING);return TRUE;}f.tasks.push_back(v);}
            st->target->xpath=orosi::evt::to_xpath(f);remembered()[st->target->channel]=f;EndDialog(h,IDOK);return TRUE;}
        case IDCANCEL:EndDialog(h,IDCANCEL);return TRUE;
        }
    }
    return FALSE;
}

Text when(const FILETIME& utc){
    SYSTEMTIME u{},l{};if(!utc.dwHighDateTime||!FileTimeToSystemTime(&utc,&u)||!SystemTimeToTzSpecificLocalTime(nullptr,&u,&l))return L"-";
    wchar_t date[64]{},time[64]{};GetDateFormatEx(LOCALE_NAME_USER_DEFAULT,DATE_SHORTDATE,&l,nullptr,date,64,nullptr);GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT,0,&l,nullptr,time,64);
    return Text(date)+L" "+time;
}

struct PropsState{orosi::evt::LogProperties props;};

INT_PTR CALLBACK propsProc(HWND h,UINT m,WPARAM wp,LPARAM lp){
    using orosi::evt::Retention;
    if(m==WM_INITDIALOG){
        SetWindowLongPtrW(h,DWLP_USER,lp);auto& p=reinterpret_cast<PropsState*>(lp)->props;
        SetDlgItemTextW(h,120,p.channel.c_str());SetDlgItemTextW(h,121,p.path.c_str());
        SetDlgItemTextW(h,122,(std::to_wstring(p.file_size/1024)+L" KB ("+std::to_wstring(p.file_size)+L" bytes)").c_str());
        SetDlgItemTextW(h,123,std::to_wstring(p.record_count).c_str());SetDlgItemTextW(h,124,when(p.modified).c_str());
        CheckDlgButton(h,125,p.enabled?BST_CHECKED:BST_UNCHECKED);if(p.classic)EnableWindow(GetDlgItem(h,125),FALSE);
        SetDlgItemInt(h,126,static_cast<UINT>(p.max_size/1024),FALSE);
        CheckRadioButton(h,127,129,127+static_cast<int>(p.retention));
        return TRUE;}
    if(m==WM_COMMAND){
        if(LOWORD(wp)==IDOK){
            auto& p=reinterpret_cast<PropsState*>(GetWindowLongPtrW(h,DWLP_USER))->props;
            BOOL ok=FALSE;UINT kb=GetDlgItemInt(h,126,&ok,FALSE);
            if(!ok||kb<64||kb%64||kb>4194240){
                MessageBoxW(h,L"The maximum log size must be a multiple of 64 KB, from 64 to 4194240.",L"Log Properties",MB_ICONWARNING);return TRUE;}
            p.max_size=static_cast<unsigned long long>(kb)*1024;p.enabled=p.classic||IsDlgButtonChecked(h,125)==BST_CHECKED;
            p.retention=IsDlgButtonChecked(h,128)==BST_CHECKED?Retention::Archive:IsDlgButtonChecked(h,129)==BST_CHECKED?Retention::DoNotOverwrite:Retention::Overwrite;
            if(!orosi::evt::set_properties(p)){
                MessageBoxW(h,describe(Failure{L"Save log properties",GetLastError(),false}).c_str(),L"Log Properties",MB_ICONERROR);return TRUE;}
            EndDialog(h,IDOK);return TRUE;}
        if(LOWORD(wp)==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}
    }
    return FALSE;
}

Text savePath(HWND owner,const wchar_t* title){
    wchar_t file[MAX_PATH]{};OPENFILENAMEW o{sizeof(o)};o.hwndOwner=owner;o.lpstrFilter=L"Event Log (*.evtx)\0*.evtx\0";
    o.lpstrFile=file;o.nMaxFile=MAX_PATH;o.lpstrDefExt=L"evtx";o.lpstrTitle=title;o.Flags=OFN_OVERWRITEPROMPT|OFN_PATHMUSTEXIST;
    return GetSaveFileNameW(&o)?Text(file):Text{};
}

void localOnly(const Target& t,const wchar_t* what){
    if(!t.machine.empty())throw Failure{what,ERROR_NOT_SUPPORTED,false};
}

bool isView(const Target& t){return !t.logFile&&t.channel.rfind(L"view:",0)==0;}

struct NameState{Text name,description;};

INT_PTR CALLBACK viewProc(HWND h,UINT m,WPARAM wp,LPARAM lp){
    if(m==WM_INITDIALOG){SetWindowLongPtrW(h,DWLP_USER,lp);SendDlgItemMessageW(h,50,EM_SETLIMITTEXT,64,0);SendDlgItemMessageW(h,51,EM_SETLIMITTEXT,256,0);return TRUE;}
    if(m==WM_COMMAND){
        if(LOWORD(wp)==IDOK){auto* st=reinterpret_cast<NameState*>(GetWindowLongPtrW(h,DWLP_USER));st->name=field(h,50);st->description=field(h,51);
            if(st->name.empty()||st->name.find_first_of(L"\\/:*?\"<>|")!=Text::npos){
                MessageBoxW(h,L"Give the view a name without any of the characters \\ / : * ? \" < > |",L"Create Custom View",MB_ICONWARNING);return TRUE;}
            EndDialog(h,IDOK);return TRUE;}
        if(LOWORD(wp)==IDCANCEL){EndDialog(h,IDCANCEL);return TRUE;}
    }
    return FALSE;
}

}

bool eventFilterDialog(HWND owner,Target& t){
    FilterState st{&t};auto before=t.xpath;
    if(DialogBoxParamW(nullptr,MAKEINTRESOURCEW(10),owner,filterProc,reinterpret_cast<LPARAM>(&st))!=IDOK)return false;
    return t.xpath!=before;
}

void eventLogProperties(HWND owner,const Target& t){
    localOnly(t,L"Local log properties only");
    if(t.logFile||isView(t))throw Failure{L"Only a log has log properties",ERROR_NOT_SUPPORTED,false};
    PropsState st;
    if(!orosi::evt::get_properties(t.channel,st.props))throw Failure{L"Read log properties",GetLastError(),false};
    DialogBoxParamW(nullptr,MAKEINTRESOURCEW(11),owner,propsProc,reinterpret_cast<LPARAM>(&st));
}

// The selected record's XML, indented (the Details tab of Event Properties)
Text eventXml(const Target& t,const Row& row){
    if(!t.machine.empty())throw Failure{L"Local event XML only",ERROR_NOT_SUPPORTED,false};
    if(row.identity.size()<sizeof(ULONGLONG))return {};
    ULONGLONG id=0;memcpy(&id,row.identity.data(),sizeof(id));
    Text chan=t.channel;if(!t.logFile&&row.identity.size()>sizeof(id))chan.assign(reinterpret_cast<const wchar_t*>(row.identity.data()+sizeof(id)),(row.identity.size()-sizeof(id))/sizeof(wchar_t));
    orosi::evt::Reader reader;
    if(!reader.open(chan,L"*[System[EventRecordID="+std::to_wstring(id)+L"]]",true,t.logFile))throw Failure{L"Query selected event",GetLastError(),false};
    std::vector<orosi::evt::Event> found;
    if(!reader.next(1,found))throw Failure{L"Retrieve selected event",GetLastError(),false};
    Text raw=orosi::evt::event_xml(found[0]),out;int depth=0;
    for(size_t i=0;i<raw.size();++i){
        if(raw[i]==L'<'&&i+1<raw.size()){
            bool closing=raw[i+1]==L'/';
            if(closing&&depth>0)--depth;
            if(!out.empty()){out+=L"\r\n";out.append(size_t(depth)*2,L' ');}
            size_t end=raw.find(L'>',i);if(end==Text::npos)end=raw.size()-1;
            bool selfClosing=end>i&&raw[end-1]==L'/';
            Text tag=raw.substr(i,end-i+1);
            // an element with only text: keep <a>text</a> on one line
            if(!closing&&!selfClosing&&raw[i+1]!=L'?'&&end+1<raw.size()&&raw[end+1]!=L'<'){
                size_t close=raw.find(L"</",end+1);
                if(close!=Text::npos){size_t cend=raw.find(L'>',close);
                    if(cend!=Text::npos){out+=raw.substr(i,cend-i+1);i=cend;continue;}}
            }
            out+=tag;i=end;
            if(!closing&&!selfClosing&&raw[i-0]!=L'?'&&tag[1]!=L'?'&&tag[1]!=L'!')++depth;
        }
    }
    return out;
}

Text customViewsDir(){
    wchar_t base[MAX_PATH]{};DWORD n=GetEnvironmentVariableW(L"ProgramData",base,MAX_PATH);
    if(!n||n>=MAX_PATH)return {};
    return Text(base)+L"\\Microsoft\\Event Viewer\\Views";
}

std::vector<Text> customViewNames(){
    std::vector<Text> names;std::vector<std::pair<Text,Text>> views;
    auto dir=customViewsDir();
    if(!dir.empty()&&orosi::evt::load_views(dir,views))for(auto& v:views)names.push_back(v.first);
    std::sort(names.begin(),names.end(),[](const Text& a,const Text& b){return _wcsicmp(a.c_str(),b.c_str())<0;});
    return names;
}

Text customViewQuery(const Text& name){
    std::vector<std::pair<Text,Text>> views;auto dir=customViewsDir();
    if(!dir.empty()&&orosi::evt::load_views(dir,views))for(auto& v:views)if(v.first==name)return v.second;
    return {};
}

// "Create Custom View" from the log and filter on screen
bool eventCreateView(HWND owner,const Target& t){
    localOnly(t,L"Local custom views only");
    if(t.logFile||isView(t))throw Failure{L"Create a custom view from a log, not from a saved log or another view",ERROR_NOT_SUPPORTED,false};
    NameState st;
    if(DialogBoxParamW(nullptr,MAKEINTRESOURCEW(12),owner,viewProc,reinterpret_cast<LPARAM>(&st))!=IDOK)return false;
    orosi::evt::View view;view.name=st.name;view.description=st.description;view.channels={t.channel};
    auto it=remembered().find(t.channel);
    if(it!=remembered().end()&&orosi::evt::to_xpath(it->second)==t.xpath)view.filter=it->second;
    auto dir=customViewsDir();
    if(dir.empty())throw Failure{L"Locate the custom views folder",ERROR_PATH_NOT_FOUND,false};
    // the folder chain under ProgramData
    for(size_t pos=dir.find(L'\\',3);pos!=Text::npos;pos=dir.find(L'\\',pos+1))CreateDirectoryW(dir.substr(0,pos).c_str(),nullptr);
    if(!orosi::evt::save_view(dir,view))throw Failure{L"Save custom view",GetLastError(),false};
    return true;
}

bool eventClearLog(HWND owner,const Target& t){
    localOnly(t,L"Local log clear only");
    if(t.logFile||isView(t))throw Failure{L"Only a log can be cleared",ERROR_NOT_SUPPORTED,false};
    Text ask=L"Do you want to save the events in \""+t.channel+L"\" before clearing them?\r\n\r\nYes: Save and Clear     No: Clear     Cancel: keep the log";
    int r=MessageBoxW(owner,ask.c_str(),L"Clear Log",MB_YESNOCANCEL|MB_ICONQUESTION);
    if(r==IDCANCEL)return false;
    Text backup;
    if(r==IDYES){backup=savePath(owner,L"Save the events before clearing");if(backup.empty())return false;}
    if(!orosi::evt::clear_log(t.channel,backup.empty()?nullptr:&backup))throw Failure{L"Clear log",GetLastError(),false};
    return true;
}

void eventSaveFiltered(HWND owner,const Target& t){
    localOnly(t,L"Local event export only");
    if(isView(t))throw Failure{L"Save a log's events, not a custom view",ERROR_NOT_SUPPORTED,false};
    auto path=savePath(owner,L"Save filtered log file as");if(path.empty())return;
    if(!orosi::evt::export_log(t.channel,t.xpath,path,t.logFile))throw Failure{L"Save filtered log file",GetLastError(),false};
}

}
