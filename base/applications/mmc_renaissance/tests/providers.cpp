#include "console.hpp"
#include <ntsecapi.h>
#include <lm.h>
#include <sddl.h>
#include <iostream>
#include <algorithm>
#include <set>
using namespace orosi;
int wmain(int argc,wchar_t** argv){
    HRESULT init=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
    try{checked(init,L"COM");checked(CoInitializeSecurity(nullptr,-1,nullptr,nullptr,RPC_C_AUTHN_LEVEL_DEFAULT,RPC_C_IMP_LEVEL_IMPERSONATE,nullptr,EOAC_NONE,nullptr),L"COM security");
        if(argc==4&&Text(argv[1])==L"disposable-group"){
            Text name=argv[2],token=argv[3];
            if(token.size()!=32||token.find_first_not_of(L"0123456789abcdef")!=Text::npos||
               name!=L"OrosiTest"+token.substr(0,10))return 20;
            Row group{name,L"Group",{}};
            const Text updated=L"Verified-"+token;
            writeSetting(Module::Users,{},group,token,updated);
            if(readSetting(Module::Users,{},group)!=updated)return 21;
            try{writeSetting(Module::Users,{},group,token,token);return 22;}
            catch(const Failure& f){if(f.code!=ERROR_REVISION_MISMATCH)throw;}
            CoUninitialize();return 0;
        }
        if(argc==4&&Text(argv[1])==L"secpol-right"){
            // VM readback for the User Rights Assignment write. setUserRight (console) does the grant;
            // the confirmation is an INDEPENDENT LsaOpenPolicy + LsaEnumerateAccountRights here (not the
            // console inspect path) per Dwight's rule. One harmless right only, and idempotent.
            Text right=argv[2],account=argv[3];
            if(right!=L"SeTimeZonePrivilege")return 40;
            BYTE sid[SECURITY_MAX_SID_SIZE];DWORD sl=sizeof(sid);wchar_t dom[256];DWORD dl=256;SID_NAME_USE su{};
            if(!LookupAccountNameW(nullptr,account.c_str(),sid,&sl,dom,&dl,&su))return 41;
            auto hasRight=[&]()->int{ // 1=held 0=absent -1=error
                LSA_OBJECT_ATTRIBUTES oa{};oa.Length=sizeof(oa);LSA_HANDLE lsa=nullptr;
                if(LsaOpenPolicy(nullptr,&oa,POLICY_LOOKUP_NAMES|POLICY_VIEW_LOCAL_INFORMATION,&lsa))return -1;
                LSA_UNICODE_STRING* rights=nullptr;ULONG n=0;NTSTATUS s=LsaEnumerateAccountRights(lsa,sid,&rights,&n);
                int found=0;
                if(!s&&rights){for(ULONG i=0;i<n;++i){Text r(rights[i].Buffer,rights[i].Length/sizeof(wchar_t));if(r==right){found=1;break;}}}
                else if(s==NTSTATUS(0xC0000034L))found=0; // STATUS_OBJECT_NAME_NOT_FOUND: no rights held
                else if(s){if(rights)LsaFreeMemory(rights);LsaClose(lsa);return -1;}
                if(rights)LsaFreeMemory(rights);LsaClose(lsa);return found;
            };
            int before=hasRight();if(before<0)return 42;
            setUserRight({},right,account,true);
            if(hasRight()!=1)return 43;
            if(!before){setUserRight({},right,account,false);if(hasRight()!=0)return 44;}
            std::wcout<<L"secpol-right independent readback ok: "<<account<<L" / "<<right<<L"\n";
            CoUninitialize();return 0;
        }
        if(argc==4&&Text(argv[1])==L"disposable-user"){
            // lusrmgr user CRUD with an INDEPENDENT NetUserGetInfo SAM readback (not the console readSetting path).
            Text name=argv[2],token=argv[3];
            if(token.size()!=32||token.find_first_not_of(L"0123456789abcdef")!=Text::npos||name!=L"OrosiTest"+token.substr(0,10))return 50;
            const Text comment=L"Orosi lusrmgr test "+token;
            createLocalUser({},name,L"P@ss-"+token,comment);
            LPBYTE b=nullptr;if(NetUserGetInfo(nullptr,name.c_str(),1,&b)!=NERR_Success||!b)return 51;
            auto u=reinterpret_cast<USER_INFO_1*>(b);Text gotComment=u->usri1_comment?u->usri1_comment:L"";NetApiBufferFree(b);
            if(gotComment!=comment)return 52;
            Row urow{name,L"User",{}};const Text updated=L"Updated-"+token;
            writeSetting(Module::Users,{},urow,comment,updated);
            LPBYTE b2=nullptr;if(NetUserGetInfo(nullptr,name.c_str(),1,&b2)!=NERR_Success||!b2)return 54;
            Text c2=reinterpret_cast<USER_INFO_1*>(b2)->usri1_comment?reinterpret_cast<USER_INFO_1*>(b2)->usri1_comment:L"";NetApiBufferFree(b2);
            if(c2!=updated)return 55;
            deleteLocalUser({},name);
            LPBYTE b3=nullptr;NET_API_STATUS gone=NetUserGetInfo(nullptr,name.c_str(),1,&b3);if(b3)NetApiBufferFree(b3);
            if(gone!=NERR_UserNotFound)return 56;
            std::wcout<<L"disposable-user independent readback ok: created+set+deleted "<<name<<std::endl;
            CoUninitialize();return 0;
        }
        if(argc==4&&Text(argv[1])==L"secpol-right-ui"){
            // Grant/revoke a user right through the SAME entry point the console Properties/Editor uses
            // (writeSetting on a User Rights Assignment row), BOTH directions, on a disposable account.
            Text name=argv[2],token=argv[3];
            if(token.size()!=32||token.find_first_not_of(L"0123456789abcdef")!=Text::npos||name!=L"OrosiTest"+token.substr(0,10))return 60;
            const Text right=L"SeTimeZonePrivilege";
            createLocalUser({},name,L"P@ss-"+token,L"Orosi secpol-right-ui "+token);
            auto hasRight=[&]()->int{ BYTE sid[SECURITY_MAX_SID_SIZE];DWORD sl=sizeof(sid);wchar_t dom[256];DWORD dl=256;SID_NAME_USE su{};
                if(!LookupAccountNameW(nullptr,name.c_str(),sid,&sl,dom,&dl,&su))return -1;
                LSA_OBJECT_ATTRIBUTES oa{};oa.Length=sizeof(oa);LSA_HANDLE lsa=nullptr;
                if(LsaOpenPolicy(nullptr,&oa,POLICY_LOOKUP_NAMES|POLICY_VIEW_LOCAL_INFORMATION,&lsa))return -1;
                LSA_UNICODE_STRING* rights=nullptr;ULONG n=0;NTSTATUS s=LsaEnumerateAccountRights(lsa,sid,&rights,&n);int found=0;
                if(!s&&rights){for(ULONG i=0;i<n;++i){Text rr(rights[i].Buffer,rights[i].Length/sizeof(wchar_t));if(rr==right){found=1;break;}}}
                else if(s==NTSTATUS(0xC0000034L))found=0; else if(s){if(rights)LsaFreeMemory(rights);LsaClose(lsa);return -1;}
                if(rights)LsaFreeMemory(rights);LsaClose(lsa);return found; };
            Row r{right,L"User Rights Assignment",{}};
            Text base=readSetting(Module::Security,{},r);
            int before=hasRight();
            writeSetting(Module::Security,{},r,base,base.empty()?name:base+L", "+name); // GRANT via console path
            int granted=hasRight();
            Text afterGrant=readSetting(Module::Security,{},r);
            writeSetting(Module::Security,{},r,afterGrant,base);                        // REVOKE via console path
            int revoked=hasRight();
            deleteLocalUser({},name);
            if(before!=0)return 61; // a fresh account must not already hold the right
            if(granted!=1)return 62; // grant through the UI entry point did not take
            if(revoked!=0)return 63; // revoke through the UI entry point did not take
            std::wcout<<L"secpol-right-ui independent readback ok: grant+revoke via writeSetting on "<<name<<std::endl;
            CoUninitialize();return 0;
        }
        if(argc==4&&Text(argv[1])==L"disposable-user-pw"){
            // lusrmgr set-password, proven by an INDEPENDENT LogonUserW: the new password authenticates, the old does not.
            Text name=argv[2],token=argv[3];
            if(token.size()!=32||token.find_first_not_of(L"0123456789abcdef")!=Text::npos||name!=L"OrosiTest"+token.substr(0,10))return 70;
            const Text pw1=L"Old-"+token,pw2=L"New-"+token;
            createLocalUser({},name,pw1,L"Orosi pw test "+token);
            setLocalUserPassword({},name,pw2);
            HANDLE tok=nullptr;
            BOOL okNew=LogonUserW(name.c_str(),L".",pw2.c_str(),LOGON32_LOGON_NETWORK,LOGON32_PROVIDER_DEFAULT,&tok);
            if(tok){CloseHandle(tok);tok=nullptr;}
            BOOL okOld=LogonUserW(name.c_str(),L".",pw1.c_str(),LOGON32_LOGON_NETWORK,LOGON32_PROVIDER_DEFAULT,&tok);
            DWORD oldErr=okOld?0:GetLastError();
            if(tok){CloseHandle(tok);tok=nullptr;}
            deleteLocalUser({},name);
            if(!okNew)return 71;
            if(okOld)return 72;
            if(oldErr!=ERROR_LOGON_FAILURE)return 73;
            std::wcout<<L"disposable-user-pw independent readback ok: new logs on, old fails ("<<oldErr<<L") "<<name<<std::endl;
            CoUninitialize();return 0;
        }
        if(argc==4&&Text(argv[1])==L"disposable-group-member"){
            // lusrmgr group membership add/remove through the console's shared path, proven by an INDEPENDENT NetLocalGroupGetMembers.
            Text name=argv[2],token=argv[3];
            if(token.size()!=32||token.find_first_not_of(L"0123456789abcdef")!=Text::npos||name!=L"OrosiTest"+token.substr(0,10))return 80;
            const Text grp=L"OrosiGrp"+token.substr(0,8);
            createLocalGroup({},grp,L"Orosi grp test "+token);
            createLocalUser({},name,L"P@ss-"+token,L"Orosi member test "+token);
            setLocalGroupMember({},grp,name,true);
            // return the exact domain\name the group stores for our member (empty if absent)
            auto findMember=[&]()->Text{ LOCALGROUP_MEMBERS_INFO_3* buf=nullptr;DWORD read=0,total=0;
                if(NetLocalGroupGetMembers(nullptr,grp.c_str(),3,reinterpret_cast<LPBYTE*>(&buf),MAX_PREFERRED_LENGTH,&read,&total,nullptr)!=NERR_Success||!buf)return L"";
                Text hit;for(DWORD i=0;i<read;++i){Text dn=buf[i].lgrmi3_domainandname?buf[i].lgrmi3_domainandname:L"";
                    if(dn==name||(dn.size()>name.size()&&dn.compare(dn.size()-name.size()-1,name.size()+1,L"\\"+name)==0))hit=dn;}
                NetApiBufferFree(buf);return hit; };
            Text stored=findMember();
            if(!stored.empty())setLocalGroupMember({},grp,stored,false); // remove by the stored domain\name (as the console does)
            Text afterRemove=findMember();
            deleteLocalUser({},name);deleteLocalGroup({},grp);
            if(stored.empty())return 81;
            if(!afterRemove.empty())return 82;
            std::wcout<<L"disposable-group-member independent readback ok: add/remove via NetLocalGroupGetMembers "<<name<<L" in "<<grp<<std::endl;
            CoUninitialize();return 0;
        }
        if(argc==4&&Text(argv[1])==L"secpol-right-del"){
            // The editor must accept a holder it displays as a raw SID (a deleted account): grant to a
            // disposable account, delete it (its SID becomes a stale holder shown as "S-1-..."), re-save the
            // list WITH that SID present (must not throw -> ConvertStringSidToSid), then remove it and read gone.
            Text name=argv[2],token=argv[3];
            if(token.size()!=32||token.find_first_not_of(L"0123456789abcdef")!=Text::npos||name!=L"OrosiTest"+token.substr(0,10))return 90;
            const Text right=L"SeTimeZonePrivilege";
            createLocalUser({},name,L"P@ss-"+token,L"Orosi del-sid test "+token);
            BYTE sid[SECURITY_MAX_SID_SIZE];DWORD sl=sizeof(sid);wchar_t dom[256];DWORD dl=256;SID_NAME_USE su{};
            if(!LookupAccountNameW(nullptr,name.c_str(),sid,&sl,dom,&dl,&su)){deleteLocalUser({},name);return 91;}
            LPWSTR sidStr=nullptr;ConvertSidToStringSidW(sid,&sidStr);Text sidText=sidStr?sidStr:L"";if(sidStr)LocalFree(sidStr);
            Row r{right,L"User Rights Assignment",{}};
            Text base=readSetting(Module::Security,{},r);
            writeSetting(Module::Security,{},r,base,base.empty()?name:base+L", "+name); // grant via editor
            deleteLocalUser({},name);                                                   // account gone -> stale SID holder
            Text afterDel=readSetting(Module::Security,{},r);
            int verdict=0;
            if(afterDel.find(sidText)==Text::npos)verdict=92;                           // editor must show the deleted account's SID
            else{ writeSetting(Module::Security,{},r,afterDel,afterDel+L" ");            // re-save same set (parses the SID string)
                Text mid=readSetting(Module::Security,{},r);
                if(mid.find(sidText)==Text::npos)verdict=93;                            // the SID holder survives a save
                else{ writeSetting(Module::Security,{},r,mid,base);                     // remove the stale SID via the editor
                    if(readSetting(Module::Security,{},r).find(sidText)!=Text::npos)verdict=94; } }
            if(verdict){ // best effort: leave the right as we found it
                try{writeSetting(Module::Security,{},r,readSetting(Module::Security,{},r),base);}catch(...){} return verdict; }
            std::wcout<<L"secpol-right-del independent readback ok: deleted-account SID "<<sidText<<L" editable then removed"<<std::endl;
            CoUninitialize();return 0;
        }
        if(argc!=1&&!(argc==2&&(Text(argv[1])==L"loopback"||Text(argv[1])==L"secpol-read")))return 23;
        if(argc==2&&Text(argv[1])==L"loopback"){
            wchar_t name[MAX_COMPUTERNAME_LENGTH+1]{};DWORD length=DWORD(std::size(name));wincheck(GetComputerNameW(name,&length)!=0,L"Local computer name");Target target{name,false};
            auto svc=inspect(Module::Services,target,[]{return false;});
            if(svc.empty())return 11;
            std::wcout<<L"Named computer SCM returned "<<svc.size()<<L" services.\n";return 0;
        }
        if(argc==2&&Text(argv[1])==L"secpol-read"){
            // Orosi VM readback for the Local Security Policy read tree. Beyond structure, it compares
            // the module's values with INDEPENDENT OS reads (NetUserModalsGet / LsaEnumerate* called
            // here, not through the console's inspect path) per Dwight's acceptance rule.
            auto rows=inspect(Module::Security,{},[]{return false;});
            if(rows.empty())return 30;
            auto hasType=[&](const Text& t){for(auto& r:rows)if(r.type==t)return true;return false;};
            if(!hasType(L"Password Policy")||!hasType(L"Account Lockout Policy")||
               !hasType(L"Audit Policy")||!hasType(L"User Rights Assignment"))return 31;
            auto moduleValue=[&](const wchar_t* type,const wchar_t* name)->const Text*{for(auto& r:rows)if(r.type==type&&r.name==name)return &r.value;return nullptr;};
            int rightsRows=0;for(auto& r:rows)if(r.type==L"User Rights Assignment")++rightsRows;
            if(rightsRows!=29)return 32;
            // Independent readback #1: minimum password length, straight from NetUserModalsGet(0).
            LPBYTE buf0=nullptr;if(NetUserModalsGet(nullptr,0,&buf0)!=NERR_Success||!buf0)return 33;
            DWORD trueMinLen=reinterpret_cast<USER_MODALS_INFO_0*>(buf0)->usrmod0_min_passwd_len;NetApiBufferFree(buf0);
            const Text* lenCell=moduleValue(L"Password Policy",L"Minimum password length");
            if(!lenCell)return 34;
            unsigned shown=0;for(wchar_t c:*lenCell){if(c<L'0'||c>L'9')break;shown=shown*10+unsigned(c-L'0');}
            if(shown!=trueMinLen)return 35;
            // Independent readback #2: SeChangeNotifyPrivilege holders, straight from LsaEnumerateAccountsWithUserRight.
            LSA_OBJECT_ATTRIBUTES oa{};oa.Length=sizeof(oa);LSA_HANDLE lsa=nullptr;
            if(LsaOpenPolicy(nullptr,&oa,POLICY_VIEW_LOCAL_INFORMATION|POLICY_LOOKUP_NAMES,&lsa))return 36;
            const wchar_t* rn=L"SeChangeNotifyPrivilege";LSA_UNICODE_STRING right{};right.Buffer=const_cast<PWSTR>(rn);right.Length=USHORT(wcslen(rn)*sizeof(wchar_t));right.MaximumLength=right.Length;
            PVOID listRaw=nullptr;ULONG count=0;NTSTATUS es=LsaEnumerateAccountsWithUserRight(lsa,&right,&listRaw,&count); // Orosi ntsecapi.h: 3rd arg is PVOID*
            auto list=static_cast<LSA_ENUMERATION_INFORMATION*>(listRaw);
            const Text* cnCell=moduleValue(L"User Rights Assignment",L"SeChangeNotifyPrivilege");
            int verdict=0;
            std::set<Text> osHolders,modHolders; // compare the module cell to a set built independently, same format
            if(!es&&list)for(ULONG i=0;i<count;++i){wchar_t acct[256]{},dom[256]{};DWORD a=256,b=256;SID_NAME_USE su{};
                if(LookupAccountSidW(nullptr,list[i].Sid,acct,&a,dom,&b,&su))osHolders.insert((*dom?Text(dom)+L"\\":Text())+acct);
                else{LPWSTR sid=nullptr;if(ConvertSidToStringSidW(list[i].Sid,&sid)){osHolders.insert(sid);LocalFree(sid);}else osHolders.insert(L"(unresolved SID)");}}
            if(cnCell)for(size_t p=0;p<=cnCell->size();){size_t c=cnCell->find(L", ",p);Text it=cnCell->substr(p,c==Text::npos?Text::npos:c-p);if(!it.empty())modHolders.insert(it);if(c==Text::npos)break;p=c+2;}
            std::wcout<<L"DIAG SeChangeNotify es="<<es<<L" count="<<count<<L" module=["<<(cnCell?*cnCell:Text(L"<none>"))<<L"] os#="<<osHolders.size()<<L" mod#="<<modHolders.size()<<std::endl;
            if(!cnCell)verdict=37;
            else if(es&&count==0&&!cnCell->empty())verdict=39;
            else if(osHolders!=modHolders)verdict=38;
            if(listRaw)LsaFreeMemory(listRaw);LsaClose(lsa);
            if(verdict)return verdict;
            std::wcout<<L"secpol-read independent readback ok: minlen="<<trueMinLen<<L" SeChangeNotify holders="<<count<<L"\n";
            CoUninitialize();return 0;
        }
        if(catalog().size()!=14||!validMachine(L"lab-01.example.test")||validMachine(L"-bad")||validMachine(L"host/path")||quote(L"a b\\")!=L"\"a b\\\\\"")return 2;
        std::set<Module> ids;int actual=0;
        for(auto& s:catalog()){
            if(lookup(s.key)!=&s||!ids.insert(s.id).second)return 3;
            try{auto data=inspect(s.id,{},[]{return false;});std::wcout<<s.title<<L" : "<<data.size()<<L" rows\n";
                if((s.id==Module::Services||s.id==Module::Information||s.id==Module::Devices)&&data.empty())return 4;
                if(s.id==Module::Events&&!data.empty()&&eventDetails({},data.front()).find(L"EventRecordID")==Text::npos)return 14;
                if(s.id==Module::Services&&readSetting(s.id,{},data.front()).empty())return 15;
                if(s.id==Module::Certificates&&!data.empty()&&data.front().identity.size()!=20)return 16;
                if(s.id==Module::Security){for(auto& row:data)if(!settingLabel(s.id,row).empty()&&readSetting(s.id,{},row).empty())return 17;}
                ++actual;
            }catch(const Failure& f){
                std::wcout<<s.title<<L" : "<<describe(f)<<L"\n";
                bool unavailable=f.code==ERROR_ACCESS_DENIED||f.code==DWORD(E_ACCESSDENIED)||f.code==0x80041003||f.code==0x8004100E||f.code==0x80041010||f.code==ERROR_SERVICE_DISABLED||f.code==ERROR_SERVICE_NOT_ACTIVE;
                if(!unavailable)return 5;
            }
        }
        auto channels=eventChannels({});if(std::find(channels.begin(),channels.end(),L"System")==channels.end())return 18;
        if(actual<6)return 6;
        auto descriptor=permissions(Module::Services,{},L"EventLog");
        if(descriptor.find(L"D:")==Text::npos)return 12;
        try{inspect(Module::Devices,{},[]{return true;});return 7;}catch(const Failure& f){if(f.code!=ERROR_CANCELLED)return 8;}
        try{readSetting(Module::Services,{},{L"Orosi.ManagementConsole.UnitTest.Nonexistent.Service",L"",L""});return 9;}catch(const Failure& f){if(f.code!=ERROR_SERVICE_DOES_NOT_EXIST&&f.code!=ERROR_ACCESS_DENIED)return 10;}
        CoUninitialize();return 0;
    }catch(const Failure& f){std::wcerr<<describe(f);return 1;}
}