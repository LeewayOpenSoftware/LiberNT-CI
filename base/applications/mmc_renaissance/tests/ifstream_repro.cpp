// Orosi: isolates which file size/seek path hangs std::ifstream (ios::ate + tellg). Each step prints before it runs; a watchdog exits 99 on a stall. Language: C++20.
#include <windows.h>
#include <cstdio>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <io.h>
#include <time.h>
namespace {
HANDLE out;volatile LONG step=0;const wchar_t* names[16];
void say(const std::string& s){DWORD n=0;WriteFile(out,s.data(),DWORD(s.size()),&n,nullptr);}
DWORD WINAPI watchdog(void*){for(int i=0;i<200;++i){Sleep(100);if(step<0)return 0;}char b[96];wsprintfA(b,"HANG at step %ld\r\n",step);say(b);ExitProcess(99);}
void begin(long n,const char* what){step=n;say(std::string("STEP ")+std::to_string(n)+" "+what+"\r\n");}
}
int wmain(int argc,wchar_t** argv){
    out=GetStdHandle(STD_OUTPUT_HANDLE);(void)names;
    if(argc!=2||wcslen(argv[1])>=MAX_PATH-1)return 2;
    wchar_t path[MAX_PATH];lstrcpyW(path,argv[1]);std::string spath;for(const wchar_t* p=path;*p;++p)spath+=char(*p);
    CreateThread(nullptr,0,watchdog,nullptr,0,nullptr);
    begin(1,"kernel32 write file, 5000 bytes");{HANDLE f=CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,0,nullptr);if(f==INVALID_HANDLE_VALUE)return 3;std::string d(5000,'x');DWORD n=0;WriteFile(f,d.data(),5000,&n,nullptr);CloseHandle(f);}
    begin(2,"kernel32 SetFilePointerEx end + GetFileSizeEx");{HANDLE f=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr);LARGE_INTEGER z{},pos{},sz{};SetFilePointerEx(f,z,&pos,FILE_END);GetFileSizeEx(f,&sz);CloseHandle(f);if(pos.QuadPart!=5000||sz.QuadPart!=5000)return 4;}
    begin(3,"C stdio fopen rb, fseek END, ftell, fseek SET, fread");{FILE* f=_wfopen(path,L"rb");if(!f)return 5;if(fseek(f,0,SEEK_END))return 6;long n=ftell(f);if(n!=5000)return 7;if(fseek(f,0,SEEK_SET))return 8;char b[16];if(fread(b,1,16,f)!=16)return 9;fclose(f);}
    begin(4,"C stdio _fseeki64");{FILE* f=_wfopen(path,L"rb");if(!f)return 10;if(_fseeki64(f,0,SEEK_END))return 11;fclose(f);}
    begin(41,"C stdio _ftelli64");{FILE* f=_wfopen(path,L"rb");if(!f)return 10;_fseeki64(f,0,SEEK_END);if(_ftelli64(f)!=5000)return 12;fclose(f);}
    begin(42,"kernel32 GetFileInformationByHandle on the CRT handle");{FILE* f=_wfopen(path,L"rb");if(!f)return 10;BY_HANDLE_FILE_INFORMATION bi{};if(!GetFileInformationByHandle(HANDLE(_get_osfhandle(_fileno(f))),&bi))return 19;fclose(f);}
    begin(43,"CRT _tzset and _localtime64");{_tzset();__time64_t t=0;struct tm tmv{};_localtime64_s(&tmv,&t);}
    begin(44,"CRT _fstat64");{FILE* f=_wfopen(path,L"rb");if(!f)return 10;struct _stat64 st{};if(_fstat64(_fileno(f),&st)||st.st_size!=5000)return 13;fclose(f);}
    begin(5,"ifstream binary open + read");{std::ifstream in(spath,std::ios::binary);char b[16];if(!in.read(b,16))return 14;}
    begin(6,"ifstream binary|ate: tellg");{std::ifstream in(spath,std::ios::binary|std::ios::ate);if(!in)return 15;auto n=in.tellg();if(n!=5000)return 16;}
    begin(7,"ifstream ate: seekg(0) + read");{std::ifstream in(spath,std::ios::binary|std::ios::ate);in.seekg(0);std::string b(5000,'\0');if(!in.read(b.data(),5000))return 17;}
    begin(8,"ifstream: seekg(0,end) then tellg then seekg(0) read");{std::ifstream in(spath,std::ios::binary);in.seekg(0,std::ios::end);auto n=in.tellg();in.seekg(0,std::ios::beg);std::string b(size_t(n),'\0');if(!in.read(b.data(),std::streamsize(n)))return 18;}
    step=-1;say("IFSTREAM-REPRO PASS\r\n");DeleteFileW(path);return 0;
}
