/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     LSA SID/name lookup must be reachable from a Low-IL token, while a
 *              POLICY_* write from Low IL must still be refused (ACCESS_DENIED).
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include "precomp.h"
#include <winbase.h>
#include <sddl.h>
#include <ntsecapi.h>

/* Result the Low-IL child reports back to the parent through a temp file. */
typedef struct _LOWIL_RESULT
{
    BOOL     LookupAttempted;
    BOOL     LookupOk;
    DWORD    LookupError;
    BOOL     WriteOpenAttempted;
    NTSTATUS WriteOpenStatus;
} LOWIL_RESULT;

/*
 * The child is launched by the parent with a Low-integrity primary token, so it
 * already runs at Low IL. It performs the two checks and writes the result out.
 */
static void LowIntegrityChild(const char *pszOut)
{
    LOWIL_RESULT Result;
    SID_IDENTIFIER_AUTHORITY WorldAuthority = {SECURITY_WORLD_SID_AUTHORITY};
    PSID EveryoneSid = NULL;
    WCHAR Name[256], Domain[256];
    DWORD cchName, cchDomain;
    SID_NAME_USE Use;
    LSA_OBJECT_ATTRIBUTES ObjectAttributes;
    LSA_HANDLE PolicyHandle = NULL;
    HANDLE hFile;
    DWORD cb;

    ZeroMemory(&Result, sizeof(Result));

    /* 1) SID -> name lookup of a well-known SID (Everyone, S-1-1-0) must succeed
     *    from Low IL: it needs only POLICY_LOOKUP_NAMES (an execute/read right)
     *    and now reaches the LSA endpoint because the pipe is labelled Low. */
    if (AllocateAndInitializeSid(&WorldAuthority, 1, SECURITY_WORLD_RID,
                                 0, 0, 0, 0, 0, 0, 0, &EveryoneSid))
    {
        Result.LookupAttempted = TRUE;
        cchName = _countof(Name);
        cchDomain = _countof(Domain);
        Result.LookupOk = LookupAccountSidW(NULL, EveryoneSid, Name, &cchName,
                                            Domain, &cchDomain, &Use);
        Result.LookupError = Result.LookupOk ? ERROR_SUCCESS : GetLastError();
        FreeSid(EveryoneSid);
    }

    /* 2) A POLICY_* write (POLICY_CREATE_SECRET) must still be refused from Low IL.
     *    The policy object is Medium (unlabelled) with NoWriteUp, so a write-type
     *    access requested from Low IL is denied regardless of the pipe label: the
     *    lower pipe label only widens who may connect, not what they may do. */
    ZeroMemory(&ObjectAttributes, sizeof(ObjectAttributes));
    Result.WriteOpenAttempted = TRUE;
    Result.WriteOpenStatus = LsaOpenPolicy(NULL, &ObjectAttributes,
                                           POLICY_CREATE_SECRET, &PolicyHandle);
    if (Result.WriteOpenStatus == STATUS_SUCCESS && PolicyHandle != NULL)
        LsaClose(PolicyHandle);

    hFile = CreateFileA(pszOut, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hFile != INVALID_HANDLE_VALUE)
    {
        WriteFile(hFile, &Result, sizeof(Result), &cb, NULL);
        CloseHandle(hFile);
    }
}

/* Build a Low-integrity primary token from our own token. */
static HANDLE CreateLowIntegrityToken(VOID)
{
    HANDLE hProcessToken = NULL, hDupToken = NULL;
    PSID LowSid = NULL;
    TOKEN_MANDATORY_LABEL Label;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT |
                          TOKEN_ASSIGN_PRIMARY,
                          &hProcessToken))
    {
        return NULL;
    }

    if (!DuplicateTokenEx(hProcessToken,
                          TOKEN_ALL_ACCESS,
                          NULL,
                          SecurityImpersonation,
                          TokenPrimary,
                          &hDupToken))
    {
        CloseHandle(hProcessToken);
        return NULL;
    }
    CloseHandle(hProcessToken);

    if (!ConvertStringSidToSidW(L"S-1-16-4096", &LowSid))
    {
        CloseHandle(hDupToken);
        return NULL;
    }

    Label.Label.Attributes = SE_GROUP_INTEGRITY;
    Label.Label.Sid = LowSid;
    if (!SetTokenInformation(hDupToken, TokenIntegrityLevel, &Label,
                             sizeof(TOKEN_MANDATORY_LABEL) + GetLengthSid(LowSid)))
    {
        LocalFree(LowSid);
        CloseHandle(hDupToken);
        return NULL;
    }

    LocalFree(LowSid);
    return hDupToken;
}

START_TEST(LsaLookupLowIntegrity)
{
    char **argv;
    int argc;
    HANDLE hLowToken;
    WCHAR Module[MAX_PATH], CommandLine[MAX_PATH * 2];
    WCHAR TempPath[MAX_PATH], TempFile[MAX_PATH];
    STARTUPINFOW StartupInfo;
    PROCESS_INFORMATION ProcessInfo;
    LOWIL_RESULT Result;
    HANDLE hFile;
    DWORD cb = 0;

    argc = winetest_get_mainargs(&argv);
    if (argc >= 3)
    {
        /* Re-entry as the Low-IL child: argv[2] is the result file. */
        LowIntegrityChild(argv[2]);
        return;
    }

    hLowToken = CreateLowIntegrityToken();
    if (hLowToken == NULL)
    {
        skip("Could not build a Low-integrity token (error %lu)\n", GetLastError());
        return;
    }

    if (!GetTempPathW(_countof(TempPath), TempPath) ||
        !GetTempFileNameW(TempPath, L"lil", 0, TempFile))
    {
        skip("Could not create a temp file for the child result\n");
        CloseHandle(hLowToken);
        return;
    }

    GetModuleFileNameW(NULL, Module, _countof(Module));
    StringCchPrintfW(CommandLine, _countof(CommandLine),
                     L"\"%s\" LsaLookupLowIntegrity \"%s\"", Module, TempFile);

    ZeroMemory(&StartupInfo, sizeof(StartupInfo));
    StartupInfo.cb = sizeof(StartupInfo);
    ZeroMemory(&ProcessInfo, sizeof(ProcessInfo));

    if (!CreateProcessAsUserW(hLowToken, NULL, CommandLine, NULL, NULL, FALSE,
                              CREATE_NO_WINDOW, NULL, NULL, &StartupInfo, &ProcessInfo))
    {
        skip("CreateProcessAsUserW with a Low-IL token failed (error %lu)\n", GetLastError());
        CloseHandle(hLowToken);
        DeleteFileW(TempFile);
        return;
    }

    WaitForSingleObject(ProcessInfo.hProcess, 60 * 1000);
    CloseHandle(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hProcess);
    CloseHandle(hLowToken);

    ZeroMemory(&Result, sizeof(Result));
    hFile = CreateFileW(TempFile, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile != INVALID_HANDLE_VALUE)
    {
        ReadFile(hFile, &Result, sizeof(Result), &cb, NULL);
        CloseHandle(hFile);
    }
    DeleteFileW(TempFile);

    if (cb != sizeof(Result))
    {
        ok(FALSE, "The Low-IL child did not report a result (read %lu bytes)\n", cb);
        return;
    }

    ok(Result.LookupAttempted, "The child did not attempt the SID lookup\n");
    ok(Result.LookupOk,
       "LookupAccountSid of a well-known SID failed from Low IL (error %lu)\n",
       Result.LookupError);

    ok(Result.WriteOpenAttempted, "The child did not attempt the POLICY_* write open\n");
    ok(Result.WriteOpenStatus == STATUS_ACCESS_DENIED,
       "LsaOpenPolicy(POLICY_CREATE_SECRET) from Low IL returned 0x%08lx, expected STATUS_ACCESS_DENIED\n",
       Result.WriteOpenStatus);
}
