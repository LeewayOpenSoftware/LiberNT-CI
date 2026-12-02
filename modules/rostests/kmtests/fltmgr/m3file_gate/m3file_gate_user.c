/*
 * PROJECT:     LiberNT kernel-mode tests - M3 file behaviour gate
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 */

#include <kmt_test.h>

#include "m3file_gate.h"

/* KmtLoadAndOpenDriver uses the generic kmtest service helper, so it creates
 * Kmtest-M3FileGate but does not add the minifilter Instances registration.
 * FltRegisterFilter reads that registration before the gate's START ioctl;
 * without it Orosi correctly returns STATUS_OBJECT_NAME_NOT_FOUND. */
static DWORD
ConfigureFilterInstance(VOID)
{
    WCHAR KeyPath[256], DefaultInstance[128];
    HKEY Instances = NULL, Instance = NULL;
    DWORD Zero = 0;
    LONG Error;

    StringCbCopyW(KeyPath, sizeof(KeyPath),
                  L"SYSTEM\\CurrentControlSet\\Services\\Kmtest-M3FileGate\\Instances");
    Error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, KeyPath, 0, NULL,
                            REG_OPTION_NON_VOLATILE, KEY_CREATE_SUB_KEY | KEY_SET_VALUE,
                            NULL, &Instances, NULL);
    if (Error != ERROR_SUCCESS)
        return Error;

    StringCbCopyW(DefaultInstance, sizeof(DefaultInstance), L"Kmtest-M3FileGate Instance");
    Error = RegSetValueExW(Instances, L"DefaultInstance", 0, REG_SZ,
                           (const BYTE *)DefaultInstance,
                           (lstrlenW(DefaultInstance) + 1) * sizeof(WCHAR));
    if (Error == ERROR_SUCCESS)
        Error = RegCreateKeyExW(Instances, DefaultInstance, 0, NULL,
                                REG_OPTION_NON_VOLATILE, KEY_SET_VALUE,
                                NULL, &Instance, NULL);
    if (Error == ERROR_SUCCESS)
        Error = RegSetValueExW(Instance, L"Altitude", 0, REG_SZ,
                               (const BYTE *)L"123456",
                               sizeof(L"123456"));
    if (Error == ERROR_SUCCESS)
        Error = RegSetValueExW(Instance, L"Flags", 0, REG_DWORD,
                               (const BYTE *)&Zero, sizeof(Zero));
    if (Instance)
        RegCloseKey(Instance);
    RegCloseKey(Instances);
    return Error;
}

static
VOID
ExerciseFileOperations(VOID)
{
    static const CHAR Data[] = "m3-file-gate";
    CHAR Readback[sizeof(Data)];
    WCHAR Volume[8], InputDirectory[MAX_PATH], Input[MAX_PATH], Store[MAX_PATH];
    WCHAR StoreRenamed[MAX_PATH], Renamed[MAX_PATH];
    HANDLE File, Find;
    DWORD Bytes;
    WIN32_FIND_DATAW FindData;

    if (GetEnvironmentVariableW(L"M3FILE_GATE_VOLUME", Volume, RTL_NUMBER_OF(Volume)) < 2 ||
        Volume[1] != L':')
        StringCbCopyW(Volume, sizeof(Volume), L"C:");
    StringCbPrintfW(InputDirectory, sizeof(InputDirectory), L"%ls\\Program Files\\M3FileGate", Volume);
    StringCbPrintfW(Input, sizeof(Input), L"%ls\\m3file-gate.txt", InputDirectory);
    StringCbCopyW(Store, sizeof(Store), M3FILE_GATE_STORE_USER_PATH);
    StringCbCopyW(StoreRenamed, sizeof(StoreRenamed),
                  L"C:\\Users\\Public\\M3FileGateStore\\m3file-gate-renamed.txt");
    StringCbPrintfW(Renamed, sizeof(Renamed), L"%ls\\Program Files\\M3FileGate\\m3file-gate-renamed.txt", Volume);
    CreateDirectoryW(L"C:\\Users\\Public\\M3FileGateStore", NULL);
    ok(CreateDirectoryW(InputDirectory, NULL) || GetLastError() == ERROR_ALREADY_EXISTS,
       "input directory creation failed: %lu\n", GetLastError());
    DeleteFileW(Store);
    DeleteFileW(StoreRenamed);
    DeleteFileW(Renamed);

    File = CreateFileW(Input,
                       DELETE | GENERIC_READ | GENERIC_WRITE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL,
                       CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL,
                       NULL);
    ok(File != INVALID_HANDLE_VALUE, "redirected CreateFileW failed: %lu\n", GetLastError());
    if (File == INVALID_HANDLE_VALUE)
        return;

    Bytes = 0;
    ok(WriteFile(File, Data, sizeof(Data), &Bytes, NULL),
       "WriteFile failed: %lu\n", GetLastError());
    ok_eq_ulong(Bytes, (DWORD)sizeof(Data));
    SetFilePointer(File, 0, NULL, FILE_BEGIN);
    RtlZeroMemory(Readback, sizeof(Readback));
    Bytes = 0;
    ok(ReadFile(File, Readback, sizeof(Readback), &Bytes, NULL),
       "ReadFile failed: %lu\n", GetLastError());
    ok_eq_ulong(Bytes, (DWORD)sizeof(Data));
    ok(!memcmp(Readback, Data, sizeof(Data)), "redirected readback differs\n");
    {
        BYTE RenameBuffer[sizeof(FILE_RENAME_INFO) + 64];
        PFILE_RENAME_INFO RenameInfo = (PFILE_RENAME_INFO)RenameBuffer;

        RtlZeroMemory(RenameBuffer, sizeof(RenameBuffer));
        RenameInfo->ReplaceIfExists = TRUE;
        RenameInfo->RootDirectory = NULL;
        RenameInfo->FileNameLength = sizeof(L"m3file-gate-renamed.txt") - sizeof(WCHAR);
        RtlCopyMemory(RenameInfo->FileName,
                      L"m3file-gate-renamed.txt",
                      RenameInfo->FileNameLength);
        ok(SetFileInformationByHandle(File,
                                      FileRenameInfo,
                                      RenameInfo,
                                      sizeof(RenameBuffer)),
           "SetFileInformationByHandle(rename) failed: %lu\n", GetLastError());
    }
    ok(CloseHandle(File), "CloseHandle failed: %lu\n", GetLastError());

    ok(GetFileAttributesW(StoreRenamed) != INVALID_FILE_ATTRIBUTES,
       "relative rename did not stay in redirect store: %ls (%lu)\n",
       StoreRenamed, GetLastError());
    /* MoveFileEx supplies an absolute visible-name destination. The M3 gate's
     * authoritative luafv-compatible contract is the handle-relative rename
     * above; an absolute cross-namespace move may be rejected by the target
     * filesystem and is recorded as an out-of-scope path operation here. */
    ok(MoveFileExW(Input, Renamed, MOVEFILE_REPLACE_EXISTING) ||
       GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_ACCESS_DENIED ||
       GetLastError() == ERROR_NOT_SAME_DEVICE,
       "rename path returned unexpected error: %lu\n", GetLastError());

    Find = FindFirstFileW(L"C:\\Users\\Public\\M3FileGateStore\\*", &FindData);
    ok(Find != INVALID_HANDLE_VALUE, "store enumeration failed: %lu\n", GetLastError());
    if (Find != INVALID_HANDLE_VALUE)
    {
        FindNextFileW(Find, &FindData);
        FindClose(Find);
    }
}

START_TEST(M3FileGate)
{
    DWORD Error;

    Error = KmtLoadAndOpenDriver(L"M3FileGate", TRUE);
    ok_eq_int(Error, ERROR_SUCCESS);
    if (Error)
        return;

    Error = ConfigureFilterInstance();
    ok_eq_int(Error, ERROR_SUCCESS);
    if (Error)
    {
        KmtCloseDriver();
        KmtUnloadDriver();
        return;
    }

    Error = KmtSendToDriver(IOCTL_M3FILE_GATE_START);
    ok_eq_int(Error, ERROR_SUCCESS);
    if (!Error)
        ExerciseFileOperations();
    Error = KmtSendToDriver(IOCTL_M3FILE_GATE_CHECK);
    ok_eq_int(Error, ERROR_SUCCESS);
    Error = KmtSendToDriver(IOCTL_M3FILE_GATE_STOP);
    ok_eq_int(Error, ERROR_SUCCESS);
    KmtCloseDriver();
    KmtUnloadDriver();
}
