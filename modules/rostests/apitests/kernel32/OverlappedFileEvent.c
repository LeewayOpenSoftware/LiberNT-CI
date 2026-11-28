/*
 * PROJECT:     Orosi API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Which synchronous services leave an overlapped file handle signaled
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include "precomp.h"

/* Expected values measured on Windows 11 (26100) */
START_TEST(OverlappedFileEvent)
{
    WCHAR Path[MAX_PATH];
    FILE_END_OF_FILE_INFO EndOfFile;
    FILE_STANDARD_INFO Standard;
    HANDLE File;
    BOOL Ret;

    ok(GetTempPathW(MAX_PATH, Path) != 0, "GetTempPathW failed %lu\n", GetLastError());
    wcscat(Path, L"ovfileevent.tmp");

    File = CreateFileW(Path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    ok(File != INVALID_HANDLE_VALUE, "CreateFileW failed %lu\n", GetLastError());
    if (File == INVALID_HANDLE_VALUE)
        return;

    ok(WaitForSingleObject(File, 0) == WAIT_OBJECT_0, "A new handle is not signaled\n");

    /* A flush clears the file's event and does not set it again */
    Ret = FlushFileBuffers(File);
    ok(Ret, "FlushFileBuffers failed %lu\n", GetLastError());
    ok(WaitForSingleObject(File, 0) == WAIT_TIMEOUT, "The handle is signaled after a flush\n");

    /* Setting information signals the file */
    EndOfFile.EndOfFile.QuadPart = 100;
    Ret = SetFileInformationByHandle(File, FileEndOfFileInfo, &EndOfFile, sizeof(EndOfFile));
    ok(Ret, "SetFileInformationByHandle failed %lu\n", GetLastError());
    ok(WaitForSingleObject(File, 0) == WAIT_OBJECT_0, "The handle is not signaled after setting information\n");

    /* Querying information clears it and does not set it again */
    Ret = GetFileInformationByHandleEx(File, FileStandardInfo, &Standard, sizeof(Standard));
    ok(Ret, "GetFileInformationByHandleEx failed %lu\n", GetLastError());
    ok(WaitForSingleObject(File, 0) == WAIT_TIMEOUT, "The handle is signaled after a query\n");

    CloseHandle(File);
}
