/*
 * PROJECT:     Orosi
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     netplwiz.exe: opens the advanced user accounts dialog
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#define WIN32_LEAN_AND_MEAN
#include <windef.h>
#include <winbase.h>
#include <winuser.h>

typedef VOID (WINAPI *PUSERSRUNDLLW)(HWND, HINSTANCE, LPWSTR, INT);

INT
WINAPI
wWinMain(
    _In_ HINSTANCE hInstance,
    _In_opt_ HINSTANCE hPrevInstance,
    _In_ LPWSTR lpCmdLine,
    _In_ INT nCmdShow)
{
    HMODULE hNetplwiz;
    PUSERSRUNDLLW pUsersRunDllW;

    /* The dialog lives in netplwiz.dll, as on Windows */
    hNetplwiz = LoadLibraryW(L"netplwiz.dll");
    if (!hNetplwiz)
        return 1;

    pUsersRunDllW = (PUSERSRUNDLLW)GetProcAddress(hNetplwiz, "UsersRunDllW");
    if (!pUsersRunDllW)
    {
        FreeLibrary(hNetplwiz);
        return 1;
    }

    pUsersRunDllW(NULL, hInstance, lpCmdLine, nCmdShow);

    FreeLibrary(hNetplwiz);
    return 0;
}
