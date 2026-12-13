/*
 * PROJECT:     LiberNT Windows Event Collector service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Keeps the run-time status of the event subscriptions stored by wecapi.dll
 * COPYRIGHT:   Copyright 2026 LeewayOpenSoftware
 */

#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <winsvc.h>
#include <winerror.h>
#include <evcoll.h>
#include <wecstore.h>
#include <wchar.h>

#define STATUS_POLL_MS 30000

static SERVICE_STATUS_HANDLE StatusHandle;
static SERVICE_STATUS Status;
static HANDLE StopEvent;

static void SetState(DWORD State, DWORD Error)
{
    Status.dwCurrentState = State;
    Status.dwWin32ExitCode = Error;
    Status.dwControlsAccepted = State == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    SetServiceStatus(StatusHandle, &Status);
}

static DWORD WINAPI Control(DWORD Code, DWORD Type, PVOID Data, PVOID Context)
{
    UNREFERENCED_PARAMETER(Type);
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(Context);
    if (Code == SERVICE_CONTROL_STOP || Code == SERVICE_CONTROL_SHUTDOWN)
    {
        SetState(SERVICE_STOP_PENDING, 0);
        SetEvent(StopEvent);
    }
    return NO_ERROR;
}

static DWORD ReadDword(HKEY Key, LPCWSTR Name, DWORD Default)
{
    DWORD v = Default, size = sizeof(v), type;

    if (RegQueryValueExW(Key, Name, NULL, &type, (LPBYTE)&v, &size) != ERROR_SUCCESS || type != REG_DWORD)
        return Default;
    return v;
}

static BOOL SameString(HKEY Key, LPCWSTR Name, LPCWSTR Text)
{
    WCHAR buf[256];
    DWORD size = sizeof(buf), type;

    if (RegQueryValueExW(Key, Name, NULL, &type, (LPBYTE)buf, &size) != ERROR_SUCCESS || type != REG_SZ || size >= sizeof(buf))
        return FALSE;
    return wcscmp(buf, Text) == 0;
}

static void Refresh(HKEY Store, LPCWSTR Name)
{
    HKEY sub, state;
    DWORD active, error, current;
    LPCWSTR message;
    FILETIME now;
    ULONGLONG when;

    if (RegOpenKeyExW(Store, Name, 0, KEY_READ | KEY_WRITE, &sub) != ERROR_SUCCESS)
        return;
    if (ReadDword(sub, L"Enabled", 1))
    {
        active = EcRuntimeStatusActiveStatusInactive;
        error = ERROR_SERVICE_DOES_NOT_EXIST;
        message = L"The Windows Remote Management (WinRM) service is not available, so events cannot be collected.";
    }
    else
    {
        active = EcRuntimeStatusActiveStatusDisabled;
        error = 0;
        message = L"";
    }
    RegDeleteValueW(sub, L"RetryRequested");
    if (RegCreateKeyExW(sub, WEC_STATUS_KEY, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &state, NULL) == ERROR_SUCCESS)
    {
        if (ReadDword(state, L"Active", 0) != active)
            RegSetValueExW(state, L"Active", 0, REG_DWORD, (const BYTE *)&active, sizeof(active));
        current = ReadDword(state, L"LastError", 0xFFFFFFFF);
        if (current != error || !SameString(state, L"LastErrorMessage", message))
        {
            RegSetValueExW(state, L"LastError", 0, REG_DWORD, (const BYTE *)&error, sizeof(error));
            RegSetValueExW(state, L"LastErrorMessage", 0, REG_SZ, (const BYTE *)message, (DWORD)((wcslen(message) + 1) * sizeof(WCHAR)));
            if (error)
            {
                GetSystemTimeAsFileTime(&now);
                when = ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime;
                RegSetValueExW(state, L"LastErrorTime", 0, REG_QWORD, (const BYTE *)&when, sizeof(when));
            }
            else
                RegDeleteValueW(state, L"LastErrorTime");
        }
        RegCloseKey(state);
    }
    RegCloseKey(sub);
}

static void RefreshAll(HKEY Store)
{
    DWORD i, len;
    WCHAR name[WEC_NAME_MAX + 1];

    for (i = 0; ; i++)
    {
        len = ARRAYSIZE(name);
        if (RegEnumKeyExW(Store, i, name, &len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        Refresh(Store, name);
    }
}

VOID WINAPI WecServiceMain(DWORD Argc, LPWSTR *Argv)
{
    HKEY store = NULL;
    HANDLE change;
    HANDLE waits[2];
    LONG r;

    UNREFERENCED_PARAMETER(Argc);
    UNREFERENCED_PARAMETER(Argv);
    StatusHandle = RegisterServiceCtrlHandlerExW(L"Wecsvc", Control, NULL);
    if (!StatusHandle)
        return;
    Status.dwServiceType = SERVICE_WIN32_SHARE_PROCESS;
    SetState(SERVICE_START_PENDING, 0);
    StopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    change = CreateEventW(NULL, FALSE, FALSE, NULL);
    r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, WEC_STORE_KEY, 0, NULL, 0, KEY_READ | KEY_WRITE | KEY_NOTIFY, NULL, &store, NULL);
    if (!StopEvent || !change || r != ERROR_SUCCESS)
    {
        SetState(SERVICE_STOPPED, r != ERROR_SUCCESS ? (DWORD)r : GetLastError());
        return;
    }
    SetState(SERVICE_RUNNING, 0);
    waits[0] = StopEvent;
    waits[1] = change;
    for (;;)
    {
        RegNotifyChangeKeyValue(store, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, change, TRUE);
        RefreshAll(store);
        if (WaitForMultipleObjects(2, waits, FALSE, STATUS_POLL_MS) == WAIT_OBJECT_0)
            break;
    }
    RegCloseKey(store);
    CloseHandle(change);
    CloseHandle(StopEvent);
    SetState(SERVICE_STOPPED, 0);
}

BOOL WINAPI DllMain(HINSTANCE Instance, DWORD Reason, LPVOID Reserved)
{
    UNREFERENCED_PARAMETER(Reserved);
    if (Reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(Instance);
    return TRUE;
}
