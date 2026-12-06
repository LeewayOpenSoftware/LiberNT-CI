/*
 *  ReactOS Services
 *  Copyright (C) 2015 ReactOS Team
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, write to the Free Software Foundation, Inc.,
 *  51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */
/*
 * COPYRIGHT:        See COPYING in the top level directory
 * PROJECT:          ReactOS Services
 * FILE:             base/services/srvsvc/rpcserver.c
 * PURPOSE:          Server service
 * PROGRAMMER:       Eric Kohl
 */

/* INCLUDES *****************************************************************/

#include "precomp.h"

#include <sddl.h>
#include <lmapibuf.h>
#include <lmwksta.h>

#include "ndk/kefuncs.h"
#include "ndk/rtlfuncs.h"
#include "winerror.h"
#include "lmerr.h"

WINE_DEFAULT_DEBUG_CHANNEL(srvsvc);

/* FUNCTIONS *****************************************************************/

DWORD
WINAPI
RpcThreadRoutine(
    LPVOID lpParameter)
{
    RPC_STATUS Status;

    Status = RpcServerUseProtseqEpW(L"ncacn_np", 20, L"\\pipe\\srvsvc", NULL);
    if (Status != RPC_S_OK && Status != RPC_S_ALREADY_LISTENING)
    {
        ERR("RpcServerUseProtseqEpW() failed (Status %lx)\n", Status);
        return 0;
    }

    Status = RpcServerRegisterIf(srvsvc_v3_0_s_ifspec, NULL, NULL);
    if (Status != RPC_S_OK)
    {
        ERR("RpcServerRegisterIf() failed (Status %lx)\n", Status);
        return 0;
    }

    Status = RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, FALSE);
    if (Status != RPC_S_OK && Status != RPC_S_ALREADY_LISTENING)
    {
        ERR("RpcServerListen() failed (Status %lx)\n", Status);
    }

    return 0;
}


void __RPC_FAR * __RPC_USER midl_user_allocate(SIZE_T len)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len);
}


void __RPC_USER midl_user_free(void __RPC_FAR * ptr)
{
    HeapFree(GetProcessHeap(), 0, ptr);
}


void __RPC_USER SHARE_DEL_HANDLE_rundown(SHARE_DEL_HANDLE hClientHandle)
{
}


/*
 * Access control for the information the server service returns or changes, in the
 * Windows way: each object (file, session, connection, configuration, statistics)
 * has a security descriptor, read from
 *   HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\DefaultSecurity\<object>
 * when an administrator has tuned it, otherwise the built-in default below (the
 * Windows 11 26100 defaults, SDDL form), and the impersonated caller is checked
 * with AccessCheck. Policy, as on Windows: a descriptor that is missing or invalid
 * (wrong type, or offsets that do not fit its length) falls back to the built-in
 * default; a valid one is honoured as written, even a loosened one (a NULL DACL
 * included), because the administrator chose it. A caller that cannot be
 * impersonated or whose token cannot be opened (anonymous, unauthenticated
 * binding) is evaluated as ANONYMOUS LOGON, so the descriptor decides.
 * Rights: CC = user info get, DC = admin/power info get,
 * LC = admin configuration get, RP = set or close. A UAC-filtered administrator
 * and a network caller therefore do not get the administrative rights, while a
 * locally logged-on user gets the "local" ones.
 */
#define SRVSVC_RIGHT_USER_GET    0x0001  /* CC */
#define SRVSVC_RIGHT_ADMIN_GET   0x0002  /* DC */
#define SRVSVC_RIGHT_CONFIG_GET  0x0004  /* LC */
#define SRVSVC_RIGHT_SET         0x0010  /* RP */

typedef struct _SRVSVC_OBJECT
{
    PCWSTR ValueName;
    PCWSTR DefaultSddl;
} SRVSVC_OBJECT;

static const SRVSVC_OBJECT ObjFile =
    {L"SrvsvcFile",
     L"O:SYG:SYD:(A;;CCRPSDRCWDWO;;;BA)(A;;CCRPSDRCWDWO;;;SO)(A;;CCRPSDRCWDWO;;;PU)"};
static const SRVSVC_OBJECT ObjSession =
    {L"SrvsvcSessionInfo",
     L"O:SYG:SYD:(A;;CCDCRPSDRCWDWO;;;BA)(A;;CCDCRPSDRCWDWO;;;SO)(A;;CCDCRPSDRCWDWO;;;PU)"
     L"(A;;CC;;;IU)(A;;CC;;;SU)(A;;CC;;;S-1-5-3)"};
static const SRVSVC_OBJECT ObjConnection =
    {L"SrvsvcConnection",
     L"O:SYG:SYD:(A;;CCSDRCWDWO;;;BA)(A;;CCSDRCWDWO;;;SO)(A;;CC;;;PO)(A;;CC;;;PU)"};
static const SRVSVC_OBJECT ObjConfig =
    {L"SrvsvcConfigInfo",
     L"O:SYG:SYD:(A;;CCDCLCRPSDRCWDWO;;;BA)(A;;CCDCLCRPSDRCWDWO;;;SO)(A;;CCDCLCRPSDRCWDWO;;;SY)"
     L"(A;;CCDC;;;PU)(A;;CC;;;WD)(A;;CC;;;AN)"};
static const SRVSVC_OBJECT ObjStatistics =
    {L"SrvsvcStatisticsInfo",
     L"O:SYG:SYD:(A;;CCSDRCWDWO;;;BA)(A;;CCSDRCWDWO;;;SO)(A;;CC;;;S-1-2-0)"};

static const SRVSVC_OBJECT ObjTransport =
    {L"SrvsvcTransportEnum",
     L"O:SYG:SYD:(A;;CCDCLCRPSDRCWDWO;;;BA)(A;;CCDCLCRPSDRCWDWO;;;SO)(A;;CCDCLCRPSDRCWDWO;;;SY)"
     L"(A;;CCDC;;;PU)(A;;CC;;;AU)"};

static
PSECURITY_DESCRIPTOR
SrvsvcLoadDescriptor(
    const SRVSVC_OBJECT *Object)
{
    PSECURITY_DESCRIPTOR Descriptor = NULL;
    HKEY hKey;
    DWORD Type, Size = 0;

    /* An administrator-tuned descriptor wins when it is a valid binary descriptor. */
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\DefaultSecurity",
                      0, KEY_QUERY_VALUE, &hKey) == ERROR_SUCCESS)
    {
        if (RegQueryValueExW(hKey, Object->ValueName, NULL, &Type, NULL, &Size) == ERROR_SUCCESS &&
            Type == REG_BINARY && Size >= sizeof(SECURITY_DESCRIPTOR_RELATIVE) && Size <= 0x10000)
        {
            Descriptor = LocalAlloc(LMEM_FIXED, Size);
            if (Descriptor)
            {
                if (RegQueryValueExW(hKey, Object->ValueName, NULL, &Type, Descriptor, &Size) != ERROR_SUCCESS ||
                    !NT_SUCCESS(RtlValidRelativeSecurityDescriptor(Descriptor, Size, 0)))
                {
                    LocalFree(Descriptor);
                    Descriptor = NULL;
                }
            }
        }
        RegCloseKey(hKey);
    }

    if (!Descriptor &&
        !ConvertStringSecurityDescriptorToSecurityDescriptorW(Object->DefaultSddl, SDDL_REVISION_1,
                                                              &Descriptor, NULL))
    {
        Descriptor = NULL;
    }
    return Descriptor;
}

static
BOOL
SrvsvcCallerHasRights(
    const SRVSVC_OBJECT *Object,
    DWORD DesiredAccess)
{
    static const GENERIC_MAPPING Mapping = {STANDARD_RIGHTS_READ | SRVSVC_RIGHT_USER_GET,
                                            STANDARD_RIGHTS_WRITE | SRVSVC_RIGHT_SET,
                                            STANDARD_RIGHTS_EXECUTE | SRVSVC_RIGHT_ADMIN_GET,
                                            STANDARD_RIGHTS_REQUIRED | 0x001F};
    PSECURITY_DESCRIPTOR Descriptor;
    HANDLE hToken = NULL;
    PRIVILEGE_SET Privileges;
    DWORD PrivilegesLength = sizeof(Privileges), Granted = 0;
    BOOL Status = FALSE, Allowed = FALSE, Checked = FALSE;

    Descriptor = SrvsvcLoadDescriptor(Object);
    if (!Descriptor)
        return FALSE;

    if (RpcImpersonateClient(NULL) == RPC_S_OK)
    {
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hToken))
        {
            Checked = TRUE;
            if (AccessCheck(Descriptor, hToken, DesiredAccess, (PGENERIC_MAPPING)&Mapping,
                            &Privileges, &PrivilegesLength, &Granted, &Status) && Status)
                Allowed = TRUE;
            CloseHandle(hToken);
        }
        RpcRevertToSelf();
    }

    /* Anonymous or unauthenticated callers: let the descriptor decide for ANONYMOUS LOGON. */
    if (!Checked && ImpersonateAnonymousToken(GetCurrentThread()))
    {
        hToken = NULL;
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hToken))
        {
            Status = FALSE;
            if (AccessCheck(Descriptor, hToken, DesiredAccess, (PGENERIC_MAPPING)&Mapping,
                            &Privileges, &PrivilegesLength, &Granted, &Status) && Status)
                Allowed = TRUE;
            CloseHandle(hToken);
        }
        RevertToSelf();
    }

    LocalFree(Descriptor);
    return Allowed;
}

static
BOOL
SrvsvcCallerCanAccessFiles(VOID)
{
    return SrvsvcCallerHasRights(&ObjFile, SRVSVC_RIGHT_USER_GET);
}

static
BOOL
SrvsvcCallerCanCloseFiles(VOID)
{
    return SrvsvcCallerHasRights(&ObjFile, SRVSVC_RIGHT_SET);
}

/* Levels 0 and 10 are user information, the others administrative. */
static
BOOL
SrvsvcCallerCanAccessSessions(
    DWORD Level)
{
    return SrvsvcCallerHasRights(&ObjSession,
                                 (Level == 0 || Level == 10) ? SRVSVC_RIGHT_USER_GET : SRVSVC_RIGHT_ADMIN_GET);
}

static
BOOL
SrvsvcCallerCanAccessConnections(VOID)
{
    return SrvsvcCallerHasRights(&ObjConnection, SRVSVC_RIGHT_USER_GET);
}

/* 100 and 101 user information, 102 power information, anything else administrative. */
static
BOOL
SrvsvcCallerCanGetServerInfo(
    DWORD Level)
{
    DWORD Right = (Level == 100 || Level == 101) ? SRVSVC_RIGHT_USER_GET :
                  (Level == 102) ? SRVSVC_RIGHT_ADMIN_GET : SRVSVC_RIGHT_CONFIG_GET;

    return SrvsvcCallerHasRights(&ObjConfig, Right);
}

static
BOOL
SrvsvcCallerCanGetStatistics(VOID)
{
    return SrvsvcCallerHasRights(&ObjStatistics, SRVSVC_RIGHT_USER_GET);
}

static
BOOL
SrvsvcCallerCanSetServerInfo(VOID)
{
    return SrvsvcCallerHasRights(&ObjConfig, SRVSVC_RIGHT_SET);
}

static
BOOL
SrvsvcCallerCanEnumTransports(VOID)
{
    return SrvsvcCallerHasRights(&ObjTransport, SRVSVC_RIGHT_USER_GET);
}

/* midl_user_allocate copy of a wide string, NULL when the source is NULL or memory is short. */
static
PWSTR
SrvsvcDupString(
    PCWSTR Source)
{
    PWSTR Copy;
    SIZE_T Size;

    if (Source == NULL)
        return NULL;
    Size = (wcslen(Source) + 1) * sizeof(WCHAR);
    Copy = midl_user_allocate(Size);
    if (Copy != NULL)
        memcpy(Copy, Source, Size);
    return Copy;
}


/* Function 0 */
void
__stdcall
Opnum0NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}


/* Function 1 */
void
__stdcall
Opnum1NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}


/* Function 2 */
void
__stdcall
Opnum2NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}


/* Function 3 */
void
__stdcall
Opnum3NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}


/* Function 4 */
void
__stdcall
Opnum4NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}

/* Function 5 */
void
__stdcall
Opnum5NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}


/* Function 6 */
void
__stdcall
Opnum6NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}


/* Function 7 */
void
__stdcall
Opnum7NotUsedOnWire(void)
{
    UNIMPLEMENTED;
}


/* Function 8 */
NET_API_STATUS
__stdcall
NetrConnectionEnum(
    SRVSVC_HANDLE ServerName,
    WCHAR *Qualifier,
    LPCONNECT_ENUM_STRUCT InfoStruct,
    DWORD PreferedMaximumLength,
    DWORD *TotalEntries,
    DWORD *ResumeHandle)
{
    if (!SrvsvcCallerCanAccessConnections())
        return ERROR_ACCESS_DENIED;

    UNIMPLEMENTED;
    return 0;
}


/* Function 9 */
NET_API_STATUS
__stdcall
NetrFileEnum(
    SRVSVC_HANDLE ServerName,
    WCHAR *BasePath,
    WCHAR *UserName,
    PFILE_ENUM_STRUCT InfoStruct,
    DWORD PreferedMaximumLength,
    DWORD *TotalEntries,
    DWORD *ResumeHandle)
{
    if (!SrvsvcCallerCanAccessFiles())
        return ERROR_ACCESS_DENIED;

    UNIMPLEMENTED;
    return 0;
}


/* Function 10 */
NET_API_STATUS
__stdcall
NetrFileGetInfo(
    SRVSVC_HANDLE ServerName,
    DWORD FileId,
    DWORD Level,
    LPFILE_INFO InfoStruct)
{
    if (!SrvsvcCallerCanAccessFiles())
        return ERROR_ACCESS_DENIED;

    UNIMPLEMENTED;
    return 0;
}


/* Function 11 */
NET_API_STATUS
__stdcall
NetrFileClose(
    SRVSVC_HANDLE ServerName,
    DWORD FileId)
{
    if (!SrvsvcCallerCanCloseFiles())
        return ERROR_ACCESS_DENIED;

    UNIMPLEMENTED;
    return 0;
}


/* Function 12 */
NET_API_STATUS
__stdcall
NetrSessionEnum(
    SRVSVC_HANDLE ServerName,
    WCHAR *ClientName,
    WCHAR *UserName,
    PSESSION_ENUM_STRUCT InfoStruct,
    DWORD PreferedMaximumLength,
    DWORD *TotalEntries,
    DWORD *ResumeHandle)
{
    if (!InfoStruct)
        return ERROR_INVALID_PARAMETER;

    if (!SrvsvcCallerCanAccessSessions(InfoStruct->Level))
        return ERROR_ACCESS_DENIED;

    UNIMPLEMENTED;
    return 0;
}


/* Function 13 */
NET_API_STATUS
__stdcall
NetrSessionDel(
    SRVSVC_HANDLE ServerName,
    WCHAR *ClientName,
    WCHAR *UserName)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 14 */
NET_API_STATUS
__stdcall
NetrShareAdd(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    LPSHARE_INFO InfoStruct,
    DWORD *ParmErr)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 15 */
NET_API_STATUS
__stdcall
NetrShareEnum(
    SRVSVC_HANDLE ServerName,
    LPSHARE_ENUM_STRUCT InfoStruct,
    DWORD PreferedMaximumLength,
    DWORD *TotalEntries,
    DWORD *ResumeHandle)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 16 */
NET_API_STATUS
__stdcall
NetrShareGetInfo(
    SRVSVC_HANDLE ServerName,
    WCHAR *NetName,
    DWORD Level,
    LPSHARE_INFO InfoStruct)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 17 */
NET_API_STATUS
__stdcall
NetrShareSetInfo(
    SRVSVC_HANDLE ServerName,
    WCHAR *NetName,
    DWORD Level,
    LPSHARE_INFO ShareInfo,
    DWORD *ParmErr)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 18 */
NET_API_STATUS
__stdcall
NetrShareDel(
    SRVSVC_HANDLE ServerName,
    WCHAR *NetName,
    DWORD Reserved)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 19 */
NET_API_STATUS
__stdcall
NetrShareDelSticky(
    SRVSVC_HANDLE ServerName,
    WCHAR *NetName,
    DWORD Reserved)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 20 */
NET_API_STATUS
__stdcall
NetrShareCheck(
    SRVSVC_HANDLE ServerName,
    WCHAR *Device,
    DWORD *Type)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 21 */
NET_API_STATUS
__stdcall
NetrServerGetInfo(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    LPSERVER_INFO InfoStruct)
{
    WCHAR szComputerName[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD dwComputerNameLength;
    LPSERVER_INFO_100 pInfo100 = NULL;
    LPSERVER_INFO_101 pInfo101 = NULL;
    LPSERVER_INFO_102 pInfo102 = NULL;
    OSVERSIONINFOW VersionInfo;

    TRACE("NetrServerGetInfo(%p %lu %p)\n",
          ServerName, Level, InfoStruct);

    dwComputerNameLength = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(szComputerName, &dwComputerNameLength);
    dwComputerNameLength++; /* include NULL terminator */

    VersionInfo.dwOSVersionInfoSize = sizeof(VersionInfo);
    GetVersionExW(&VersionInfo);

    /* Levels 100 and 101 are public; 102 and above are administrative. */
    if (!SrvsvcCallerCanGetServerInfo(Level))
        return ERROR_ACCESS_DENIED;

    switch (Level)
    {
        case 100:
            pInfo100 = midl_user_allocate(sizeof(SERVER_INFO_100));
            if (pInfo100 == NULL)
                return ERROR_NOT_ENOUGH_MEMORY;

            pInfo100->sv100_name = midl_user_allocate(dwComputerNameLength * sizeof(WCHAR));
            if (pInfo100->sv100_name == NULL)
            {
                midl_user_free(pInfo100);
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            pInfo100->sv100_platform_id = PLATFORM_ID_NT;
            wcscpy(pInfo100->sv100_name, szComputerName);

            InfoStruct->ServerInfo100 = pInfo100;
            break;

        case 101:
            pInfo101 = midl_user_allocate(sizeof(SERVER_INFO_101));
            if (pInfo101 == NULL)
                return ERROR_NOT_ENOUGH_MEMORY;

            pInfo101->sv101_name = midl_user_allocate(dwComputerNameLength * sizeof(WCHAR));
            if (pInfo101->sv101_name == NULL)
            {
                midl_user_free(pInfo101);
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            pInfo101->sv101_platform_id = PLATFORM_ID_NT;
            wcscpy(pInfo101->sv101_name, szComputerName);

            pInfo101->sv101_version_major = VersionInfo.dwMajorVersion;
            pInfo101->sv101_version_minor = VersionInfo.dwMinorVersion;
            pInfo101->sv101_type = dwServiceBits | SV_TYPE_NT;
            pInfo101->sv101_comment = NULL; /* FIXME */

            InfoStruct->ServerInfo101 = pInfo101;
            break;

        case 102:
            pInfo102 = midl_user_allocate(sizeof(SERVER_INFO_102));
            if (pInfo102 == NULL)
                return ERROR_NOT_ENOUGH_MEMORY;

            pInfo102->sv102_name = midl_user_allocate(dwComputerNameLength * sizeof(WCHAR));
            if (pInfo102->sv102_name == NULL)
            {
                midl_user_free(pInfo102);
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            pInfo102->sv102_platform_id = PLATFORM_ID_NT;
            wcscpy(pInfo102->sv102_name, szComputerName);

            pInfo102->sv102_version_major = VersionInfo.dwMajorVersion;
            pInfo102->sv102_version_minor = VersionInfo.dwMinorVersion;
            pInfo102->sv102_type = dwServiceBits | SV_TYPE_NT;
            pInfo102->sv102_comment = NULL; /* FIXME */

            pInfo102->sv102_users = 0; /* FIXME */
            pInfo102->sv102_disc = 0; /* FIXME */
            pInfo102->sv102_hidden = SV_VISIBLE; /* FIXME */
            pInfo102->sv102_announce = 0; /* FIXME */
            pInfo102->sv102_anndelta = 0; /* FIXME */
            pInfo102->sv102_licenses = 0; /* FIXME */
            pInfo102->sv102_userpath = NULL; /* FIXME */

            InfoStruct->ServerInfo102 = pInfo102;
            break;

        default:
            FIXME("level %d unimplemented\n", Level);
            return ERROR_INVALID_LEVEL;
    }

    return NERR_Success;
}


/* Function 22 */
NET_API_STATUS
__stdcall
NetrServerSetInfo(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    LPSERVER_INFO ServerInfo,
    DWORD *ParmErr)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 23 */
NET_API_STATUS
__stdcall
NetrServerDiskEnum(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    DISK_ENUM_CONTAINER *DiskInfoStruct,
    DWORD PreferedMaximumLength,
    DWORD *TotalEntries,
    DWORD *ResumeHandle)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 24 */
NET_API_STATUS
__stdcall
NetrServerStatisticsGet(
    SRVSVC_HANDLE ServerName,
    WCHAR *Service,
    DWORD Level,
    DWORD Options,
    LPSTAT_SERVER_0 *InfoStruct)
{
    SYSTEM_TIMEOFDAY_INFORMATION TimeOfDayInfo;
    PSTAT_SERVER_0 pStatBuffer = NULL;
    NTSTATUS Status;

    if (!SrvsvcCallerCanGetStatistics())
        return ERROR_ACCESS_DENIED;

    TRACE("NetrServerStatisticsGet(%p %p %lu 0x%lx %p)\n",
          ServerName, Service, Level, Options, InfoStruct);

    if (Level != 0)
        return ERROR_INVALID_LEVEL;

    if (Options != 0)
        return ERROR_INVALID_PARAMETER;

    pStatBuffer = midl_user_allocate(sizeof(STAT_SERVER_0));
    if (pStatBuffer == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;

    ZeroMemory(pStatBuffer, sizeof(STAT_SERVER_0));

    /* Query the boot time */
    Status = NtQuerySystemInformation(SystemTimeOfDayInformation,
                                      &TimeOfDayInfo,
                                      sizeof(TimeOfDayInfo),
                                      NULL);
    if (NT_SUCCESS(Status))
    {
        ULONG Seconds = 0;
        if (RtlTimeToSecondsSince1970(&TimeOfDayInfo.BootTime, &Seconds))
        {
            pStatBuffer->sts0_start = Seconds;
        }
    }

    // FIXME: Return the actual statistcs data!

    *InfoStruct = pStatBuffer;

    return NERR_Success;
}


/* Function 25 */
NET_API_STATUS
__stdcall
NetrServerTransportAdd(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    LPSERVER_TRANSPORT_INFO_0 Buffer)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 26 */
NET_API_STATUS
__stdcall
NetrServerTransportEnum(
    SRVSVC_HANDLE ServerName,
    LPSERVER_XPORT_ENUM_STRUCT InfoStruct,
    DWORD PreferedMaximumLength,
    DWORD *TotalEntries,
    DWORD *ResumeHandle)
{
    PWKSTA_TRANSPORT_INFO_0 Transports = NULL;
    PSERVER_XPORT_INFO_0_CONTAINER Container;
    PSERVER_TRANSPORT_INFO_0 Entries = NULL;
    DWORD Read = 0, Total = 0, i;
    NET_API_STATUS Status;

    TRACE("NetrServerTransportEnum(%p %p %lu %p %p)\n",
          ServerName, InfoStruct, PreferedMaximumLength, TotalEntries, ResumeHandle);

    if (!SrvsvcCallerCanEnumTransports())
        return ERROR_ACCESS_DENIED;

    if (InfoStruct == NULL || TotalEntries == NULL)
        return ERROR_INVALID_PARAMETER;

    /* Level 0 is what net.exe and the netapi32 wrapper ask for; the others are not provided yet. */
    if (InfoStruct->Level != 0)
        return ERROR_INVALID_LEVEL;

    Container = InfoStruct->XportInfo.Level0;
    if (Container == NULL)
        return ERROR_INVALID_PARAMETER;

    /* The transports are the NetBIOS adapters, the same list the workstation side reports.
     * Stopgap: Windows takes this list from srv.sys; here it comes from the workstation
     * enumeration in netapi32, which fails if that cannot run. */
    Status = NetWkstaTransportEnum(NULL, 0, (LPBYTE *)&Transports, MAX_PREFERRED_LENGTH,
                                   &Read, &Total, NULL);
    if (Status == ERROR_NETWORK_UNREACHABLE)
    {
        /* No adapter: an empty list, not a failure. */
        Read = 0;
        Total = 0;
        Status = NERR_Success;
    }
    if (Status != NERR_Success && Status != ERROR_MORE_DATA)
        return Status;

    if (Read != 0)
    {
        Entries = midl_user_allocate(Read * sizeof(SERVER_TRANSPORT_INFO_0));
        if (Entries == NULL)
        {
            NetApiBufferFree(Transports);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        ZeroMemory(Entries, Read * sizeof(SERVER_TRANSPORT_INFO_0));

        for (i = 0; i < Read; i++)
        {
            Entries[i].svti0_numberofvcs = Transports[i].wkti0_number_of_vcs;
            Entries[i].svti0_transportname = SrvsvcDupString(Transports[i].wkti0_transport_name);
            Entries[i].svti0_networkaddress = SrvsvcDupString(Transports[i].wkti0_transport_address);

            /* As on Windows: the 16-byte NetBIOS server name, upper case, space padded, 0x20 suffix. */
            Entries[i].svti0_transportaddress = midl_user_allocate(16);
            if (Entries[i].svti0_transportaddress != NULL)
            {
                WCHAR szName[MAX_COMPUTERNAME_LENGTH + 1];
                DWORD dwLength = ARRAYSIZE(szName);
                DWORD j;

                memset(Entries[i].svti0_transportaddress, ' ', 16);
                if (GetComputerNameW(szName, &dwLength))
                {
                    for (j = 0; j < dwLength && j < 15; j++)
                    {
                        WCHAR ch = szName[j];

                        Entries[i].svti0_transportaddress[j] =
                            (ch >= L'a' && ch <= L'z') ? (unsigned char)(ch - L'a' + L'A') :
                            (ch < 0x80) ? (unsigned char)ch : '?';
                    }
                }
                Entries[i].svti0_transportaddresslength = 16;
            }

            if (Entries[i].svti0_transportname == NULL ||
                Entries[i].svti0_networkaddress == NULL ||
                Entries[i].svti0_transportaddress == NULL)
            {
                /* Out of memory: do not return a half-filled entry. Free what was copied. */
                DWORD k;

                for (k = 0; k <= i; k++)
                {
                    if (Entries[k].svti0_transportname) midl_user_free(Entries[k].svti0_transportname);
                    if (Entries[k].svti0_networkaddress) midl_user_free(Entries[k].svti0_networkaddress);
                    if (Entries[k].svti0_transportaddress) midl_user_free(Entries[k].svti0_transportaddress);
                }
                midl_user_free(Entries);
                NetApiBufferFree(Transports);
                return ERROR_NOT_ENOUGH_MEMORY;
            }
        }
    }

    NetApiBufferFree(Transports);

    Container->EntriesRead = Read;
    Container->Buffer = Entries;
    *TotalEntries = Total;
    if (ResumeHandle != NULL)
        *ResumeHandle = 0;

    return NERR_Success;
}


/* Function 27 */
NET_API_STATUS
__stdcall
NetrServerTransportDel(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    LPSERVER_TRANSPORT_INFO_0 Buffer)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 28 */
NET_API_STATUS
__stdcall
NetrRemoteTOD(
    SRVSVC_HANDLE ServerName,
    LPTIME_OF_DAY_INFO *BufferPtr)
{
    SYSTEMTIME SystemTime;
    LARGE_INTEGER Time;
    TIME_ZONE_INFORMATION TimeZoneInfo;
    DWORD TimeZoneId;
    LPTIME_OF_DAY_INFO lpTod;

    TRACE("NetrRemoteTOD(%p %p)\n", ServerName, BufferPtr);

    *BufferPtr = midl_user_allocate(sizeof(TIME_OF_DAY_INFO));
    if (*BufferPtr == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;

    lpTod = *BufferPtr;

    /* Set the seconds since 1970 */
    NtQuerySystemTime(&Time);
    RtlTimeToSecondsSince1970(&Time,
                              &lpTod->tod_elapsedt);

    /* Set the tick count */
    lpTod->tod_msecs = GetTickCount();

    /* Set the timezone */
    TimeZoneId = GetTimeZoneInformation(&TimeZoneInfo);

    switch (TimeZoneId)
    {
        case TIME_ZONE_ID_UNKNOWN:
            lpTod->tod_timezone = TimeZoneInfo.Bias;
            break;

        case TIME_ZONE_ID_STANDARD:
            lpTod->tod_timezone = TimeZoneInfo.Bias + TimeZoneInfo.StandardBias;
            break;

        case TIME_ZONE_ID_DAYLIGHT:
            lpTod->tod_timezone = TimeZoneInfo.Bias + TimeZoneInfo.DaylightBias;
            break;

        default:
            lpTod->tod_timezone = 0;
    }

    /* Set the ??? */
    lpTod->tod_tinterval = 310;

    /* Set the date and time */
    GetSystemTime(&SystemTime);
    lpTod->tod_hours = SystemTime.wHour;
    lpTod->tod_mins = SystemTime.wMinute;
    lpTod->tod_secs = SystemTime.wSecond;
    lpTod->tod_hunds = SystemTime.wMilliseconds / 10;
    lpTod->tod_day = SystemTime.wDay;
    lpTod->tod_month = SystemTime.wMonth;
    lpTod->tod_year = SystemTime.wYear;
    lpTod->tod_weekday = SystemTime.wDayOfWeek;

    return NERR_Success;
}


/* Function 29 - Not used on wire */
NET_API_STATUS
__stdcall
NetrServerSetServiceBits(
    SRVSVC_HANDLE ServerName,
    WCHAR *Transport,
    DWORD ServiceBits,
    DWORD UpdateImmediately)
{
    if (!SrvsvcCallerCanSetServerInfo())
        return ERROR_ACCESS_DENIED;

    FIXME("NetrServerSetServiceBits(%p %s %lx %lu)\n",
          ServerName, debugstr_w(Transport), ServiceBits, UpdateImmediately);

    /* FIXME: Support Transport */
    /* FIXME: Support UpdateImmdiately */

    dwServiceBits = ServiceBits;

    return NERR_Success;
}


/* Function 30 */
NET_API_STATUS
__stdcall
NetprPathType(
    SRVSVC_HANDLE ServerName,
    WCHAR *PathName,
    DWORD *PathType,
    DWORD Flags)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 31 */
NET_API_STATUS
__stdcall
NetprPathCanonicalize(
    SRVSVC_HANDLE ServerName,
    WCHAR *PathName,
    unsigned char *Outbuf,
    DWORD OutbufLen,
    WCHAR *Prefix,
    DWORD *PathType,
    DWORD Flags)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 32 */
long
__stdcall
NetprPathCompare(
    SRVSVC_HANDLE ServerName,
    WCHAR *PathName1,
    WCHAR *PathName2,
    DWORD PathType,
    DWORD Flags)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 33 */
NET_API_STATUS
__stdcall
NetprNameValidate(
    SRVSVC_HANDLE ServerName,
    WCHAR * Name,
    DWORD NameType,
    DWORD Flags)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 34 */
NET_API_STATUS
__stdcall
NetprNameCanonicalize(
    SRVSVC_HANDLE ServerName,
    WCHAR *Name,
    WCHAR *Outbuf,
    DWORD OutbufLen,
    DWORD NameType,
    DWORD Flags)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 35 */
long
__stdcall
NetprNameCompare(
    SRVSVC_HANDLE ServerName,
    WCHAR *Name1,
    WCHAR *Name2,
    DWORD NameType,
    DWORD Flags)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 36 */
NET_API_STATUS
__stdcall
NetrShareEnumSticky(
    SRVSVC_HANDLE ServerName,
    LPSHARE_ENUM_STRUCT InfoStruct,
    DWORD PreferedMaximumLength,
    DWORD *TotalEntries,
    DWORD *ResumeHandle)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 37 */
NET_API_STATUS
__stdcall
NetrShareDelStart(
    SRVSVC_HANDLE ServerName,
    WCHAR *NetName,
    DWORD Reserved,
    PSHARE_DEL_HANDLE ContextHandle)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 38 */
NET_API_STATUS
__stdcall
NetrShareDelCommit(
    PSHARE_DEL_HANDLE ContextHandle)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 39 */
DWORD
__stdcall
NetrpGetFileSecurity(
    SRVSVC_HANDLE ServerName,
    WCHAR *ShareName,
    WCHAR *lpFileName,
    SECURITY_INFORMATION RequestedInformation,
    PADT_SECURITY_DESCRIPTOR *SecurityDescriptor)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 40 */
DWORD
__stdcall
NetrpSetFileSecurity(
    SRVSVC_HANDLE ServerName,
    WCHAR *ShareName,
    WCHAR *lpFileName,
    SECURITY_INFORMATION SecurityInformation,
    PADT_SECURITY_DESCRIPTOR SecurityDescriptor)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 41 */
NET_API_STATUS
__stdcall
NetrServerTransportAddEx(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    LPTRANSPORT_INFO Buffer)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 42 - Not used on wire */
NET_API_STATUS
__stdcall
NetrServerSetServiceBitsEx(
    SRVSVC_HANDLE ServerName,
    WCHAR *EmulatedServer,
    WCHAR *Transport,
    DWORD ServiceBitsOfInterest,
    DWORD ServiceBits,
    DWORD UpdateImmediately)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 43 */
NET_API_STATUS
__stdcall
NetrDfsGetVersion(
    SRVSVC_HANDLE ServerName,
    DWORD *Version)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 44 */
NET_API_STATUS
__stdcall
NetrDfsCreateLocalPartition(
    SRVSVC_HANDLE ServerName,
    WCHAR *ShareName,
    GUID *EntryUid,
    WCHAR *EntryPrefix,
    WCHAR *ShortName,
    LPNET_DFS_ENTRY_ID_CONTAINER RelationInfo,
    int Force)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 45 */
NET_API_STATUS
__stdcall
NetrDfsDeleteLocalPartition(
    SRVSVC_HANDLE ServerName,
    GUID *Uid,
    WCHAR *Prefix)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 46 */
NET_API_STATUS
__stdcall
NetrDfsSetLocalVolumeState(
    SRVSVC_HANDLE ServerName,
    GUID *Uid,
    WCHAR *Prefix,
    unsigned long State)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 47 - Not used on wire */
NET_API_STATUS
__stdcall
NetrDfsSetServerInfo(void)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 48 */
NET_API_STATUS
__stdcall
NetrDfsCreateExitPoint(
    SRVSVC_HANDLE ServerName,
    GUID *Uid,
    WCHAR *Prefix,
    unsigned long Type,
    DWORD ShortPrefixLen,
    WCHAR *ShortPrefix)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 49 */
NET_API_STATUS
__stdcall
NetrDfsDeleteExitPoint(
    SRVSVC_HANDLE ServerName,
    GUID *Uid,
    WCHAR *Prefix,
    unsigned long Type)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 50 */
NET_API_STATUS
__stdcall
NetrDfsModifyPrefix(
    SRVSVC_HANDLE ServerName,
    GUID *Uid,
    WCHAR *Prefix)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 51 */
NET_API_STATUS
__stdcall
NetrDfsFixLocalVolume(
    SRVSVC_HANDLE ServerName,
    WCHAR *VolumeName,
    unsigned long EntryType,
    unsigned long ServiceType,
    WCHAR *StgId,
    GUID *EntryUid,
    WCHAR *EntryPrefix,
    LPNET_DFS_ENTRY_ID_CONTAINER RelationInfo,
    unsigned long CreateDisposition)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 52 */
NET_API_STATUS
__stdcall
NetrDfsManagerReportSiteInfo(
    SRVSVC_HANDLE ServerName,
    LPDFS_SITELIST_INFO *ppSiteInfo)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}


/* Function 53 */
NET_API_STATUS
__stdcall
NetrServerTransportDelEx(
    SRVSVC_HANDLE ServerName,
    DWORD Level,
    LPTRANSPORT_INFO Buffer)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

/* EOF */
