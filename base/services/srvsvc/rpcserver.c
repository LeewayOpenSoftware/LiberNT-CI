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
 * Access control for the information the server service returns or changes.
 * The lists mirror the Windows LanmanServer DefaultSecurity descriptors, one per
 * object (file, session, connection, configuration, statistics). Membership is
 * checked on the impersonated token with CheckTokenMembership, which counts only
 * enabled groups: a UAC-filtered administrator and a network caller do not get
 * the administrative rights, a locally logged-on user gets the "local" ones.
 */
typedef struct _SRVSVC_SID
{
    SID_IDENTIFIER_AUTHORITY Authority;
    BYTE SubAuthorityCount;
    DWORD SubAuthority[2];
} SRVSVC_SID;

#define SRVSVC_NT_AUTH {SECURITY_NT_AUTHORITY}
static const SRVSVC_SID SidAdmins = {SRVSVC_NT_AUTH, 2, {SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS}};
static const SRVSVC_SID SidServerOps = {SRVSVC_NT_AUTH, 2, {SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_SYSTEM_OPS}};
static const SRVSVC_SID SidPrintOps = {SRVSVC_NT_AUTH, 2, {SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_PRINT_OPS}};
static const SRVSVC_SID SidPowerUsers = {SRVSVC_NT_AUTH, 2, {SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_POWER_USERS}};
static const SRVSVC_SID SidSystem = {SRVSVC_NT_AUTH, 1, {SECURITY_LOCAL_SYSTEM_RID, 0}};
static const SRVSVC_SID SidInteractive = {SRVSVC_NT_AUTH, 1, {SECURITY_INTERACTIVE_RID, 0}};
static const SRVSVC_SID SidService = {SRVSVC_NT_AUTH, 1, {SECURITY_SERVICE_RID, 0}};
static const SRVSVC_SID SidBatch = {SRVSVC_NT_AUTH, 1, {SECURITY_BATCH_RID, 0}};
static const SRVSVC_SID SidLocal = {{SECURITY_LOCAL_SID_AUTHORITY}, 1, {SECURITY_LOCAL_RID, 0}};

static
BOOL
SrvsvcCallerInSids(
    const SRVSVC_SID *const *Sids,
    ULONG Count)
{
    BOOL Allowed = FALSE;
    ULONG i;

    if (RpcImpersonateClient(NULL) != RPC_S_OK)
        return FALSE;

    for (i = 0; i < Count && !Allowed; i++)
    {
        PSID Sid = NULL;
        SID_IDENTIFIER_AUTHORITY Authority = Sids[i]->Authority;
        DWORD Sub0 = Sids[i]->SubAuthority[0];
        DWORD Sub1 = Sids[i]->SubAuthority[1];

        if (AllocateAndInitializeSid(&Authority, Sids[i]->SubAuthorityCount, Sub0, Sub1,
                                     0, 0, 0, 0, 0, 0, &Sid))
        {
            BOOL IsMember = FALSE;

            if (CheckTokenMembership(NULL, Sid, &IsMember) && IsMember)
                Allowed = TRUE;
            FreeSid(Sid);
        }
    }

    RpcRevertToSelf();
    return Allowed;
}

/* SrvsvcFile: Administrators, Server Operators, Power Users */
static
BOOL
SrvsvcCallerCanAccessFiles(VOID)
{
    const SRVSVC_SID *Sids[] = {&SidAdmins, &SidServerOps, &SidPowerUsers};

    return SrvsvcCallerInSids(Sids, ARRAYSIZE(Sids));
}

/* SrvsvcSessionInfo: levels 0 and 10 also allow interactive, service and batch callers */
static
BOOL
SrvsvcCallerCanAccessSessions(
    DWORD Level)
{
    const SRVSVC_SID *Sids[] = {&SidAdmins, &SidServerOps, &SidPowerUsers,
                                &SidInteractive, &SidService, &SidBatch};

    return SrvsvcCallerInSids(Sids, (Level == 0 || Level == 10) ? ARRAYSIZE(Sids) : 3);
}

/* SrvsvcConnection: Administrators, Server Operators, Print Operators, Power Users */
static
BOOL
SrvsvcCallerCanAccessConnections(VOID)
{
    const SRVSVC_SID *Sids[] = {&SidAdmins, &SidServerOps, &SidPrintOps, &SidPowerUsers};

    return SrvsvcCallerInSids(Sids, ARRAYSIZE(Sids));
}

/* SrvsvcConfigInfo: 100 and 101 are public, 102 adds Power Users, the rest is administrative */
static
BOOL
SrvsvcCallerCanGetServerInfo(
    DWORD Level)
{
    const SRVSVC_SID *Sids[] = {&SidAdmins, &SidServerOps, &SidSystem, &SidPowerUsers};

    if (Level == 100 || Level == 101)
        return TRUE;
    return SrvsvcCallerInSids(Sids, (Level == 102) ? ARRAYSIZE(Sids) : 3);
}

/* SrvsvcStatisticsInfo: Administrators, Server Operators and any local logon */
static
BOOL
SrvsvcCallerCanGetStatistics(VOID)
{
    const SRVSVC_SID *Sids[] = {&SidAdmins, &SidServerOps, &SidLocal};

    return SrvsvcCallerInSids(Sids, ARRAYSIZE(Sids));
}

/* SrvsvcConfigInfo (set): Administrators, Server Operators, SYSTEM */
static
BOOL
SrvsvcCallerCanSetServerInfo(VOID)
{
    const SRVSVC_SID *Sids[] = {&SidAdmins, &SidServerOps, &SidSystem};

    return SrvsvcCallerInSids(Sids, ARRAYSIZE(Sids));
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
    if (!SrvsvcCallerCanAccessFiles())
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
    LPSERVER_INFO *InfoStruct)
{
    WCHAR szComputerName[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD dwComputerNameLength;
    PSERVER_INFO pServerInfo = NULL;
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
            pServerInfo = midl_user_allocate(sizeof(SERVER_INFO_100));
            if (pServerInfo == NULL)
                return ERROR_NOT_ENOUGH_MEMORY;

            pServerInfo->ServerInfo100.sv100_name = midl_user_allocate(dwComputerNameLength * sizeof(WCHAR));
            if (pServerInfo->ServerInfo100.sv100_name == NULL)
            {
                midl_user_free(pServerInfo);
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            pServerInfo->ServerInfo100.sv100_platform_id = PLATFORM_ID_NT;
            wcscpy(pServerInfo->ServerInfo100.sv100_name, szComputerName);

            *InfoStruct = pServerInfo;
            break;

        case 101:
            pServerInfo = midl_user_allocate(sizeof(SERVER_INFO_101));
            if (pServerInfo == NULL)
                return ERROR_NOT_ENOUGH_MEMORY;

            pServerInfo->ServerInfo101.sv101_name = midl_user_allocate(dwComputerNameLength * sizeof(WCHAR));
            if (pServerInfo->ServerInfo101.sv101_name == NULL)
            {
                midl_user_free(pServerInfo);
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            pServerInfo->ServerInfo101.sv101_platform_id = PLATFORM_ID_NT;
            wcscpy(pServerInfo->ServerInfo101.sv101_name, szComputerName);

            pServerInfo->ServerInfo101.sv101_version_major = VersionInfo.dwMajorVersion;
            pServerInfo->ServerInfo101.sv101_version_minor = VersionInfo.dwMinorVersion;
            pServerInfo->ServerInfo101.sv101_type = dwServiceBits | SV_TYPE_NT;
            pServerInfo->ServerInfo101.sv101_comment = NULL; /* FIXME */

            *InfoStruct = pServerInfo;
            break;

        case 102:
            pServerInfo = midl_user_allocate(sizeof(SERVER_INFO_102));
            if (pServerInfo == NULL)
                return ERROR_NOT_ENOUGH_MEMORY;

            pServerInfo->ServerInfo102.sv102_name = midl_user_allocate(dwComputerNameLength * sizeof(WCHAR));
            if (pServerInfo->ServerInfo102.sv102_name == NULL)
            {
                midl_user_free(pServerInfo);
                return ERROR_NOT_ENOUGH_MEMORY;
            }

            pServerInfo->ServerInfo102.sv102_platform_id = PLATFORM_ID_NT;
            wcscpy(pServerInfo->ServerInfo102.sv102_name, szComputerName);

            pServerInfo->ServerInfo102.sv102_version_major = VersionInfo.dwMajorVersion;
            pServerInfo->ServerInfo102.sv102_version_minor = VersionInfo.dwMinorVersion;
            pServerInfo->ServerInfo102.sv102_type = dwServiceBits | SV_TYPE_NT;
            pServerInfo->ServerInfo102.sv102_comment = NULL; /* FIXME */

            pServerInfo->ServerInfo102.sv102_users = 0; /* FIXME */
            pServerInfo->ServerInfo102.sv102_disc = 0; /* FIXME */
            pServerInfo->ServerInfo102.sv102_hidden = SV_VISIBLE; /* FIXME */
            pServerInfo->ServerInfo102.sv102_announce = 0; /* FIXME */
            pServerInfo->ServerInfo102.sv102_anndelta = 0; /* FIXME */
            pServerInfo->ServerInfo102.sv102_licenses = 0; /* FIXME */
            pServerInfo->ServerInfo102.sv102_userpath = NULL; /* FIXME */

            *InfoStruct = pServerInfo;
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
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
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
