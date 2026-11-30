/*
 * PROJECT:     LiberNT
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Who may call the objects this process exports: the per-call COM access check
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include <stdarg.h>

#define COBJMACROS

#include "windef.h"
#include "winbase.h"
#include "winreg.h"
#include "objbase.h"
#include "rpcdcep.h"
#include "accctrl.h"
#include "aclapi.h"

#include "wine/debug.h"

#include "combase_private.h"

WINE_DEFAULT_DEBUG_CHANNEL(ole);

/* IAccessControl as given to CoInitializeSecurity with EOAC_ACCESS_CONTROL; only
 * IsAccessAllowed is called */
typedef struct access_control access_control;
typedef struct
{
    HRESULT (WINAPI *QueryInterface)(access_control *This, REFIID riid, void **ppv);
    ULONG (WINAPI *AddRef)(access_control *This);
    ULONG (WINAPI *Release)(access_control *This);
    void *GrantAccessRights;
    void *SetAccessRights;
    void *SetOwner;
    void *RevokeAccessRights;
    void *GetAllAccessRights;
    HRESULT (WINAPI *IsAccessAllowed)(access_control *This, TRUSTEEW *trustee, LPWSTR property,
                                      DWORD rights, BOOL *allowed);
} access_control_vtbl;
struct access_control { const access_control_vtbl *lpVtbl; };

static const IID IID_access_control = { 0xeedd23e0, 0x8410, 0x11ce, { 0xa1, 0xc3, 0x08, 0x00, 0x2b, 0x2b, 0x8d, 0x8f } };

#ifndef COM_RIGHTS_EXECUTE
#define COM_RIGHTS_EXECUTE         1
#define COM_RIGHTS_EXECUTE_LOCAL   2
#define COM_RIGHTS_EXECUTE_REMOTE  4
#define COM_RIGHTS_ACTIVATE_LOCAL  8
#define COM_RIGHTS_ACTIVATE_REMOTE 16
#endif

/* The access list is resolved as Windows does: the descriptor or IAccessControl given to
 * CoInitializeSecurity, or the AppID's AccessPermission, or the machine DefaultAccessPermission,
 * or the server identity and SYSTEM. A NULL descriptor given to CoInitializeSecurity means no
 * check. MachineAccessRestriction, when set, limits every list. */
enum access_mode
{
    ACCESS_UNSET,
    ACCESS_OPEN,
    ACCESS_CHECKED,
    ACCESS_CONTROL_OBJECT,
};

static enum access_mode access_mode;
static PSECURITY_DESCRIPTOR access_sd; /* self-relative, SELF replaced, labelled */
static access_control *access_object;  /* EOAC_ACCESS_CONTROL */
static PSECURITY_DESCRIPTOR access_limit; /* MachineAccessRestriction, unlabelled; NULL = none */

static CRITICAL_SECTION access_cs;
static CRITICAL_SECTION_DEBUG access_cs_debug =
{
    0, 0, &access_cs,
    { &access_cs_debug.ProcessLocksList, &access_cs_debug.ProcessLocksList },
      0, 0, { (DWORD_PTR)(__FILE__ ": access_cs") }
};
static CRITICAL_SECTION access_cs = { &access_cs_debug, -1, 0, 0, 0, 0 };

static const GENERIC_MAPPING access_mapping =
{
    COM_RIGHTS_EXECUTE,
    0,
    COM_RIGHTS_EXECUTE | COM_RIGHTS_EXECUTE_LOCAL | COM_RIGHTS_EXECUTE_REMOTE,
    COM_RIGHTS_EXECUTE | COM_RIGHTS_EXECUTE_LOCAL | COM_RIGHTS_EXECUTE_REMOTE |
        COM_RIGHTS_ACTIVATE_LOCAL | COM_RIGHTS_ACTIVATE_REMOTE,
};

static TOKEN_USER *process_user(void)
{
    TOKEN_USER *user = NULL;
    HANDLE token;
    DWORD size = 0;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return NULL;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    if (size && (user = malloc(size)) && !GetTokenInformation(token, TokenUser, user, size, &size))
    {
        free(user);
        user = NULL;
    }
    CloseHandle(token);
    return user;
}

static DWORD process_integrity(void)
{
    BYTE buffer[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    DWORD size, rid = SECURITY_MANDATORY_MEDIUM_RID;
    HANDLE token;
    PSID sid;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return rid;
    if (GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &size))
    {
        sid = ((TOKEN_MANDATORY_LABEL *)buffer)->Label.Sid;
        rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1);
    }
    CloseHandle(token);
    return rid;
}

static BOOL is_self_sid(PSID sid)
{
    static SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    SID_IDENTIFIER_AUTHORITY *auth;

    if (!IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 1)
        return FALSE;
    auth = GetSidIdentifierAuthority(sid);
    return !memcmp(auth, &nt, sizeof(nt)) && *GetSidSubAuthority(sid, 0) == SECURITY_PRINCIPAL_SELF_RID;
}

/* A copy of the DACL in which SELF names the server's user, as COM evaluates it */
static PACL copy_dacl(PACL dacl, PSID user)
{
    ACL_SIZE_INFORMATION info;
    DWORD size, i;
    PACL copy;

    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation))
        return NULL;
    size = info.AclBytesInUse + info.AceCount * GetLengthSid(user) + sizeof(ACL);
    if (!(copy = malloc(size)) || !InitializeAcl(copy, size, dacl->AclRevision))
    {
        free(copy);
        return NULL;
    }
    for (i = 0; i < info.AceCount; i++)
    {
        ACE_HEADER *ace;
        BOOL ok;

        if (!GetAce(dacl, i, (void **)&ace))
            break;
        if (ace->AceType == ACCESS_ALLOWED_ACE_TYPE &&
            is_self_sid(&((ACCESS_ALLOWED_ACE *)ace)->SidStart))
            ok = AddAccessAllowedAceEx(copy, dacl->AclRevision, ace->AceFlags, ((ACCESS_ALLOWED_ACE *)ace)->Mask, user);
        else if (ace->AceType == ACCESS_DENIED_ACE_TYPE &&
                 is_self_sid(&((ACCESS_DENIED_ACE *)ace)->SidStart))
            ok = AddAccessDeniedAceEx(copy, dacl->AclRevision, ace->AceFlags, ((ACCESS_DENIED_ACE *)ace)->Mask, user);
        else
            ok = AddAce(copy, dacl->AclRevision, MAXDWORD, ace, ace->AceSize);
        if (!ok)
        {
            free(copy);
            return NULL;
        }
    }
    return copy;
}

/* The mandatory label of the descriptor, or the COM default: callers below Medium (or below the
 * server, when the server itself runs lower) cannot call in */
static PACL label_sacl(PSECURITY_DESCRIPTOR sd)
{
    static SID_IDENTIFIER_AUTHORITY label_auth = { SECURITY_MANDATORY_LABEL_AUTHORITY };
    BOOL present = FALSE, defaulted;
    DWORD size = sizeof(ACL) + sizeof(SYSTEM_MANDATORY_LABEL_ACE) + SECURITY_MAX_SID_SIZE, i, rid;
    PACL sacl = NULL, copy;
    PSID sid;

    if (!(copy = malloc(size)) || !InitializeAcl(copy, size, ACL_REVISION))
    {
        free(copy);
        return NULL;
    }
    if (GetSecurityDescriptorSacl(sd, &present, &sacl, &defaulted) && present && sacl)
    {
        for (i = 0; i < sacl->AceCount; i++)
        {
            ACE_HEADER *ace;

            if (GetAce(sacl, i, (void **)&ace) && ace->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE &&
                !(ace->AceFlags & INHERIT_ONLY_ACE) && ace->AceSize <= size - sizeof(ACL))
            {
                if (AddAce(copy, ACL_REVISION, MAXDWORD, ace, ace->AceSize))
                    return copy;
            }
        }
    }
    rid = min(process_integrity(), SECURITY_MANDATORY_MEDIUM_RID);
    if (!AllocateAndInitializeSid(&label_auth, 1, rid, 0, 0, 0, 0, 0, 0, 0, &sid))
    {
        free(copy);
        return NULL;
    }
    if (!AddMandatoryAce(copy, ACL_REVISION, 0, SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP, sid))
    {
        free(copy);
        copy = NULL;
    }
    FreeSid(sid);
    return copy;
}

/* Turn a caller's descriptor into the self-relative one the check runs against */
static PSECURITY_DESCRIPTOR prepare_sd_ex(PSECURITY_DESCRIPTOR sd, BOOL label)
{
    SECURITY_DESCRIPTOR abs;
    PSECURITY_DESCRIPTOR result = NULL;
    BOOL present = FALSE, defaulted;
    PACL dacl = NULL, dacl_copy = NULL, sacl = NULL;
    TOKEN_USER *user;
    DWORD size = 0;

    if (!(user = process_user()))
        return NULL;
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted))
        goto done;
    if (present && dacl && !(dacl_copy = copy_dacl(dacl, user->User.Sid)))
        goto done;
    if (label && !(sacl = label_sacl(sd)))
        goto done;
    if (!InitializeSecurityDescriptor(&abs, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&abs, TRUE, dacl_copy, FALSE) ||
        (sacl && !SetSecurityDescriptorSacl(&abs, TRUE, sacl, FALSE)) ||
        !SetSecurityDescriptorOwner(&abs, user->User.Sid, FALSE) ||
        !SetSecurityDescriptorGroup(&abs, user->User.Sid, FALSE))
        goto done;
    MakeSelfRelativeSD(&abs, NULL, &size);
    if (size && (result = malloc(size)) && !MakeSelfRelativeSD(&abs, result, &size))
    {
        free(result);
        result = NULL;
    }
done:
    free(sacl);
    free(dacl_copy);
    free(user);
    return result;
}

static PSECURITY_DESCRIPTOR prepare_sd(PSECURITY_DESCRIPTOR sd)
{
    return prepare_sd_ex(sd, TRUE);
}

/* SELF, SYSTEM and Administrators may call, as the Windows machine default when no access
 * permission is configured. The Administrators entry matches only an enabled membership, so a
 * filtered token of another administrator is not let in by it. */
static PSECURITY_DESCRIPTOR builtin_sd(void)
{
    static SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    BYTE buffer[sizeof(ACL) + 3 * (sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE)];
    PACL dacl = (PACL)buffer;
    SECURITY_DESCRIPTOR sd;
    PSID self = NULL, system = NULL, admins = NULL;
    PSECURITY_DESCRIPTOR result = NULL;

    if (AllocateAndInitializeSid(&nt, 1, SECURITY_PRINCIPAL_SELF_RID, 0, 0, 0, 0, 0, 0, 0, &self) &&
        AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &system) &&
        AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &admins) &&
        InitializeAcl(dacl, sizeof(buffer), ACL_REVISION) &&
        AddAccessAllowedAce(dacl, ACL_REVISION, COM_RIGHTS_EXECUTE | COM_RIGHTS_EXECUTE_LOCAL, self) &&
        AddAccessAllowedAce(dacl, ACL_REVISION, COM_RIGHTS_EXECUTE | COM_RIGHTS_EXECUTE_LOCAL, system) &&
        AddAccessAllowedAce(dacl, ACL_REVISION, COM_RIGHTS_EXECUTE | COM_RIGHTS_EXECUTE_LOCAL, admins) &&
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
        SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE))
    {
        result = prepare_sd(&sd);
    }
    if (self) FreeSid(self);
    if (system) FreeSid(system);
    if (admins) FreeSid(admins);
    return result;
}

/* A REG_BINARY self-relative descriptor from HKLM, or NULL */
static PSECURITY_DESCRIPTOR registry_sd_ex(const WCHAR *path, const WCHAR *value, BOOL label)
{
    PSECURITY_DESCRIPTOR sd = NULL, result = NULL;
    DWORD type, size = 0;
    HKEY key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_QUERY_VALUE, &key))
        return NULL;
    if (!RegQueryValueExW(key, value, NULL, &type, NULL, &size) && type == REG_BINARY && size &&
        (sd = malloc(size)) && !RegQueryValueExW(key, value, NULL, &type, sd, &size) &&
        IsValidSecurityDescriptor(sd))
    {
        BOOL present = FALSE, defaulted;
        PACL dacl = NULL;

        /* NT semantics: no DACL, or a NULL one, lets everyone through */
        if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl)
            WARN("%s\\%s has no DACL; it allows every caller\n", debugstr_w(path), debugstr_w(value));
        result = prepare_sd_ex(sd, label);
    }
    else if (sd || size)
        WARN("%s\\%s is not a valid security descriptor\n", debugstr_w(path), debugstr_w(value));
    free(sd);
    RegCloseKey(key);
    return result;
}

static PSECURITY_DESCRIPTOR registry_sd(const WCHAR *path, const WCHAR *value)
{
    return registry_sd_ex(path, value, TRUE);
}

/* The AppID of this executable from HKLM, as the registry names it. HKLM\Software\Classes\AppID
 * and HKLM\Software\Microsoft\Ole are shared between the 64-bit and 32-bit views, so the
 * process's own view is read, without KEY_WOW64 flags and never through the merged HKCR. */
static BOOL exe_appid(WCHAR *appid, DWORD length)
{
    WCHAR module[MAX_PATH], path[MAX_PATH + 32], *exe;
    DWORD size = length * sizeof(WCHAR);

    if (!GetModuleFileNameW(NULL, module, ARRAY_SIZE(module)))
        return FALSE;
    exe = wcsrchr(module, '\\') ? wcsrchr(module, '\\') + 1 : module;
    swprintf(path, ARRAY_SIZE(path), L"Software\\Classes\\AppID\\%s", exe);
    return !RegGetValueW(HKEY_LOCAL_MACHINE, path, L"AppID", RRF_RT_REG_SZ, NULL, appid, &size);
}

static PSECURITY_DESCRIPTOR default_sd(const GUID *appid_guid)
{
    WCHAR appid[CHARS_IN_GUID], path[64];
    PSECURITY_DESCRIPTOR sd = NULL;
    BOOL have_appid;

    if (appid_guid)
        have_appid = StringFromGUID2(appid_guid, appid, ARRAY_SIZE(appid)) != 0;
    else
        have_appid = exe_appid(appid, ARRAY_SIZE(appid));
    if (have_appid)
    {
        swprintf(path, ARRAY_SIZE(path), L"Software\\Classes\\AppID\\%s", appid);
        sd = registry_sd(path, L"AccessPermission");
    }
    if (!sd)
        sd = registry_sd(L"Software\\Microsoft\\Ole", L"DefaultAccessPermission");
    if (!sd)
        sd = builtin_sd();
    if (!sd)
        ERR("no access descriptor could be built; calls into this process are refused\n");
    return sd;
}

/* Returns the object it replaced; the caller releases it once no COM lock is held */
static void *access_store(enum access_mode mode, PSECURITY_DESCRIPTOR sd, access_control *object)
{
    PSECURITY_DESCRIPTOR limit = mode == ACCESS_UNSET ? NULL :
            registry_sd_ex(L"Software\\Microsoft\\Ole", L"MachineAccessRestriction", FALSE);
    access_control *old_object;

    EnterCriticalSection(&access_cs);
    free(access_sd);
    free(access_limit);
    old_object = access_object;
    access_mode = mode;
    access_sd = sd;
    access_object = object;
    access_limit = limit;
    LeaveCriticalSection(&access_cs);
    return old_object;
}

void com_access_release(void *object)
{
    if (object)
        ((access_control *)object)->lpVtbl->Release(object);
}

/* Check and prepare what CoInitializeSecurity was given, before any lock is taken, so a list
 * that cannot be built fails the call instead of leaving the process refusing every caller.
 * With EOAC_ACCESS_CONTROL the caller's object is asked for IAccessControl here, so no foreign
 * code runs under a lock; *object is NULL when it has none (every call is then refused). With
 * EOAC_APPID, sd points to the AppID GUID, as documented. *prepared goes to com_access_set, or
 * to com_access_free when it is not taken. */
HRESULT com_access_validate(PSECURITY_DESCRIPTOR sd, DWORD capabilities, void **object,
                            PSECURITY_DESCRIPTOR *prepared)
{
    *object = NULL;
    *prepared = NULL;
    if (capabilities & EOAC_ACCESS_CONTROL)
    {
        if (!sd)
            return E_INVALIDARG;
        if (FAILED(IUnknown_QueryInterface((IUnknown *)sd, &IID_access_control, object)))
            *object = NULL;
        return S_OK;
    }
    if (capabilities & EOAC_APPID)
        *prepared = default_sd((const GUID *)sd);
    else if (!sd)
        return S_OK;
    else if (!IsValidSecurityDescriptor(sd))
        return E_INVALIDARG;
    else
        *prepared = prepare_sd(sd);
    return *prepared ? S_OK : E_OUTOFMEMORY;
}

void com_access_free(PSECURITY_DESCRIPTOR prepared)
{
    free(prepared);
}

/* CoInitializeSecurity succeeded: take its access settings, the object and the list from
 * com_access_validate. Returns the object replaced, for com_access_release. */
void *com_access_set(PSECURITY_DESCRIPTOR sd, DWORD capabilities, void *object, PSECURITY_DESCRIPTOR prepared)
{
    if (capabilities & EOAC_ACCESS_CONTROL)
    {
        if (!object)
        {
            ERR("EOAC_ACCESS_CONTROL without an IAccessControl; calls into this process are refused\n");
            return access_store(ACCESS_CHECKED, NULL, NULL);
        }
        return access_store(ACCESS_CONTROL_OBJECT, NULL, object);
    }
    if (!sd && !(capabilities & EOAC_APPID))
        return access_store(ACCESS_OPEN, NULL, NULL);
    return access_store(ACCESS_CHECKED, prepared, NULL);
}

/* COM security was initialized implicitly. If no list can be built now, the state stays unset
 * and the next call tries again; that call is refused meanwhile. */
void *com_access_set_default(void)
{
    PSECURITY_DESCRIPTOR sd = default_sd(NULL);

    return access_store(sd ? ACCESS_CHECKED : ACCESS_UNSET, sd, NULL);
}

void *com_access_reset(void)
{
    return access_store(ACCESS_UNSET, NULL, NULL);
}

static DWORD token_integrity(HANDLE token)
{
    BYTE buffer[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    DWORD size;
    PSID sid;

    if (!GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &size))
        return 0;
    sid = ((TOKEN_MANDATORY_LABEL *)buffer)->Label.Sid;
    return *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1);
}

/* IAccessControl decides for the caller's user SID only, so a grant made to a group does not
 * reach its members (refused, not allowed); the COM default label still applies first */
static BOOL object_allows(access_control *object, HANDLE token)
{
    TOKEN_USER *user = NULL;
    DWORD size = 0;
    BOOL allowed = FALSE;
    TRUSTEEW trustee;

    if (token_integrity(token) < min(process_integrity(), SECURITY_MANDATORY_MEDIUM_RID))
        return FALSE;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    if (size && (user = malloc(size)) && GetTokenInformation(token, TokenUser, user, size, &size))
    {
        BuildTrusteeWithSidW(&trustee, user->User.Sid);
        if (FAILED(object->lpVtbl->IsAccessAllowed(object, &trustee, NULL, COM_RIGHTS_EXECUTE, &allowed)))
            allowed = FALSE;
    }
    free(user);
    return allowed;
}

static BOOL sd_allows(PSECURITY_DESCRIPTOR sd, HANDLE token)
{
    PRIVILEGE_SET privileges;
    DWORD privileges_size = sizeof(privileges), granted = 0;
    BOOL status = FALSE;

    return AccessCheck(sd, token, COM_RIGHTS_EXECUTE, (GENERIC_MAPPING *)&access_mapping, &privileges,
                       &privileges_size, &granted, &status) && status;
}

/* E_ACCESSDENIED unless the caller of the current RPC call passes the access list */
HRESULT com_access_check(RPC_BINDING_HANDLE binding)
{
    access_control *object = NULL;
    HANDLE token = NULL;
    HRESULT hr = E_ACCESSDENIED;
    ULONG pid;

    /* A call between apartments of this process is not checked, whoever the thread impersonates */
    if (I_RpcBindingInqLocalClientPID(binding, &pid) == RPC_S_OK && pid == GetCurrentProcessId())
        return S_OK;

    EnterCriticalSection(&access_cs);
    if (access_mode == ACCESS_UNSET && (access_sd = default_sd(NULL)))
    {
        access_mode = ACCESS_CHECKED;
        access_limit = registry_sd_ex(L"Software\\Microsoft\\Ole", L"MachineAccessRestriction", FALSE);
    }
    if (access_mode == ACCESS_UNSET)
    {
        LeaveCriticalSection(&access_cs);
        return E_ACCESSDENIED;
    }
    if (access_mode == ACCESS_OPEN && !access_limit)
    {
        LeaveCriticalSection(&access_cs);
        return S_OK;
    }
    LeaveCriticalSection(&access_cs);

    if (RpcImpersonateClient(binding) != RPC_S_OK)
    {
        WARN("cannot identify the caller; call refused\n");
        return E_ACCESSDENIED;
    }
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token))
        token = NULL;
    RpcRevertToSelf();
    if (!token)
        return E_ACCESSDENIED;

    EnterCriticalSection(&access_cs);
    /* MachineAccessRestriction is the outer limit for every list */
    if (access_limit && !sd_allows(access_limit, token))
        hr = E_ACCESSDENIED;
    else if (access_mode == ACCESS_OPEN)
        hr = S_OK;
    else if (access_mode == ACCESS_CONTROL_OBJECT && access_object)
    {
        object = access_object;
        object->lpVtbl->AddRef(object);
    }
    else if (access_sd && sd_allows(access_sd, token))
        hr = S_OK;
    LeaveCriticalSection(&access_cs);

    /* The object is called outside the lock */
    if (object)
    {
        hr = object_allows(object, token) ? S_OK : E_ACCESSDENIED;
        object->lpVtbl->Release(object);
    }
    CloseHandle(token);

    if (hr != S_OK)
        TRACE("caller refused by the access list\n");
    return hr;
}
