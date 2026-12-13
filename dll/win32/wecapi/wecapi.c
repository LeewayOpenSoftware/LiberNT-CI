/*
 * PROJECT:     LiberNT Event Collector API
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Subscription store behind the Ec* functions of wecapi.dll
 * COPYRIGHT:   Copyright 2026 LeewayOpenSoftware
 */

#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <winerror.h>
#include <evcoll.h>
#include <wecstore.h>
#include <stdlib.h>
#include <wchar.h>

#define KIND_ENUM 1
#define KIND_SUB 2
#define KIND_ARRAY 3
#define SRC_PROPS 4

typedef struct _PROP
{
    BOOL Set;
    union { BOOL Bool; UINT32 U32; ULONGLONG Time; } Val;
    LPWSTR Str;
} PROP;

typedef struct _SOURCE
{
    PROP P[SRC_PROPS];
} SOURCE;

typedef struct _OBJ
{
    struct _OBJ *Next;
    DWORD Kind;
    struct _OBJ *Owner;
    WCHAR Name[WEC_NAME_MAX + 1];
    DWORD Access;
    DWORD Index;
    BOOL Existing;
    PROP P[EcSubscriptionPropertyIdEND];
    SOURCE *Src;
    DWORD SrcCount;
} OBJ;

static const struct { LPCWSTR Name; DWORD Type; } Props[EcSubscriptionPropertyIdEND] =
{
    { L"Enabled", EcVarTypeBoolean },
    { L"", EcVarObjectArrayPropertyHandle },
    { L"Address", EcVarTypeString },
    { L"Enabled", EcVarTypeBoolean },
    { L"UserName", EcVarTypeString },
    { L"Password", EcVarTypeString },
    { L"Description", EcVarTypeString },
    { L"Uri", EcVarTypeString },
    { L"ConfigurationMode", EcVarTypeUInt32 },
    { L"Expires", EcVarTypeDateTime },
    { L"Query", EcVarTypeString },
    { L"TransportName", EcVarTypeString },
    { L"TransportPort", EcVarTypeUInt32 },
    { L"DeliveryMode", EcVarTypeUInt32 },
    { L"DeliveryMaxItems", EcVarTypeUInt32 },
    { L"DeliveryMaxLatencyTime", EcVarTypeUInt32 },
    { L"HeartbeatInterval", EcVarTypeUInt32 },
    { L"Locale", EcVarTypeString },
    { L"ContentFormat", EcVarTypeUInt32 },
    { L"LogFile", EcVarTypeString },
    { L"PublisherName", EcVarTypeString },
    { L"CredentialsType", EcVarTypeUInt32 },
    { L"CommonUserName", EcVarTypeString },
    { L"CommonPassword", EcVarTypeString },
    { L"HostName", EcVarTypeString },
    { L"ReadExistingEvents", EcVarTypeBoolean },
    { L"Dialect", EcVarTypeString },
    { L"SubscriptionType", EcVarTypeUInt32 },
    { L"AllowedIssuerCAs", EcVarTypeString },
    { L"AllowedSubjects", EcVarTypeString },
    { L"DeniedSubjects", EcVarTypeString },
    { L"AllowedSourceDomainComputers", EcVarTypeString },
};

static CRITICAL_SECTION Lock;
static OBJ *Objects;

static BOOL Fail(DWORD Error)
{
    SetLastError(Error);
    return FALSE;
}

static BOOL IsPassword(DWORD Id, BOOL Source)
{
    return Source ? Id == EcSubscriptionEventSourcePassword : Id == EcSubscriptionCommonPassword;
}

static OBJ *Find(HANDLE Handle, DWORD Kind)
{
    OBJ *o;

    for (o = Objects; o; o = o->Next)
        if (o == (OBJ *)Handle && o->Kind == Kind)
            return o;
    return NULL;
}

static HANDLE Add(DWORD Kind)
{
    OBJ *o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*o));

    if (!o)
    {
        SetLastError(ERROR_OUTOFMEMORY);
        return NULL;
    }
    o->Kind = Kind;
    EnterCriticalSection(&Lock);
    o->Next = Objects;
    Objects = o;
    LeaveCriticalSection(&Lock);
    return o;
}

static void FreeProp(PROP *p)
{
    HeapFree(GetProcessHeap(), 0, p->Str);
    p->Str = NULL;
    p->Set = FALSE;
}

static void FreeSources(OBJ *o)
{
    DWORD i, j;

    for (i = 0; i < o->SrcCount; i++)
        for (j = 0; j < SRC_PROPS; j++)
            FreeProp(&o->Src[i].P[j]);
    HeapFree(GetProcessHeap(), 0, o->Src);
    o->Src = NULL;
    o->SrcCount = 0;
}

static void Release(OBJ *o)
{
    OBJ **pp;
    DWORD i;

    EnterCriticalSection(&Lock);
    for (pp = &Objects; *pp; pp = &(*pp)->Next)
    {
        if (*pp == o)
        {
            *pp = o->Next;
            break;
        }
    }
    LeaveCriticalSection(&Lock);
    if (o->Kind == KIND_SUB)
    {
        for (i = 0; i < EcSubscriptionPropertyIdEND; i++)
            FreeProp(&o->P[i]);
        FreeSources(o);
    }
    HeapFree(GetProcessHeap(), 0, o);
}

static BOOL NameOk(LPCWSTR Name)
{
    SIZE_T n;

    if (!Name || !*Name)
        return FALSE;
    n = wcslen(Name);
    return n <= WEC_NAME_MAX && !wcschr(Name, L'\\') && !wcschr(Name, L'/');
}

static LONG OpenStore(REGSAM Access, BOOL Create, HKEY *Key)
{
    if (Create)
        return RegCreateKeyExW(HKEY_LOCAL_MACHINE, WEC_STORE_KEY, 0, NULL, 0, Access, NULL, Key, NULL);
    return RegOpenKeyExW(HKEY_LOCAL_MACHINE, WEC_STORE_KEY, 0, Access, Key);
}

static BOOL SetStr(PROP *p, LPCWSTR s)
{
    LPWSTR copy = HeapAlloc(GetProcessHeap(), 0, (wcslen(s) + 1) * sizeof(WCHAR));

    if (!copy)
        return FALSE;
    wcscpy(copy, s);
    HeapFree(GetProcessHeap(), 0, p->Str);
    p->Str = copy;
    p->Set = TRUE;
    return TRUE;
}

static void ReadProp(HKEY Key, LPCWSTR Name, DWORD Type, PROP *p)
{
    DWORD t, size = 0;
    LONG r;

    if (RegQueryValueExW(Key, Name, NULL, &t, NULL, &size) != ERROR_SUCCESS)
        return;
    if (Type == EcVarTypeString && t == REG_SZ)
    {
        LPWSTR buf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size + sizeof(WCHAR));

        if (!buf)
            return;
        r = RegQueryValueExW(Key, Name, NULL, NULL, (LPBYTE)buf, &size);
        if (r == ERROR_SUCCESS)
        {
            p->Str = buf;
            p->Set = TRUE;
        }
        else
            HeapFree(GetProcessHeap(), 0, buf);
    }
    else if ((Type == EcVarTypeBoolean || Type == EcVarTypeUInt32) && t == REG_DWORD)
    {
        DWORD v = 0;

        size = sizeof(v);
        if (RegQueryValueExW(Key, Name, NULL, NULL, (LPBYTE)&v, &size) == ERROR_SUCCESS)
        {
            p->Val.U32 = v;
            p->Set = TRUE;
        }
    }
    else if (Type == EcVarTypeDateTime && t == REG_QWORD)
    {
        ULONGLONG v = 0;

        size = sizeof(v);
        if (RegQueryValueExW(Key, Name, NULL, NULL, (LPBYTE)&v, &size) == ERROR_SUCCESS)
        {
            p->Val.Time = v;
            p->Set = TRUE;
        }
    }
}

static void WriteProp(HKEY Key, LPCWSTR Name, DWORD Type, const PROP *p)
{
    if (!p->Set)
    {
        RegDeleteValueW(Key, Name);
        return;
    }
    if (Type == EcVarTypeString)
        RegSetValueExW(Key, Name, 0, REG_SZ, (const BYTE *)p->Str, (DWORD)((wcslen(p->Str) + 1) * sizeof(WCHAR)));
    else if (Type == EcVarTypeDateTime)
        RegSetValueExW(Key, Name, 0, REG_QWORD, (const BYTE *)&p->Val.Time, sizeof(p->Val.Time));
    else
        RegSetValueExW(Key, Name, 0, REG_DWORD, (const BYTE *)&p->Val.U32, sizeof(DWORD));
}

static BOOL Load(OBJ *o)
{
    HKEY store, key, sources;
    DWORD i, n = 0, len;
    WCHAR name[WEC_NAME_MAX + 1];

    if (OpenStore(KEY_READ, FALSE, &store) != ERROR_SUCCESS)
        return FALSE;
    if (RegOpenKeyExW(store, o->Name, 0, KEY_READ, &key) != ERROR_SUCCESS)
    {
        RegCloseKey(store);
        return FALSE;
    }
    for (i = 0; i < EcSubscriptionPropertyIdEND; i++)
        if (i != EcSubscriptionEventSources && (i < EcSubscriptionEventSourceAddress || i > EcSubscriptionEventSourcePassword))
            ReadProp(key, Props[i].Name, Props[i].Type, &o->P[i]);
    if (RegOpenKeyExW(key, WEC_SOURCES_KEY, 0, KEY_READ, &sources) == ERROR_SUCCESS)
    {
        RegQueryInfoKeyW(sources, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        o->Src = n ? HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n * sizeof(SOURCE)) : NULL;
        for (i = 0; o->Src && i < n; i++)
        {
            HKEY s;

            len = ARRAYSIZE(name);
            if (RegEnumKeyExW(sources, i, name, &len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            SetStr(&o->Src[i].P[0], name);
            o->SrcCount = i + 1;
            if (RegOpenKeyExW(sources, name, 0, KEY_READ, &s) == ERROR_SUCCESS)
            {
                ReadProp(s, L"Enabled", EcVarTypeBoolean, &o->Src[i].P[1]);
                ReadProp(s, L"UserName", EcVarTypeString, &o->Src[i].P[2]);
                RegCloseKey(s);
            }
        }
        RegCloseKey(sources);
    }
    RegCloseKey(key);
    RegCloseKey(store);
    return TRUE;
}

static BOOL Store(OBJ *o)
{
    HKEY store, key, sources;
    DWORD i;
    LONG r;

    r = OpenStore(KEY_READ | KEY_WRITE, TRUE, &store);
    if (r != ERROR_SUCCESS)
        return Fail(r);
    r = RegCreateKeyExW(store, o->Name, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &key, NULL);
    RegCloseKey(store);
    if (r != ERROR_SUCCESS)
        return Fail(r);
    for (i = 0; i < EcSubscriptionPropertyIdEND; i++)
        if (i != EcSubscriptionEventSources && (i < EcSubscriptionEventSourceAddress || i > EcSubscriptionEventSourcePassword) && !IsPassword(i, FALSE))
            WriteProp(key, Props[i].Name, Props[i].Type, &o->P[i]);
    RegDeleteTreeW(key, WEC_SOURCES_KEY);
    r = RegCreateKeyExW(key, WEC_SOURCES_KEY, 0, NULL, 0, KEY_WRITE, NULL, &sources, NULL);
    for (i = 0; r == ERROR_SUCCESS && i < o->SrcCount; i++)
    {
        HKEY s;

        if (!o->Src[i].P[0].Set || !*o->Src[i].P[0].Str)
            continue;
        if (RegCreateKeyExW(sources, o->Src[i].P[0].Str, 0, NULL, 0, KEY_WRITE, NULL, &s, NULL) == ERROR_SUCCESS)
        {
            WriteProp(s, L"Enabled", EcVarTypeBoolean, &o->Src[i].P[1]);
            WriteProp(s, L"UserName", EcVarTypeString, &o->Src[i].P[2]);
            RegCloseKey(s);
        }
    }
    if (r == ERROR_SUCCESS)
        RegCloseKey(sources);
    RegCloseKey(key);
    return TRUE;
}

static BOOL SetVar(PROP *p, DWORD Type, const EC_VARIANT *v)
{
    if (!v || (v->Type & EC_VARIANT_TYPE_MASK) != Type)
        return Fail(ERROR_INVALID_PARAMETER);
    switch (Type)
    {
        case EcVarTypeBoolean: p->Val.Bool = v->BooleanVal != 0; p->Set = TRUE; return TRUE;
        case EcVarTypeUInt32: p->Val.U32 = v->UInt32Val; p->Set = TRUE; return TRUE;
        case EcVarTypeDateTime: p->Val.Time = v->DateTimeVal; p->Set = TRUE; return TRUE;
        case EcVarTypeString:
            if (!v->StringVal)
                return Fail(ERROR_INVALID_PARAMETER);
            return SetStr(p, v->StringVal) || Fail(ERROR_OUTOFMEMORY);
    }
    return Fail(ERROR_INVALID_PARAMETER);
}

static BOOL Default(DWORD Id, PROP *p)
{
    p->Set = TRUE;
    switch (Id)
    {
        case EcSubscriptionEnabled: p->Val.Bool = TRUE; return TRUE;
        case EcSubscriptionConfigurationMode: p->Val.U32 = EcConfigurationModeNormal; return TRUE;
        case EcSubscriptionDeliveryMode: p->Val.U32 = EcDeliveryModePull; return TRUE;
        case EcSubscriptionContentFormat: p->Val.U32 = EcContentFormatRenderedText; return TRUE;
        case EcSubscriptionCredentialsType: p->Val.U32 = EcSubscriptionCredDefault; return TRUE;
        case EcSubscriptionType: p->Val.U32 = EcSubscriptionTypeCollectorInitiated; return TRUE;
        case EcSubscriptionReadExistingEvents: p->Val.Bool = FALSE; return TRUE;
    }
    p->Set = FALSE;
    return FALSE;
}

static BOOL GetVar(const PROP *Value, DWORD Type, DWORD Size, PEC_VARIANT Buffer, PDWORD Used)
{
    DWORD need = sizeof(EC_VARIANT), len = 0;

    if (!Used)
        return Fail(ERROR_INVALID_PARAMETER);
    if (Type == EcVarTypeString)
    {
        len = Value->Set ? (DWORD)((wcslen(Value->Str) + 1) * sizeof(WCHAR)) : 0;
        need += len;
    }
    *Used = need;
    if (!Buffer || Size < need)
        return Fail(ERROR_INSUFFICIENT_BUFFER);
    ZeroMemory(Buffer, sizeof(*Buffer));
    if (!Value->Set)
        return TRUE;
    Buffer->Type = Type;
    switch (Type)
    {
        case EcVarTypeBoolean: Buffer->BooleanVal = Value->Val.Bool; break;
        case EcVarTypeUInt32: Buffer->UInt32Val = Value->Val.U32; break;
        case EcVarTypeDateTime: Buffer->DateTimeVal = Value->Val.Time; break;
        case EcVarTypeString:
            memcpy(Buffer + 1, Value->Str, len);
            Buffer->StringVal = (LPCWSTR)(Buffer + 1);
            Buffer->Count = len / sizeof(WCHAR) - 1;
            break;
    }
    return TRUE;
}

EC_HANDLE WINAPI EcOpenSubscriptionEnum(DWORD Flags)
{
    OBJ *o;

    if (Flags)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    o = (OBJ *)Add(KIND_ENUM);
    return o;
}

BOOL WINAPI EcEnumNextSubscription(EC_HANDLE Enum, DWORD Size, LPWSTR Buffer, PDWORD Used)
{
    OBJ *o = Find(Enum, KIND_ENUM);
    HKEY store;
    WCHAR name[WEC_NAME_MAX + 1];
    DWORD len = ARRAYSIZE(name);
    LONG r;

    if (!o || !Used)
        return Fail(ERROR_INVALID_PARAMETER);
    r = OpenStore(KEY_READ, FALSE, &store);
    if (r != ERROR_SUCCESS)
        return Fail(r == ERROR_FILE_NOT_FOUND ? ERROR_NO_MORE_ITEMS : r);
    r = RegEnumKeyExW(store, o->Index, name, &len, NULL, NULL, NULL, NULL);
    RegCloseKey(store);
    if (r == ERROR_NO_MORE_ITEMS)
        return Fail(ERROR_NO_MORE_ITEMS);
    if (r != ERROR_SUCCESS)
        return Fail(r);
    *Used = len + 1;
    if (!Buffer || Size < len + 1)
        return Fail(ERROR_INSUFFICIENT_BUFFER);
    wcscpy(Buffer, name);
    o->Index++;
    return TRUE;
}

EC_HANDLE WINAPI EcOpenSubscription(LPCWSTR Name, DWORD Access, DWORD Flags)
{
    OBJ *o;
    BOOL exists;
    HKEY store, key;

    if (!NameOk(Name) || (Access & ~(EC_READ_ACCESS | EC_WRITE_ACCESS)) || !Access || Flags > EC_OPEN_EXISTING)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    exists = OpenStore(KEY_READ, FALSE, &store) == ERROR_SUCCESS;
    if (exists)
    {
        exists = RegOpenKeyExW(store, Name, 0, KEY_READ, &key) == ERROR_SUCCESS;
        if (exists)
            RegCloseKey(key);
        RegCloseKey(store);
    }
    if (exists && Flags == EC_CREATE_NEW)
    {
        SetLastError(ERROR_ALREADY_EXISTS);
        return NULL;
    }
    if (!exists && Flags == EC_OPEN_EXISTING)
    {
        SetLastError(ERROR_NOT_FOUND);
        return NULL;
    }
    o = (OBJ *)Add(KIND_SUB);
    if (!o)
        return NULL;
    wcscpy(o->Name, Name);
    o->Access = Access;
    o->Existing = exists;
    if (exists)
        Load(o);
    return o;
}

BOOL WINAPI EcSetSubscriptionProperty(EC_HANDLE Subscription, EC_SUBSCRIPTION_PROPERTY_ID Id, DWORD Flags, PEC_VARIANT Value)
{
    OBJ *o = Find(Subscription, KIND_SUB);

    if (!o || Flags || (DWORD)Id >= EcSubscriptionPropertyIdEND)
        return Fail(ERROR_INVALID_PARAMETER);
    if (!(o->Access & EC_WRITE_ACCESS))
        return Fail(ERROR_ACCESS_DENIED);
    if (Id == EcSubscriptionEventSources || (Id >= EcSubscriptionEventSourceAddress && Id <= EcSubscriptionEventSourcePassword))
        return Fail(ERROR_INVALID_PARAMETER);
    return SetVar(&o->P[Id], Props[Id].Type, Value);
}

BOOL WINAPI EcGetSubscriptionProperty(EC_HANDLE Subscription, EC_SUBSCRIPTION_PROPERTY_ID Id, DWORD Flags, DWORD Size, PEC_VARIANT Buffer, PDWORD Used)
{
    OBJ *o = Find(Subscription, KIND_SUB);
    PROP def = { 0 };

    if (!o || Flags || (DWORD)Id >= EcSubscriptionPropertyIdEND || !Used)
        return Fail(ERROR_INVALID_PARAMETER);
    if (Id == EcSubscriptionEventSources)
    {
        OBJ *a;

        *Used = sizeof(EC_VARIANT);
        if (!Buffer || Size < sizeof(EC_VARIANT))
            return Fail(ERROR_INSUFFICIENT_BUFFER);
        a = (OBJ *)Add(KIND_ARRAY);
        if (!a)
            return FALSE;
        a->Owner = o;
        ZeroMemory(Buffer, sizeof(*Buffer));
        Buffer->PropertyHandleVal = a;
        Buffer->Count = o->SrcCount;
        Buffer->Type = EcVarObjectArrayPropertyHandle;
        return TRUE;
    }
    if (Id > EcSubscriptionEventSources && Id <= EcSubscriptionEventSourcePassword)
        return Fail(ERROR_INVALID_PARAMETER);
    if (!o->P[Id].Set)
    {
        Default(Id, &def);
        return GetVar(&def, Props[Id].Type, Size, Buffer, Used);
    }
    return GetVar(&o->P[Id], Props[Id].Type, Size, Buffer, Used);
}

BOOL WINAPI EcSaveSubscription(EC_HANDLE Subscription, DWORD Flags)
{
    OBJ *o = Find(Subscription, KIND_SUB);

    if (!o || Flags)
        return Fail(ERROR_INVALID_PARAMETER);
    if (!(o->Access & EC_WRITE_ACCESS))
        return Fail(ERROR_ACCESS_DENIED);
    if (!Store(o))
        return FALSE;
    o->Existing = TRUE;
    return TRUE;
}

BOOL WINAPI EcDeleteSubscription(LPCWSTR Name, DWORD Flags)
{
    HKEY store;
    LONG r;

    if (!NameOk(Name) || Flags)
        return Fail(ERROR_INVALID_PARAMETER);
    r = OpenStore(KEY_READ | KEY_WRITE, FALSE, &store);
    if (r != ERROR_SUCCESS)
        return Fail(r == ERROR_FILE_NOT_FOUND ? ERROR_NOT_FOUND : r);
    r = RegDeleteTreeW(store, Name);
    RegCloseKey(store);
    if (r != ERROR_SUCCESS)
        return Fail(r == ERROR_FILE_NOT_FOUND ? ERROR_NOT_FOUND : r);
    return TRUE;
}

static OBJ *ArrayOwner(HANDLE Handle)
{
    OBJ *a = Find(Handle, KIND_ARRAY);

    return a ? a->Owner : NULL;
}

BOOL WINAPI EcGetObjectArraySize(EC_OBJECT_ARRAY_PROPERTY_HANDLE ObjectArray, PDWORD ObjectArraySize)
{
    OBJ *o = ArrayOwner(ObjectArray);

    if (!o || !ObjectArraySize)
        return Fail(ERROR_INVALID_PARAMETER);
    *ObjectArraySize = o->SrcCount;
    return TRUE;
}

static BOOL SourceId(DWORD Id)
{
    return Id >= EcSubscriptionEventSourceAddress && Id <= EcSubscriptionEventSourcePassword;
}

BOOL WINAPI EcSetObjectArrayProperty(EC_OBJECT_ARRAY_PROPERTY_HANDLE ObjectArray, EC_SUBSCRIPTION_PROPERTY_ID Id, DWORD Index, DWORD Flags, PEC_VARIANT Value)
{
    OBJ *o = ArrayOwner(ObjectArray);

    if (!o || Flags || !SourceId(Id))
        return Fail(ERROR_INVALID_PARAMETER);
    if (!(o->Access & EC_WRITE_ACCESS))
        return Fail(ERROR_ACCESS_DENIED);
    if (Index >= o->SrcCount)
        return Fail(ERROR_INVALID_INDEX);
    return SetVar(&o->Src[Index].P[Id - EcSubscriptionEventSourceAddress], Props[Id].Type, Value);
}

BOOL WINAPI EcGetObjectArrayProperty(EC_OBJECT_ARRAY_PROPERTY_HANDLE ObjectArray, EC_SUBSCRIPTION_PROPERTY_ID Id, DWORD Index, DWORD Flags, DWORD Size, PEC_VARIANT Buffer, PDWORD Used)
{
    OBJ *o = ArrayOwner(ObjectArray);
    PROP def = { 0 };

    if (!o || Flags || !SourceId(Id) || !Used)
        return Fail(ERROR_INVALID_PARAMETER);
    if (Index >= o->SrcCount)
        return Fail(ERROR_INVALID_INDEX);
    if (!o->Src[Index].P[Id - EcSubscriptionEventSourceAddress].Set && Id == EcSubscriptionEventSourceEnabled)
    {
        def.Set = TRUE;
        def.Val.Bool = TRUE;
        return GetVar(&def, EcVarTypeBoolean, Size, Buffer, Used);
    }
    return GetVar(&o->Src[Index].P[Id - EcSubscriptionEventSourceAddress], Props[Id].Type, Size, Buffer, Used);
}

BOOL WINAPI EcInsertObjectArrayElement(EC_OBJECT_ARRAY_PROPERTY_HANDLE ObjectArray, DWORD Index)
{
    OBJ *o = ArrayOwner(ObjectArray);
    SOURCE *n;

    if (!o)
        return Fail(ERROR_INVALID_PARAMETER);
    if (!(o->Access & EC_WRITE_ACCESS))
        return Fail(ERROR_ACCESS_DENIED);
    if (Index > o->SrcCount)
        return Fail(ERROR_INVALID_INDEX);
    n = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (o->SrcCount + 1) * sizeof(SOURCE));
    if (!n)
        return Fail(ERROR_OUTOFMEMORY);
    memcpy(n, o->Src, Index * sizeof(SOURCE));
    memcpy(n + Index + 1, o->Src + Index, (o->SrcCount - Index) * sizeof(SOURCE));
    HeapFree(GetProcessHeap(), 0, o->Src);
    o->Src = n;
    o->SrcCount++;
    return TRUE;
}

BOOL WINAPI EcRemoveObjectArrayElement(EC_OBJECT_ARRAY_PROPERTY_HANDLE ObjectArray, DWORD Index)
{
    OBJ *o = ArrayOwner(ObjectArray);
    DWORD j;

    if (!o)
        return Fail(ERROR_INVALID_PARAMETER);
    if (!(o->Access & EC_WRITE_ACCESS))
        return Fail(ERROR_ACCESS_DENIED);
    if (Index >= o->SrcCount)
        return Fail(ERROR_INVALID_INDEX);
    for (j = 0; j < SRC_PROPS; j++)
        FreeProp(&o->Src[Index].P[j]);
    memmove(o->Src + Index, o->Src + Index + 1, (o->SrcCount - Index - 1) * sizeof(SOURCE));
    ZeroMemory(o->Src + o->SrcCount - 1, sizeof(SOURCE));
    o->SrcCount--;
    return TRUE;
}

BOOL WINAPI EcGetSubscriptionRunTimeStatus(LPCWSTR Name, EC_SUBSCRIPTION_RUNTIME_STATUS_INFO_ID Id, LPCWSTR EventSource, DWORD Flags, DWORD Size, PEC_VARIANT Buffer, PDWORD Used)
{
    OBJ *o;
    HKEY store, key, status;
    PROP p = { 0 }, enabled = { 0 };
    DWORD i, need, total = 0;
    LPWSTR *arr;
    BYTE *tail;

    if (!NameOk(Name) || Flags || (DWORD)Id >= EcSubscriptionRunTimeStatusInfoIdEND || !Used)
        return Fail(ERROR_INVALID_PARAMETER);
    if (OpenStore(KEY_READ, FALSE, &store) != ERROR_SUCCESS)
        return Fail(ERROR_NOT_FOUND);
    if (RegOpenKeyExW(store, Name, 0, KEY_READ, &key) != ERROR_SUCCESS)
    {
        RegCloseKey(store);
        return Fail(ERROR_NOT_FOUND);
    }
    RegCloseKey(store);
    o = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*o));
    if (!o)
    {
        RegCloseKey(key);
        return Fail(ERROR_OUTOFMEMORY);
    }
    wcscpy(o->Name, Name);
    Load(o);
    if (RegOpenKeyExW(key, WEC_STATUS_KEY, 0, KEY_READ, &status) != ERROR_SUCCESS)
        status = NULL;
    switch (Id)
    {
        case EcSubscriptionRunTimeStatusActive:
            if (status)
                ReadProp(status, L"Active", EcVarTypeUInt32, &p);
            if (!p.Set)
            {
                ReadProp(key, Props[EcSubscriptionEnabled].Name, EcVarTypeBoolean, &enabled);
                p.Set = TRUE;
                p.Val.U32 = (!enabled.Set || enabled.Val.Bool) ? EcRuntimeStatusActiveStatusInactive : EcRuntimeStatusActiveStatusDisabled;
            }
            need = GetVar(&p, EcVarTypeUInt32, Size, Buffer, Used);
            break;
        case EcSubscriptionRunTimeStatusLastError:
            if (status)
                ReadProp(status, L"LastError", EcVarTypeUInt32, &p);
            if (!p.Set)
            {
                p.Set = TRUE;
                p.Val.U32 = 0;
            }
            need = GetVar(&p, EcVarTypeUInt32, Size, Buffer, Used);
            break;
        case EcSubscriptionRunTimeStatusLastErrorMessage:
            if (status)
                ReadProp(status, L"LastErrorMessage", EcVarTypeString, &p);
            if (!p.Set)
                SetStr(&p, L"");
            need = GetVar(&p, EcVarTypeString, Size, Buffer, Used);
            break;
        case EcSubscriptionRunTimeStatusLastErrorTime:
        case EcSubscriptionRunTimeStatusNextRetryTime:
        case EcSubscriptionRunTimeStatusLastHeartbeatTime:
            if (status)
                ReadProp(status, Id == EcSubscriptionRunTimeStatusLastErrorTime ? L"LastErrorTime" : Id == EcSubscriptionRunTimeStatusNextRetryTime ? L"NextRetryTime" : L"LastHeartbeatTime", EcVarTypeDateTime, &p);
            need = GetVar(&p, EcVarTypeDateTime, Size, Buffer, Used);
            break;
        default:
            for (i = 0; i < o->SrcCount; i++)
                total += (DWORD)((wcslen(o->Src[i].P[0].Str) + 1) * sizeof(WCHAR));
            *Used = sizeof(EC_VARIANT) + o->SrcCount * sizeof(LPWSTR) + total;
            need = TRUE;
            if (!Buffer || Size < *Used)
            {
                SetLastError(ERROR_INSUFFICIENT_BUFFER);
                need = FALSE;
                break;
            }
            ZeroMemory(Buffer, sizeof(*Buffer));
            arr = (LPWSTR *)(Buffer + 1);
            tail = (BYTE *)(arr + o->SrcCount);
            for (i = 0; i < o->SrcCount; i++)
            {
                arr[i] = (LPWSTR)tail;
                wcscpy(arr[i], o->Src[i].P[0].Str);
                tail += (wcslen(arr[i]) + 1) * sizeof(WCHAR);
            }
            Buffer->StringArr = arr;
            Buffer->Count = o->SrcCount;
            Buffer->Type = EcVarTypeString | EC_VARIANT_TYPE_ARRAY;
            break;
    }
    i = GetLastError();
    FreeProp(&p);
    if (status)
        RegCloseKey(status);
    RegCloseKey(key);
    {
        DWORD j;

        for (j = 0; j < EcSubscriptionPropertyIdEND; j++)
            FreeProp(&o->P[j]);
        FreeSources(o);
        HeapFree(GetProcessHeap(), 0, o);
    }
    SetLastError(i);
    UNREFERENCED_PARAMETER(EventSource);
    return need;
}

BOOL WINAPI EcRetrySubscription(LPCWSTR Name, LPCWSTR EventSource, DWORD Flags)
{
    HKEY store, key;
    DWORD one = 1;
    LONG r;

    UNREFERENCED_PARAMETER(EventSource);
    if (!NameOk(Name) || Flags)
        return Fail(ERROR_INVALID_PARAMETER);
    if (OpenStore(KEY_READ, FALSE, &store) != ERROR_SUCCESS)
        return Fail(ERROR_NOT_FOUND);
    r = RegOpenKeyExW(store, Name, 0, KEY_WRITE, &key);
    RegCloseKey(store);
    if (r != ERROR_SUCCESS)
        return Fail(r == ERROR_FILE_NOT_FOUND ? ERROR_NOT_FOUND : r);
    r = RegSetValueExW(key, L"RetryRequested", 0, REG_DWORD, (const BYTE *)&one, sizeof(one));
    RegCloseKey(key);
    return r == ERROR_SUCCESS || Fail(r);
}

BOOL WINAPI EcClose(EC_HANDLE Object)
{
    OBJ *o;

    EnterCriticalSection(&Lock);
    o = Find(Object, KIND_ENUM);
    if (!o)
        o = Find(Object, KIND_SUB);
    if (!o)
        o = Find(Object, KIND_ARRAY);
    LeaveCriticalSection(&Lock);
    if (!o)
        return Fail(ERROR_INVALID_HANDLE);
    Release(o);
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE Instance, DWORD Reason, LPVOID Reserved)
{
    UNREFERENCED_PARAMETER(Reserved);
    if (Reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(Instance);
        InitializeCriticalSection(&Lock);
    }
    return TRUE;
}
