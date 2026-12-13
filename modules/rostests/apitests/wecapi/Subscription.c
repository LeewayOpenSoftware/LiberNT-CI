/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Event subscriptions of wecapi: create, save, enumerate, reopen, run-time status, delete
 * COPYRIGHT:   Copyright 2026 LeewayOpenSoftware
 *
 * Needs an administrator; it skips otherwise.
 */

#include <apitest.h>
#include <windows.h>
#include <winevt.h>
#include <evcoll.h>

#define NAME L"Orosi-Test-Subscription"

static BOOL set_string(EC_HANDLE sub, EC_SUBSCRIPTION_PROPERTY_ID id, LPCWSTR text)
{
    EC_VARIANT v = { 0 };

    v.StringVal = text;
    v.Type = EcVarTypeString;
    return EcSetSubscriptionProperty(sub, id, 0, &v);
}

static void check_string(EC_HANDLE sub, EC_SUBSCRIPTION_PROPERTY_ID id, LPCWSTR expected)
{
    BYTE buffer[1024];
    DWORD used = 0;
    EC_VARIANT *v = (EC_VARIANT *)buffer;
    BOOL got = EcGetSubscriptionProperty(sub, id, 0, sizeof(buffer), v, &used);

    ok(got, "property %d: %lu\n", id, GetLastError());
    if (got)
    {
        ok(v->Type == EcVarTypeString, "property %d type %lu\n", id, v->Type);
        ok(!lstrcmpW(v->StringVal, expected), "property %d is %S\n", id, v->StringVal);
    }
}

static BOOL listed(LPCWSTR name)
{
    EC_HANDLE e = EcOpenSubscriptionEnum(0);
    WCHAR buf[300];
    DWORD used;
    BOOL found = FALSE;

    ok(e != NULL, "EcOpenSubscriptionEnum: %lu\n", GetLastError());
    while (e && EcEnumNextSubscription(e, ARRAYSIZE(buf), buf, &used))
        if (!lstrcmpW(buf, name))
            found = TRUE;
    ok(GetLastError() == ERROR_NO_MORE_ITEMS, "enumeration ended with %lu\n", GetLastError());
    if (e)
        EcClose(e);
    return found;
}

START_TEST(Subscription)
{
    EC_HANDLE sub;
    EC_VARIANT v = { 0 };
    BYTE buffer[1024];
    DWORD used, count;
    EC_VARIANT *out = (EC_VARIANT *)buffer;
    EC_OBJECT_ARRAY_PROPERTY_HANDLE sources;

    EcDeleteSubscription(NAME, 0);

    SetLastError(0xdeadbeef);
    sub = EcOpenSubscription(NAME, EC_READ_ACCESS, EC_OPEN_EXISTING);
    ok(sub == NULL, "a missing subscription opened\n");
    ok(GetLastError() == ERROR_NOT_FOUND, "error %lu\n", GetLastError());

    sub = EcOpenSubscription(NAME, EC_READ_ACCESS | EC_WRITE_ACCESS, EC_CREATE_NEW);
    if (!sub && GetLastError() == ERROR_ACCESS_DENIED)
    {
        skip("an administrator is needed\n");
        return;
    }
    ok(sub != NULL, "create: %lu\n", GetLastError());
    if (!sub)
        return;

    ok(set_string(sub, EcSubscriptionDescription, L"Orosi test subscription"), "Description: %lu\n", GetLastError());
    ok(set_string(sub, EcSubscriptionQuery, L"<QueryList><Query Id='0'><Select Path='System'>*</Select></Query></QueryList>"), "Query: %lu\n", GetLastError());
    v.BooleanVal = FALSE;
    v.Type = EcVarTypeBoolean;
    ok(EcSetSubscriptionProperty(sub, EcSubscriptionEnabled, 0, &v), "Enabled: %lu\n", GetLastError());
    v.UInt32Val = EcSubscriptionTypeCollectorInitiated;
    v.Type = EcVarTypeUInt32;
    ok(EcSetSubscriptionProperty(sub, EcSubscriptionType, 0, &v), "Type: %lu\n", GetLastError());

    SetLastError(0xdeadbeef);
    ok(!EcSetSubscriptionProperty(sub, EcSubscriptionDescription, 0, &v), "a wrong variant type was accepted\n");
    ok(GetLastError() == ERROR_INVALID_PARAMETER, "error %lu\n", GetLastError());

    ok(EcGetSubscriptionProperty(sub, EcSubscriptionEventSources, 0, sizeof(buffer), out, &used), "EventSources: %lu\n", GetLastError());
    ok(out->Type == EcVarObjectArrayPropertyHandle, "type %lu\n", out->Type);
    sources = out->PropertyHandleVal;
    ok(EcGetObjectArraySize(sources, &count) && count == 0, "an empty source array has %lu\n", count);
    ok(EcInsertObjectArrayElement(sources, 0), "insert: %lu\n", GetLastError());
    ok(EcGetObjectArraySize(sources, &count) && count == 1, "one source expected, got %lu\n", count);
    v.StringVal = L"collector-test.example";
    v.Type = EcVarTypeString;
    ok(EcSetObjectArrayProperty(sources, EcSubscriptionEventSourceAddress, 0, 0, &v), "source address: %lu\n", GetLastError());
    SetLastError(0xdeadbeef);
    ok(!EcSetObjectArrayProperty(sources, EcSubscriptionEventSourceAddress, 5, 0, &v), "an index past the end was accepted\n");
    ok(GetLastError() == ERROR_INVALID_INDEX, "error %lu\n", GetLastError());
    EcClose(sources);

    ok(EcSaveSubscription(sub, 0), "save: %lu\n", GetLastError());
    EcClose(sub);

    SetLastError(0xdeadbeef);
    sub = EcOpenSubscription(NAME, EC_READ_ACCESS, EC_CREATE_NEW);
    ok(sub == NULL && GetLastError() == ERROR_ALREADY_EXISTS, "creating twice: %p, %lu\n", sub, GetLastError());

    ok(listed(NAME), "the subscription is not enumerated\n");

    sub = EcOpenSubscription(NAME, EC_READ_ACCESS, EC_OPEN_EXISTING);
    ok(sub != NULL, "reopen: %lu\n", GetLastError());
    if (sub)
    {
        check_string(sub, EcSubscriptionDescription, L"Orosi test subscription");
        ok(EcGetSubscriptionProperty(sub, EcSubscriptionEnabled, 0, sizeof(buffer), out, &used), "Enabled: %lu\n", GetLastError());
        ok(out->Type == EcVarTypeBoolean && !out->BooleanVal, "Enabled should be FALSE\n");
        ok(EcGetSubscriptionProperty(sub, EcSubscriptionEventSources, 0, sizeof(buffer), out, &used), "EventSources: %lu\n", GetLastError());
        sources = out->PropertyHandleVal;
        ok(EcGetObjectArraySize(sources, &count) && count == 1, "one source expected, got %lu\n", count);
        ok(EcGetObjectArrayProperty(sources, EcSubscriptionEventSourceAddress, 0, 0, sizeof(buffer), out, &used), "address: %lu\n", GetLastError());
        ok(out->Type == EcVarTypeString && !lstrcmpW(out->StringVal, L"collector-test.example"), "address %S\n", out->StringVal);
        EcClose(sources);
        EcClose(sub);
    }

    ok(EcGetSubscriptionRunTimeStatus(NAME, EcSubscriptionRunTimeStatusActive, NULL, 0, sizeof(buffer), out, &used), "status: %lu\n", GetLastError());
    ok(out->Type == EcVarTypeUInt32 && out->UInt32Val == EcRuntimeStatusActiveStatusDisabled, "a disabled subscription reports %lu\n", (unsigned long)out->UInt32Val);

    ok(EcDeleteSubscription(NAME, 0), "delete: %lu\n", GetLastError());
    ok(!listed(NAME), "the deleted subscription is still enumerated\n");
    SetLastError(0xdeadbeef);
    ok(!EcDeleteSubscription(NAME, 0) && GetLastError() == ERROR_NOT_FOUND, "second delete: %lu\n", GetLastError());
}
