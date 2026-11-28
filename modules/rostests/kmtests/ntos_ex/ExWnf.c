/*
 * PROJECT:     LiberNT kernel-mode tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     RtlEqualWnfChangeStamps contract
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include <kmt_test.h>
#include <ntifs.h>

#ifdef _M_AMD64
NTKERNELAPI
BOOLEAN
NTAPI
RtlEqualWnfChangeStamps(
    _In_ ULONG ChangeStampA,
    _In_ ULONG ChangeStampB);
#endif

START_TEST(ExWnfChangeStamps)
{
#ifdef _M_AMD64
    ok(RtlEqualWnfChangeStamps(0, 0) == TRUE, "0 == 0\n");
    ok(RtlEqualWnfChangeStamps(1, 1) == TRUE, "1 == 1\n");
    ok(RtlEqualWnfChangeStamps(0xFFFFFFFF, 0xFFFFFFFF) == TRUE, "0xFFFFFFFF == 0xFFFFFFFF\n");
    ok(RtlEqualWnfChangeStamps(0, 1) == FALSE, "0 != 1\n");
    ok(RtlEqualWnfChangeStamps(0x7FFFFFFF, 0x80000000) == FALSE, "0x7FFFFFFF != 0x80000000\n");
#else
    skip("RtlEqualWnfChangeStamps is a win64-only export");
#endif
}
