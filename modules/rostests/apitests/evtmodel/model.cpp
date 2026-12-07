/*
 * PROJECT:     Orosi API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     The Event Viewer model against wevtsvc: a disposable channel gets five events,
 *              then the tree, filters, paging, properties, export, views and clear are
 *              checked by reading the service-hosted channel and its .evtx file back.
 * COPYRIGHT:   Copyright 2026 LeewayOpenSoftware
 *
 * Needs an administrator and a running EventLog service (skips otherwise). Registers and
 * removes its own publisher and channel; nothing outside the test channel is cleared.
 */

#include "evtmodel.hpp"

#include <apitest.h>
#include <evntprov.h>
#include <cstdio>

using namespace orosi::evt;

namespace {

#define WINEVT          L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT"
#define PUBLISHER_NAME  L"Orosi-Test-EvtModel"
#define PUBLISHER_GUID  L"{3a9e6c14-5d27-4b80-9e13-7c4a1b2d8f05}"
#define CHANNEL         PUBLISHER_NAME L"/Operational"
#define VALUE           16

const GUID PublisherGuid = { 0x3a9e6c14, 0x5d27, 0x4b80, { 0x9e, 0x13, 0x7c, 0x4a, 0x1b, 0x2d, 0x8f, 0x05 } };

bool set_dword(HKEY key, const wchar_t *name, DWORD value)
{
    return !RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE *>(&value), sizeof(value));
}

bool set_string(HKEY key, const wchar_t *name, const wchar_t *value)
{
    return !RegSetValueExW(key, name, 0, REG_SZ, reinterpret_cast<const BYTE *>(value),
                           static_cast<DWORD>((wcslen(value) + 1) * sizeof(wchar_t)));
}

bool register_all()
{
    HKEY key, refs, ref;
    bool good = false;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, WINEVT L"\\Channels\\" CHANNEL, 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key, nullptr))
        return false;
    good = set_dword(key, L"Enabled", 1) && set_dword(key, L"Type", 1) && set_string(key, L"OwningPublisher", PUBLISHER_GUID) &&
         set_dword(key, L"Isolation", 0) && set_dword(key, L"Retention", 0);
    RegCloseKey(key);
    if (!good || RegCreateKeyExW(HKEY_LOCAL_MACHINE, WINEVT L"\\Publishers\\" PUBLISHER_GUID, 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key, nullptr))
        return false;
    good = set_string(key, nullptr, PUBLISHER_NAME) &&
         !RegCreateKeyExW(key, L"ChannelReferences", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &refs, nullptr);
    if (good)
    {
        good = !RegCreateKeyExW(refs, L"0", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &ref, nullptr);
        if (good)
        {
            good = set_string(ref, nullptr, CHANNEL) && set_dword(ref, L"Id", VALUE) && set_dword(ref, L"Flags", 0);
            RegCloseKey(ref);
        }
        good = good && set_dword(refs, L"Count", 1);
        RegCloseKey(refs);
    }
    RegCloseKey(key);
    return good;
}

void unregister_all()
{
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, WINEVT L"\\Publishers\\" PUBLISHER_GUID);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, WINEVT L"\\Publishers\\" PUBLISHER_GUID);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, WINEVT L"\\Channels\\" CHANNEL);
}

bool wait_hosted()
{
    for (DWORD start = GetTickCount(); GetTickCount() - start < 20000; Sleep(250))
    {
        Handle q(EvtQuery(nullptr, CHANNEL, L"*", EvtQueryChannelPath));
        if (q)
            return true;
    }
    return false;
}

bool write_event(REGHANDLE reg, USHORT id, UCHAR level, const wchar_t *text)
{
    EVENT_DESCRIPTOR desc;
    EVENT_DATA_DESCRIPTOR data;

    EventDescCreate(&desc, id, 0, VALUE, level, 0, 0, 0);
    EventDataDescCreate(&data, text, static_cast<ULONG>((wcslen(text) + 1) * sizeof(wchar_t)));
    return EventWrite(reg, &desc, 1, &data) == ERROR_SUCCESS;
}

std::wstring temp_file(const wchar_t *tag)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    _snwprintf(path, MAX_PATH, L"%sevtmodel-%s-%lu.evtx", dir, tag, GetCurrentProcessId());
    DeleteFileW(path);
    return path;
}

/* Events a query returns, through the model's reader */
std::vector<DWORD> ids_of(const std::wstring &path, const std::wstring &xpath, bool newest_first, bool is_file = false)
{
    std::vector<DWORD> ids;
    Reader r;
    if (!r.open(path, xpath, newest_first, is_file))
        return ids;
    std::vector<Event> batch;
    while (batch.clear(), r.next(3, batch))
        for (const auto &e : batch)
            ids.push_back(e.id);
    return ids;
}

bool contains(const std::vector<std::wstring> &list, const wchar_t *what)
{
    for (const auto &s : list)
        if (!_wcsicmp(s.c_str(), what))
            return true;
    return false;
}

const TreeNode *find_node(const TreeNode &node, const std::wstring &name)
{
    for (const auto &c : node.children)
        if (!_wcsicmp(c.name.c_str(), name.c_str()))
            return &c;
    return nullptr;
}

void test_tree_rules()
{
    const std::vector<std::wstring> channels = { L"System", L"Application", L"ForwardedEvents", L"Security", L"Setup",
                                                 L"Microsoft-Windows-Kernel-Boot/Operational", L"Windows PowerShell",
                                                 L"Vendor-Product/Admin", L"Vendor-Product/Operational" };
    TreeNode root = build_tree(channels);
    ok(root.children.size() == 3, "root has %u children\n", static_cast<unsigned>(root.children.size()));
    if (root.children.size() != 3) return;
    ok(root.children[0].name == L"Custom Views" && root.children[1].name == L"Windows Logs" &&
       root.children[2].name == L"Applications and Services Logs", "root order\n");
    const TreeNode &win = root.children[1];
    ok(win.children.size() == 5 && win.children[0].name == L"Application" && win.children[1].name == L"Security" &&
       win.children[2].name == L"Setup" && win.children[3].name == L"System" && win.children[4].name == L"Forwarded Events",
       "Windows Logs order (%u)\n", static_cast<unsigned>(win.children.size()));
    const TreeNode &apps = root.children[2];
    const TreeNode *ms = find_node(apps, L"Microsoft");
    const TreeNode *w = ms ? find_node(*ms, L"Windows") : nullptr;
    const TreeNode *boot = w ? find_node(*w, L"Kernel-Boot") : nullptr;
    const TreeNode *op = boot ? find_node(*boot, L"Operational") : nullptr;
    ok(op && op->channel == L"Microsoft-Windows-Kernel-Boot/Operational", "Microsoft > Windows > Kernel-Boot > Operational\n");
    const TreeNode *vendor = find_node(apps, L"Vendor-Product");
    ok(vendor && vendor->children.size() == 2 && vendor->children[0].name == L"Admin", "Vendor-Product > Admin, Operational\n");
    const TreeNode *ps = find_node(apps, L"Windows PowerShell");
    ok(ps && ps->channel == L"Windows PowerShell", "a classic log sits directly under Applications and Services Logs\n");
}

void test_filter_text()
{
    ok(to_xpath(Filter()) == L"*", "an empty filter selects everything: %ls\n", to_xpath(Filter()).c_str());
    Filter f;
    f.levels = (1u << 1) | (1u << 2);
    ok(to_xpath(f) == L"*[System[(Level=1 or Level=2)]]", "levels: %ls\n", to_xpath(f).c_str());
    f = Filter();
    f.levels = 1u << 4;
    ok(to_xpath(f) == L"*[System[(Level=4 or Level=0)]]", "Information includes LogAlways: %ls\n", to_xpath(f).c_str());
    f = Filter();
    f.sources = { L"A", L"B'C" };
    ok(to_xpath(f) == L"*[System[(Provider[@Name='A'] or Provider[@Name=\"B'C\"])]]", "sources: %ls\n", to_xpath(f).c_str());
    f = Filter();
    f.event_ids = L"1, 100-200,-150";
    ok(to_xpath(f) == L"*[System[(EventID=1 or (EventID>=100 and EventID<=200)) and EventID!=150]]", "ids: %ls\n", to_xpath(f).c_str());
    std::vector<std::pair<unsigned, unsigned>> inc;
    std::vector<unsigned> exc;
    ok(!parse_event_ids(L"5-3", inc, exc) && !parse_event_ids(L"x", inc, exc) && !parse_event_ids(L"70000", inc, exc) &&
       parse_event_ids(L"", inc, exc) && inc.empty(), "event id text validation\n");
}

void test_filters_and_paging()
{
    LogProperties props;
    ok(get_properties(CHANNEL, props), "get_properties: %lu\n", GetLastError());
    ok(!props.classic, "a manifest channel is not classic\n");
    std::wstring file = props.path;
    ok(file.size() > 5 && !_wcsicmp(file.c_str() + file.size() - 5, L".evtx"), "log file %ls\n", file.c_str());

    struct Case { const wchar_t *what; Filter f; std::vector<DWORD> want_newest_first; } cases[5];
    cases[0] = { L"all", Filter(), { 4105, 4104, 4103, 4102, 4101 } };
    cases[1].what = L"errors"; cases[1].f.levels = 1u << 2; cases[1].want_newest_first = { 4105, 4102 };
    cases[2].what = L"warning+information"; cases[2].f.levels = (1u << 3) | (1u << 4); cases[2].want_newest_first = { 4104, 4103, 4101 };
    cases[3].what = L"ids with an exclusion"; cases[3].f.event_ids = L"4101-4105,-4103"; cases[3].want_newest_first = { 4105, 4104, 4102, 4101 };
    cases[4].what = L"source and last hour"; cases[4].f.sources = { PUBLISHER_NAME }; cases[4].f.time = TimeRange::LastHour;
    cases[4].want_newest_first = { 4105, 4104, 4103, 4102, 4101 };
    for (const auto &c : cases)
    {
        std::wstring xp = to_xpath(c.f);
        auto from_service = ids_of(CHANNEL, xp, true);
        auto from_file = ids_of(file, xp, true, true);
        ok(from_service == c.want_newest_first, "%ls: service returned %u events\n", c.what, static_cast<unsigned>(from_service.size()));
        ok(from_file == c.want_newest_first, "%ls: the .evtx file returned %u events\n", c.what, static_cast<unsigned>(from_file.size()));
    }
    Filter nobody;
    nobody.sources = { L"Orosi-NoSuchProvider" };
    ok(ids_of(CHANNEL, to_xpath(nobody), true).empty(), "an unknown source matches nothing\n");
    ok(ids_of(CHANNEL, L"*", false) == std::vector<DWORD>({ 4101, 4102, 4103, 4104, 4105 }), "oldest first\n");

    /* paging and details */
    Reader r;
    ok(r.open(CHANNEL, L"*", true), "open: %lu\n", GetLastError());
    ok(r.seek(2), "seek: %lu\n", GetLastError());
    std::vector<Event> page;
    ok(r.next(2, page) && page.size() == 2 && page[0].id == 4103 && page[1].id == 4102, "page after seek\n");
    if (!page.empty())
    {
        const Event &e = page[0];
        ok(e.provider == PUBLISHER_NAME && e.channel == CHANNEL && e.level == 3 && e.record_id != 0 && !e.computer.empty(),
           "event fields: provider %ls channel %ls level %u\n", e.provider.c_str(), e.channel.c_str(), e.level);
        ok(event_xml(e).find(L"<EventID") != std::wstring::npos && event_xml(e).find(L"4103") != std::wstring::npos, "event XML\n");
        ok(!event_message(e).empty(), "a description is always shown\n");
    }
}

void test_properties()
{
    LogProperties props;
    ok(get_properties(CHANNEL, props), "get_properties: %lu\n", GetLastError());
    ok(props.record_count == 5, "record count %I64u\n", props.record_count);
    ok(props.file_size > 0, "file size\n");
    ok(props.created.dwHighDateTime != 0 && props.modified.dwHighDateTime != 0, "log times\n");
    ok(props.enabled, "enabled\n");

    static const struct { Retention r; DWORD retention, backup; } modes[] =
    {
        { Retention::Overwrite, 0, 0 }, { Retention::Archive, 1, 1 }, { Retention::DoNotOverwrite, 1, 0 },
    };
    for (const auto &m : modes)
    {
        props.max_size = 0x300000;
        props.retention = m.r;
        props.enabled = true;
        ok(set_properties(props), "set_properties(%d): %lu\n", static_cast<int>(m.r), GetLastError());
        LogProperties back;
        ok(get_properties(CHANNEL, back) && back.retention == m.r && back.max_size == 0x300000 && back.enabled,
           "read back after mode %d\n", static_cast<int>(m.r));
        DWORD data = 0xdeadbeef, bytes = sizeof(data);
        ok(!RegGetValueW(HKEY_LOCAL_MACHINE, WINEVT L"\\Channels\\" CHANNEL, L"Retention", RRF_RT_REG_DWORD, nullptr, &data, &bytes) &&
           data == m.retention, "registry Retention %lu, want %lu\n", data, m.retention);
        bytes = sizeof(data); data = 0xdeadbeef;
        ok(!RegGetValueW(HKEY_LOCAL_MACHINE, WINEVT L"\\Channels\\" CHANNEL, L"AutoBackupLogFiles", RRF_RT_REG_DWORD, nullptr, &data, &bytes) &&
           data == m.backup, "registry AutoBackupLogFiles %lu, want %lu\n", data, m.backup);
    }
    props.enabled = false;
    props.retention = Retention::Overwrite;
    ok(set_properties(props), "disable: %lu\n", GetLastError());
    LogProperties back;
    ok(get_properties(CHANNEL, back) && !back.enabled, "disabled reads back\n");
    props.enabled = true;
    ok(set_properties(props), "enable: %lu\n", GetLastError());
    props.max_size = 100;
    SetLastError(0);
    ok(!set_properties(props), "a size below 64 KB is rejected\n");
}

void test_views_export_clear()
{
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    std::wstring views = std::wstring(dir) + L"evtmodel-views-" + std::to_wstring(GetCurrentProcessId());

    View v;
    v.name = L"OrosiTestErrors";
    v.description = L"errors of the test channel";
    v.channels = { CHANNEL };
    v.filter.levels = 1u << 2;
    ok(save_view(views, v), "save_view: %lu\n", GetLastError());
    View bad = v;
    bad.name = L"a\\b";
    ok(!save_view(views, bad), "a view name with a path separator is rejected\n");
    std::vector<std::pair<std::wstring, std::wstring>> loaded;
    ok(load_views(views, loaded) && loaded.size() == 1 && loaded[0].first == L"OrosiTestErrors", "load_views\n");
    if (loaded.size() == 1)
    {
        Reader r;
        ok(r.open_query_list(loaded[0].second, true), "run the view: %lu\n", GetLastError());
        std::vector<Event> events;
        r.next(10, events);
        ok(events.size() == 2 && events[0].id == 4105 && events[1].id == 4102, "view result: %u events\n", static_cast<unsigned>(events.size()));
    }
    std::wstring file = views + L"\\OrosiTestErrors.xml";
    DeleteFileW(file.c_str());
    RemoveDirectoryW(views.c_str());

    Filter errors;
    errors.levels = 1u << 2;
    std::wstring exported = temp_file(L"export");
    ok(export_log(CHANNEL, to_xpath(errors), exported), "export_log: %lu\n", GetLastError());
    ok(ids_of(exported, L"*", true, true) == std::vector<DWORD>({ 4105, 4102 }), "the exported file holds the two errors\n");
    DeleteFileW(exported.c_str());

    std::wstring backup = temp_file(L"backup");
    ok(clear_log(CHANNEL, &backup), "clear_log with backup: %lu\n", GetLastError());
    ok(ids_of(backup, L"*", true, true).size() == 5, "the backup holds the five events\n");
    ok(ids_of(CHANNEL, L"*", true).empty(), "the channel is empty after the clear\n");
    LogProperties props;
    ok(get_properties(CHANNEL, props) && props.record_count == 0, "record count after the clear: %I64u\n", props.record_count);
    DeleteFileW(backup.c_str());
}

} // namespace

START_TEST(model)
{
    HKEY key;
    REGHANDLE reg = 0;

    test_tree_rules();
    test_filter_text();

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, WINEVT L"\\Channels", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key, nullptr))
    {
        skip("cannot write WINEVT\\Channels (not an administrator?)\n");
        return;
    }
    RegCloseKey(key);
    unregister_all();
    ok(register_all(), "cannot register the test channel\n");
    ok(wait_hosted(), "the channel was not hosted within 20 s\n");
    if (EventRegister(&PublisherGuid, nullptr, nullptr, &reg) == ERROR_SUCCESS)
    {
        for (DWORD start = GetTickCount(); GetTickCount() - start < 20000 && !EventProviderEnabled(reg, 4, 0); Sleep(250)) ;
        ok(write_event(reg, 4101, 4, L"alpha"), "event 1\n");
        ok(write_event(reg, 4102, 2, L"bravo"), "event 2\n");
        ok(write_event(reg, 4103, 3, L"charlie"), "event 3\n");
        ok(write_event(reg, 4104, 4, L"delta"), "event 4\n");
        ok(write_event(reg, 4105, 2, L"echo"), "event 5\n");
        EventUnregister(reg);
        /* the service stores the events asynchronously */
        for (DWORD start = GetTickCount(); GetTickCount() - start < 20000 && ids_of(CHANNEL, L"*", true).size() < 5; Sleep(250)) ;
        test_filters_and_paging();
        test_properties();
        test_views_export_clear();
    }
    else
        ok(FALSE, "EventRegister failed\n");
    unregister_all();
}
