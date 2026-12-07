/*
 * PROJECT:     Orosi Event Viewer model
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Channel tree, filters, records, log properties, clear, export and custom views
 * COPYRIGHT:   Copyright 2026 LeewayOpenSoftware
 */

#include "evtmodel.hpp"

#include <algorithm>
#include <cstdarg>
#include <cstring>
#include <cwchar>
#include <cwctype>

namespace orosi::evt {

namespace {

std::wstring format(const wchar_t *fmt, ...)
{
    wchar_t buffer[512];
    va_list args;
    va_start(args, fmt);
    _vsnwprintf(buffer, sizeof(buffer) / sizeof(buffer[0]) - 1, fmt, args);
    va_end(args);
    buffer[sizeof(buffer) / sizeof(buffer[0]) - 1] = 0;
    return buffer;
}

std::wstring lower(std::wstring s)
{
    for (auto &c : s)
        c = static_cast<wchar_t>(towlower(c));
    return s;
}

/* Text for an XPath/XML attribute or element body */
std::wstring xml_escape(const std::wstring &s)
{
    std::wstring out;
    for (wchar_t c : s)
    {
        switch (c)
        {
        case L'&': out += L"&amp;"; break;
        case L'<': out += L"&lt;"; break;
        case L'>': out += L"&gt;"; break;
        case L'"': out += L"&quot;"; break;
        case L'\'': out += L"&apos;"; break;
        default: out += c;
        }
    }
    return out;
}

/* A string literal inside an XPath: the quote that the text does not contain */
std::wstring xpath_literal(const std::wstring &s)
{
    return s.find(L'\'') == std::wstring::npos ? L"'" + s + L"'" : L"\"" + s + L"\"";
}

bool variant_u64(const EVT_VARIANT &v, uint64_t &out)
{
    switch (v.Type & EVT_VARIANT_TYPE_MASK)
    {
    case EvtVarTypeByte: out = v.ByteVal; return true;
    case EvtVarTypeUInt16: out = v.UInt16Val; return true;
    case EvtVarTypeUInt32: case EvtVarTypeHexInt32: out = v.UInt32Val; return true;
    case EvtVarTypeUInt64: case EvtVarTypeHexInt64: out = v.UInt64Val; return true;
    case EvtVarTypeBoolean: out = v.BooleanVal ? 1 : 0; return true;
    default: return false;
    }
}

std::wstring variant_string(const EVT_VARIANT &v)
{
    return (v.Type & EVT_VARIANT_TYPE_MASK) == EvtVarTypeString && v.StringVal ? std::wstring(v.StringVal) : std::wstring();
}

bool channel_property(EVT_HANDLE config, EVT_CHANNEL_CONFIG_PROPERTY_ID id, uint64_t &out)
{
    EVT_VARIANT v;
    DWORD used = 0;
    if (!EvtGetChannelConfigProperty(config, id, 0, sizeof(v), &v, &used))
        return false;
    return variant_u64(v, out);
}

bool log_property(EVT_HANDLE log, EVT_LOG_PROPERTY_ID id, uint64_t &out)
{
    EVT_VARIANT v;
    DWORD used = 0;
    if (!EvtGetLogInfo(log, id, sizeof(v), &v, &used))
        return false;
    if ((v.Type & EVT_VARIANT_TYPE_MASK) == EvtVarTypeFileTime) { out = v.FileTimeVal; return true; }
    return variant_u64(v, out);
}

FILETIME to_filetime(uint64_t v)
{
    FILETIME ft;
    ft.dwLowDateTime = static_cast<DWORD>(v);
    ft.dwHighDateTime = static_cast<DWORD>(v >> 32);
    return ft;
}

bool is_windows_log(const std::wstring &channel)
{
    static const wchar_t *const names[] = { L"Application", L"Security", L"Setup", L"System", L"ForwardedEvents" };
    for (auto n : names)
        if (!_wcsicmp(channel.c_str(), n))
            return true;
    return false;
}

TreeNode *child(TreeNode &parent, const std::wstring &name)
{
    for (auto &c : parent.children)
        if (c.channel.empty() && !_wcsicmp(c.name.c_str(), name.c_str()))
            return &c;
    parent.children.push_back(TreeNode{name, std::wstring(), {}});
    return &parent.children.back();
}

void sort_tree(TreeNode &node)
{
    std::sort(node.children.begin(), node.children.end(), [](const TreeNode &a, const TreeNode &b) {
        /* folders before logs, then by name */
        if (a.channel.empty() != b.channel.empty())
            return a.channel.empty();
        return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0;
    });
    for (auto &c : node.children)
        sort_tree(c);
}

} // namespace

std::vector<std::wstring> enumerate_channels()
{
    std::vector<std::wstring> channels;
    Handle en(EvtOpenChannelEnum(nullptr, 0));
    if (!en)
        return channels;
    for (;;)
    {
        wchar_t buffer[512];
        DWORD used = 0;
        if (!EvtNextChannelPath(en.get(), sizeof(buffer) / sizeof(buffer[0]), buffer, &used))
            break;
        channels.emplace_back(buffer);
    }
    return channels;
}

TreeNode build_tree(const std::vector<std::wstring> &channels)
{
    TreeNode root{L"Event Viewer (Local)", std::wstring(), {}};
    root.children.push_back(TreeNode{L"Custom Views", std::wstring(), {}});
    root.children.push_back(TreeNode{L"Windows Logs", std::wstring(), {}});
    root.children.push_back(TreeNode{L"Applications and Services Logs", std::wstring(), {}});
    TreeNode &windows = root.children[1];
    TreeNode &apps = root.children[2];

    for (const auto &channel : channels)
    {
        if (is_windows_log(channel))
        {
            std::wstring shown = !_wcsicmp(channel.c_str(), L"ForwardedEvents") ? L"Forwarded Events" : channel;
            windows.children.push_back(TreeNode{shown, channel, {}});
            continue;
        }
        /* Microsoft-Windows-X/Log -> Microsoft > Windows > X > Log; Vendor-Product/Log -> Vendor-Product > Log */
        TreeNode *at = &apps;
        std::wstring publisher = channel, leaf = channel;
        size_t slash = channel.find(L'/');
        if (slash != std::wstring::npos)
        {
            publisher = channel.substr(0, slash);
            leaf = channel.substr(slash + 1);
            static const wchar_t prefix[] = L"Microsoft-Windows-";
            if (!_wcsnicmp(publisher.c_str(), prefix, 18))
            {
                at = child(*at, L"Microsoft");
                at = child(*at, L"Windows");
                publisher = publisher.substr(18);
            }
            if (!publisher.empty())
                at = child(*at, publisher);
        }
        at->children.push_back(TreeNode{leaf, channel, {}});
    }
    /* Windows Logs keep the order Windows shows them */
    static const wchar_t *const order[] = { L"Application", L"Security", L"Setup", L"System", L"ForwardedEvents" };
    std::vector<TreeNode> ordered;
    for (auto n : order)
        for (auto &c : windows.children)
            if (!_wcsicmp(c.channel.c_str(), n))
                ordered.push_back(c);
    windows.children = std::move(ordered);
    sort_tree(apps);
    return root;
}

bool parse_event_ids(const std::wstring &text, std::vector<std::pair<unsigned, unsigned>> &include,
                     std::vector<unsigned> &exclude)
{
    include.clear();
    exclude.clear();
    size_t i = 0;
    while (i < text.size())
    {
        while (i < text.size() && (text[i] == L' ' || text[i] == L',')) i++;
        if (i >= text.size()) break;
        bool minus = text[i] == L'-';
        if (minus) i++;
        if (i >= text.size() || !iswdigit(text[i])) return false;
        unsigned a = 0;
        while (i < text.size() && iswdigit(text[i])) { a = a * 10 + (text[i] - L'0'); if (a > 65535) return false; i++; }
        unsigned b = a;
        if (!minus && i < text.size() && text[i] == L'-')
        {
            i++;
            if (i >= text.size() || !iswdigit(text[i])) return false;
            b = 0;
            while (i < text.size() && iswdigit(text[i])) { b = b * 10 + (text[i] - L'0'); if (b > 65535) return false; i++; }
            if (b < a) return false;
        }
        if (minus) exclude.push_back(a); else include.emplace_back(a, b);
        while (i < text.size() && text[i] == L' ') i++;
        if (i < text.size() && text[i] != L',') return false;
    }
    return true;
}

std::wstring to_xpath(const Filter &f)
{
    std::vector<std::wstring> terms;

    if (f.levels)
    {
        std::wstring t;
        for (unsigned level = 1; level <= 5; level++)
        {
            if (!(f.levels & (1u << level))) continue;
            if (!t.empty()) t += L" or ";
            t += format(L"Level=%u", level);
            if (level == 4) t += L" or Level=0";       /* LogAlways events show as Information */
        }
        terms.push_back(L"(" + t + L")");
    }
    if (!f.sources.empty())
    {
        std::wstring t;
        for (const auto &s : f.sources)
        {
            if (!t.empty()) t += L" or ";
            t += L"Provider[@Name=" + xpath_literal(s) + L"]";
        }
        terms.push_back(L"(" + t + L")");
    }
    std::vector<std::pair<unsigned, unsigned>> include;
    std::vector<unsigned> exclude;
    if (parse_event_ids(f.event_ids, include, exclude))
    {
        if (!include.empty())
        {
            std::wstring t;
            for (const auto &r : include)
            {
                if (!t.empty()) t += L" or ";
                t += r.first == r.second ? format(L"EventID=%u", r.first)
                                         : format(L"(EventID>=%u and EventID<=%u)", r.first, r.second);
            }
            terms.push_back(L"(" + t + L")");
        }
        for (unsigned id : exclude)
            terms.push_back(format(L"EventID!=%u", id));
    }
    if (!f.tasks.empty())
    {
        std::wstring t;
        for (unsigned task : f.tasks)
        {
            if (!t.empty()) t += L" or ";
            t += format(L"Task=%u", task);
        }
        terms.push_back(L"(" + t + L")");
    }
    if (f.keywords)
        terms.push_back(format(L"band(Keywords,%I64u)", static_cast<unsigned long long>(f.keywords)));
    unsigned long long ms = 0;
    switch (f.time)
    {
    case TimeRange::LastHour: ms = 3600000ull; break;
    case TimeRange::Last12Hours: ms = 12 * 3600000ull; break;
    case TimeRange::Last24Hours: ms = 24 * 3600000ull; break;
    case TimeRange::Last7Days: ms = 7 * 24 * 3600000ull; break;
    case TimeRange::Last30Days: ms = 30 * 24 * 3600000ull; break;
    default: break;
    }
    if (ms)
        terms.push_back(format(L"TimeCreated[timediff(@SystemTime)<=%I64u]", ms));
    if (terms.empty())
        return L"*";
    std::wstring out = L"*[System[";
    for (size_t i = 0; i < terms.size(); i++)
    {
        if (i) out += L" and ";
        out += terms[i];
    }
    return out + L"]]";
}

bool Reader::open(const std::wstring &path, const std::wstring &xpath, bool newest_first, bool is_file)
{
    DWORD flags = (is_file ? EvtQueryFilePath : EvtQueryChannelPath) |
                  (newest_first ? EvtQueryReverseDirection : EvtQueryForwardDirection);
    query_ = Handle(EvtQuery(nullptr, path.c_str(), xpath.c_str(), flags));
    return static_cast<bool>(query_);
}

bool Reader::open_query_list(const std::wstring &query_list, bool newest_first)
{
    DWORD flags = EvtQueryChannelPath | (newest_first ? EvtQueryReverseDirection : EvtQueryForwardDirection);
    query_ = Handle(EvtQuery(nullptr, nullptr, query_list.c_str(), flags));
    return static_cast<bool>(query_);
}

bool Reader::seek(LONGLONG position, DWORD origin)
{
    return query_ && EvtSeek(query_.get(), position, nullptr, 0, origin);
}

bool Reader::next(size_t max, std::vector<Event> &out)
{
    if (!query_)
    {
        SetLastError(ERROR_INVALID_HANDLE);
        return false;
    }
    Handle context(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem));
    if (!context)
        return false;
    size_t before = out.size();
    while (out.size() - before < max)
    {
        EVT_HANDLE raw = nullptr;
        DWORD returned = 0;
        if (!EvtNext(query_.get(), 1, &raw, 2000, 0, &returned) || returned != 1)
            break;
        Event ev;
        ev.handle = Handle(raw);
        std::vector<BYTE> buffer(sizeof(EVT_VARIANT) * (EvtSystemPropertyIdEND + 4) + 4096);
        DWORD used = 0, count = 0;
        if (!EvtRender(context.get(), raw, EvtRenderEventValues, static_cast<DWORD>(buffer.size()), buffer.data(),
                       &used, &count) && GetLastError() == ERROR_INSUFFICIENT_BUFFER)
        {
            buffer.resize(used);
            EvtRender(context.get(), raw, EvtRenderEventValues, used, buffer.data(), &used, &count);
        }
        if (count >= EvtSystemPropertyIdEND)
        {
            const EVT_VARIANT *v = reinterpret_cast<const EVT_VARIANT *>(buffer.data());
            uint64_t n = 0;
            ev.provider = variant_string(v[EvtSystemProviderName]);
            if (variant_u64(v[EvtSystemEventID], n)) ev.id = static_cast<DWORD>(n);
            if (variant_u64(v[EvtSystemLevel], n)) ev.level = static_cast<BYTE>(n);
            if (variant_u64(v[EvtSystemTask], n)) ev.task = static_cast<DWORD>(n);
            if (variant_u64(v[EvtSystemKeywords], n)) ev.keywords = n;
            if ((v[EvtSystemTimeCreated].Type & EVT_VARIANT_TYPE_MASK) == EvtVarTypeFileTime)
                ev.time = to_filetime(v[EvtSystemTimeCreated].FileTimeVal);
            if (variant_u64(v[EvtSystemEventRecordId], n)) ev.record_id = n;
            ev.channel = variant_string(v[EvtSystemChannel]);
            ev.computer = variant_string(v[EvtSystemComputer]);
        }
        out.push_back(std::move(ev));
    }
    if (out.size() > before)
        return true;
    if (GetLastError() == ERROR_SUCCESS || GetLastError() == ERROR_TIMEOUT)
        SetLastError(ERROR_NO_MORE_ITEMS);
    return false;
}

std::wstring event_xml(const Event &event)
{
    DWORD used = 0, count = 0;
    EvtRender(nullptr, event.handle.get(), EvtRenderEventXml, 0, nullptr, &used, &count);
    if (!used)
        return std::wstring();
    std::vector<wchar_t> buffer(used / sizeof(wchar_t) + 1);
    if (!EvtRender(nullptr, event.handle.get(), EvtRenderEventXml, used, buffer.data(), &used, &count))
        return std::wstring();
    return buffer.data();
}

std::wstring event_message(const Event &event)
{
    Handle publisher(EvtOpenPublisherMetadata(nullptr, event.provider.c_str(), nullptr, 0, 0));
    if (publisher)
    {
        DWORD used = 0;
        EvtFormatMessage(publisher.get(), event.handle.get(), 0, 0, nullptr, EvtFormatMessageEvent, 0, nullptr, &used);
        if (used > 1)
        {
            std::vector<wchar_t> buffer(used);
            if (EvtFormatMessage(publisher.get(), event.handle.get(), 0, 0, nullptr, EvtFormatMessageEvent, used,
                                 buffer.data(), &used) && buffer[0])
                return buffer.data();
        }
    }
    return format(L"The description for Event ID %lu from source %ls cannot be found. Either the component that raises "
                  L"this event is not installed on your local computer or the installation is corrupted. You can "
                  L"install or repair the component on the local computer.",
                  event.id, event.provider.c_str());
}

bool get_properties(const std::wstring &channel, LogProperties &out)
{
    Handle config(EvtOpenChannelConfig(nullptr, channel.c_str(), 0));
    if (!config)
        return false;
    uint64_t v = 0;
    out = LogProperties();
    out.channel = channel;
    if (channel_property(config.get(), EvtChannelConfigClassicEventlog, v)) out.classic = v != 0;
    if (channel_property(config.get(), EvtChannelConfigEnabled, v)) out.enabled = v != 0;
    if (channel_property(config.get(), EvtChannelLoggingConfigMaxSize, v)) out.max_size = v;
    uint64_t retain = 0, backup = 0;
    channel_property(config.get(), EvtChannelLoggingConfigRetention, retain);
    channel_property(config.get(), EvtChannelLoggingConfigAutoBackup, backup);
    out.retention = !retain ? Retention::Overwrite : backup ? Retention::Archive : Retention::DoNotOverwrite;
    {
        EVT_VARIANT *s = nullptr;
        std::vector<BYTE> buffer(sizeof(EVT_VARIANT) + 1024);
        DWORD used = 0;
        s = reinterpret_cast<EVT_VARIANT *>(buffer.data());
        if (EvtGetChannelConfigProperty(config.get(), EvtChannelLoggingConfigLogFilePath, 0,
                                        static_cast<DWORD>(buffer.size()), s, &used))
            out.path = variant_string(*s);
    }
    Handle log(EvtOpenLog(nullptr, channel.c_str(), EvtOpenChannelPath));
    if (log)
    {
        if (log_property(log.get(), EvtLogFileSize, v)) out.file_size = v;
        if (log_property(log.get(), EvtLogNumberOfLogRecords, v)) out.record_count = v;
        if (log_property(log.get(), EvtLogCreationTime, v)) out.created = to_filetime(v);
        if (log_property(log.get(), EvtLogLastWriteTime, v)) out.modified = to_filetime(v);
        if (log_property(log.get(), EvtLogLastAccessTime, v)) out.accessed = to_filetime(v);
    }
    return true;
}

bool set_properties(const LogProperties &props)
{
    Handle config(EvtOpenChannelConfig(nullptr, props.channel.c_str(), 0));
    if (!config)
        return false;
    EVT_VARIANT v;
    memset(&v, 0, sizeof(v));
    v.Type = EvtVarTypeUInt64;
    v.UInt64Val = props.max_size;
    if (!EvtSetChannelConfigProperty(config.get(), EvtChannelLoggingConfigMaxSize, 0, &v))
        return false;
    memset(&v, 0, sizeof(v));
    v.Type = EvtVarTypeBoolean;
    v.BooleanVal = props.retention != Retention::Overwrite;
    if (!EvtSetChannelConfigProperty(config.get(), EvtChannelLoggingConfigRetention, 0, &v))
        return false;
    v.BooleanVal = props.retention == Retention::Archive;
    if (!EvtSetChannelConfigProperty(config.get(), EvtChannelLoggingConfigAutoBackup, 0, &v))
        return false;
    v.BooleanVal = props.enabled;
    if (!EvtSetChannelConfigProperty(config.get(), EvtChannelConfigEnabled, 0, &v))
        return false;
    return EvtSaveChannelConfig(config.get(), 0) != FALSE;
}

bool clear_log(const std::wstring &channel, const std::wstring *backup_file)
{
    return EvtClearLog(nullptr, channel.c_str(), backup_file ? backup_file->c_str() : nullptr, 0) != FALSE;
}

bool export_log(const std::wstring &channel, const std::wstring &xpath, const std::wstring &file, bool channel_is_file)
{
    return EvtExportLog(nullptr, channel.c_str(), xpath.c_str(), file.c_str(),
                        (channel_is_file ? EvtExportLogFilePath : EvtExportLogChannelPath) | EvtExportLogOverwrite) != FALSE;
}

std::wstring view_query_list(const View &view)
{
    std::wstring xpath = to_xpath(view.filter);
    std::wstring out = L"<QueryList><Query Id=\"0\" Path=\"" + xml_escape(view.channels.empty() ? L"" : view.channels[0]) + L"\">";
    for (const auto &channel : view.channels)
        out += L"<Select Path=\"" + xml_escape(channel) + L"\">" + xml_escape(xpath) + L"</Select>";
    return out + L"</Query></QueryList>";
}

bool save_view(const std::wstring &dir, const View &view)
{
    if (view.name.empty() || view.name.find_first_of(L"\\/:*?\"<>|") != std::wstring::npos)
    {
        SetLastError(ERROR_INVALID_NAME);
        return false;
    }
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring text = L"<ViewerConfig><QueryConfig><QueryParams><UserQuery /></QueryParams><QueryNode><Name>" +
                        xml_escape(view.name) + L"</Name><Description>" + xml_escape(view.description) +
                        L"</Description>" + view_query_list(view) + L"</QueryNode></QueryConfig></ViewerConfig>";
    std::wstring path = dir + L"\\" + view.name + L".xml";
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    int bytes = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string utf8(static_cast<size_t>(bytes), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), utf8.data(), bytes, nullptr, nullptr);
    DWORD written = 0;
    bool ok = WriteFile(f, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr) && written == utf8.size();
    CloseHandle(f);
    return ok;
}

bool load_views(const std::wstring &dir, std::vector<std::pair<std::wstring, std::wstring>> &out)
{
    out.clear();
    WIN32_FIND_DATAW fd;
    HANDLE find = FindFirstFileW((dir + L"\\*.xml").c_str(), &fd);
    if (find == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND;
    do
    {
        std::wstring path = dir + L"\\" + fd.cFileName;
        HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) continue;
        LARGE_INTEGER size;
        std::string bytes;
        if (GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart < (1 << 20))
        {
            bytes.resize(static_cast<size_t>(size.QuadPart));
            DWORD read = 0;
            if (!ReadFile(f, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr)) bytes.clear();
            else bytes.resize(read);
        }
        CloseHandle(f);
        int chars = MultiByteToWideChar(CP_UTF8, 0, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
        std::wstring text(static_cast<size_t>(chars), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, bytes.data(), static_cast<int>(bytes.size()), text.data(), chars);
        size_t n1 = text.find(L"<Name>"), n2 = text.find(L"</Name>");
        size_t q1 = text.find(L"<QueryList>"), q2 = text.find(L"</QueryList>");
        if (n1 == std::wstring::npos || n2 == std::wstring::npos || q1 == std::wstring::npos || q2 == std::wstring::npos || n2 < n1 || q2 < q1)
            continue;
        out.emplace_back(text.substr(n1 + 6, n2 - n1 - 6), text.substr(q1, q2 + 12 - q1));
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    return true;
}

} // namespace orosi::evt
