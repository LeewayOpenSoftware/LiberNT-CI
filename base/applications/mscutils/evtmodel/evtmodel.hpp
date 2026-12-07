/*
 * PROJECT:     Orosi Event Viewer model
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     What the native Event Viewer module needs from the event log: channel tree,
 *              Filter Current Log, record paging and details, log properties, clear, export
 *              and custom views, all over wevtapi (C++20; the UI host binds to this).
 * COPYRIGHT:   Copyright 2026 LeewayOpenSoftware
 */

#pragma once

#include <windows.h>
#include <winevt.h>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace orosi::evt {

/* Owns an EVT_HANDLE */
class Handle
{
public:
    Handle() = default;
    explicit Handle(EVT_HANDLE h) : h_(h) {}
    Handle(Handle &&o) noexcept : h_(o.h_) { o.h_ = nullptr; }
    Handle &operator=(Handle &&o) noexcept
    {
        if (this != &o) { reset(); h_ = o.h_; o.h_ = nullptr; }
        return *this;
    }
    Handle(const Handle &) = delete;
    Handle &operator=(const Handle &) = delete;
    ~Handle() { reset(); }
    EVT_HANDLE get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }
    void reset() { if (h_) { EvtClose(h_); h_ = nullptr; } }
private:
    EVT_HANDLE h_ = nullptr;
};

/* Navigation tree: Custom Views, Windows Logs, Applications and Services Logs */
struct TreeNode
{
    std::wstring name;
    std::wstring channel;               /* empty for a folder */
    std::vector<TreeNode> children;
};

std::vector<std::wstring> enumerate_channels();
TreeNode build_tree(const std::vector<std::wstring> &channels);

/* Filter Current Log */
enum class TimeRange { Any, LastHour, Last12Hours, Last24Hours, Last7Days, Last30Days };

struct Filter
{
    unsigned levels = 0;                /* bit n set: Level n (1 critical .. 5 verbose); 0 = any */
    std::vector<std::wstring> sources;
    std::wstring event_ids;             /* "1,2,100-200,-300": ranges, and -N excludes */
    TimeRange time = TimeRange::Any;
    uint64_t keywords = 0;              /* any of these bits; 0 = any */
    std::vector<unsigned> tasks;
};

bool parse_event_ids(const std::wstring &text, std::vector<std::pair<unsigned, unsigned>> &include,
                     std::vector<unsigned> &exclude);
std::wstring to_xpath(const Filter &filter);   /* L"*" when the filter selects everything */

/* Records */
struct Event
{
    DWORD id = 0;
    BYTE level = 0;
    DWORD task = 0;
    uint64_t keywords = 0;
    FILETIME time{};
    uint64_t record_id = 0;
    std::wstring provider, channel, computer;
    Handle handle;                      /* for the details pane */
};

class Reader
{
public:
    /* channel_or_file is a channel path, or a file when is_file; xpath as to_xpath() returns */
    bool open(const std::wstring &channel_or_file, const std::wstring &xpath, bool newest_first, bool is_file = false);
    /* A QueryList document over several channels (a custom view) */
    bool open_query_list(const std::wstring &query_list, bool newest_first);
    bool next(size_t max, std::vector<Event> &out);   /* false with ERROR_NO_MORE_ITEMS at the end */
    bool seek(LONGLONG position, DWORD origin = EvtSeekRelativeToFirst);
private:
    Handle query_;
};

std::wstring event_xml(const Event &event);
std::wstring event_message(const Event &event);   /* the rendered description, or Windows' "cannot be found" text */

/* Log properties */
enum class Retention { Overwrite, Archive, DoNotOverwrite };

struct LogProperties
{
    std::wstring channel, path;
    bool classic = false;
    bool enabled = true;
    uint64_t max_size = 0;
    Retention retention = Retention::Overwrite;
    uint64_t file_size = 0, record_count = 0;
    FILETIME created{}, modified{}, accessed{};
};

bool get_properties(const std::wstring &channel, LogProperties &out);
bool set_properties(const LogProperties &props);   /* max size, retention, enabled */

/* Operations */
bool clear_log(const std::wstring &channel, const std::wstring *backup_file);
bool export_log(const std::wstring &channel, const std::wstring &xpath, const std::wstring &file, bool channel_is_file = false);

/* Custom views: a QueryList kept in <dir>\<name>.xml in the viewer's own envelope */
struct View
{
    std::wstring name, description;
    std::vector<std::wstring> channels;
    Filter filter;
};

std::wstring view_query_list(const View &view);
bool save_view(const std::wstring &dir, const View &view);
bool load_views(const std::wstring &dir, std::vector<std::pair<std::wstring, std::wstring>> &name_and_query_list);

} // namespace orosi::evt
