// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "scan/handles.hpp"

#include "nt.hpp"

#include <cstdio>
#include <cstddef>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "config.hpp"
#include "core/guard.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "json_writer.hpp"
#include "report/cards.hpp"
#include "strings.hpp"
#include "trust/engine.hpp"

namespace mebet::handles {

namespace {

constexpr int kSystemProcessInformation = 5;
constexpr int kSystemExtendedHandleInformation = 64;

// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX (phnt).
struct HandleEntry {
    PVOID object;
    ULONG_PTR pid;
    ULONG_PTR handle;
    ULONG access;
    USHORT creator_back_trace_index;
    USHORT type_index;
    ULONG attributes;
    ULONG reserved;
};
struct HandleTable {
    ULONG_PTR count;
    ULONG_PTR reserved;
    HandleEntry entries[1];
};

// What lets a program see or change the game from outside: its memory and its threads, and the rights
// that give those — DUP_HANDLE (the game's own pseudo-handle duplicated is a full handle on it),
// CREATE_PROCESS (a clone of the game's memory in a process of one's own), WRITE_DAC / WRITE_OWNER (a DACL
// rewritten to let anything in). SET_INFORMATION (priority, affinity: Process Lasso and the like) and
// SUSPEND_RESUME (the watchdog's business) give none of it.
constexpr ULONG kDangerous = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD |
                             PROCESS_DUP_HANDLE | PROCESS_CREATE_PROCESS | WRITE_DAC | WRITE_OWNER;
// On a thread of the game: its context (a hijack) and APCs (queuing one needs SET_CONTEXT), its DACL.
constexpr ULONG kDangerousThread = THREAD_SET_CONTEXT | WRITE_DAC | WRITE_OWNER;

// Programs that run whatever code they are given, signed or not: a script, a library entry point, a
// debugger's commands. Their signature says nothing of what holds the game open in them, so they never
// pass as a holder (the launcher's javaw.exe among them: its handle is on the wrapper's first stage only).
const wchar_t* const kCodeHosts[] = {
    L"powershell.exe", L"powershell_ise.exe", L"pwsh.exe", L"cmd.exe", L"rundll32.exe", L"regsvr32.exe",
    L"mshta.exe", L"wscript.exe", L"cscript.exe", L"msbuild.exe", L"installutil.exe", L"dotnet.exe",
    L"java.exe", L"javaw.exe", L"windbg.exe", L"windbgx.exe", L"cdb.exe", L"ntsd.exe", L"kd.exe",
    L"dbgsrv.exe", L"vsjitdebugger.exe", L"msvsmon.exe",
};

bool code_host(const std::wstring& path) {
    const std::wstring name = win::file_name_of(path);
    for (const wchar_t* h : kCodeHosts)
        if (win::name_equals(name, h)) return true;
    return false;
}

// One query of a system table, into a buffer kept between sweeps (the handle table of a busy desktop
// is several megabytes: grown once, not every five seconds).
bool query(int cls, std::vector<unsigned char>& buf) {
    const auto f = nt::api().NtQuerySystemInformation;
    if (!f) return false;
    if (buf.size() < (1u << 20)) buf.resize(1u << 20);
    for (int attempt = 0; attempt < 8; ++attempt) {
        ULONG need = 0;
        const NTSTATUS s = f(cls, buf.data(), static_cast<ULONG>(buf.size()), &need);
        if (nt::ok(s)) return true;
        if (s != nt::kStatusInfoLengthMismatch && s != nt::kStatusBufferTooSmall) return false;
        std::size_t next = need > buf.size() ? need + need / 4 : buf.size() * 2;
        if (next > (256u << 20)) return false;
        buf.resize(next);
    }
    return false;
}

struct ProcessFacts {
    bool listed = false;
    ULONG session = 0;
    ULONG_PTR parent = 0;
    std::uint64_t created = 0;
    std::wstring name;  // image file name from the process list
};

// pid → facts, from one walk of the process list (no process is opened for it).
std::map<ULONG_PTR, ProcessFacts> process_list() {
    static std::vector<unsigned char> buf;
    std::map<ULONG_PTR, ProcessFacts> out;
    if (!query(kSystemProcessInformation, buf)) return out;
    std::size_t off = 0;
    for (int guard_count = 0; guard_count < 65536; ++guard_count) {
        if (off + sizeof(SYSTEM_PROCESS_INFORMATION) > buf.size()) break;
        const auto* p = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buf.data() + off);
        ProcessFacts f;
        f.listed = true;
        f.session = p->SessionId;
        f.parent = reinterpret_cast<ULONG_PTR>(p->Reserved2);  // InheritedFromUniqueProcessId
        // CreateTime: after WorkingSetPrivateSize (8), HardFaultCount (4), NumberOfThreadsHighWatermark
        // (4) and CycleTime (8) at the start of Reserved1.
        f.created = *reinterpret_cast<const std::uint64_t*>(p->Reserved1 + 24);
        if (p->ImageName.Buffer && p->ImageName.Length)
            f.name.assign(p->ImageName.Buffer, p->ImageName.Length / sizeof(wchar_t));
        out[reinterpret_cast<ULONG_PTR>(p->UniqueProcessId)] = f;
        if (!p->NextEntryOffset) break;
        off += p->NextEntryOffset;
    }
    return out;
}

// The executable of a process, from the kernel by its id (SystemProcessIdInformation) — no handle on the
// process is needed. A standard-user game may not open csrss.exe even to ask its name, and csrss holds
// a full handle on every process of its session: judged by this path, it is the Microsoft file it is.
std::wstring image_path_by_pid(ULONG_PTR pid) {
    const auto f = nt::api().NtQuerySystemInformation;
    if (!f) return std::wstring();
    struct {
        HANDLE process_id;
        UNICODE_STRING image_name;
    } info{};
    std::vector<wchar_t> buf(1024);
    for (int attempt = 0; attempt < 2; ++attempt) {
        info.process_id = reinterpret_cast<HANDLE>(pid);
        info.image_name.Length = 0;
        info.image_name.MaximumLength = static_cast<USHORT>(buf.size() * sizeof(wchar_t));
        info.image_name.Buffer = buf.data();
        const NTSTATUS s = f(88 /* SystemProcessIdInformation */, &info, sizeof(info), nullptr);
        if (nt::ok(s)) return win::nt_to_dos(std::wstring(buf.data(), info.image_name.Length / sizeof(wchar_t)));
        if (s != nt::kStatusInfoLengthMismatch || info.image_name.MaximumLength <= buf.size() * sizeof(wchar_t) ||
            info.image_name.MaximumLength > 0x7FFE)
            return std::wstring();
        buf.resize(info.image_name.MaximumLength / sizeof(wchar_t) + 1);
    }
    return std::wstring();
}

// A handle of our own on this process, to find this process's object in the table. Protected from
// CloseHandle and checked on every sweep: a closed or reused value would tie the sweep to another object
// (or to none) without a word.
HANDLE self_handle() {
    static HANDLE h = nullptr;
    if (h && GetProcessId(h) == GetCurrentProcessId()) return h;
    HANDLE d = nullptr;
    if (DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &d,
                        PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
        SetHandleInformation(d, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
        h = d;
    }
    return h;
}

// A sweep that cannot see the table (the query fails, our own handle is not in it) checks nothing:
// said once, as a guard error, after a few in a row — not silence for the rest of the game.
int g_blind_in_a_row = 0;
void sweep_blind(const char* why) {
    static bool said = false;
    if (++g_blind_in_a_row < 3 || said) return;
    said = true;
    report::guard_error("handles_sweep_blind", why);
}

enum class Holder { allowed, foreign, unknown };

struct Judged {
    Holder holder = Holder::unknown;
    std::wstring path;  // the holder's executable, when it could be read
    trust::Decision decision;
    bool decided = false;
};

Judged judge_holder(ULONG_PTR pid, const std::map<ULONG_PTR, ProcessFacts>& procs) {
    Judged j;
    if (pid == 0 || pid == 4) {  // idle, the kernel
        j.holder = Holder::allowed;
        return j;
    }
    const DWORD me = GetCurrentProcessId();
    const auto self = procs.find(me);
    const auto it = procs.find(pid);
    if (it == procs.end()) return j;  // gone meanwhile: nothing to judge
    const ProcessFacts& f = it->second;
    // No exception for the parent: the game's parent is the wrapper's first stage (exe/main.cpp), which
    // keeps only SYNCHRONIZE | QUERY_LIMITED on it — never a right this sweep looks at. A parent that does
    // hold the game open for its memory started the game itself, past the first stage: judged as anyone.
    (void)self;
    // Services (session 0) are judged as any holder: by their executable's signature — the system's own,
    // the antivirus publishers. An administrator's tool installed as a service is not let be for that.
    // Its executable: through a handle when the game may open it, else from the kernel by its id.
    if (const HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid))) {
        wchar_t path[MAX_PATH * 4];
        DWORD n = MAX_PATH * 4;
        if (QueryFullProcessImageNameW(h, 0, path, &n)) j.path.assign(path, n);
        CloseHandle(h);
    }
    if (j.path.empty()) j.path = image_path_by_pid(pid);
    if (j.path.empty()) {
        if (f.session == 0) {  // a service the game may not look at: cannot be told, let be
            j.holder = Holder::allowed;
            return j;
        }
        // In the player's session and not even its executable can be told: foreign.
        j.holder = Holder::foreign;
        j.path = f.name;
        return j;
    }
    if (code_host(j.path)) {
        j.holder = Holder::foreign;
        return j;
    }
    {
        watchdog::SlowWork slow;  // a signature check of an unseen executable can take a while
        j.decision = trust::decide_path(j.path);
    }
    j.decided = true;
    // A check that did not finish (a disk busy past the time limit, no catalog service) tells nothing of
    // the file: asked again on the next sweep, never taken for a foreign program.
    const config::Reason r = j.decision.verdict.reason;
    if (!j.decision.verdict.allowed && (r == config::Reason::verify_timeout || r == config::Reason::catalog_unavailable)) {
        j.holder = Holder::unknown;
        return j;
    }
    j.holder = j.decision.verdict.allowed ? Holder::allowed : Holder::foreign;
    return j;
}

std::string access_hex(ULONG a) {
    char b[16];
    std::snprintf(b, sizeof(b), "0x%lx", static_cast<unsigned long>(a));
    return b;
}

void close_foreign_handle(ULONG_PTR pid, ULONG access, const Judged& j, const char* tied_by) {
    report::Event ev;
    ev.type = "close.foreign_handle";
    ev.level = report::Level::error;
    const std::wstring name = win::file_name_of(j.path);
    ev.title = "Closed: another program holds the game open for its memory: " + to_utf8(name);
    JsonWriter w;
    w.begin_object();
    w.field("holder_pid", static_cast<std::uint64_t>(pid));
    w.field("access", access_hex(access));
    w.field("tied_by", tied_by);
    if (j.decided) {
        w.key("holder").raw(cards::file_card_json(j.decision));
    } else {
        w.field("holder_name", to_utf8(name));
        w.field("holder_readable", false);
    }
    w.end_object();
    ev.extra_json = w.take();
    const std::string group = j.decided && j.decision.facts.hashed ? j.decision.facts.sha256.hex()
                                                                 : to_utf8(lower_ascii(name));
    ev.fingerprint = {"close.foreign_handle", group.empty() ? std::string("unnamed") : group};
    guard::signal(config::Module::foreign_handles, config::Reason::foreign_handle, name, std::move(ev));
}

// A handle another process holds is on this process: duplicated from its owner and compared.
// Only where the owner may be opened for that; false when it cannot be told.
bool duplicate_is_self(ULONG_PTR pid, ULONG_PTR value, std::map<ULONG_PTR, HANDLE>& owners) {
    auto it = owners.find(pid);
    if (it == owners.end())
        it = owners.emplace(pid, OpenProcess(PROCESS_DUP_HANDLE, FALSE, static_cast<DWORD>(pid))).first;
    if (!it->second) return false;
    HANDLE dup = nullptr;
    if (!DuplicateHandle(it->second, reinterpret_cast<HANDLE>(value), GetCurrentProcess(), &dup,
                         PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0))
        return false;
    const bool self = GetProcessId(dup) == GetCurrentProcessId();
    CloseHandle(dup);
    return self;
}

// Handles on every thread of the game, open while the table is read: their objects in the table are the
// game's threads (a thread handle another process holds is judged when it names one of them).
std::vector<HANDLE> own_threads() {
    std::vector<HANDLE> out;
    const auto& a = nt::api();
    if (!a.NtGetNextThread) return out;
    HANDLE prev = nullptr;
    for (int i = 0; i < 8192; ++i) {
        HANDLE next = nullptr;
        if (!nt::ok(a.NtGetNextThread(nt::current_process(), prev, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &next)) || !next)
            break;
        out.push_back(next);
        prev = next;
    }
    return out;
}

void judge_entry(ULONG_PTR pid, ULONG access, const char* tied_by, std::map<ULONG_PTR, ProcessFacts>& procs,
                 std::map<ULONG_PTR, std::uint64_t>& allowed_holders, bool& stop) {
    if (procs.empty()) procs = process_list();
    const auto p = procs.find(pid);
    const std::uint64_t created = p != procs.end() ? p->second.created : 0;
    const auto known = allowed_holders.find(pid);
    if (known != allowed_holders.end() && known->second == created) return;
    const Judged j = judge_holder(pid, procs);
    if (j.holder == Holder::allowed) {
        allowed_holders[pid] = created;
        return;
    }
    if (j.holder == Holder::foreign) {
        close_foreign_handle(pid, access, j, tied_by);
        if (config::closes(config::Module::foreign_handles)) stop = true;
        allowed_holders[pid] = created;  // report mode: reported once per holder process
    }
}

}  // namespace

void sweep() {
    if (!config::enabled(config::Module::foreign_handles)) return;
    const HANDLE mine = self_handle();
    if (!mine) return sweep_blind("no handle of our own");
    std::vector<HANDLE> threads = own_threads();
    struct Close {
        std::vector<HANDLE>& v;
        ~Close() {
            for (HANDLE h : v) CloseHandle(h);
        }
    } close_threads{threads};
    static std::vector<unsigned char> buf;
    if (!query(kSystemExtendedHandleInformation, buf)) return sweep_blind("handle table query failed");
    watchdog::worker_beat();
    const auto* table = reinterpret_cast<const HandleTable*>(buf.data());
    const std::size_t max_count = (buf.size() - offsetof(HandleTable, entries)) / sizeof(HandleEntry);
    const std::size_t count = table->count < max_count ? static_cast<std::size_t>(table->count) : max_count;
    const ULONG_PTR me = GetCurrentProcessId();

    // This process's object and the type index of process objects, from our own handle; the objects of
    // the game's threads and the type index of thread objects, from the handles opened above.
    PVOID self_object = nullptr;
    USHORT process_type = 0, thread_type = 0;
    bool found = false;
    std::set<ULONG_PTR> own_thread_handles;
    for (HANDLE h : threads) own_thread_handles.insert(reinterpret_cast<ULONG_PTR>(h));
    std::set<PVOID> thread_objects;
    for (std::size_t i = 0; i < count; ++i) {
        const HandleEntry& e = table->entries[i];
        if (e.pid != me) continue;
        if (e.handle == reinterpret_cast<ULONG_PTR>(mine)) {
            self_object = e.object;
            process_type = e.type_index;
            found = true;
        } else if (own_thread_handles.count(e.handle)) {
            thread_type = e.type_index;
            if (e.object) thread_objects.insert(e.object);
        }
    }
    if (!found) return sweep_blind("our own handle is not in the table");
    g_blind_in_a_row = 0;

    std::map<ULONG_PTR, ProcessFacts> procs;
    std::map<ULONG_PTR, HANDLE> owners;  // for duplicating, when object addresses are hidden
    // Holders already judged allowed, kept across sweeps by pid and creation time (a judged launcher
    // or csrss is not judged again every five seconds; a reused id is a new process).
    static std::map<ULONG_PTR, std::uint64_t> allowed_holders;
    bool stop = false;
    for (std::size_t i = 0; i < count && !guard::closing() && !stop; ++i) {
        const HandleEntry& e = table->entries[i];
        if (e.pid == me) continue;
        if (e.type_index == process_type && (e.access & kDangerous)) {
            const char* tied_by = "object";
            if (self_object) {
                if (e.object != self_object) continue;
            } else {
                if (!duplicate_is_self(e.pid, e.handle, owners)) continue;
                tied_by = "duplicate";
            }
            judge_entry(e.pid, e.access, tied_by, procs, allowed_holders, stop);
        } else if (thread_type && e.type_index == thread_type && (e.access & kDangerousThread) && e.object &&
                   thread_objects.count(e.object)) {
            // A thread handle with the right to move the thread or queue it work. Told only by the
            // object's address: where the system hides addresses (Windows 11 24H2 without SeDebugPrivilege),
            // matching every thread handle of the system by duplication would cost far too much.
            judge_entry(e.pid, e.access, "thread", procs, allowed_holders, stop);
        }
    }
    for (auto& [pid, h] : owners)
        if (h) CloseHandle(h);
}

}  // namespace mebet::handles
