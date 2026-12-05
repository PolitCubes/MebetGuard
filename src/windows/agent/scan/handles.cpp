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
#include "trust/pe_file.hpp"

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

// A handle on the process that can do nothing to the game but read its memory: of the rights above it
// has that one alone. Not asked of a handle on a thread — there the same bit is THREAD_SET_CONTEXT.
constexpr bool only_reads(ULONG process_access) { return (process_access & kDangerous) == PROCESS_VM_READ; }
static_assert(only_reads(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE));
static_assert(!only_reads(PROCESS_VM_READ | PROCESS_VM_WRITE) && !only_reads(PROCESS_VM_READ | PROCESS_DUP_HANDLE) &&
              !only_reads(PROCESS_VM_READ | WRITE_DAC) && !only_reads(PROCESS_ALL_ACCESS));

// Programs that run whatever code they are given: a script, a library's entry point, a debugger's
// commands. Their signature says whose program it is and nothing of what holds the game open in it, so
// none of them passes as a holder. Known by the name of the file and by the name the file carries inside
// (pe::original_file_name): a copy under another name is the same program with the same signature.
// The programs of the Java the game runs on are not counted here one by one — each of them is a way to
// run Java code, and they are known together, by their publisher (judge_holder); java.exe and javaw.exe
// stand in the list for a Java signed by someone else who is trusted.
// Two names are the ones a file carries inside where that differs from the file's own: pwsh.exe says
// "pwsh.dll", dotnet.exe says ".NET Host".
const wchar_t* const kCodeHosts[] = {
    L"powershell.exe", L"powershell_ise.exe", L"pwsh.exe", L"pwsh.dll", L"cmd.exe", L"rundll32.exe",
    L"regsvr32.exe", L"mshta.exe", L"wscript.exe", L"cscript.exe", L"msbuild.exe", L"installutil.exe",
    L"dotnet.exe", L".NET Host", L"java.exe", L"javaw.exe", L"windbg.exe", L"windbgx.exe", L"cdb.exe",
    L"ntsd.exe", L"kd.exe", L"dbgsrv.exe", L"vsjitdebugger.exe", L"msvsmon.exe",
};

bool code_host(const std::wstring& name) {
    for (const wchar_t* h : kCodeHosts)
        if (win::name_equals(name, h)) return true;
    return false;
}

// Test builds only. The signature check of a holder with this executable comes out as one that did not
// finish (MEBET_TEST_HOLDER_UNFINISHED=<file name>: a disk too busy to read the file in time); a holder
// with this executable counts as a service (MEBET_TEST_HOLDER_SERVICE=<file name>).
bool test_names(const wchar_t* variable, const std::wstring& file_name) {
    if (!config::kTestBuild) return false;
    const std::wstring v = win::env(variable);
    return !v.empty() && win::name_equals(v, file_name);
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

// The executable of a process, from the kernel by its id — no handle on the process is needed. A
// standard-user game may not open csrss.exe even to ask its name, and csrss holds a full handle on
// every process of its session: judged by this path, it is the Microsoft file it is.
std::wstring image_path_by_pid(ULONG_PTR pid) {
    return win::nt_to_dos(nt::image_name_by_pid(pid));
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

// The session this process runs in.
ULONG own_session() {
    static const ULONG session = [] {
        DWORD s = 0;
        return ProcessIdToSessionId(GetCurrentProcessId(), &s) ? static_cast<ULONG>(s) : 0ul;
    }();
    return session;
}

// A service: a process of session 0 beside a game in a player's session. A game that runs in session 0
// itself (a CI runner started as a service) has neighbours there, judged like anyone.
bool is_service(const ProcessFacts& f) {
    if (test_names(L"MEBET_TEST_HOLDER_SERVICE", f.name)) return true;
    return f.session == 0 && own_session() != 0;
}

enum class Holder {
    allowed,     // may hold the game
    foreign,     // may not
    unfinished,  // the check of its file did not finish: nothing is known of the file yet
    gone,        // no such process any more: nothing to judge
};

struct Judged {
    Holder holder = Holder::gone;
    std::wstring path;      // the holder's executable, when it could be read
    std::wstring original;  // the name that file carries inside, when that is what gave it away
    trust::Decision decision;
    bool decided = false;
    const char* rule = "";  // which rule refused it

    Judged& is(Holder h, const char* by_rule) {
        holder = h;
        rule = by_rule;
        return *this;
    }
};

Judged judge_holder(ULONG_PTR pid, const std::map<ULONG_PTR, ProcessFacts>& procs) {
    Judged j;
    if (pid == 0 || pid == 4) {  // idle, the kernel
        j.holder = Holder::allowed;
        return j;
    }
    const auto it = procs.find(pid);
    if (it == procs.end()) return j;  // gone meanwhile
    const ProcessFacts& f = it->second;
    // No exception for the parent: the game's parent is the wrapper's first stage (exe/main.cpp), which
    // keeps only SYNCHRONIZE | QUERY_LIMITED on it — never a right this sweep looks at.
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
        j.rule = "unnamed";
        j.path = f.name;
        return j;
    }
    // The file is judged through this handle and then read through it: what is read is what was judged.
    HANDLE file = INVALID_HANDLE_VALUE;
    struct Close {
        HANDLE& h;
        ~Close() {
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    } close_file{file};
    // A signature check of an unseen executable can take a while, and so can the read of its file further
    // down: the disk is the game's too.
    watchdog::SlowWork slow;
    j.decision = trust::decide_path(j.path, &file);
    j.decided = true;
    trust::Verdict& v = j.decision.verdict;
    const std::wstring name = win::file_name_of(j.path);
    if (test_names(L"MEBET_TEST_HOLDER_UNFINISHED", name)) {  // as the engine answers for a check that ran out of time
        v.allowed = false;
        v.reason = config::Reason::verify_timeout;
        v.rule = "timeout";
    }
    // A program of the Java the game runs on runs any Java code it is given. Told by the publisher of its
    // file: whichever of them it is and whatever the file is called (the launcher's javaw.exe among them —
    // its handle is on the wrapper's first stage only).
    if (v.allowed && v.trust == trust::Trust::java) return j.is(Holder::foreign, "java");
    // A program that runs any script or library it is given, by its file's name. Whatever the check of
    // its file says, or does not get to say, the answer is the same — so it is not asked about again.
    if (code_host(name)) return j.is(Holder::foreign, "code_host");
    if (!v.allowed) {
        // A check that did not finish (a disk busy past the time limit, no catalog service) tells nothing
        // of the file — neither that it is a foreign program nor that it is not. Asked again on a later
        // sweep, a limited number of times (judge_entry).
        const bool unfinished =
            v.reason == config::Reason::verify_timeout || v.reason == config::Reason::catalog_unavailable;
        return unfinished ? j.is(Holder::unfinished, "unfinished") : j.is(Holder::foreign, "not_trusted");
    }
    // Trusted as a file. As a holder of the game it still is not, when what holds the game in it is
    // somebody else's doing.
    // The guard's own executable is let in as a part of this process, not as a holder of it: no process
    // of the guard keeps the game open for its memory — the first stage least of all. One that does is
    // being used by whoever started it.
    if (v.trust == trust::Trust::exe) return j.is(Holder::foreign, "own_exe");
    // One of the code hosts under another file name: told by the name the file carries inside. A file
    // that stopped reading before that name was read is no better known than one whose signature check
    // did not finish, and is asked about again the same way.
    bool read = false;
    {
        const pe::Bytes bytes(file);
        read = pe::original_file_name(bytes, pe::read_layout(bytes), j.original);
    }
    if (!read) return j.is(Holder::unfinished, "unread");
    if (code_host(j.original)) return j.is(Holder::foreign, "code_host");
    j.original.clear();
    return j.is(Holder::allowed, "");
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
    w.field("rule", j.rule);
    if (!j.original.empty()) w.field("original_name", to_utf8(j.original));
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

// What one sweep carries from one handle to the next.
struct Sweep {
    std::map<ULONG_PTR, ProcessFacts> procs;  // the process list, read when the first handle needs it
    std::set<ULONG_PTR> waiting;              // holders left to be asked about again on a later sweep
    bool stop = false;                        // the game is being closed
};

// Holders already judged allowed, kept across sweeps by pid and creation time (a judged launcher or
// csrss is not judged again every five seconds; a reused id is a new process).
std::map<ULONG_PTR, std::uint64_t> g_allowed_holders;

// Sweeps that left a holder to be asked about again, the check of its signature not finished. Counted
// for the whole run of the game and for all holders together, and never set back: a count per holder is
// a fresh count for every new process, and one that a clean sweep clears is cleared by letting go of the
// game for a moment. When config::opt().holder_recheck_max of them are spent, a holder whose check
// does not finish is a foreign program like any other the check refused.
unsigned g_put_off = 0;

// Test builds: what the sweep made of a holder it did not let be — an e2e run tells one rule's close
// from another's by it, and a holder asked about again from one closed at first sight.
void say(const char* what, const Judged& j, const std::string& more) {
    if (!config::kTestBuild) return;
    std::fprintf(stderr, "[Mebet] handle holder %s: %s, rule %s%s\n", what, to_utf8(win::file_name_of(j.path)).c_str(),
                 j.rule, more.c_str());
    std::fflush(stderr);
}

// reads_only: of the rights this sweep looks at, the handle has only the one to read the game's memory.
void judge_entry(ULONG_PTR pid, ULONG access, bool reads_only, const char* tied_by, Sweep& s) {
    if (s.waiting.count(pid)) return;  // asked about once a sweep, however many handles it holds
    if (s.procs.empty()) s.procs = process_list();
    const auto p = s.procs.find(pid);
    const std::uint64_t created = p != s.procs.end() ? p->second.created : 0;
    const auto known = g_allowed_holders.find(pid);
    if (known != g_allowed_holders.end() && known->second == created) return;
    // A service that can only read the game is let be, whatever its file. Reading cannot be kept from a
    // program an administrator installed — it opens the game and lets go of it between two sweeps, or
    // reads from the kernel — so a close here would stop nobody but a player whose antivirus or monitoring
    // service this guard has not heard of. Not remembered as an allowed holder: a handle of the same
    // service that can change the game is judged like any other, by the service's executable.
    if (reads_only && p != s.procs.end() && is_service(p->second)) return;
    const Judged j = judge_holder(pid, s.procs);
    if (j.holder == Holder::gone) return;
    if (j.holder == Holder::allowed) {
        g_allowed_holders[pid] = created;
        return;
    }
    if (j.holder == Holder::unfinished) {
        const unsigned max = config::opt().holder_recheck_max;
        if (g_put_off < max) {
            s.waiting.insert(pid);
            say("asked again", j, " (" + std::to_string(g_put_off + 1) + " of " + std::to_string(max) + ")");
            return;
        }
    }
    say("refused", j, j.original.empty() ? std::string() : " (" + to_utf8(j.original) + ")");
    close_foreign_handle(pid, access, j, tied_by);
    if (config::closes(config::Module::foreign_handles)) s.stop = true;
    g_allowed_holders[pid] = created;  // report mode: reported once per holder process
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

    Sweep s;
    std::map<ULONG_PTR, HANDLE> owners;  // for duplicating, when object addresses are hidden
    for (std::size_t i = 0; i < count && !guard::closing() && !s.stop; ++i) {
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
            judge_entry(e.pid, e.access, only_reads(e.access), tied_by, s);
        } else if (thread_type && e.type_index == thread_type && (e.access & kDangerousThread) && e.object &&
                   thread_objects.count(e.object)) {
            // A thread handle with the right to move the thread or queue it work. Told only by the
            // object's address: where the system hides addresses (Windows 11 24H2 without SeDebugPrivilege),
            // matching every thread handle of the system by duplication would cost far too much.
            judge_entry(e.pid, e.access, false, "thread", s);
        }
    }
    if (!s.waiting.empty()) ++g_put_off;
    for (auto& [pid, h] : owners)
        if (h) CloseHandle(h);
}

}  // namespace mebet::handles
