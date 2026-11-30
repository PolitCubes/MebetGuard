// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "hooks/load_gate.hpp"

#include <atomic>
#include <cstdio>

#include "config.hpp"
#include "core/foreign_stop.hpp"
#include "core/guard.hpp"
#include "core/module_table.hpp"
#include "core/timing.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "scan/image_integrity.hpp"
#include "trust/file_identity.hpp"
#include "json_writer.hpp"
#include "mebet_trust_data.hpp"
#include "report/cards.hpp"
#include "strings.hpp"

namespace mebet::gate {

namespace {

// Per-thread state of the gate. Plain data only: no constructor runs in a hook.
struct ThreadState {
    bool busy;                   // a decision is running on this thread (nested loads)
    HANDLE last_section;         // section the gate just approved on this thread
    trust::Trust last_trust;
    std::wstring* last_path;     // owned
    trust::FileIdentity* last_id;  // owned; the judged file
    HANDLE no_writers;           // the file reopened denying writes, from the check until the section exists
    bool judged_usn_known;       // the USN the allowed file had when judged, to be looked at again
    std::uint64_t judged_journal;  // once the section has been made of it (confirm_section)
    std::int64_t judged_usn;
};
thread_local ThreadState t_gate = {false, nullptr, trust::Trust::unknown, nullptr, nullptr, nullptr, false, 0, 0};
thread_local int t_own_read = 0;

std::atomic<bool> g_jvm_started{false};
PVOID g_cookie = nullptr;

void set_last(HANDLE section, trust::Trust t, const std::wstring& path, const trust::FileIdentity* id) {
    t_gate.last_section = section;
    t_gate.last_trust = t;
    delete t_gate.last_path;
    t_gate.last_path = new std::wstring(path);
    delete t_gate.last_id;
    t_gate.last_id = id ? new trust::FileIdentity(*id) : nullptr;
}

void clear_last() {
    t_gate.last_section = nullptr;
    delete t_gate.last_path;
    t_gate.last_path = nullptr;
    delete t_gate.last_id;
    t_gate.last_id = nullptr;
}

bool system_path(const std::wstring& path) {
    const std::wstring w = win::windows_dir();
    return win::path_under(path, w + L"\\System32") || win::path_under(path, w + L"\\SysWOW64") ||
           win::path_under(path, w + L"\\WinSxS");
}

std::uintptr_t current_thread_start() {
    PVOID start = nullptr;
    const auto& a = nt::api();
    if (a.NtQueryInformationThread)
        a.NtQueryInformationThread(nt::current_thread(), nt::kThreadQuerySetWin32StartAddress, &start, sizeof(start), nullptr);
    return reinterpret_cast<std::uintptr_t>(start);
}

// A remote thread created right at LoadLibrary* is the classic injector pattern.
bool started_at_loadlibrary(std::uintptr_t start) {
    static const char* const names[] = {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"};
    for (const wchar_t* mod : {L"kernel32.dll", L"kernelbase.dll"}) {
        HMODULE m = GetModuleHandleW(mod);
        if (!m) continue;
        for (const char* n : names)
            if (reinterpret_cast<std::uintptr_t>(reinterpret_cast<void*>(GetProcAddress(m, n))) == start) return true;
    }
    return false;
}

// The load is a COM activation: CoCreateInstance / CoGetClassObject loading an in-process server — a
// shell extension of the player's (7-Zip's context menu, unsigned, on a right click in a mod's file
// dialog), a class the user registered. combase or ole32 on the stack.
bool com_activation_on_stack() {
    void* frames[48];
    const USHORT n = RtlCaptureStackBackTrace(0, 48, frames, nullptr);
    for (USHORT i = 0; i < n; ++i) {
        std::uintptr_t base = 0;
        modules::Record r;
        if (!modules::find(reinterpret_cast<std::uintptr_t>(frames[i]), nullptr, &base) || !modules::record_at(base, &r))
            continue;
        const std::wstring name = lower_ascii(win::file_name_of(r.path.empty() ? r.kernel_name : r.path));
        if (name == L"combase.dll" || name == L"ole32.dll") return true;
    }
    return false;
}

// A COM server not on the list is refused its load — and only that: no code of it runs, the dialog or
// the class works without it, the game goes on. Closing the game for 7-Zip on a right click protected
// nothing the refusal does not. Reported, once per file.
void report_com_refusal(const trust::Decision& d) {
    const std::wstring name = win::file_name_of(d.facts.path);
    if (config::kTestBuild) {
        std::fprintf(stderr, "[Mebet] refused a COM server (game goes on): %s (%s)\n", to_utf8(name).c_str(),
                     d.verdict.rule.c_str());
        std::fflush(stderr);
    }
    trust::Decision copy = d;
    guard::defer([copy, name]() {
        report::Event ev;
        ev.type = "report.com_server_refused";
        ev.level = report::Level::warning;
        ev.title = "Report: a COM server not on the list was refused its load: " + to_utf8(name);
        ev.fingerprint = {"report.com_server_refused", to_utf8(lower_ascii(name))};
        ev.dedupe_key = "com_refused:" + to_utf8(lower_ascii(name));
        if (!report::Reporter::instance().wanted(ev)) return;
        ev.extra_json = "{\"file\":" + cards::file_card_json(copy) + ",\"rule\":\"" + copy.verdict.rule + "\"}";
        report::Reporter::instance().submit(std::move(ev));
    });
}

std::uintptr_t load_requester() {
    void* frames[24];
    const USHORT n = RtlCaptureStackBackTrace(0, 24, frames, nullptr);
    USHORT i = 0;
    while (i < n && modules::in_self(reinterpret_cast<std::uintptr_t>(frames[i]))) ++i;
    while (i < n && modules::is_system_frame(reinterpret_cast<std::uintptr_t>(frames[i]))) ++i;
    return i < n ? reinterpret_cast<std::uintptr_t>(frames[i]) : 0;
}

void report_inventory(const trust::Decision& d) {
    const trust::Verdict& v = d.verdict;
    if (v.trust != trust::Trust::publisher && v.trust != trust::Trust::whql) return;
    const std::string file = to_utf8(lower_ascii(win::file_name_of(d.facts.path)));
    const std::string publisher = v.publisher >= 0 ? config::kPublishers[v.publisher].id : "whql";
    trust::Decision copy = d;
    guard::defer([copy, file, publisher]() {
        report::Event ev;
        ev.type = "inventory.module";
        ev.level = report::Level::info;
        ev.inventory = true;
        ev.title = "Inventory: " + cards::file_label(copy);
        ev.fingerprint = {"inventory.module", publisher, file};
        ev.dedupe_key = "inventory:" + publisher + ":" + file;
        // The card hashes the whole file (an 86 MB GPU driver): only for an event that will be sent —
        // not with reports off, not again for a library loaded for the hundredth time.
        if (!report::Reporter::instance().wanted(ev)) return;
        ev.extra_json = "{\"file\":" + cards::file_card_json(copy) + "}";
        report::Reporter::instance().submit(std::move(ev));
    });
    if (v.new_certificate && !d.facts.sigs.signers.empty()) {
        const trust::Signer s = d.facts.sigs.signers.front();
        guard::defer([copy, s, publisher]() {
            report::Event ev;
            ev.type = "report.new_certificate";
            ev.level = report::Level::info;
            ev.title = "New certificate of a known publisher: " + publisher + " serial " + s.serial;
            ev.fingerprint = {"report.new_certificate", publisher, s.serial};
            ev.dedupe_key = "newcert:" + publisher + ":" + s.serial;
            if (!report::Reporter::instance().wanted(ev)) return;
            ev.extra_json = "{\"file\":" + cards::file_card_json(copy) + "}";
            report::Reporter::instance().submit(std::move(ev));
        });
    }
}

// ТЗ §10: the JVM's own debugging and instrumentation agents are signed by BellSoft like
// the rest of our Java, so the publisher rule would let them in; they never belong in the game.
bool java_agent_module(const std::wstring& path) {
    static const wchar_t* const kNames[] = {L"instrument.dll", L"jdwp.dll", L"attach.dll", L"dt_socket.dll",
                                            L"dt_shmem.dll"};
    const std::wstring name = win::file_name_of(path);
    for (const wchar_t* n : kNames)
        if (iequals_ascii(name, n)) return true;
    return false;
}

// Engines that run code they are handed, whatever signs them: scripts (JScript, VBScript, Chakra, a
// scriptlet), the .NET runtime (managed code JIT-compiled in the game, under Microsoft's signature).
// Nothing in the game needs one; any of them is a way to bring unsigned code in on a signed host (an
// in-process COM server registered per user would load one for the game itself).
bool code_host_module(const std::wstring& path) {
    static const wchar_t* const kNames[] = {
        L"scrobj.dll", L"jscript.dll", L"jscript9.dll", L"jscript9legacy.dll", L"chakra.dll", L"chakracore.dll",
        L"vbscript.dll", L"msscript.ocx", L"mscoree.dll", L"mscoreei.dll", L"mscorwks.dll", L"clr.dll",
        L"coreclr.dll", L"clrjit.dll", L"hostfxr.dll", L"hostpolicy.dll",
    };
    const std::wstring name = win::file_name_of(path);
    for (const wchar_t* n : kNames)
        if (iequals_ascii(name, n)) return true;
    return false;
}

void deny_java_agent(const trust::Decision& d) {
    report::Event ev;
    ev.type = "close.jvm_agent_module";
    ev.level = report::Level::error;
    ev.title = "Closed: JVM agent library " + to_utf8(win::file_name_of(d.facts.path));
    JsonWriter w;
    w.begin_object();
    w.key("file").raw(cards::file_card_json(d));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.jvm_agent_module", to_utf8(lower_ascii(win::file_name_of(d.facts.path)))};
    guard::signal(config::Module::jvm_agents, config::Reason::jvm_agent_module, win::file_name_of(d.facts.path),
                  std::move(ev));
}

bool decide_and_apply(const trust::Decision& d, const char* phase) {
    if (d.verdict.allowed && java_agent_module(d.facts.path) && config::enabled(config::Module::jvm_agents)) {
        deny_java_agent(d);
        return !config::closes(config::Module::jvm_agents);
    }
    if (d.verdict.allowed && code_host_module(d.facts.path)) {
        trust::Decision refused = d;
        refused.verdict.allowed = false;
        refused.verdict.rule = "code_host";
        deny_module(refused, config::Reason::untrusted_module, phase);
        return !config::closes(config::Module::module_trust);
    }
    if (d.verdict.allowed) {
        report_inventory(d);
        return true;
    }
    deny_module(d, d.verdict.reason, phase);
    return !config::closes(config::Module::module_trust);
}

VOID NTAPI on_loader_event(ULONG reason, const nt::LdrDllNotificationData* data, PVOID) {
    if (!data || guard::shutting_down()) return;
    // A loader event is another thread touching the guard: if a cheat has frozen or killed the guard's
    // threads, let this one notice the stall and finish the close, rather than only publish one that a
    // frozen worker never carries out. The loader always calls this on a thread with its TLS in place.
    watchdog::check_from_hook();
    const auto base = reinterpret_cast<std::uintptr_t>(data->DllBase);
    if (reason == nt::kLdrDllNotificationUnloaded) {
        modules::remove_unloading(base);
        return;
    }
    if (reason != nt::kLdrDllNotificationLoaded) return;
    if (modules::find(base)) return;  // mapped through our hook: already decided
    // Mapped past the hooks (a direct system call, a view another process mapped): decide now. The DLL
    // entry point has not run yet; the close is requested before it can matter much.
    std::wstring path = win::mapped_file_name(data->DllBase);
    if (path.empty() && data->FullDllName && data->FullDllName->Buffer)
        path.assign(data->FullDllName->Buffer, data->FullDllName->Length / sizeof(wchar_t));
    timing::Scope scope(config::Module::module_trust);
    const trust::Decision d = trust::decide_path(path);
    if (d.verdict.allowed) {
        // The size the kernel has mapped, not the one in the loader's data.
        if (const std::size_t extent = win::image_extent(base))
            modules::add(base, extent, d.verdict.trust, d.facts.path, d.facts.identity_known ? &d.facts.identity : nullptr);
        report_inventory(d);
    } else {
        deny_module(d, d.verdict.reason, "loader_notification");
    }
}

}  // namespace

OwnReadScope::OwnReadScope() { ++t_own_read; }
OwnReadScope::~OwnReadScope() { --t_own_read; }
bool own_read_on_this_thread() { return t_own_read > 0; }

bool jvm_started() { return g_jvm_started.load(std::memory_order_acquire); }
void set_jvm_started() { g_jvm_started.store(true, std::memory_order_release); }

namespace {

// The file of the ntdll the guard's hooks are in, as loaded (for WOW64: this process's own one).
struct LoadedNtdll {
    bool known = false;
    trust::FileIdentity id{};
};
const LoadedNtdll& loaded_ntdll() {
    static const LoadedNtdll n = [] {
        LoadedNtdll r;
        const HANDLE h = trust::open_read(win::module_path(GetModuleHandleW(L"ntdll.dll")));
        if (h != INVALID_HANDLE_VALUE) {
            r.known = trust::identity_of(h, r.id);
            CloseHandle(h);
        }
        return r;
    }();
    return n;
}

// A second ntdll that can run code: an image section of a file named ntdll.dll (wherever it lies) or of
// the very file the loaded one came from. The process's ntdll is mapped by the kernel when the process is
// made; nothing in it creates one again — except to call its system-call stubs past the guard's hooks,
// which are in the first. It has no imports to resolve: mapped, it works at once.
bool second_ntdll(HANDLE file) {
    const std::wstring path = trust::final_path(file);
    if (iequals_ascii(win::file_name_of(path), L"ntdll.dll")) return true;
    const LoadedNtdll& n = loaded_ntdll();
    trust::FileIdentity id{};
    return n.known && trust::identity_of(file, id) && id == n.id;
}

bool refuse_second_ntdll(HANDLE file) {
    const std::wstring path = trust::final_path(file);
    report::Event ev;
    ev.type = "close.second_system_dll";
    ev.level = report::Level::error;
    ev.title = "Closed: a second copy of ntdll mapped as code (a way past the guard's hooks)";
    JsonWriter w;
    w.begin_object();
    w.field("file", truncate_utf8(cards::anonymize(path), 512));
    w.key("loaded_by").raw(cards::address_json(load_requester()));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {ev.type, "ntdll"};
    guard::signal(config::Module::hook_self_check, config::Reason::hook_tampered, L"ntdll.dll", std::move(ev));
    return !config::closes(config::Module::hook_self_check);
}

}  // namespace

namespace {

// The file is checked through the handle the section will be made from, and then the kernel reads it
// again to make the section. A handle that can write it — the very one handed in (CreateFileMapping
// from a file opened read-write: the system makes an image section of it) or another one — could put
// other bytes there in between: after the check, before the section (an oplock on the file says
// exactly when the check reads it). So the file is reopened here denying writes, held until the real
// call has returned; the image section keeps what it was made of after that. When that reopen fails
// for a sharing violation, someone holds the file open for writing: refused. The loader's own open
// (LoadLibrary) already denies writes, so a normal load never meets this.
bool open_for_writing(HANDLE file) {
    const HANDLE h = ReOpenFile(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, 0);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_SHARING_VIOLATION;
    // Held by the outer load only: a nested one (inside a check on this thread) checks, and lets go.
    if (t_gate.busy || t_gate.no_writers) {
        CloseHandle(h);
    } else {
        t_gate.no_writers = h;
    }
    return false;
}

}  // namespace

void on_section_call_done() {
    if (!t_gate.busy && t_gate.no_writers) {  // a nested call ends inside the outer one's check
        CloseHandle(t_gate.no_writers);
        t_gate.no_writers = nullptr;
    }
}

bool on_image_section(HANDLE file) {
    if (!config::enabled(config::Module::module_trust)) return true;
    if (open_for_writing(file)) {
        trust::Decision d;
        d.facts.path = trust::final_path(file);
        d.verdict.rule = "open_for_write";
        deny_module(d, config::Reason::untrusted_module, jvm_started() ? "game" : "prestart");
        return !config::closes(config::Module::module_trust);
    }
    if (config::enabled(config::Module::hook_self_check) && second_ntdll(file)) return refuse_second_ntdll(file);
    if (t_gate.busy) {
        // A load while this thread is verifying another file: the crypto providers were
        // warmed up before the hooks, so this should not happen; when it does, only a
        // system file may pass, and it is verified again by the worker.
        const std::wstring path = trust::final_path(file);
        if (system_path(path)) {
            guard::defer([path]() {
                const trust::Decision d = trust::decide_path(path);
                if (!d.verdict.allowed) deny_module(d, d.verdict.reason, "nested");
            });
            return true;
        }
        trust::Decision d;
        d.facts.path = path;
        d.verdict.rule = "nested_non_system";
        deny_module(d, config::Reason::untrusted_module, "nested");
        return !config::closes(config::Module::module_trust);
    }
    t_gate.judged_usn_known = false;
    t_gate.busy = true;
    trust::Decision d;
    {
        timing::Scope scope(config::Module::module_trust);
        d = trust::decide(file, std::wstring());
    }
    t_gate.busy = false;
    // A module simply not on the list, loaded by a COM activation: refused, the game goes on (above).
    // Denylisted ones, our Java's agents and script or .NET hosts are judged as always.
    if (!d.verdict.allowed && d.verdict.reason == config::Reason::untrusted_module && com_activation_on_stack()) {
        report_com_refusal(d);
        return false;
    }
    const bool allow = decide_and_apply(d, jvm_started() ? "game" : "prestart");
    if (allow) set_last(nullptr, d.verdict.allowed ? d.verdict.trust : trust::Trust::unknown, d.facts.path,
                        d.facts.identity_known ? &d.facts.identity : nullptr);
    if (allow && d.verdict.allowed && d.facts.usn_known) {
        t_gate.judged_usn_known = true;
        t_gate.judged_journal = d.facts.usn.journal;
        t_gate.judged_usn = d.facts.usn.usn;
    }
    return allow;
}

// Bytes written through a mapped view (no handle left open, so nothing denies the check's reopen) reach
// the file only when its pages are flushed — and the image section made of the file flushes them, inside
// the real call, after the check: the check read the old bytes (or took the cached verdict, the USN not
// moved yet), the image got the new ones. That flush is a write and moves the USN: a moved USN means
// the image may be of other bytes than were judged, so the file is judged again — never from the cache —
// by what it holds now, the image's bytes. An antivirus tagging the file (an extended attribute) moves
// it too: judged again, allowed again.
bool confirm_section(HANDLE file) {
    if (!t_gate.judged_usn_known) return true;
    t_gate.judged_usn_known = false;
    trust::FileFacts judged;
    judged.usn_known = true;
    judged.usn.journal = t_gate.judged_journal;
    judged.usn.usn = t_gate.judged_usn;
    if (!trust::changed_since(file, judged)) return true;
    t_gate.busy = true;
    trust::Decision d;
    {
        timing::Scope scope(config::Module::module_trust);
        d = trust::decide_fresh(file);
    }
    t_gate.busy = false;
    if (d.verdict.allowed) d.verdict.rule += "+rejudged";
    const bool allow = decide_and_apply(d, jvm_started() ? "game" : "prestart");
    if (allow) {
        set_last(nullptr, d.verdict.allowed ? d.verdict.trust : trust::Trust::unknown, d.facts.path,
                 d.facts.identity_known ? &d.facts.identity : nullptr);
    } else {
        clear_last();
    }
    return allow;
}

void on_section_created(HANDLE section) { t_gate.last_section = section; }

bool on_image_view(HANDLE section, void* base, SIZE_T size, NTSTATUS status) {
    const auto b = reinterpret_cast<std::uintptr_t>(base);
    if (t_own_read > 0) {
        // Resource view opened by the guard itself: registered (so the sweep does not call
        // it hidden) but never trusted as code.
        modules::add(b, size, trust::Trust::unknown, std::wstring());
        return true;
    }
    if (section && section == t_gate.last_section) {
        const std::wstring path = t_gate.last_path ? *t_gate.last_path : std::wstring();
        const trust::Trust t = t_gate.last_trust;
        const trust::FileIdentity id = t_gate.last_id ? *t_gate.last_id : trust::FileIdentity{};
        const bool id_known = t_gate.last_id != nullptr;
        modules::add(b, size, t, path, t_gate.last_id);
        clear_last();
        // Placed by the kernel at the base its relocated pages were made for (STATUS_SUCCESS): what is
        // mapped is final, compared with the file before the loader runs any of it. Anywhere else the
        // loader relocates it itself, page by page made private — what the periodic comparison sees.
        if (status == 0 && t != trust::Trust::unknown) {
            bool keep;
            {
                timing::Scope scope(config::Module::image_integrity);
                keep = integrity::check_first_map(b, size, path, id_known ? &id : nullptr);
            }
            if (!keep) {
                modules::remove(b);
                return false;
            }
        }
        return true;
    }
    // KnownDLLs: sections created by the system at boot from System32.
    const auto& a = nt::api();
    if (a.NtQueryObject && section) {
        alignas(8) unsigned char buf[sizeof(UNICODE_STRING) + 1024];
        ULONG ret = 0;
        if (nt::ok(a.NtQueryObject(section, nt::kObjectNameInformation, buf, sizeof(buf), &ret))) {
            const auto* us = reinterpret_cast<const UNICODE_STRING*>(buf);
            if (us->Buffer && us->Length) {
                const std::wstring name(us->Buffer, us->Length / sizeof(wchar_t));
                if (istarts_with(name, L"\\KnownDlls\\") || istarts_with(name, L"\\KnownDlls32\\")) {
                    modules::add(b, size, trust::Trust::known_dll, win::mapped_file_name(base));
                    return true;
                }
            }
        }
    }
    if (!config::enabled(config::Module::module_trust)) {
        modules::add(b, size, trust::Trust::unknown, std::wstring());
        return true;
    }
    // Any other image section (created before the hooks, by NtCreateSectionEx, or handed
    // over from another process): judge the file that is actually mapped. That can take seconds
    // on a cold disk, and the sweep must not take the view for an image mapped around the loader
    // meanwhile: it is marked as being judged. Not recorded: a record would exempt it from every
    // later sweep, and a judging thread that never finishes would leave it so for good.
    const std::wstring path = win::mapped_file_name(base);
    modules::add_pending(b);
    trust::Decision d;
    {
        timing::Scope scope(config::Module::module_trust);
        d = trust::decide_path(path);
    }
    if (d.verdict.allowed) {
        modules::add(b, size, d.verdict.trust, d.facts.path, d.facts.identity_known ? &d.facts.identity : nullptr);
        report_inventory(d);
        return true;
    }
    deny_module(d, d.verdict.reason, "map");
    if (!config::closes(config::Module::module_trust)) {
        modules::add(b, size, trust::Trust::unknown, d.facts.path);
        return true;
    }
    modules::remove(b);  // the caller unmaps the view
    return false;
}

void on_view_unmapped(void* base) { modules::remove(reinterpret_cast<std::uintptr_t>(base)); }

void register_loader_notifications() {
    const auto& a = nt::api();
    if (a.LdrRegisterDllNotification) a.LdrRegisterDllNotification(0, &on_loader_event, nullptr, &g_cookie);
}

trust::Decision decide_loaded_module(std::uintptr_t base, std::size_t, const std::wstring& peb_name) {
    std::wstring path = win::mapped_file_name(reinterpret_cast<void*>(base));
    if (path.empty()) path = peb_name;
    return trust::decide_path(path);
}

void deny_module(const trust::Decision& d, config::Reason reason, const char* phase, std::uintptr_t running_base) {
    // Test builds: which rule refused the file, so a failed e2e run says why. Not into a console:
    // this can run inside the load hook, and a console held by a text selection would hold the
    // loading thread with it.
    if (config::kTestBuild && !win::stderr_is_console()) {
        std::fprintf(stderr, "[Mebet] refused: %s rule=%s identity=%s phase=%s path=%s\n", config::reason(reason).id,
                     d.verdict.rule.empty() ? "-" : d.verdict.rule.c_str(), d.facts.identity_known ? "yes" : "no",
                     phase, to_utf8(d.facts.path).c_str());
        std::fflush(stderr);
    }
    const std::wstring file = win::file_name_of(d.facts.path);
    const std::uintptr_t requester = load_requester();
    const std::uintptr_t start = current_thread_start();

    report::Event ev;
    const bool denylisted = reason == config::Reason::denylisted_module;
    ev.type = denylisted ? "close.denylisted_module" : reason == config::Reason::early_module ? "close.early_module"
                                                                                              : "close.untrusted_module";
    ev.level = report::Level::error;
    ev.title = std::string(denylisted ? "Closed: denylisted module " : "Closed: unknown module ") + cards::file_label(d);
    JsonWriter w;
    w.begin_object();
    w.key("file").raw(cards::file_card_json(d));
    w.field("phase", phase);
    w.field("jvm_started", jvm_started());
    w.key("loaded_by").raw(cards::address_json(requester));
    w.key("thread_start").raw(cards::address_json(start));
    w.field("remote_loadlibrary_thread", started_at_loadlibrary(start));
    w.field("reason", config::reason(reason).id);
    w.end_object();
    ev.extra_json = w.take();
    // One GlitchTip issue per file (ТЗ §12): SHA-256 when known, the file name otherwise.
    std::string key = d.facts.hashed ? d.facts.sha256.hex() : std::string();
    if (key.empty()) {
        HANDLE h = trust::open_read(d.facts.path);
        Sha256Digest sha{};
        if (h != INVALID_HANDLE_VALUE) {
            if (trust::sha256_of(h, sha, 512ull << 20)) key = sha.hex();
            CloseHandle(h);
        }
    }
    if (key.empty()) key = to_utf8(lower_ascii(file));
    ev.fingerprint = {ev.type, key};
    guard::signal(config::Module::module_trust, reason, file, std::move(ev));
    if (running_base && guard::armed() && config::closes(config::Module::module_trust)) stop::hidden_image(running_base);
}

}  // namespace mebet::gate
