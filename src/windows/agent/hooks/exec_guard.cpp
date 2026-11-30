// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "hooks/exec_guard.hpp"

#include <cstdio>
#include <cstring>
#include <vector>

#include "config.hpp"
#include "core/guard.hpp"
#include "core/module_table.hpp"
#include "core/timing.hpp"
#include "core/win_util.hpp"
#include "json_writer.hpp"
#include "report/cards.hpp"
#include "strings.hpp"

namespace mebet::execguard {

namespace {

struct Pending {
    std::uintptr_t begin, end, requester;
};

struct PendingList {
    SRWLOCK lock = SRWLOCK_INIT;
    std::vector<Pending> items;
};

PendingList& pending() {
    static PendingList* p = new PendingList();
    return *p;
}

void close_foreign_code(const Requester& r, const char* operation, std::uintptr_t address, std::size_t size,
                        const char* when) {
    report::Event ev;
    ev.type = "close.foreign_code";
    ev.level = report::Level::error;
    char title[160];
    std::snprintf(title, sizeof(title), "Closed: executable memory requested by %s (%s)",
                  r.from_jvm_code ? "Java code through the Foreign Function API"
                  : r.address     ? "a module that is not allowed"
                                  : "code outside any module",
                  operation);
    ev.title = title;
    JsonWriter w;
    w.begin_object();
    w.field("operation", operation);
    w.field("when", when);
    w.field("address", cards::address_hex(address));
    w.field("size", static_cast<std::uint64_t>(size));
    w.key("requester").raw(cards::address_json(r.address));
    if (r.from_jvm_code) w.field("requester_kind", r.via_bridge ? "jvm_generated_code_via_bridge" : "jvm_generated_code");
    w.end_object();
    ev.extra_json = w.take();
    // Java code has no module to name it by, and the hash of the JIT region it sits in is new in
    // every session: one issue for all such requests.
    ev.fingerprint = {"close.foreign_code", r.from_jvm_code ? std::string("jvm_generated_code")
                                                             : cards::address_owner_key(r.address)};
    guard::signal(config::Module::foreign_exec_memory, config::Reason::foreign_code, std::wstring(), std::move(ev));
}

}  // namespace

namespace {
using NtCompareObjectsFn = NTSTATUS(NTAPI*)(HANDLE first, HANDLE second);
// Resolved when the agent loads, so that a hook on a thread without TLS can use them (see nt_hooks).
const NtCompareObjectsFn g_compare_objects = reinterpret_cast<NtCompareObjectsFn>(
    reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCompareObjects")));
// A real handle to this process (the pseudo-handle is not one the kernel compares by object).
HANDLE self_handle() {
    HANDLE h = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &h, 0, FALSE,
                         DUPLICATE_SAME_ACCESS))
        return nullptr;
    return h;
}
const HANDLE g_self = self_handle();  // never closed: hooks use it while the process exits
}  // namespace

// Three states: ours, another, or a handle too stripped to tell. A handle without
// PROCESS_QUERY_LIMITED_INFORMATION tells no id, yet VirtualAllocEx needs no more than
// PROCESS_VM_OPERATION; the kernel compares the objects behind two handles whatever they allow
// (Windows 10 1607+, NtCompareObjects). Where even that cannot be asked, the owner stays unknown.
enum class Owner { ours, other, unknown };
Owner process_owner(HANDLE process) {
    if (process == nt::current_process()) return Owner::ours;
    if (!process) return Owner::other;
    if (const DWORD pid = GetProcessId(process)) return pid == GetCurrentProcessId() ? Owner::ours : Owner::other;
    if (g_compare_objects && g_self) return nt::ok(g_compare_objects(process, g_self)) ? Owner::ours : Owner::other;
    return Owner::unknown;
}

bool is_current_process(HANDLE process) {
    // Unknown counts as ours here, so a stripped handle to the game is judged (and refused), not waved
    // through. On a genuinely foreign handle mistaken for unknown, a view lands in another address
    // space, so VirtualQuery finds nothing of it here and nothing is recorded (see nt_hooks).
    return process_owner(process) != Owner::other;
}

bool confirmed_current_process(HANDLE process) {
    // For recording trust or forgetting it: only a handle proven to be the game's own. An unknown
    // handle is not enough — trust it and a KnownDlls view mapped into another process would be
    // recorded in the game as a trusted module.
    return process_owner(process) == Owner::ours;
}

#if !defined(_M_IX86)
namespace {

// The exports through which Java calls any address it names, whatever is behind it: LWJGL's JNI
// invokers (callPPJ, invokePV …) and its libffi and dyncall calls, JNA's Native.invoke* and ffi_call.
constexpr const char* kBridgeExports[] = {
    "Java_org_lwjgl_system_JNI_",
    "JavaCritical_org_lwjgl_system_JNI_",
    "Java_org_lwjgl_system_libffi_LibFFI_nffi_1call",
    "Java_org_lwjgl_system_dyncall_DynCall_ndcCall",
    "Java_com_sun_jna_Native_invoke",
    "Java_com_sun_jna_Native_ffi_1call",
};

// The function `pc` is in, by the image's own unwind data (not "the nearest export below", which a
// static function placed after an export would be taken for): its start, as an RVA of `base`.
bool function_start(std::uintptr_t base, std::uintptr_t pc, DWORD* rva) {
    DWORD64 image = 0;
    PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(pc, &image, nullptr);
    if (!f || image != base) return false;
#if defined(_M_X64)
    // A function split in parts (hot and cold) chains each part's unwind data to the first one.
    for (int k = 0; k < 8; ++k) {
        const auto* ui = reinterpret_cast<const unsigned char*>(base + f->UnwindData);
        if (!((ui[0] >> 3) & UNW_FLAG_CHAININFO)) break;
        const unsigned codes = ui[2];
        f = reinterpret_cast<PRUNTIME_FUNCTION>(const_cast<unsigned char*>(ui) + 4 + ((codes + 1) & ~1u) * 2);
    }
#endif
    *rva = f->BeginAddress;
    return true;
}

// `pc` is inside one of the bridge exports of the image at `base`.
bool in_bridge_export(std::uintptr_t base, std::uintptr_t pc) {
    DWORD start = 0;
    if (!function_start(base, pc, &start)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nth = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nth->Signature != IMAGE_NT_SIGNATURE) return false;
    const IMAGE_DATA_DIRECTORY& dir = nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    const DWORD image_size = nth->OptionalHeader.SizeOfImage;
    if (!dir.VirtualAddress || dir.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > image_size) return false;
    const auto* ex = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
    if (ex->AddressOfNames + 4ull * ex->NumberOfNames > image_size ||
        ex->AddressOfNameOrdinals + 2ull * ex->NumberOfNames > image_size ||
        ex->AddressOfFunctions + 4ull * ex->NumberOfFunctions > image_size)
        return false;
    const auto* names = reinterpret_cast<const DWORD*>(base + ex->AddressOfNames);
    const auto* ords = reinterpret_cast<const WORD*>(base + ex->AddressOfNameOrdinals);
    const auto* funcs = reinterpret_cast<const DWORD*>(base + ex->AddressOfFunctions);
    for (DWORD k = 0; k < ex->NumberOfNames; ++k) {
        if (ords[k] >= ex->NumberOfFunctions || funcs[ords[k]] != start || names[k] >= image_size) continue;
        const char* name = reinterpret_cast<const char*>(base + names[k]);
        const std::size_t room = image_size - names[k];  // a name never read past the image's end
        for (const char* prefix : kBridgeExports) {
            const std::size_t len = std::strlen(prefix);
            if (len <= room && std::strncmp(name, prefix, len) == 0) return true;
        }
    }
    return false;
}

// From the requester (frame i, an allowed module) down: the frames stay in modules until the first one
// that is not — and that one is the JVM's generated code, Java calling straight into this chain. Then
// the module did not ask on its own behalf when:
//  - every frame of the chain is the OS's: an OS function calling a pointer Java gave it
//    (CallWindowProcW(VirtualAlloc, …), an enumerator's callback);
//  - the frames from the requester on are one module's and one of them is its bridge export.
// A driver allocating its shader code under LWJGL's JNI.callV is neither: the requester is the driver,
// not LWJGL. The JVM growing its code cache is neither: jvm.dll is not the OS, and exports no bridge.
bool java_through_bridge(void* const* frames, USHORT i, USHORT n) {
    trust::Trust t0;
    std::uintptr_t base0 = 0;
    if (!modules::find(reinterpret_cast<std::uintptr_t>(frames[i]), &t0, &base0)) return false;
    bool all_os = true;
    USHORT own_end = i;  // frames [i, own_end) are the requester module's own, from the top
    bool contiguous = true;
    for (USHORT k = i; k < n; ++k) {
        const auto a = reinterpret_cast<std::uintptr_t>(frames[k]);
        trust::Trust t;
        std::uintptr_t base = 0;
        if (modules::find(a, &t, &base)) {
            if (t != trust::Trust::os && t != trust::Trust::known_dll) all_os = false;  // user32 is a KnownDll
            if (base != base0) contiguous = false;
            else if (contiguous) own_end = static_cast<USHORT>(k + 1);
            continue;
        }
        exec::Owner o{};
        if (!exec::find(a, &o) || o.trust != trust::Trust::java) return false;
        if (all_os) return true;
        // Only now, with Java right under the chain, the export table: not for every request.
        for (USHORT b = i; b < own_end; ++b)
            if (in_bridge_export(base0, reinterpret_cast<std::uintptr_t>(frames[b]))) return true;
        return false;
    }
    return false;  // the stack ended, or was cut, inside modules: as before
}

}  // namespace
#endif

Requester find_requester() {
    Requester r;
    void* frames[32];
    const USHORT n = RtlCaptureStackBackTrace(0, 32, frames, nullptr);
    USHORT i = 0;
    // The agent's own frames on top (this function, the slow path, the hook) …
    while (i < n && modules::in_self(reinterpret_cast<std::uintptr_t>(frames[i]))) ++i;
    // … then ntdll / kernelbase / kernel32 (ТЗ §5: skip them, look up to a few frames).
    while (i < n && modules::is_system_frame(reinterpret_cast<std::uintptr_t>(frames[i]))) ++i;
    if (i >= n) return r;  // only system frames: nothing asked, e.g. a thread started right at VirtualAlloc
    r.address = reinterpret_cast<std::uintptr_t>(frames[i]);
    if (modules::in_self(r.address)) {
        r.trust = trust::Trust::self;
        r.module_base = modules::self_base();
        r.allowed = true;
        return r;
    }
    trust::Trust t;
    std::uintptr_t base = 0;
    if (modules::find(r.address, &t, &base)) {
        r.trust = t;
        r.module_base = base;
        r.allowed = t != trust::Trust::unknown;
#if !defined(_M_IX86)  // the stack walk past the JVM's frames is not reliable there (see below)
        if (r.allowed && java_through_bridge(frames, i, n)) {
            r.via_bridge = true;
            r.from_jvm_code = true;
            r.allowed = false;
        }
#endif
        return r;
    }
    exec::Owner owner{};
    if (exec::find(r.address, &owner)) {  // JIT stub or another allowed executable region
        r.trust = owner.trust;
        r.module_base = owner.module_base;
        r.from_exec_region = true;
        // The JVM asks for executable memory from jvm.dll, never from the code it generated.
        // A request whose first frame is in that code (JIT, interpreter, a downcall stub) is
        // Java code calling the OS through the Foreign Function API: a mod's way to shellcode
        // without a DLL of its own.
        //
        // Not on 32-bit x86. There the stack is walked by frame pointers, jvm.dll is built
        // without them, and the walk can skip its frames and land in the Java code that called
        // into the JVM: the code cache growing would look like such a request and close the
        // game. And there is nothing to catch: 32-bit Windows Java has no Foreign Function
        // linker at all. The periodic sweep covers executable memory there as everywhere.
#if defined(_M_IX86)
        r.from_jvm_code = false;
#else
        r.from_jvm_code = owner.trust == trust::Trust::java;
#endif
        // Found at start-up (preexisting): its jumps were judged, not the rest of its bytes — no requester.
        r.allowed = owner.trust != trust::Trust::unknown && owner.trust != trust::Trust::preexisting && !r.from_jvm_code;
    }
    return r;
}

bool may_create_exec(const Requester& r, const char* operation, std::uintptr_t address, std::size_t size) {
    if (!config::enabled(config::Module::foreign_exec_memory)) return true;
    if (r.allowed) return true;
    if (!guard::armed()) return true;  // recorded as pending, judged after the start-up scan
    timing::Scope scope(config::Module::foreign_exec_memory);
    close_foreign_code(r, operation, address, size, "hook");
    return !config::closes(config::Module::foreign_exec_memory);
}

void record(std::uintptr_t begin, std::size_t size, const Requester& r, exec::Source source) {
    if (!size) return;
    const std::uintptr_t page = 0x1000;
    const std::uintptr_t b = begin & ~(page - 1);
    const std::uintptr_t e = (begin + size + page - 1) & ~(page - 1);
    if (!r.allowed && !guard::armed()) {
        PendingList& p = pending();
        AcquireSRWLockExclusive(&p.lock);
        p.items.push_back({b, e, r.address});
        ReleaseSRWLockExclusive(&p.lock);
    }
    exec::allow(b, e, exec::Owner{r.allowed ? r.trust : trust::Trust::unknown, r.module_base, source});
}

void judge_pending() {
    PendingList& p = pending();
    AcquireSRWLockExclusive(&p.lock);
    std::vector<Pending> items;
    items.swap(p.items);
    ReleaseSRWLockExclusive(&p.lock);
    for (const Pending& it : items) {
        Requester r;
        r.address = it.requester;
        trust::Trust t;
        std::uintptr_t base = 0;
        if (it.requester && modules::find(it.requester, &t, &base) && t != trust::Trust::unknown) {
            exec::allow(it.begin, it.end, exec::Owner{t, base, exec::Source::allocate});
            continue;
        }
        if (it.requester && modules::in_self(it.requester)) continue;
        close_foreign_code(r, "early allocation", it.begin, it.end - it.begin, "startup");
    }
}

bool allocation_range(std::uintptr_t addr, std::uintptr_t* begin, std::uintptr_t* end) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof(mbi)) || mbi.State == MEM_FREE) return false;
    const auto alloc = reinterpret_cast<std::uintptr_t>(mbi.AllocationBase);
    std::uintptr_t pos = alloc;
    for (int guard_count = 0; guard_count < 65536; ++guard_count) {
        MEMORY_BASIC_INFORMATION m{};
        if (!VirtualQuery(reinterpret_cast<void*>(pos), &m, sizeof(m)) ||
            reinterpret_cast<std::uintptr_t>(m.AllocationBase) != alloc || m.State == MEM_FREE)
            break;
        pos = reinterpret_cast<std::uintptr_t>(m.BaseAddress) + m.RegionSize;
    }
    if (pos <= alloc) return false;
    *begin = alloc;
    *end = pos;
    return true;
}

}  // namespace mebet::execguard
