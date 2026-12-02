// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Load gate (ТЗ §5 «Отказать в загрузке», §6). The decision is made once per file,
// synchronously, in the thread that maps it, before any of its code can run.
#pragma once

#include <cstdint>
#include <string>

#include "nt.hpp"
#include "trust/engine.hpp"

namespace mebet::gate {

// NtCreateSection(SEC_IMAGE) slow path. false = deny with STATUS_ACCESS_DENIED (the
// close has been requested already).
bool on_image_section(HANDLE file);
// NtCreateSection succeeded: the next map of this handle on this thread is pre-approved.
void on_section_created(HANDLE section);

// NtMapViewOfSection of an image into our process succeeded. false = unmap and deny.
bool on_image_view(HANDLE section, void* base, SIZE_T size);
// The view at `base` is unmapped (the real call succeeded): its record goes — only the record it had
// before the unmap (`serial`), not one another thread made for a new image at that base meanwhile.
void on_view_unmapped(void* base, std::uint64_t serial);

// LdrRegisterDllNotification: accounting and report, no veto (ТЗ §5).
void register_loader_notifications();

// The decision for a module that was already in the process before the hooks (start-up
// self-check, ТЗ §5 «Проверка при старте агента»). `judged`: the handle its file was judged through,
// the caller's to close (INVALID_HANDLE_VALUE when the file did not open) — the start-up check compares
// the module's code with the file through it (scan/image_integrity.hpp).
trust::Decision decide_loaded_module(std::uintptr_t base, std::size_t size, const std::wstring& peb_name,
                                     HANDLE* judged);

// The gate's last word on a file the trust engine allows: the JVM's own debugging and instrumentation
// agents are signed like the rest of the game's Java and never belong in the game (ТЗ §10). Told by
// what the library is, not by what it is called: one that exports an entry point of a JVM agent is an
// agent under any file name. true: the module is admitted, and goes to the inventory report. Whoever
// judges an image asks this — the section and view hooks, the loader's notification, the sweep, the
// start-up check — so no way into the process is judged by less.
bool admit(const trust::Decision& d);

// An allowed image no hook saw mapped was recorded all the same (the loader announced it, or the sweep
// found it and no hook claimed it since): a report, never a close — which allowed files come into the
// game past the hooks is worth knowing. `entrance`: who recorded it.
void report_past_hooks(const trust::Decision& d, std::uintptr_t base, const char* entrance);

// Builds the "closed: module" report and asks the guard to close.
void deny_module(const trust::Decision& d, config::Reason reason, const char* phase);

bool jvm_started();
void set_jvm_started();

// The guard's own reading of a file through Windows APIs (VERSIONINFO for a report card,
// a version floor) may map that file as an image resource. Inside this scope such
// mappings belong to the guard itself and pass the gate — otherwise building the report
// about a refused file would ask the gate about the same file again, forever.
class OwnReadScope {
public:
    OwnReadScope();
    ~OwnReadScope();
    OwnReadScope(const OwnReadScope&) = delete;
    OwnReadScope& operator=(const OwnReadScope&) = delete;
};
bool own_read_on_this_thread();

}  // namespace mebet::gate
