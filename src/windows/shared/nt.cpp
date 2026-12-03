// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "nt.hpp"

namespace mebet::nt {

namespace {

template <typename T>
void resolve(HMODULE m, T& out, const char* name) {
    out = reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(m, name)));
}

Api load() {
    Api a;
    a.ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!a.ntdll) return a;
    resolve(a.ntdll, a.NtCreateSection, "NtCreateSection");
    resolve(a.ntdll, a.NtMapViewOfSection, "NtMapViewOfSection");
    resolve(a.ntdll, a.NtUnmapViewOfSection, "NtUnmapViewOfSection");
    resolve(a.ntdll, a.NtAllocateVirtualMemory, "NtAllocateVirtualMemory");
    resolve(a.ntdll, a.NtProtectVirtualMemory, "NtProtectVirtualMemory");
    resolve(a.ntdll, a.NtFreeVirtualMemory, "NtFreeVirtualMemory");
    resolve(a.ntdll, a.NtCreateSectionEx, "NtCreateSectionEx");
    resolve(a.ntdll, a.NtMapViewOfSectionEx, "NtMapViewOfSectionEx");
    resolve(a.ntdll, a.NtUnmapViewOfSectionEx, "NtUnmapViewOfSectionEx");
    resolve(a.ntdll, a.NtAllocateVirtualMemoryEx, "NtAllocateVirtualMemoryEx");
    resolve(a.ntdll, a.NtQueryVirtualMemory, "NtQueryVirtualMemory");
    resolve(a.ntdll, a.NtQuerySection, "NtQuerySection");
    resolve(a.ntdll, a.NtQuerySystemInformation, "NtQuerySystemInformation");
    resolve(a.ntdll, a.NtQueryInformationProcess, "NtQueryInformationProcess");
    resolve(a.ntdll, a.NtQueryInformationThread, "NtQueryInformationThread");
    resolve(a.ntdll, a.NtGetNextThread, "NtGetNextThread");
    resolve(a.ntdll, a.NtSetSecurityObject, "NtSetSecurityObject");
    resolve(a.ntdll, a.NtTerminateProcess, "NtTerminateProcess");
    resolve(a.ntdll, a.NtQueryObject, "NtQueryObject");
    resolve(a.ntdll, a.LdrRegisterDllNotification, "LdrRegisterDllNotification");
    resolve(a.ntdll, a.RtlGetVersion, "RtlGetVersion");
    resolve(a.ntdll, a.wine_get_version, "wine_get_version");
    return a;
}

}  // namespace

const Api& api() {
    static const Api a = load();
    return a;
}

std::wstring image_name_by_pid(ULONG_PTR pid) {
    const auto f = api().NtQuerySystemInformation;
    if (!f) return std::wstring();
    struct {
        HANDLE process_id;
        UNICODE_STRING image_name;
    } info{};
    std::wstring buf(1024, L'\0');
    for (int attempt = 0; attempt < 2; ++attempt) {
        info.process_id = reinterpret_cast<HANDLE>(pid);
        info.image_name.Length = 0;
        info.image_name.MaximumLength = static_cast<USHORT>(buf.size() * sizeof(wchar_t));
        info.image_name.Buffer = &buf[0];
        const NTSTATUS s = f(88 /* SystemProcessIdInformation */, &info, sizeof(info), nullptr);
        if (ok(s)) return std::wstring(buf.data(), info.image_name.Length / sizeof(wchar_t));
        if (s != kStatusInfoLengthMismatch || info.image_name.MaximumLength <= buf.size() * sizeof(wchar_t) ||
            info.image_name.MaximumLength > 0x7FFE)
            return std::wstring();
        buf.assign(info.image_name.MaximumLength / sizeof(wchar_t) + 1, L'\0');
    }
    return std::wstring();
}

}  // namespace mebet::nt
