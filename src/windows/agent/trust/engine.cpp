// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "trust/engine.hpp"

#include <sddl.h>
#include <winver.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

#include "config.hpp"
#include "core/guard.hpp"
#include "core/watchdog.hpp"
#include "core/win_util.hpp"
#include "hooks/load_gate.hpp"
#include "json_writer.hpp"
#include "mebet_trust_data.hpp"
#include "strings.hpp"

namespace mebet::trust {

namespace {

struct State {
    SRWLOCK lock = SRWLOCK_INIT;
    std::map<FileIdentity, Decision> cache;
    std::wstring java_home;
    std::wstring java_home_final;  // the same folder as the file system names it (junctions resolved)
    std::vector<std::wstring> display_dirs;  // WHQL rule (ТЗ §6 «Правила сверки подписей»)
    std::vector<std::wstring> display_names;  // Windows 7: the display class's file names (lower case, no extension)
    FileIdentity self_id{}, exe_id{};
    bool self_known = false, exe_known = false;
    bool catalog_broken = false;
};

State& state() {
    static State* s = new State();
    return *s;
}

// --- Collected list: native libraries by SHA-256 (ТЗ §6) ---------------------------------

bool hash_size_listed(std::uint64_t size) {
    const auto* begin = config::kNativeHashes;
    const auto* end = config::kNativeHashes + config::kNativeHashCount;
    const auto* it = std::lower_bound(begin, end, size, [](const config::HashDef& h, std::uint64_t s) { return h.size < s; });
    return it != end && it->size == size;
}

const char* hash_listed(std::uint64_t size, const Sha256Digest& d) {
    for (unsigned i = 0; i < config::kNativeHashCount; ++i) {
        const auto& h = config::kNativeHashes[i];
        if (h.size == size && std::memcmp(h.sha256, d.bytes, 32) == 0) return h.label;
    }
    return nullptr;
}

// A denylisted file of exactly this size: only then is a file hashed for the denylist.
bool denylist_size_listed(std::uint64_t size) {
    for (unsigned i = 0; i < config::kDenylistCount; ++i)
        if (config::kDenylist[i].kind == config::DenyKind::file_sha256 && config::kDenylist[i].size == size) return true;
    return false;
}

const char* denied_file_hash(const Sha256Digest& d) {
    for (unsigned i = 0; i < config::kDenylistCount; ++i) {
        const auto& e = config::kDenylist[i];
        if (e.kind == config::DenyKind::file_sha256 && std::memcmp(e.sha256, d.bytes, 32) == 0) return e.id;
    }
    return nullptr;
}

const char* denied_signer(const Signer& s, const std::wstring& file_name) {
    const std::string cn = normalize_name(s.cn), o = normalize_name(s.o), issuer = normalize_name(s.issuer_cn);
    const std::string file = to_utf8(lower_ascii(file_name));
    for (unsigned i = 0; i < config::kDenylistCount; ++i) {
        const auto& e = config::kDenylist[i];
        switch (e.kind) {
            case config::DenyKind::leaf_sha256:
                if (std::memcmp(e.sha256, s.leaf_sha256.bytes, 32) == 0) return e.id;
                break;
            case config::DenyKind::issuer_serial:
                if (issuer == e.a && s.serial == e.b) return e.id;
                break;
            case config::DenyKind::publisher_file:
                if (cn == e.a && o == e.b && file == e.c) return e.id;
                break;
            case config::DenyKind::file_sha256:
                break;
        }
    }
    return nullptr;
}

// --- Signature rules ---------------------------------------------------------------------

// Microsoft: leaf O = Microsoft Corporation, CN «Microsoft Windows» / «Microsoft
// Corporation» / «Microsoft … Publisher», chain to a Microsoft root by key. The Hardware
// Compatibility Publisher (WHQL) is third-party code and has its own rule (ТЗ §6).
bool microsoft_signer(const Signer& s) {
    if (!s.ms_os && !s.ms_app) return false;
    if (normalize_name(s.o) != "microsoftcorporation") return false;
    const std::string cn = normalize_name(s.cn);
    if (cn == "microsoftwindowshardwarecompatibilitypublisher") return false;
    if (cn == "microsoftwindows" || cn == "microsoftcorporation") return true;
    return cn.size() > 18 && cn.compare(0, 9, "microsoft") == 0 && cn.compare(cn.size() - 9, 9, "publisher") == 0;
}

bool has_eku(const Signer& s, const char* oid) {
    return std::find(s.ekus.begin(), s.ekus.end(), oid) != s.ekus.end();
}

// The Hardware Compatibility Publisher signs two kinds of driver: tested in the lab (WHQL) and only
// attested — a vendor's EV certificate and an upload, no test at all (what a cheat's kernel driver gets).
// Both carry «Windows Hardware Driver Verification» (…10.3.5); an attested one also «…Attested
// Verification» (…10.3.5.1). Seen on this machine: NVIDIA's driver files 10.3.39 + 10.3.5; the 16
// attested catalogs in the driver store all with 10.3.5.1.
bool whcp_cert(const Signer& s) {
    return (s.ms_os || s.ms_app) && normalize_name(s.o) == "microsoftcorporation" &&
           normalize_name(s.cn) == "microsoftwindowshardwarecompatibilitypublisher";
}
bool whql_attested(const Signer& s) { return has_eku(s, "1.3.6.1.4.1.311.10.3.5.1"); }
bool whcp_signer(const Signer& s) {
    return whcp_cert(s) && has_eku(s, "1.3.6.1.4.1.311.10.3.5") && !whql_attested(s);
}

bool in_display_driver_dir(const std::wstring& path) {
    for (const auto& d : state().display_dirs)
        if (win::path_under(path, d)) return true;
    // Windows 7: the driver's files sit in System32 / SysWOW64 among everything else. Only the names the
    // display class names there (its user-mode drivers, its OpenGL driver) — not every file of System32.
    const auto& names = state().display_names;
    if (names.empty()) return false;
    const std::wstring w = win::windows_dir();
    if (!win::path_under(path, w + L"\\System32") && !win::path_under(path, w + L"\\SysWOW64")) return false;
    std::wstring base = lower_ascii(win::file_name_of(path));
    if (const auto dot = base.rfind(L'.'); dot != std::wstring::npos) base.resize(dot);
    return std::find(names.begin(), names.end(), base) != names.end();
}

std::string product_version(const std::wstring& path) {
    gate::OwnReadScope own;
    // The exact name the file system uses. GetFileVersionInfo otherwise trims a trailing dot or space
    // ("name.dll." reads the "name.dll" next to it, not the dotted file the signature was verified on)
    // and cannot open a path at or past MAX_PATH; the \\?\ form it returns reads the very file. Bailing
    // for any rewritten path, as before, denied a correctly-signed DLL under a deep path a version floor.
    const std::wstring exact = win::exact_path(path);
    DWORD dummy = 0;
    const DWORD size = GetFileVersionInfoSizeW(exact.c_str(), &dummy);
    if (!size) return std::string();
    std::vector<unsigned char> buf(size);
    if (!GetFileVersionInfoW(exact.c_str(), 0, size, buf.data())) return std::string();
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<void**>(&ffi), &len) || !ffi) return std::string();
    char v[64];
    std::snprintf(v, sizeof(v), "%u.%u.%u.%u", HIWORD(ffi->dwProductVersionMS), LOWORD(ffi->dwProductVersionMS),
                  HIWORD(ffi->dwProductVersionLS), LOWORD(ffi->dwProductVersionLS));
    return v;
}

// Trusted publisher: CN + O variant + one of its pinned roots anchoring the chain, by the root's
// identity anywhere in it (ТЗ §6). Never by serial/thumbprint.
// '*' matches any run of characters; the rest is compared without ASCII case.
bool name_matches(const char* pat, const std::wstring& name) {
    std::size_t p = 0, n = 0, star = std::string::npos, mark = 0;
    const std::size_t pl = std::strlen(pat);
    auto lower = [](wchar_t c) { return c >= L'A' && c <= L'Z' ? static_cast<wchar_t>(c - L'A' + L'a') : c; };
    while (n < name.size()) {
        if (p < pl && pat[p] == '*') {
            star = p++;
            mark = n;
        } else if (p < pl && static_cast<wchar_t>(static_cast<unsigned char>(pat[p])) == lower(name[n])) {
            ++p;
            ++n;
        } else if (star != std::string::npos) {
            p = star + 1;
            n = ++mark;
        } else {
            return false;
        }
    }
    while (p < pl && pat[p] == '*') ++p;
    return p == pl;
}

bool covered_file(const config::PublisherDef& p, const std::wstring& path) {
    if (!p.file_count) return true;
    const std::wstring name = win::file_name_of(path);
    for (unsigned i = 0; i < p.file_count; ++i)
        if (name_matches(p.files[i], name)) return true;
    return false;
}

int publisher_of(const Signer& s, const std::wstring& path, bool* new_cert, bool* outside_files) {
    *new_cert = false;
    *outside_files = false;
    if (s.pinned_mask == 0) return -1;
    const std::string cn = normalize_name(s.cn), o = normalize_name(s.o), issuer = normalize_name(s.issuer_cn);
    for (const auto& d : config::kSigners) {
        const auto& p = config::kPublishers[d.publisher];
        if ((p.root_mask & s.pinned_mask) == 0 || cn != d.cn || o != d.o) continue;
        if (d.issuer_cn && issuer != d.issuer_cn) continue;
        // The country (and for a person the state and locality) of the publisher's real certificates: a
        // certificate with the same name issued to someone elsewhere is not this publisher.
        if (d.c && normalize_name(s.c) != d.c) continue;
        if (d.st && normalize_name(s.st) != d.st) continue;
        if (d.l && normalize_name(s.l) != d.l) continue;
        if (p.min_product_version && compare_versions(product_version(path), p.min_product_version) < 0) continue;
        bool seen = false;
        bool any_observation = false;
        for (unsigned i = 0; i < config::kObservationCount; ++i) {
            if (config::kObservations[i].publisher != d.publisher) continue;
            any_observation = true;
            const char* pre = config::kObservations[i].serial_prefix;
            if (s.serial.compare(0, std::strlen(pre), pre) == 0) seen = true;
        }
        *new_cert = any_observation && !seen;
        if (p.pin_serials && !seen) continue;  // pinned: only the serials already seen are this publisher
        // Signed by the publisher, but not one of the files its trust is for.
        if (!covered_file(p, path)) {
            *outside_files = true;
            continue;
        }
        return d.publisher;
    }
    return -1;
}

// Inside the game's Java folder: as configured, or as the file system names it — a file's path comes from
// its handle (GetFinalPathNameByHandle), and a client folder moved behind a junction names another way.
bool in_java_home(const std::wstring& path) {
    const State& s = state();
    return (!s.java_home.empty() && win::path_under(path, s.java_home)) ||
           (!s.java_home_final.empty() && win::path_under(path, s.java_home_final));
}

bool in_java_bin(const std::wstring& path) {
    const State& s = state();
    const std::wstring dir = win::dir_of(path);
    return (!s.java_home.empty() && iequals_ascii(dir, s.java_home + L"\\bin")) ||
           (!s.java_home_final.empty() && iequals_ascii(dir, s.java_home_final + L"\\bin"));
}

// The current user's profile folder from the machine's own list (ProfileList, by the user's SID): the
// environment says what the launcher put in it, the registry here only an administrator changes.
std::wstring user_profile_dir() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return std::wstring();
    alignas(8) unsigned char buf[256];
    DWORD got = 0;
    std::wstring out;
    if (GetTokenInformation(token, TokenUser, buf, sizeof(buf), &got)) {
        wchar_t* sid = nullptr;
        if (ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &sid)) {
            out = win::reg_string(HKEY_LOCAL_MACHINE,
                                  (std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\") + sid).c_str(),
                                  L"ProfileImagePath", KEY_WOW64_64KEY);
            LocalFree(sid);
        }
    }
    CloseHandle(token);
    // REG_EXPAND_SZ "%SystemDrive%\Users\…": the drive Windows is on, not the environment's.
    const std::wstring drive = win::windows_dir().substr(0, 2);
    const std::wstring var = L"%SystemDrive%";
    if (out.size() >= var.size() && iequals_ascii(std::wstring_view(out).substr(0, var.size()), var))
        out = drive + out.substr(var.size());
    return out;
}

// Where a file signed by Microsoft is Microsoft's: Windows, Program Files, ProgramData\Microsoft
// (Defender), OneDrive in the user's profile (its shell extension comes into every file dialog).
// Anywhere else — the game's folder, natives, Downloads, Temp — a copy of a Microsoft library is not the
// system's own: an old version kept for its bug, a library brought next to the game to be loaded.
bool microsoft_place(const std::wstring& path) {
    static const std::vector<std::wstring> dirs = [] {
        std::vector<std::wstring> v;
        const std::wstring windows = win::windows_dir();
        v.push_back(windows);
        const wchar_t* key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
        for (const wchar_t* name : {L"ProgramFilesDir", L"ProgramFilesDir (x86)", L"ProgramW6432Dir"}) {
            const std::wstring d = win::reg_string(HKEY_LOCAL_MACHINE, key, name, KEY_WOW64_64KEY);
            if (!d.empty()) v.push_back(d);
        }
        if (windows.size() >= 2) v.push_back(windows.substr(0, 2) + L"\\ProgramData\\Microsoft");
        const std::wstring profile = user_profile_dir();
        if (!profile.empty()) v.push_back(profile + L"\\AppData\\Local\\Microsoft\\OneDrive");
        return v;
    }();
    for (const auto& d : dirs)
        if (!d.empty() && win::path_under(path, d)) return true;
    // The C runtime the Java runtime brings in its bin folder (the VC++ redistributable: vcruntime,
    // msvcp, ucrtbase, the api-ms-win forwarders): the client's Java lives in the user's profile, its
    // jvm.dll loads these from next to java.exe. Only these names, only there — not any Microsoft file.
    if (!in_java_bin(path)) return false;
    const std::wstring name = lower_ascii(win::file_name_of(path));
    const auto starts = [&](const wchar_t* p) { return name.compare(0, wcslen(p), p) == 0; };
    const bool dll = name.size() > 4 && name.compare(name.size() - 4, 4, L".dll") == 0;
    return dll && (starts(L"vcruntime140") || starts(L"msvcp140") || starts(L"concrt140") ||
                   name == L"ucrtbase.dll" || starts(L"api-ms-win-"));
}

bool apply_signers(const Signatures& sigs, const std::wstring& path, Verdict& v) {
    const std::wstring file = win::file_name_of(path);
    for (const Signer& s : sigs.signers) {
        if (const char* id = denied_signer(s, file)) {
            v.allowed = false;
            v.reason = config::Reason::denylisted_module;
            v.rule = "denylist";
            v.matched = id;
            return true;  // final: a denylisted signature overrides everything
        }
    }
    for (const Signer& s : sigs.signers) {
        if (s.revoked) {
            v.rule = "revoked_certificate";  // revoked before it signed this (a cached CRL says so)
            continue;
        }
        if (microsoft_signer(s) && !microsoft_place(path)) {
            v.rule = "microsoft_elsewhere";  // the signature is Microsoft's, the place is not
            continue;
        }
        if (microsoft_signer(s)) {
            v.allowed = true;
            v.trust = Trust::os;
            v.rule = sigs.kind == SigKind::catalog ? "microsoft_catalog" : "microsoft";
            v.matched = s.cn;
            return true;
        }
        bool fresh = false, outside = false;
        const int p = publisher_of(s, path, &fresh, &outside);
        if (p < 0 && outside) {
            v.rule = "publisher_other_file";  // the vendor's, but not a file its trust covers
            continue;
        }
        // Our Java's publisher is trusted for our Java: its files in the game's Java folder. A BellSoft
        // DLL anywhere else — copied next to the game, an old JDK's — is not the runtime the game runs.
        if (p >= 0 && std::strcmp(config::kPublishers[p].group, "java") == 0 && !in_java_home(path)) {
            v.rule = "java_elsewhere";
            continue;
        }
        if (p >= 0) {
            v.allowed = true;
            v.publisher = p;
            v.trust = std::strcmp(config::kPublishers[p].group, "java") == 0 ? Trust::java : Trust::publisher;
            v.rule = "publisher";
            v.matched = config::kPublishers[p].id;
            v.new_certificate = fresh;
            return true;
        }
        if (whcp_cert(s) && whql_attested(s) && in_display_driver_dir(path)) {
            v.rule = "whql_attested_only";  // attested, never tested: no display driver's trust
            continue;
        }
        if (whcp_signer(s) && in_display_driver_dir(path)) {
            v.allowed = true;
            v.trust = Trust::whql;
            v.rule = "whql_display_driver";
            v.matched = to_utf8(win::dir_of(path));
            return true;
        }
    }
    return false;
}

// Directory of the INF package for DriverStore paths, otherwise the file's folder.
std::wstring driver_root(const std::wstring& file) {
    static const std::wstring marker = L"\\DriverStore\\FileRepository\\";
    const std::wstring low = lower_ascii(file);
    const auto pos = low.find(lower_ascii(marker));
    if (pos != std::wstring::npos) {
        const auto start = pos + marker.size();
        const auto end = file.find(L'\\', start);
        if (end != std::wstring::npos) return file.substr(0, end);
    }
    return win::dir_of(file);
}

void collect_display_dirs(std::vector<std::wstring>& out, std::vector<std::wstring>& names) {
    const wchar_t* cls = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    const wchar_t* values[] = {L"InstalledDisplayDrivers", L"UserModeDriverName", L"UserModeDriverNameWow",
                               L"OpenGLDriverName", L"OpenGLDriverNameWow"};
    for (const auto& sub : win::reg_subkeys(HKEY_LOCAL_MACHINE, cls)) {
        if (sub.size() != 4) continue;  // 0000, 0001…
        const std::wstring key = std::wstring(cls) + L"\\" + sub;
        for (const wchar_t* v : values) {
            for (const auto& item : win::reg_multi_string(HKEY_LOCAL_MACHINE, key.c_str(), v)) {
                if (item.find(L'\\') == std::wstring::npos) {  // Windows 7 style bare name
                    std::wstring base = lower_ascii(item);
                    if (const auto dot = base.rfind(L'.'); dot != std::wstring::npos) base.resize(dot);
                    if (!base.empty() && std::find(names.begin(), names.end(), base) == names.end()) names.push_back(base);
                    continue;
                }
                const std::wstring dir = driver_root(item);
                if (!dir.empty() && std::find(out.begin(), out.end(), dir) == out.end()) out.push_back(dir);
            }
        }
    }
    // Windows 7 drivers live in System32 / SysWOW64 (ТЗ §6) — by the names above, not the whole folder
    // (in_display_driver_dir). Windows 8 and later name full paths in the driver store.
    if (win::os_version().at_least(6, 2)) names.clear();
}

LARGE_INTEGER qpc() {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t;
}

double ms_since(LARGE_INTEGER start) {
    LARGE_INTEGER f, now = qpc();
    QueryPerformanceFrequency(&f);
    return static_cast<double>(now.QuadPart - start.QuadPart) * 1000.0 / static_cast<double>(f.QuadPart);
}

bool identity_of_path(const std::wstring& path, FileIdentity& id) {
    HANDLE f = open_read(path);
    if (f == INVALID_HANDLE_VALUE) return false;
    const bool ok = identity_of(f, id);
    CloseHandle(f);
    return ok;
}

}  // namespace

const char* trust_name(Trust t) {
    switch (t) {
        case Trust::unknown: return "unknown";
        case Trust::os: return "os";
        case Trust::known_dll: return "known_dll";
        case Trust::java: return "java";
        case Trust::publisher: return "publisher";
        case Trust::whql: return "whql";
        case Trust::hash: return "hash";
        case Trust::self: return "self";
        case Trust::exe: return "exe";
        case Trust::preexisting: return "preexisting";
    }
    return "unknown";
}

void init_engine(const std::wstring& java_home) {
    State& s = state();
    s.java_home = win::full_path(java_home);
    {
        const HANDLE dir = CreateFileW(s.java_home.c_str(), FILE_READ_ATTRIBUTES,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                       FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (dir != INVALID_HANDLE_VALUE) {
            s.java_home_final = final_path(dir);
            CloseHandle(dir);
        }
    }
    collect_display_dirs(s.display_dirs, s.display_names);
    // Microsoft's places, read now (registry, token): not first inside the load gate, where a module
    // the registry itself loaded would come back into the half-built list.
    (void)microsoft_place(std::wstring());

    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCWSTR>(&init_engine), &self);
    s.self_known = identity_of_path(win::module_path(self), s.self_id);
    const DWORD self_err = GetLastError();
    s.exe_known = identity_of_path(win::module_path(nullptr), s.exe_id);
    const DWORD exe_err = GetLastError();
    // Test builds: say when our own files cannot be identified — they would be refused next.
    if (config::kTestBuild && (!s.self_known || !s.exe_known)) {
        std::fprintf(stderr, "[Mebet] own identity: agent=%s (error %lu) exe=%s (error %lu) %s\n",
                     s.self_known ? "yes" : "no", s.self_known ? 0ul : self_err, s.exe_known ? "yes" : "no",
                     s.exe_known ? 0ul : exe_err, to_utf8(win::module_path(nullptr)).c_str());
        std::fflush(stderr);
    }

    // Catalog infrastructure check: kernel32.dll is catalog-signed on every Windows.
    const std::wstring k32 = win::system_dir() + L"\\kernel32.dll";
    HANDLE f = open_read(k32);
    if (f != INVALID_HANDLE_VALUE) {
        const Signatures sig = read_catalog(f, k32);
        const Signatures emb = sig.signers.empty() ? read_embedded(f, k32) : Signatures{};
        s.catalog_broken = sig.signers.empty() && emb.signers.empty();
        CloseHandle(f);
    }
}

const std::wstring& java_home() { return state().java_home; }

bool is_java_dir_file(const std::wstring& path) { return in_java_home(path); }

const char* publisher_group(int index) {
    if (index < 0 || static_cast<std::size_t>(index) >= sizeof(config::kPublishers) / sizeof(config::kPublishers[0]))
        return nullptr;
    return config::kPublishers[index].group;
}

namespace {

// Hashes a mapped file chunk by chunk, so that on the worker thread a big file on a slow disk is
// work the watchdog can see, not half a minute of silence. False when the view faults (the file
// shrank under it). In a function of its own: structured exception handling cannot share one
// with objects that have destructors.
bool sha256_of_view(const void* view, std::size_t total, Sha256Digest& out) {
    __try {
        const auto* bytes = static_cast<const unsigned char*>(view);
        const std::size_t chunk = 4u << 20;
        Sha256 h;
        for (std::size_t done = 0; done < total; done += chunk) {
            h.update(bytes + done, total - done < chunk ? total - done : chunk);
            watchdog::worker_beat();
        }
        out = h.finish();
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

}  // namespace

bool sha256_of(HANDLE file, Sha256Digest& out, std::uint64_t max_bytes) {
    watchdog::SlowWork slow;  // the first touch of a file on a cold disk
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || static_cast<std::uint64_t>(size.QuadPart) > max_bytes) return false;
    if (size.QuadPart == 0) {
        out = Sha256::of("", 0);
        return true;
    }
    // A read-only view: does not move the file pointer of a handle that belongs to the loader.
    HANDLE map = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!map) return false;
    const void* view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    bool ok = false;
    if (view) {
        ok = sha256_of_view(view, static_cast<std::size_t>(size.QuadPart), out);
        UnmapViewOfFile(view);
    }
    CloseHandle(map);
    return ok;
}

// A cheap 64-bit fingerprint of a file sampled at its start, its three quarter points and its end, with
// its size: enough that an in-place overwrite — which keeps the id and size — changes it, including one
// confined to the middle (which a two-ends fingerprint missed). Not a security hash; it only keeps a
// cached allow from outliving the content it was about, and a full signature check still runs on a miss.
// 0 when nothing could be read, and 0 is never treated as a match (see the cache lookup).
// The file is a PE image at all: "MZ", a header offset inside the file, "PE\0\0" there. Read through the
// handle being judged, at explicit offsets, in 64 bits.
bool looks_like_pe(HANDLE file, std::uint64_t size) {
    auto read_at = [&](std::uint64_t off, void* out, DWORD n) {
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(off & 0xFFFFFFFFu);
        ov.OffsetHigh = static_cast<DWORD>(off >> 32);
        DWORD got = 0;
        return ReadFile(file, out, n, &got, &ov) && got == n;
    };
    if (!size) {
        LARGE_INTEGER li{};
        if (!GetFileSizeEx(file, &li) || li.QuadPart <= 0) return false;
        size = static_cast<std::uint64_t>(li.QuadPart);
    }
    unsigned char dos[0x40];
    if (size < sizeof(dos) || !read_at(0, dos, sizeof(dos)) || dos[0] != 'M' || dos[1] != 'Z') return false;
    std::uint32_t e = 0;
    std::memcpy(&e, dos + 0x3C, 4);
    if (static_cast<std::uint64_t>(e) + 24 > size) return false;
    unsigned char sig[4];
    return read_at(e, sig, 4) && std::memcmp(sig, "PE\0\0", 4) == 0;
}

std::uint64_t content_edge(HANDLE file, std::uint64_t size) {
    std::uint64_t h = 1469598103934665603ULL;  // FNV-1a
    auto fold = [&](const unsigned char* p, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) {
            h ^= p[i];
            h *= 1099511628211ULL;
        }
    };
    unsigned char sz[8];
    for (int i = 0; i < 8; ++i) sz[i] = static_cast<unsigned char>((size >> (i * 8)) & 0xFF);
    fold(sz, 8);
    unsigned char buf[4096];
    bool any = false;
    auto read_at = [&](std::uint64_t off) {
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(off & 0xFFFFFFFFu);
        ov.OffsetHigh = static_cast<DWORD>(off >> 32);
        DWORD got = 0;
        if (ReadFile(file, buf, sizeof(buf), &got, &ov) && got) {
            fold(buf, got);
            any = true;
        }
    };
    read_at(0);
    if (size > sizeof(buf)) {
        read_at(size - sizeof(buf));
        for (int k = 1; k <= 3; ++k) {
            const std::uint64_t off = (size / 4) * k;
            if (off + sizeof(buf) <= size) read_at(off);
        }
    }
    return any ? h : 0;
}

// Test builds: MEBET_TEST_SLOW_VERIFY=<file name>:<ms> makes the check of that file take that much
// longer, as a cold catalog cache or an antivirus reading the file first does (e2e slow_verify_*).
void test_slow_check(const std::wstring& path) {
    if (!config::kTestBuild) return;
    static const std::wstring spec = win::env(L"MEBET_TEST_SLOW_VERIFY");
    const auto colon = spec.rfind(L':');
    if (colon == std::wstring::npos || !iequals_ascii(win::file_name_of(path), spec.substr(0, colon))) return;
    Sleep(static_cast<DWORD>(wcstoul(spec.c_str() + colon + 1, nullptr, 10)));
}

// A check that took longer than verify_timeout_ms and still found the file allowed: said once per file.
void report_slow_allowed(const Decision& d, double ms) {
    report::Event ev;
    ev.type = "report.slow_verification";
    ev.level = report::Level::warning;
    ev.title = "Report: a module check took longer than the limit and found it allowed";
    JsonWriter w;
    w.begin_object();
    w.field("file", to_utf8(win::file_name_of(d.facts.path)));
    w.field("rule", d.verdict.rule);
    w.field("ms", static_cast<std::uint64_t>(ms));
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {ev.type, to_utf8(lower_ascii(win::file_name_of(d.facts.path)))};
    guard::defer_event(std::move(ev));
}

namespace {

// The cached verdict still holds for the file as it is now. The sampled fingerprint (content_edge) saw
// only five 4 KB windows of the file: an unload, a few bytes of cheat code written between them, the
// mtime set back with SetFileTime — same id, size, mtime and fingerprint, and the cached "allowed" let
// the cheat in. So the file's USN must not have moved either: any write moves it, and nothing sets it
// back. Without a journal (FAT, exFAT) the whole file must still hash the same.
bool still_holds(HANDLE file, const FileFacts& now, const FileFacts& cached) {
    if (now.usn_known || cached.usn_known) return now.usn_known && cached.usn_known && now.usn == cached.usn;
    if (!cached.hashed_whole) return false;
    Sha256Digest whole{};
    return sha256_of(file, whole, 512ull << 20) && whole == cached.sha256;
}

Decision judge(HANDLE file, const std::wstring& path_hint, bool use_cache) {
    watchdog::SlowWork slow;  // a signature or catalog check shows nothing while it runs
    State& st = state();
    Decision d;
    FileFacts& f = d.facts;
    f.path = final_path(file);
    if (f.path.empty()) f.path = path_hint;
    f.identity_known = identity_of(file, f.identity);
    f.content_edge = content_edge(file, f.identity_known ? f.identity.size : 0);
    f.usn_known = usn_of(file, f.usn);

    if (f.identity_known) {
        bool hit = false;
        Decision cached;
        if (use_cache) {
            AcquireSRWLockShared(&st.lock);
            auto it = st.cache.find(f.identity);
            // A 0 fingerprint (nothing read) never matches — an unreadable file is re-judged, not waved through.
            if (it != st.cache.end() && f.content_edge != 0 && it->second.facts.content_edge == f.content_edge) {
                cached = it->second;
                hit = true;
            }
            ReleaseSRWLockShared(&st.lock);
        }
        if (hit && still_holds(file, f, cached.facts)) return cached;
        if (st.self_known && f.identity == st.self_id) {
            d.verdict.allowed = true;
            d.verdict.trust = Trust::self;
            d.verdict.rule = "self";
            return d;
        }
        if (st.exe_known && f.identity == st.exe_id) {
            d.verdict.allowed = true;
            d.verdict.trust = Trust::exe;
            d.verdict.rule = "exe";
            return d;
        }
    }

    const LARGE_INTEGER t0 = qpc();
    const std::uint64_t witnessed0 = watchdog::witnessed_100ns();
    Verdict& v = d.verdict;
    bool decided = false;

    // 0. Not a PE image at all (a "DLL" of any other bytes): refused before any signature check. On such a
    //    file WinVerifyTrust tries every other subject format (scripts, MSI, APPX, CAB…) and loads their
    //    SIP libraries — inside the load hook, under the loader lock, where the COM catalog among them hung
    //    the game for good. The system would not load it as an image anyway.
    const std::uint64_t size = f.identity_known ? f.identity.size : 0;
    if (!looks_like_pe(file, size)) {
        v.allowed = false;
        v.rule = "not_an_image";
        decided = true;
    }

    // 1. Hashes: only when a listed native or a denylisted file has this exact size, so a
    //    86 MB GPU driver is never hashed for nothing (ТЗ §5).
    // A file is hashed only when a listed native or a denylisted file has its size (by its handle when the
    // identity is unknown): one denylisted hash no longer hashes every unknown module in the hook.
    std::uint64_t file_size = size;
    if (!file_size) {
        LARGE_INTEGER li{};
        if (GetFileSizeEx(file, &li) && li.QuadPart > 0) file_size = static_cast<std::uint64_t>(li.QuadPart);
    }
    if (!decided && file_size && ((f.identity_known && hash_size_listed(file_size)) || denylist_size_listed(file_size))) {
        f.hashed = sha256_of(file, f.sha256, 512ull << 20);
        if (f.hashed) {
            if (const char* id = denied_file_hash(f.sha256)) {
                v.allowed = false;
                v.reason = config::Reason::denylisted_module;
                v.rule = "denylist_file";
                v.matched = id;
                decided = true;
            } else if (const char* label = hash_listed(size, f.sha256)) {
                v.allowed = true;
                v.trust = Trust::hash;
                v.rule = "native_hash";
                v.matched = label;
                decided = true;
            }
        }
    }

    // 2. Signatures: embedded first, the catalog when the embedded ones did not decide.
    if (!decided) {
        f.sigs = read_embedded(file, f.path);
        decided = apply_signers(f.sigs, f.path, v);
        if (!decided && !f.sigs.digest_invalid) {
            Signatures cat = read_catalog(file, f.path);
            if (!cat.signers.empty()) {
                const bool cat_decided = apply_signers(cat, f.path, v);
                if (cat_decided || f.sigs.signers.empty()) {
                    // keep the embedded signers in the card as well
                    for (auto& s : f.sigs.signers) cat.signers.push_back(s);
                    f.sigs = std::move(cat);
                }
                decided = cat_decided;
            }
        }
    }

    if (!decided) {
        v.allowed = false;
        v.rule = "not_listed";
        if (f.sigs.digest_invalid) {
            v.rule = "bad_digest";
        } else if (windows7_without_sha2() && !f.sigs.signers.empty()) {
            v.reason = config::Reason::win7_no_sha2;
        } else if (f.sigs.kind == SigKind::none && st.catalog_broken) {
            v.reason = config::Reason::catalog_unavailable;
        }
    }

    test_slow_check(f.path);
    d.ms = ms_since(t0);
    // The limit is on the time the check took, not on the time the game was held meanwhile: a
    // game paused as a whole (Suspend in a task manager) in the middle of a library load came
    // back with half a minute on the clock, and a correctly signed system DLL was refused as
    // verify_timeout. With the watchdog running, no more is counted than it saw the process run
    // (plus its own granularity).
    double judged_ms = d.ms;
    if (witnessed0) {
        const double seen_ms = static_cast<double>(watchdog::witnessed_100ns() - witnessed0) / 10000.0 + 1500.0;
        if (seen_ms < judged_ms) judged_ms = seen_ms;
    }
    // A check that ran past the limit and came to a refusal may have been cut short somewhere inside
    // (a catalog service that never answered: no signer, "not listed") — the refusal says so (220). One
    // that came to "allowed" was not: a signature does not stop being valid with time, and refusing it
    // closed the game for a cold catalog cache, an antivirus reading the file first, a slow disk.
    if (judged_ms > static_cast<double>(config::opt::verify_timeout_ms)) {
        if (v.allowed) {
            report_slow_allowed(d, judged_ms);
        } else {
            v.reason = config::Reason::verify_timeout;
            v.rule = "timeout";
        }
    }

    if (f.identity_known && v.reason != config::Reason::verify_timeout) {
        // No journal on this volume: the cached verdict will hold only while the whole file hashes the same.
        if (!f.usn_known && !f.hashed) f.hashed = sha256_of(file, f.sha256, 512ull << 20);
        f.hashed_whole = f.hashed;
        AcquireSRWLockExclusive(&st.lock);
        st.cache.insert_or_assign(f.identity, d);  // the latest verdict, for the file as it is now
        ReleaseSRWLockExclusive(&st.lock);
    }
    return d;
}

}  // namespace

Decision decide(HANDLE file, const std::wstring& path_hint) { return judge(file, path_hint, true); }

Decision decide_fresh(HANDLE file) { return judge(file, std::wstring(), false); }

bool changed_since(HANDLE file, const FileFacts& facts) {
    if (!facts.usn_known) return false;
    UsnStamp now{};
    return !usn_of(file, now) || now != facts.usn;
}

Decision decide_path(const std::wstring& path) {
    watchdog::SlowWork slow;  // the open itself can wait on a slow disk
    HANDLE f = open_read(path);
    if (f == INVALID_HANDLE_VALUE) {
        Decision d;
        d.facts.path = path;
        d.verdict.allowed = false;
        d.verdict.rule = "unreadable";
        return d;
    }
    Decision d = decide(f, path);
    CloseHandle(f);
    return d;
}

}  // namespace mebet::trust
