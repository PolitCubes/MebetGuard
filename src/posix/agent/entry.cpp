// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Linux / macOS agent (ТЗ §11). Base level: four blocking measures — own wrapper with
// JLI_Launch and our -agentpath, PR_SET_DUMPABLE 0 (Linux) / PT_DENY_ATTACH (macOS),
// -XX:+DisableAttachMechanism from the profile, hashes of our own files — plus WSL2
// closing before the start. LD_PRELOAD / LD_AUDIT / DYLD_INSERT_LIBRARIES and foreign
// libraries are reported, not blocked (Steam overlay, MangoHud, GameMode, OBS capture).
#include <dlfcn.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

#if defined(__linux__)
#include <link.h>
#include <sys/prctl.h>
#endif
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#include <sys/ptrace.h>
#include <sys/sysctl.h>
#endif

#include <jni.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#include "boot_info.hpp"
#include "config.hpp"
#include "json_writer.hpp"
#include "jvm_args.hpp"
#include "jvm_guard.hpp"
#include "report.hpp"
#include "strings.hpp"

using namespace mebet;

namespace {

using JliLaunchFn = int (*)(int, char**, int, const char**, int, const char**, const char*, const char*, const char*,
                            const char*, jboolean, jboolean, jboolean, jint);
using JliInitArgProcessingFn = void (*)(jboolean, jboolean);

std::string g_java_home;
std::string g_agent_path;
std::vector<std::string> g_argv;  // final arguments for JLI (kept alive for the JVM)

const char* arch() {
#if defined(__aarch64__) || defined(__arm64__)
    return "arm64";
#elif defined(__x86_64__)
    return "x64";
#elif defined(__i386__)
    return "x86";
#else
    return "other";
#endif
}

[[noreturn]] void close_now(config::Reason r, const std::string& detail, report::Event ev) {
    const auto& d = config::reason(r);
    if (ev.type.empty()) ev.type = std::string("close.") + d.id;
    if (ev.title.empty()) ev.title = std::string("Closed: ") + d.id;
    ev.level = report::Level::error;
    ev.tags.emplace_back("reason", d.id);
    ev.tags.emplace_back("exit_code", std::to_string(d.exit_code));
    std::fprintf(stderr, "[Mebet] closed: %s (code %d) %s\n", d.id, d.exit_code, detail.c_str());
    std::fflush(stderr);
    report::Reporter::instance().send_now(std::move(ev), config::opt::close_report_wait_ms);
    _exit(d.exit_code);
}

void signal(config::Module m, config::Reason r, const std::string& detail, report::Event ev) {
    switch (config::level(m)) {
        case config::Level::close:
            close_now(r, detail, std::move(ev));
        case config::Level::report:
            if (ev.type.compare(0, 6, "close.") == 0) ev.type = "report." + ev.type.substr(6);
            ev.level = report::Level::warning;
            report::Reporter::instance().submit(std::move(ev));
            break;
        default:
            break;
    }
}

std::string read_first_line(const char* path) {
    std::ifstream f(path);
    std::string line;
    std::getline(f, line);
    return line;
}

// ТЗ §11: the Linux client inside WSL2 closes before the start (those players have the
// Windows client); Crostini and Asahi are players and only get a tag.
void check_wsl() {
#if defined(__linux__)
    const std::string release = lower_ascii(read_first_line("/proc/sys/kernel/osrelease"));
    const bool wsl = release.find("microsoft") != std::string::npos || release.find("wsl") != std::string::npos ||
                     access("/proc/sys/fs/binfmt_misc/WSLInterop", F_OK) == 0 || getenv("WSL_DISTRO_NAME") != nullptr;
    if (!wsl) return;
    report::Event ev;
    ev.type = "close.wsl";
    ev.title = "Closed: Linux client in WSL";
    JsonWriter w;
    w.begin_object().field("kernel", truncate_utf8(release, 128)).end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.wsl"};
    signal(config::Module::linux_wsl, config::Reason::wsl, release, std::move(ev));
#endif
}

// Who traces this process, if anyone: Linux — TracerPid in /proc/self/status (a debugger, strace, a
// memory reader attached with ptrace; the tracer's name from /proc/<pid>/comm); macOS — P_TRACED of the
// process (sysctl KERN_PROC_PID). PR_SET_DUMPABLE 0 keeps a non-root user from attaching later; a process
// started under a debugger, or one root attached to, is traced from the start or past that.
bool traced(std::string* who) {
#if defined(__linux__)
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.compare(0, 10, "TracerPid:") != 0) continue;
        const long pid = std::strtol(line.c_str() + 10, nullptr, 10);
        if (pid <= 0) return false;
        const std::string comm = read_first_line(("/proc/" + std::to_string(pid) + "/comm").c_str());
        *who = (comm.empty() ? std::string("pid") : comm) + " (" + std::to_string(pid) + ")";
        return true;
    }
    return false;
#elif defined(__APPLE__)
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, static_cast<int>(getpid())};
    struct kinfo_proc info;
    std::memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    if (sysctl(mib, 4, &info, &size, nullptr, 0) != 0 || size != sizeof(info)) return false;
    if (!(info.kp_proc.p_flag & P_TRACED)) return false;
    *who = "P_TRACED";
    return true;
#else
    (void)who;
    return false;
#endif
}

// Closes (218) when the process is traced: at the start, and every five seconds from a thread of its own
// for as long as the game runs (an attach later, by root).
void check_tracer() {
    std::string who;
    if (!traced(&who)) return;
    report::Event ev;
    ev.type = "close.debugger";
    ev.title = "Closed: a debugger or tracer is attached";
    JsonWriter w;
    w.begin_object().field("tracer", truncate_utf8(who, 128)).end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"close.debugger"};
    signal(config::Module::debugger, config::Reason::debugger, who, std::move(ev));
}

void watch_tracer() {
    std::thread([] {
        for (;;) {
            std::this_thread::sleep_for(std::chrono::seconds(5));
            check_tracer();
        }
    }).detach();
}

void deny_debugging() {
#if defined(__linux__)
    // No ptrace, /proc/pid/mem or process_vm_readv for non-root (reset by execve).
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#elif defined(__APPLE__)
    ptrace(PT_DENY_ATTACH, 0, nullptr, 0);
#endif
}

// A library from a folder only root writes into. Not /usr/local/lib on macOS: Homebrew makes it the
// user's own. /nix/store and /gnu/store stay: on NixOS and Guix the C library itself lives there — a user
// can build into the store, which this rule does not tell apart (the next layer is the library gate).
// A name without a slash is no system library: a relative path in LD_PRELOAD resolves against the
// game's folder or wherever the launcher stands — anybody's file. The kernel's vDSO is the one exception.
bool system_library(const std::string& path) {
    static const char* const kDirs[] = {"/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/",
#if !defined(__APPLE__)
                                        "/usr/local/lib/",
#endif
                                        "/System/Library/", "/usr/libexec/", "/nix/store/", "/gnu/store/"};
    for (const char* d : kDirs)
        if (path.compare(0, std::strlen(d), d) == 0) return true;
    if (path.empty()) return true;  // the program itself
    if (path[0] == '/') return false;
    return path.compare(0, 10, "linux-vdso") == 0 || path.compare(0, 10, "linux-gate") == 0;
}

// /etc/ld.so.preload: the libraries the dynamic loader puts into every process of the machine, read by
// it before any LD_PRELOAD. Root writes it — and so does a cheat installed with root. Its entries count
// like LD_PRELOAD's.
std::string ld_so_preload() {
#if defined(__linux__)
    std::ifstream f("/etc/ld.so.preload");
    std::string all, line;
    while (std::getline(f, line)) {
        const std::size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        if (!all.empty()) all += ' ';
        all += line;
        if (all.size() > 4096) break;
    }
    while (!all.empty() && (all.back() == ' ' || all.back() == '\t')) all.pop_back();
    return all;
#else
    return std::string();
#endif
}

// Libraries outside system folders, the JRE and our own files, before the JVM starts: close (ТЗ §11, §15).
void report_libraries() {
    if (!config::enabled(config::Module::posix_preload)) return;
    std::vector<std::string> foreign;
    auto consider = [&](const std::string& path) {
        if (system_library(path)) return;
        if (!g_java_home.empty() && path.compare(0, g_java_home.size(), g_java_home) == 0) return;
        if (path == g_agent_path) return;
        // The agent is loaded by /proc/self/fd/N on Linux, its own path is the resolved one.
        char real[4096];
        if (realpath(path.c_str(), real) && (g_agent_path == real ||
                                             (!g_java_home.empty() && std::string(real).compare(0, g_java_home.size(), g_java_home) == 0)))
            return;
        if (foreign.size() < config::kLimit_list_items) foreign.push_back(path);
    };
#if defined(__linux__)
    dl_iterate_phdr(
        [](dl_phdr_info* info, size_t, void* data) {
            if (info->dlpi_name && *info->dlpi_name)
                (*static_cast<decltype(consider)*>(data))(info->dlpi_name);
            return 0;
        },
        &consider);
#elif defined(__APPLE__)
    // Image 0 is the wrapper executable itself.
    for (uint32_t i = 1; i < _dyld_image_count(); ++i) {
        const char* n = _dyld_get_image_name(i);
        if (n) consider(n);
    }
#endif
    const char* preload_vars[] = {"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "/etc/ld.so.preload"};
    const std::string machine_preload = ld_so_preload();
    JsonWriter w;
    w.begin_object();
    bool any = !foreign.empty();
    // A preload or audit library outside the system folders: a library put into the game before the
    // guard, the way a Linux or macOS cheat gets in. One from a system folder (gamemode, MangoHud from
    // the package manager) is reported only.
    bool foreign_preload = false;
    for (const char* v : preload_vars) {
        const char* val = v[0] == '/' ? (machine_preload.empty() ? nullptr : machine_preload.c_str()) : getenv(v);
        if (val) {
            w.field(v, truncate_utf8(val, config::kLimit_string_chars));
            any = true;
            std::string list(val);
            std::size_t pos = 0;
            while (pos <= list.size()) {
                const std::size_t end = list.find_first_of(": ", pos);
                const std::string item = list.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
                if (!item.empty() && !system_library(item)) foreign_preload = true;
                if (end == std::string::npos) break;
                pos = end + 1;
            }
        }
    }
    w.key("libraries").begin_array();
    for (const auto& f : foreign) w.value(truncate_utf8(f, config::kLimit_string_chars));
    w.end_array();
    w.end_object();
    if (!any) return;
    report::Event ev;
    if (foreign_preload || !foreign.empty()) {
        // Before the JVM only the system, the JRE and the guard are in the process: anything else got
        // in around it.
        ev.type = "close.preload";
        ev.level = report::Level::error;
        ev.title = "Closed: preloaded or foreign library before the start";
        ev.extra_json = w.take();
        ev.fingerprint = {"close.preload", foreign.empty() ? std::string("preload_var") : foreign.front()};
        signal(config::Module::posix_preload, config::Reason::untrusted_module,
               foreign.empty() ? std::string("LD_PRELOAD") : foreign.front(), std::move(ev));
        return;
    }
    ev.type = "report.preload";
    ev.level = report::Level::warning;
    ev.title = "Report: preloaded system libraries";
    ev.extra_json = w.take();
    ev.fingerprint = {"report.preload"};
    ev.dedupe_key = "report.preload";
    report::Reporter::instance().submit(std::move(ev));
}

void check_agent_args(const jvmargs::Inspection& in, std::vector<int>& remove) {
    for (const auto& f : in.findings) {
        if (f.kind == jvmargs::Kind::unlisted) {
            // An option config/jvm_options.json does not allow. Only its name goes out: the value
            // may be a path with the user's name in it.
            report::Event ev;
            ev.type = "close.jvm_option";
            ev.title = "Closed: Java option outside the allowed list: " + truncate_utf8(f.target, 120);
            JsonWriter w;
            w.begin_object().field("option", truncate_utf8(f.target, 200)).end_object();
            ev.extra_json = w.take();
            ev.fingerprint = {ev.type, f.target};
            signal(config::Module::jvm_options, config::Reason::foreign_agent_arg, f.target, std::move(ev));
            continue;
        }
        const bool own = (f.kind == jvmargs::Kind::agent_path || f.kind == jvmargs::Kind::agent_lib) &&
                         (f.target == g_agent_path || f.target + ".so" == g_agent_path || f.target + ".dylib" == g_agent_path);
        if (own) {
            remove.push_back(f.index);
            continue;
        }
        report::Event ev;
        const bool location = f.kind == jvmargs::Kind::jvm_location;
        ev.type = location ? "close.jvm_path" : "close.foreign_agent_arg";
        ev.title = location ? "Closed: JVM libraries from another place" : "Closed: foreign Java agent option";
        JsonWriter w;
        w.begin_object().field("kind", jvmargs::kind_name(f.kind)).field("argument", truncate_utf8(f.arg, 512)).end_object();
        ev.extra_json = w.take();
        ev.fingerprint = {ev.type, jvmargs::kind_name(f.kind)};
        signal(config::Module::jvm_agents, location ? config::Reason::jvm_path : config::Reason::foreign_agent_arg, f.arg,
               std::move(ev));
    }
}

void report_cleared_environment(const BootInfo& boot) {
    for (std::uint32_t i = 0; i < boot.cleared_count && i < kMaxClearedEnv; ++i) {
        report::Event ev;
        ev.type = "report.cleared_env";
        ev.level = report::Level::warning;
        ev.title = std::string("Report: environment variable cleared: ") + boot.cleared_names[i];
        JsonWriter w;
        w.begin_object().field("name", boot.cleared_names[i]).field("value", boot.cleared_values[i]).end_object();
        ev.extra_json = w.take();
        ev.fingerprint = {"report.cleared_env", boot.cleared_names[i]};
        ev.dedupe_key = std::string("cleared_env|") + boot.cleared_names[i];
        report::Reporter::instance().submit(std::move(ev));
    }
}

std::string self_library_path() {
    Dl_info info{};
    if (dladdr(reinterpret_cast<void*>(&self_library_path), &info) && info.dli_fname) {
        char real[4096];
        if (realpath(info.dli_fname, real)) return real;
        return info.dli_fname;
    }
    return std::string();
}

void jvm_vm_death() { report::Reporter::instance().drain(2000); }

void jvm_signal(config::Module m, config::Reason r, const std::string& detail, report::Event ev) {
    signal(m, r, detail, std::move(ev));
}

// JAVA_VERSION from the runtime's release file ("25", "21.0.2"), or empty.
std::string release_java_version(const std::string& java_home) {
    FILE* f = std::fopen((java_home + "/release").c_str(), "r");
    if (!f) return std::string();
    char line[512];
    std::string out;
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strncmp(line, "JAVA_VERSION=", 13) != 0) continue;
        out = line + 13;
        while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == '"')) out.pop_back();
        if (!out.empty() && out.front() == '"') out.erase(0, 1);
        break;
    }
    std::fclose(f);
    return out;
}

int run_jli(int argc, char** argv) {
#if defined(__APPLE__)
    const std::string jli = g_java_home + "/lib/libjli.dylib";
#else
    const std::string jli = g_java_home + "/lib/libjli.so";
#endif
    void* lib = dlopen(jli.c_str(), RTLD_NOW | RTLD_GLOBAL);
    if (!lib) close_now(config::Reason::java_not_found, jli, report::Event{});
    auto launch = reinterpret_cast<JliLaunchFn>(dlsym(lib, "JLI_Launch"));
    auto init_args = reinterpret_cast<JliInitArgProcessingFn>(dlsym(lib, "JLI_InitArgProcessing"));
    if (!launch || !init_args) close_now(config::Reason::java_not_found, jli + " (JLI_* exports)", report::Event{});
    // @argfiles stay off: on these systems the java launcher expands them in main(), which
    // we do not call, and JLI_InitArgProcessing(…, JNI_TRUE) keeps JLI from doing it.
    init_args(JNI_FALSE, JNI_TRUE);
    std::vector<char*> raw;
    for (auto& a : g_argv) raw.push_back(&a[0]);
    raw.push_back(nullptr);
    (void)argc;
    (void)argv;
    return launch(static_cast<int>(g_argv.size()), raw.data(), 0, nullptr, 0, nullptr, "mebet", "mebet", "java",
                  "openjdk", JNI_FALSE, JNI_TRUE, JNI_FALSE, 0);
}

}  // namespace

MEBET_EXPORT int MEBET_CALL MebetGuardMain(const BootInfo* boot) {
    static std::atomic<int> entries{0};
    if (!boot || boot->size < sizeof(BootInfo) || boot->version != kBootInfoVersion) return 200;
    if (entries.fetch_add(1) > 0) {
        // macOS: libjli runs main() again on a new thread; the guard is already up.
        return run_jli(boot->argc, boot->argv);
    }

    std::vector<std::string> argv;
    for (int i = 0; i < boot->argc; ++i) argv.emplace_back(boot->argv[i] ? boot->argv[i] : "");
    jvmargs::Inspection in = jvmargs::inspect(argv);
    report::Reporter::instance().configure(in.reports_enabled, in.errors_enabled);
    auto& r = report::Reporter::instance();
    r.set_tag("guard_version", config::kVersion);
    r.set_tag("arch", arch());
    utsname u{};
    if (uname(&u) == 0) {
        r.set_tag("os", u.sysname);
        r.set_tag("os_version", u.release);
    }
    if (!in.client.empty()) r.set_tag("client", in.client);

    const char* jh = getenv("JAVA_HOME");
    g_java_home = jh ? jh : "";
    while (g_java_home.size() > 1 && g_java_home.back() == '/') g_java_home.pop_back();
    if (g_java_home.empty()) close_now(config::Reason::java_not_found, "JAVA_HOME", report::Event{});
    g_agent_path = self_library_path();
    // The JVM cuts -agentpath:<path>=<options> at the first "=", and there is no escape. Linux
    // passes /proc/self/fd/N (the name the wrapper loaded the agent by); macOS passes the real path,
    // and a guard folder with "=" in its name would end in "Could not find agent library".
    if (g_agent_path.find('=') != std::string::npos) close_now(config::Reason::unsupported_path, g_agent_path, report::Event{});

    check_wsl();
    deny_debugging();
    check_tracer();
    watch_tracer();
    report_cleared_environment(*boot);
    report_libraries();

    std::vector<int> remove;
    check_agent_args(in, remove);
    for (auto it = remove.rbegin(); it != remove.rend(); ++it) argv.erase(argv.begin() + *it);
    // Our agent, then the guard's own options (no attach listener, no agent loaded later).
    std::vector<std::string> ours{"-agentpath:" + g_agent_path};
    for (auto& o : jvmargs::guard_options(release_java_version(g_java_home))) ours.push_back(std::move(o));
    argv.insert(argv.begin() + (argv.empty() ? 0 : 1), ours.begin(), ours.end());
    g_argv = argv;

    jvm::Platform p;
    p.on_vm_death = &jvm_vm_death;
    p.signal = &jvm_signal;
    jvm::set_platform(p);
    const int code = run_jli(boot->argc, boot->argv);
    report::Reporter::instance().drain(2000);
    return code;
}
