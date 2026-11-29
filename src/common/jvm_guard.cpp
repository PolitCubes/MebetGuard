// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "jvm_guard.hpp"

#include <jni.h>
#include <jvmti.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <vector>

#if defined(_MSC_VER)
#include <intrin.h>
#define MEBET_RETURN_ADDRESS() _ReturnAddress()
#else
#define MEBET_RETURN_ADDRESS() __builtin_return_address(0)
#endif

#include "json_writer.hpp"
#include "strings.hpp"

namespace mebet::jvm {

namespace {

Platform g_platform;
std::atomic<bool> g_started{false};
jvmtiEnv* g_jvmti = nullptr;

decltype(JNINativeInterface_::DefineClass) g_orig_define_class = nullptr;
decltype(JNINativeInterface_::RegisterNatives) g_orig_register_natives = nullptr;
decltype(JNIInvokeInterface_::GetEnv) g_orig_get_env = nullptr;
std::atomic<bool> g_jni_table_reported{false};
// The main thread's JNIEnv, from VMInit: that thread lives as long as the JVM (JLI waits in
// DestroyJavaVM on it), and every thread's env reads the one JNI table.
std::atomic<JNIEnv*> g_main_env{nullptr};
std::atomic<bool> g_vm_dead{false};

// Runtime-defined classes (no protection domain, user loader): first 50 origins.
struct ClassLog {
    std::mutex mu;
    std::vector<std::pair<std::string, std::string>> origins;  // class, loader class
    unsigned long long total = 0;
    bool reported = false;
};
ClassLog& class_log() {
    static ClassLog* l = new ClassLog();
    return *l;
}

thread_local bool t_in_hook = false;

void signal(config::Module m, config::Reason r, const std::string& detail, report::Event ev) {
    if (g_platform.signal) g_platform.signal(m, r, detail, std::move(ev));
}

std::string class_signature(jvmtiEnv* jvmti, jclass k) {
    if (!k) return std::string();
    char* sig = nullptr;
    if (jvmti->GetClassSignature(k, &sig, nullptr) != JVMTI_ERROR_NONE || !sig) return std::string();
    std::string s(sig);
    jvmti->Deallocate(reinterpret_cast<unsigned char*>(sig));
    return s;
}

void report_native_caller(const char* what, const char* name, const void* ret) {
    report::Event ev;
    ev.type = std::string("report.jni_") + what;
    ev.level = report::Level::warning;
    ev.title = std::string("Report: JNI ") + what + " from code outside allowed modules";
    char addr[32];
    std::snprintf(addr, sizeof(addr), "%p", ret);
    JsonWriter w;
    w.begin_object();
    w.field("function", what);
    w.field("name", truncate_utf8(name ? name : "", 256));
    w.field("return_address", addr);
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {ev.type, name ? name : ""};
    ev.dedupe_key = ev.type + "|" + (name ? name : "");
    signal(config::Module::jvm_classes, config::Reason::unknown_class, name ? name : "", std::move(ev));
}

jclass JNICALL hook_define_class(JNIEnv* env, const char* name, jobject loader, const jbyte* buf, jsize len) {
    const void* ret = MEBET_RETURN_ADDRESS();
    if (g_platform.code_allowed && !g_platform.code_allowed(ret)) report_native_caller("DefineClass", name, ret);
    return g_orig_define_class(env, name, loader, buf, len);
}

jint JNICALL hook_register_natives(JNIEnv* env, jclass clazz, const JNINativeMethod* methods, jint n) {
    const void* ret = MEBET_RETURN_ADDRESS();
    // First what is bound: a native method pointing outside allowed code would run foreign code from Java.
    if (g_platform.code_allowed && methods) {
        for (jint i = 0; i < n; ++i) {
            if (methods[i].fnPtr && !g_platform.code_allowed(methods[i].fnPtr)) {
                report::Event ev;
                ev.type = "close.foreign_code";
                ev.level = report::Level::error;
                ev.title = "Closed: native method bound to code outside allowed modules";
                char addr[32];
                std::snprintf(addr, sizeof(addr), "%p", methods[i].fnPtr);
                JsonWriter w;
                w.begin_object();
                w.field("method", truncate_utf8(methods[i].name ? methods[i].name : "", 256));
                w.field("address", addr);
                w.end_object();
                ev.extra_json = w.take();
                ev.fingerprint = {"close.foreign_code", "register_natives"};
                signal(config::Module::foreign_exec_memory, config::Reason::foreign_code, "", std::move(ev));
                // Not bound: the method would run that code from its first call on, before the close.
                return JNI_ERR;
            }
        }
    }
    // Then who asks: bound to allowed code, but from code outside it (a mapped cheat, a Java downcall).
    if (g_platform.code_allowed && !g_platform.code_allowed(ret)) {
        std::string first = n > 0 && methods && methods[0].name ? methods[0].name : "";
        report_native_caller("RegisterNatives", first.c_str(), ret);
    }
    return g_orig_register_natives(env, clazz, methods, n);
}

// A JVMTI environment is the JVM's whole debugging and instrumentation interface: with
// can_redefine_classes it rewrites the bytecode of any loaded class in memory — past the check of every
// jar (client_files) — and it needs no agent: native code, or Java through FFM, asks the JavaVM for one
// (JNI_GetCreatedJavaVMs, GetEnv(JVMTI_VERSION)). -XX:-EnableDynamicAgentLoading stops agents, not this.
// The guard's own environment is taken in Agent_OnLoad; nobody gets another. A JNI version passes.
// Test builds: MEBET_TEST_ALLOW_JVMTI=1 lets GetEnv give out an environment, as one who got past it
// would — the e2e scenarios of the layers behind it (a class redefined, the JNI table changed).
bool test_allows_jvmti() {
    if (!config::kTestBuild) return false;
    static const bool allow = [] {
        const char* v = std::getenv("MEBET_TEST_ALLOW_JVMTI");
        return v && *v == '1';
    }();
    return allow;
}

jint JNICALL hook_get_env(JavaVM* vm, void** penv, jint version) {
    if ((version & JVMTI_VERSION_MASK_INTERFACE_TYPE) == JVMTI_VERSION_INTERFACE_JVMTI &&
        config::enabled(config::Module::jvm_agents) && !test_allows_jvmti()) {
        const void* ret = MEBET_RETURN_ADDRESS();
        report::Event ev;
        ev.type = "close.jvmti_env";
        ev.level = report::Level::error;
        ev.title = "Closed: a JVMTI environment asked for at run time";
        char addr[32];
        std::snprintf(addr, sizeof(addr), "%p", ret);
        char ver[16];
        std::snprintf(ver, sizeof(ver), "0x%08x", static_cast<unsigned>(version));
        JsonWriter w;
        w.begin_object();
        w.field("version", ver);
        w.field("return_address", addr);
        w.end_object();
        ev.extra_json = w.take();
        ev.fingerprint = {ev.type};
        signal(config::Module::jvm_agents, config::Reason::jvm_attach, "GetEnv(JVMTI)", std::move(ev));
        if (config::closes(config::Module::jvm_agents)) {
            if (penv) *penv = nullptr;
            return JNI_EVERSION;
        }
    }
    return g_orig_get_env(vm, penv, version);
}

void install_jni_hooks(jvmtiEnv* jvmti) {
    jniNativeInterface* table = nullptr;
    if (jvmti->GetJNIFunctionTable(&table) != JVMTI_ERROR_NONE || !table) return;
    auto* copy = new JNINativeInterface_(*table);  // lives for the whole process
    g_orig_define_class = table->DefineClass;
    g_orig_register_natives = table->RegisterNatives;
    copy->DefineClass = &hook_define_class;
    copy->RegisterNatives = &hook_register_natives;
    jvmti->SetJNIFunctionTable(copy);
    jvmti->Deallocate(reinterpret_cast<unsigned char*>(table));
}

void JNICALL on_vm_init(jvmtiEnv* jvmti, JNIEnv* jni, jthread) {
    install_jni_hooks(jvmti);
    g_main_env.store(jni);
    char* version = nullptr;
    if (jvmti->GetSystemProperty("java.vm.version", &version) == JVMTI_ERROR_NONE && version) {
        report::Reporter::instance().set_tag("jvm", version);
        jvmti->Deallocate(reinterpret_cast<unsigned char*>(version));
    }
    if (g_platform.on_vm_init) g_platform.on_vm_init();
}

void flush_class_report() {
    ClassLog& log = class_log();
    std::lock_guard<std::mutex> lk(log.mu);
    if (log.reported || log.origins.empty()) return;
    log.reported = true;
    report::Event ev;
    ev.type = "report.runtime_classes";
    ev.level = report::Level::info;
    ev.title = "Report: classes defined at runtime outside jars";
    JsonWriter w;
    w.begin_object();
    w.field("total", static_cast<std::uint64_t>(log.total));
    w.key("origins").begin_array();
    for (const auto& o : log.origins) w.begin_object().field("class", o.first).field("loader", o.second).end_object();
    w.end_array();
    w.end_object();
    ev.extra_json = w.take();
    ev.fingerprint = {"report.runtime_classes"};
    ev.dedupe_key = "report.runtime_classes";
    report::Reporter::instance().submit(std::move(ev));
}

void JNICALL on_vm_death(jvmtiEnv*, JNIEnv*) {
    g_vm_dead.store(true);
    flush_class_report();
    if (g_platform.on_vm_death) g_platform.on_vm_death();
}

void JNICALL on_thread_start(jvmtiEnv*, JNIEnv*, jthread) {
    if (!g_platform.current_thread_allowed || !config::enabled(config::Module::jvm_agents)) return;
    std::string detail;
    if (g_platform.current_thread_allowed(&detail)) return;
    report::Event ev;
    ev.type = "close.jvm_attach";
    ev.level = report::Level::error;
    ev.title = "Closed: foreign code attached to the JVM";
    ev.extra_json = detail.empty() ? std::string() : detail;
    ev.fingerprint = {"close.jvm_attach"};
    signal(config::Module::jvm_agents, config::Reason::jvm_attach, "", std::move(ev));
}

void JNICALL on_class_file_load(jvmtiEnv* jvmti, JNIEnv* jni, jclass redefined, jobject loader, const char* name,
                                jobject protection_domain, jint, const unsigned char*, jint*, unsigned char**) {
    // A class being redefined (RedefineClasses of any JVMTI environment comes through here): the game
    // redefines nothing — no agents, no hot swap. Someone has an environment of their own.
    if (redefined) {
        if (!config::enabled(config::Module::jvm_agents)) return;
        report::Event ev;
        ev.type = "close.class_redefined";
        ev.level = report::Level::error;
        ev.title = "Closed: a loaded class redefined at run time";
        JsonWriter w;
        w.begin_object();
        w.field("class", truncate_utf8(name ? name : "", 256));
        w.end_object();
        ev.extra_json = w.take();
        ev.fingerprint = {ev.type, name ? name : ""};
        signal(config::Module::jvm_agents, config::Reason::jvm_attach, name ? name : "", std::move(ev));
        return;
    }
    if (!config::enabled(config::Module::jvm_classes)) return;
    if (!loader || protection_domain || t_in_hook) return;
    t_in_hook = true;
    ClassLog& log = class_log();
    {
        std::lock_guard<std::mutex> lk(log.mu);
        ++log.total;
        if (log.origins.size() < config::kLimit_list_items) {
            jclass loader_class = jni ? jni->GetObjectClass(loader) : nullptr;
            log.origins.emplace_back(truncate_utf8(name ? name : "", 256), class_signature(jvmti, loader_class));
            if (loader_class) jni->DeleteLocalRef(loader_class);
        }
    }
    t_in_hook = false;
}

}  // namespace

void set_platform(const Platform& p) { g_platform = p; }

void check_integrity() {
    if (g_platform.patched_function_intact && !g_platform.patched_function_intact() && !g_jni_table_reported.exchange(true)) {
        report::Event ev;
        ev.type = "close.jvm_hook_removed";
        ev.level = report::Level::error;
        ev.title = "Closed: the guard's hook on the JVM's GetEnv removed";
        ev.fingerprint = {ev.type};
        signal(config::Module::hook_self_check, config::Reason::hook_tampered, "jni_GetEnv", std::move(ev));
        return;
    }
    // Read through a JNIEnv, not GetJNIFunctionTable: JVMTI answers only Java threads, this runs on the
    // guard's own.
    JNIEnv* env = g_main_env.load();
    if (!env || g_vm_dead.load() || !g_orig_define_class || g_jni_table_reported.load()) return;
    const JNINativeInterface_* table = env->functions;
    const bool ours = table && table->DefineClass == &hook_define_class && table->RegisterNatives == &hook_register_natives;
    if (ours || g_jni_table_reported.exchange(true)) return;
    report::Event ev;
    ev.type = "close.jni_table";
    ev.level = report::Level::error;
    ev.title = "Closed: the guard's JNI functions taken out of the JNI table";
    ev.fingerprint = {ev.type};
    signal(config::Module::hook_self_check, config::Reason::hook_tampered, "JNI table", std::move(ev));
}
bool started() { return g_started.load(); }

}  // namespace mebet::jvm

using namespace mebet;

// The wrapper adds -agentpath:<this library>; the JVM finds the already loaded library
// and calls this function (ТЗ §4 step 9).
// JNICALL matters: on 32-bit Windows it is __stdcall, and the JVM calls the agent entry __stdcall.
// Get it wrong (a 64-bit JDK's jni.h on an x86 build: JNICALL empty there) and the callee leaves
// the stack in __cdecl shape — the JVM's own compiler-cleaned frame is off by 4 bytes, its saved
// registers come back zeroed and it dies in JNI_CreateJavaVM just after this returns.
extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm, char*, void*) {
    if (jvm::g_started.exchange(true)) return JNI_OK;  // loaded twice through an old -agentlib
    jvmtiEnv* jvmti = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&jvmti), JVMTI_VERSION_1_2) != JNI_OK || !jvmti) {
        std::fprintf(stderr, "[Mebet] JVMTI is not available\n");
        return JNI_ERR;  // fail closed: no JVM without the guard
    }
    jvm::g_jvmti = jvmti;
    jvmtiCapabilities caps{};
    caps.can_generate_all_class_hook_events = 1;
    jvmti->AddCapabilities(&caps);
    jvmtiEventCallbacks cb{};
    cb.VMInit = &jvm::on_vm_init;
    cb.VMDeath = &jvm::on_vm_death;
    cb.ThreadStart = &jvm::on_thread_start;
    cb.ClassFileLoadHook = &jvm::on_class_file_load;
    jvmti->SetEventCallbacks(&cb, static_cast<jint>(sizeof(cb)));
    jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_INIT, nullptr);
    jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_DEATH, nullptr);
    jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_THREAD_START, nullptr);
    if (config::enabled(config::Module::jvm_classes) || config::enabled(config::Module::jvm_agents))
        jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_CLASS_FILE_LOAD_HOOK, nullptr);
    // Ours taken: from here on GetEnv gives no JVMTI environment to anyone (hook_get_env). The JavaVM
    // every JNI_GetCreatedJavaVMs returns is this one, its table pointer in the JVM's writable data.
    // Where the platform can, the JVM's GetEnv itself is patched too: a caller that finds the original
    // table in jvm.dll's memory and calls the function it names comes here all the same.
    static JNIInvokeInterface_ invoke;
    invoke = *vm->functions;
    jvm::g_orig_get_env = invoke.GetEnv;
    invoke.GetEnv = &jvm::hook_get_env;
    vm->functions = &invoke;
    if (jvm::g_platform.patch_function)
        jvm::g_platform.patch_function(reinterpret_cast<void**>(&jvm::g_orig_get_env), reinterpret_cast<void*>(&jvm::hook_get_env));
    return JNI_OK;
}

// Dynamic loading of the guard into a running JVM is not a supported way to start it.
extern "C" JNIEXPORT jint JNICALL Agent_OnAttach(JavaVM*, char*, void*) { return JNI_ERR; }
