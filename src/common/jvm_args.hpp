// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Inspection of the Java command line that the launcher passed to the wrapper
// (ТЗ §4 step 9, §10 «Чужой агент при старте»). The arguments are the ones JLI itself
// produced (JLI_GetStdArgs on Windows, argv on Linux/macOS), so quoting and order are
// exactly what the JVM will see.
//
// Every option before the main class is either one of the kinds below that the jvm_agents
// module judges (agents, attach, JVM libraries from elsewhere) or an entry of the built-in
// allowlist (config/jvm_options.json); anything else is `unlisted`, for the jvm_options module.
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace mebet::jvmargs {

enum class Kind {
    agent_path,       // -agentpath:<path>[=options]
    agent_lib,        // -agentlib:<name>[=options]
    java_agent,       // -javaagent:<jar>[=options]
    xrun,             // -Xrun<lib>[:options]
    attach_enabling,  // -XX:+EnableDynamicAgentLoading, -XX:-DisableAttachMechanism, …
    options_file,     // -XX:VMOptionsFile=, -XX:Flags= — options read from a file
    jvm_location,     // -XXaltjvm=, -Dsun.boot.library.path= — JVM libraries from elsewhere
    unlisted,         // any other option that config/jvm_options.json does not allow
};

struct Finding {
    Kind kind;
    int index;           // position in argv
    std::string arg;     // the whole argument (with its value, for an option that takes the next one)
    std::string target;  // path / library name / jar, without "=options"; unlisted: the option's name
};

struct Inspection {
    std::vector<Finding> findings;
    std::string library_path;  // -Djava.library.path=
    bool reports_enabled = true;  // -Dmebet.reports=false turns the reports channel off (ТЗ §12)
    bool errors_enabled = true;   // -Dmebet.errors=false turns guard error events off
    std::string window_title;     // -Dmebet.title=
    std::string window_icon;      // -Dmebet.icon=<path to .ico>
    std::string client;           // -Dmebet.client=classic|modern
    int first_app_arg = -1;       // index of the main class / -jar file / -m module, -1 if none
    // The classpath the JVM will use: -cp / -classpath / --class-path or -Djava.class.path=, the
    // last one given (as the JDK launcher takes it); empty with has_classpath false when none.
    std::string classpath;
    bool has_classpath = false;
    // Minecraft's own argument after the main class: the folder whose mods/ the game loads
    // (empty: the working directory).
    std::string game_dir;
};

// argv[0] is the program; everything after the main class is an application argument
// and is not inspected (the JVM does not interpret it).
Inspection inspect(const std::vector<std::string>& argv);

// Quick pre-scan of a raw command line for the two privacy switches, used before JLI has
// parsed the arguments (a failure that early still has to respect the player's choice).
void prescan_switches(const std::string& raw_command_line, bool& reports_enabled, bool& errors_enabled);

const char* kind_name(Kind k);

// The allowlist itself (config/jvm_options.json): an option on its own, and an option that
// takes a value (the next argument, or the text after '=').
bool allowed_option(std::string_view arg);
bool allowed_value(std::string_view option, std::string_view value);

// The name of an option for a report: the text before '=' or ':' ("-Xbootclasspath/a:x" →
// "-Xbootclasspath/a"), never its value, which may be a path.
std::string option_name(std::string_view arg);

// The options the guard adds itself, right after its own -agentpath, whatever the profile says: no
// attach listener (jcmd, jconsole, VirtualMachine.attach find nothing to talk to) and, from Java 21
// on (JEP 451), no agent loaded into the running JVM. `java_version` is JAVA_VERSION from the
// runtime's release file ("25", "21.0.2", "1.8.0_402"). An older or unknown one gets only the first,
// which every HotSpot knows: an option the JVM does not know keeps it from starting at all.
std::vector<std::string> guard_options(const std::string& java_version);
// 8 for "1.8.0_402", 21 for "21.0.2", 0 when it cannot be read.
int java_major(const std::string& java_version);

}  // namespace mebet::jvmargs
