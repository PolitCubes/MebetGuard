// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Inspection of the Java command line that the launcher passed to the wrapper
// (ТЗ §4 step 9, §10 «Чужой агент при старте»). The arguments are the ones JLI itself
// produced (JLI_GetStdArgs on Windows, argv on Linux/macOS), so quoting and order are
// exactly what the JVM will see.
//
// Every option before the main class is either one of the kinds below that the jvm_agents
// module judges (agents, attach, JVM libraries from elsewhere) or an entry of the built-in
// allowlist of the process's mode (config/common/jvm_options.json and config/<mode>/jvm_options.json);
// anything else is `unlisted`, for the jvm_options module.
//
// The options are read exactly as the JDK reads them: up to the first argument without '-', and
// an option's value is the next argument only when that one does not start with '-'. So -jar does
// not end them (the JDK goes on to the jar itself). The launcher starts the game by its main class
// and nothing else: -jar, -m, --module, --source and a file of source code where the main class
// goes (java Program.java) are refused before the list is looked at, whatever it says.
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"

namespace mebet::jvmargs {

enum class Kind {
    agent_path,       // -agentpath:<path>[=options]
    agent_lib,        // -agentlib:<name>[=options]
    java_agent,       // -javaagent:<jar>[=options]
    xrun,             // -Xrun<lib>[:options]
    attach_enabling,  // -XX:+EnableDynamicAgentLoading, -XX:-DisableAttachMechanism, …
    options_file,     // -XX:VMOptionsFile=, -XX:Flags= — options read from a file
    jvm_location,     // -XXaltjvm=, -Dsun.boot.library.path= — JVM libraries from elsewhere
    unlisted,         // any other option that the mode's allowlist does not have; a program named
                      // by anything but its main class: -jar, -m, --module, --source, a source file;
                      // -Dmebet.mode= that names no mode, or not the mode the process runs in
};

struct Finding {
    Kind kind;
    int index;           // position in argv
    std::string arg;     // the whole argument (with its value, for an option that takes the next one)
    std::string target;  // path / library name / jar, without "=options"; unlisted: the option's name
                         // ("source file" for one), never a value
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
};

// argv[0] is the program; everything after the main class is an application argument
// and is not inspected (the JVM does not interpret it). Judges the line by the lists of the mode the
// process runs in (config::mode()), so the mode is set before this is called.
Inspection inspect(const std::vector<std::string>& argv);

// The mode a command line names with -Dmebet.mode=<mode> (config.hpp); the default one when it names
// none. For the wrapper's first step, before the JDK has parsed the line: a plain look for the text,
// anywhere in the line. inspect() then holds the line to it — the options the JDK reads must name the
// same mode, or the process is closed. Windows: the raw command line; POSIX: argv.
config::Mode prescan_mode(const std::string& raw_command_line);
config::Mode prescan_mode(int argc, const char* const* argv);

// Quick pre-scan of a raw command line for the two privacy switches, used before JLI has
// parsed the arguments (a failure that early still has to respect the player's choice).
void prescan_switches(const std::string& raw_command_line, bool& reports_enabled, bool& errors_enabled);

// True when the raw command line sets <key> (e.g. "-Dmebet.splash=") to a false value. For switches read
// before JLI parses the arguments.
bool prescan_off(const std::string& raw_command_line, const char* key);

const char* kind_name(Kind k);

// The allowlist itself (jvm_options.json of config/common and of the mode): an option on its own, and an option that
// takes a value (the next argument, or the text after '=').
bool allowed_option(std::string_view arg);
bool allowed_value(std::string_view option, std::string_view value);

// The name of an option for a report: the text before '=' or ':' ("-Xbootclasspath/a:x" →
// "-Xbootclasspath/a"), never its value, which may be a path.
std::string option_name(std::string_view arg);

}  // namespace mebet::jvmargs
