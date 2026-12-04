// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "jvm_args.hpp"

#include <cstring>
#include <string_view>

#include "mebet_config.hpp"
#include "strings.hpp"

namespace mebet::jvmargs {

namespace {

bool starts(std::string_view s, std::string_view p) { return s.size() >= p.size() && s.compare(0, p.size(), p) == 0; }

constexpr char kModeKey[] = "-Dmebet.mode=";

// A file of source code in the main class's place, told the way the JDK tells one (libjli:
// IsSourceFile, JLI_HasSuffix): by the extension of the name, in any case. The JDK also wants the
// file to exist; that is not asked here — a file can appear after the check.
bool names_source_file(std::string_view a) { return a.size() >= 5 && iequals_ascii(a.substr(a.size() - 5), ".java"); }

// Options that take their value as the next argument (JDK java.c IsWhiteSpaceOption). Not here:
// -m, --module and --source, which name the program and are refused before the list is looked at.
bool takes_separate_value(std::string_view a) {
    static const char* const kOpts[] = {
        "-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path",
        "--add-modules", "--enable-native-access", "--limit-modules", "--add-exports", "--add-opens",
        "--add-reads", "--patch-module", "--describe-module", "-d",
    };
    for (const char* o : kOpts)
        if (a == o) return true;
    return false;
}

// Whether the argument after argv[i] is that option's value, the way the JDK decides it (java.c,
// IsOptionWithArgument): it is, unless it starts with '-'. Then the option has no value — the JDK
// does not start such a line — and that argument is an option itself, judged like any other.
bool value_follows(const std::vector<std::string>& argv, int i) {
    return i + 1 < static_cast<int>(argv.size()) && !starts(argv[i + 1], "-");
}

std::string strip_options(std::string_view v, char sep) {
    const auto pos = v.find(sep);
    return std::string(pos == std::string_view::npos ? v : v.substr(0, pos));
}

bool is_false(std::string_view v) { return iequals_ascii(v, "false") || v == "0" || iequals_ascii(v, "off"); }

bool all_digits(std::string_view v) {
    if (v.empty()) return false;
    for (const char c : v)
        if (c < '0' || c > '9') return false;
    return true;
}

bool value_fits(config::OptValue kind, std::string_view v) {
    switch (kind) {
        case config::OptValue::none: return v.empty();
        case config::OptValue::any: return true;
        case config::OptValue::integer: return all_digits(v);
        case config::OptValue::size: {
            if (!v.empty() && std::strchr("kKmMgGtT", v.back())) v.remove_suffix(1);
            return all_digits(v);
        }
    }
    return false;
}

}  // namespace

const char* kind_name(Kind k) {
    switch (k) {
        case Kind::agent_path: return "agentpath";
        case Kind::agent_lib: return "agentlib";
        case Kind::java_agent: return "javaagent";
        case Kind::xrun: return "xrun";
        case Kind::attach_enabling: return "attach_enabling";
        case Kind::options_file: return "options_file";
        case Kind::jvm_location: return "jvm_location";
        case Kind::unlisted: return "unlisted_option";
    }
    return "unknown";
}

bool allowed_option(std::string_view a) {
    const config::ModeDef& mode = config::active();
    for (unsigned i = 0; i < mode.jvm_option_count; ++i) {
        const config::JvmOptionDef& d = mode.jvm_options[i];
        switch (d.match) {
            case config::OptMatch::exact:
                if (a == d.arg) return true;
                break;
            case config::OptMatch::prefix:
                if (starts(a, d.arg) && value_fits(d.value, a.substr(std::strlen(d.arg)))) return true;
                break;
            case config::OptMatch::next: {
                // "--add-opens=<value>": the same option, its value after '='.
                const std::size_t n = std::strlen(d.arg);
                if (a.size() > n && a[n] == '=' && a.compare(0, n, d.arg) == 0 && allowed_value(d.arg, a.substr(n + 1)))
                    return true;
                break;
            }
        }
    }
    return false;
}

bool allowed_value(std::string_view option, std::string_view value) {
    const config::ModeDef& mode = config::active();
    for (unsigned i = 0; i < mode.jvm_option_count; ++i) {
        const config::JvmOptionDef& d = mode.jvm_options[i];
        if (d.match != config::OptMatch::next || option != d.arg) continue;
        if (d.next_value ? value == d.next_value : value_fits(d.value, value)) return true;
    }
    return false;
}

std::string option_name(std::string_view a) {
    // "-XX:Name=value" keeps its name; any other option ends at the first ':' or '='.
    const std::size_t from = starts(a, "-XX:") ? 4 : 1;
    const std::size_t end = a.find_first_of(from == 4 ? "=" : ":=", from);
    return std::string(end == std::string_view::npos ? a : a.substr(0, end));
}

Inspection inspect(const std::vector<std::string>& argv) {
    Inspection r;
    // -Djdk.attach.allowAttachSelf lets a process attach to itself — through the attach mechanism. With
    // -XX:+DisableAttachMechanism there is no such mechanism in the process, for itself or anyone (the
    // launcher passes the two together). Turning the mechanism back on (-XX:-DisableAttachMechanism) is
    // a finding of its own, so a line that does it is closed whatever else it says.
    bool attach_off = false;
    std::vector<std::size_t> self_attach;  // findings of allowAttachSelf, dropped when attach is off
    // -Dmebet.mode=<mode>. The process already runs in a mode: the wrapper picked it off the raw command
    // line before the JDK parsed anything (prescan_mode), and every list is that mode's. The options as
    // the JDK reads them must name the same mode (none named — the default one): a line that says one
    // thing to the early look and another to the JVM is closed, and so is a mode that does not exist.
    config::Mode named = config::kDefaultMode;
    int named_at = 0;  // where the options name it; 0 — nowhere
    std::string named_arg = kModeKey;
    for (int i = 1; i < static_cast<int>(argv.size()); ++i) {
        const std::string_view a = argv[i];
        auto add = [&](Kind k, std::string target) { r.findings.push_back({k, i, std::string(a), std::move(target)}); };

        if (a.empty()) continue;
        // The launcher starts the game by its main class from the class path. The JDK's other ways to
        // name the program — a jar, a module, a file of source code — are refused here, whatever the
        // list says: a jar's manifest opens packages and starts an agent with no option at all, and
        // source code is compiled and run straight from a file that is none of the client's.
        if (a[0] != '-') {  // the main class; behind -jar, the jar
            if (names_source_file(a)) add(Kind::unlisted, "source file");
            r.first_app_arg = i;
            break;
        }
        if (a == "-jar") {
            // Not the end of the options: the JDK reads them on, up to the jar itself (java.c,
            // ParseArguments), and so does this loop — an option there is judged like any other.
            add(Kind::unlisted, std::string(a));
            continue;
        }
        if (a == "--source" || starts(a, "--source=")) {
            // Source mode: the file where the main class goes is compiled and run whatever its name
            // (the ".java" above is only the JDK's shortcut for this option). The options go on
            // behind it; the release, when it is the next argument, is skipped as the JDK skips it.
            add(Kind::unlisted, "--source");
            if (a == "--source" && value_follows(argv, i)) ++i;
            continue;
        }
        const bool module_next = a == "-m" || a == "--module";
        if (module_next || starts(a, "--module=")) {
            // Here the JDK does stop: the module is the next argument, or the text after '='.
            add(Kind::unlisted, module_next ? std::string(a) : std::string("--module"));
            if (!module_next) {
                r.first_app_arg = i;
            } else if (i + 1 < static_cast<int>(argv.size())) {
                r.first_app_arg = i + 1;
            }
            break;
        }
        if (takes_separate_value(a)) {
            // The option and its value are judged together: the allowlist names the values an
            // option like --add-opens may take; -cp takes any (the files are another layer's).
            // Without a value the option is not on the list at all.
            const bool has_value = value_follows(argv, i);
            const std::string_view value = has_value ? std::string_view(argv[i + 1]) : std::string_view();
            if (!has_value || !allowed_value(a, value)) {
                r.findings.push_back({Kind::unlisted, i, std::string(a) + (has_value ? " " + std::string(value) : ""),
                                      std::string(a)});
            }
            if (has_value) ++i;
            continue;
        }

        if (starts(a, "-agentpath:")) {
            add(Kind::agent_path, strip_options(a.substr(11), '='));
        } else if (starts(a, "-agentlib:")) {
            add(Kind::agent_lib, strip_options(a.substr(10), '='));
        } else if (starts(a, "-javaagent:")) {
            add(Kind::java_agent, strip_options(a.substr(11), '='));
        } else if (starts(a, "-Xrun")) {
            add(Kind::xrun, strip_options(a.substr(5), ':'));
        } else if (a == "-XX:+EnableDynamicAgentLoading" || a == "-XX:+StartAttachListener" ||
                   a == "-XX:-DisableAttachMechanism") {
            add(Kind::attach_enabling, "");
        } else if (a == "-Djdk.attach.allowAttachSelf" ||
                   (starts(a, "-Djdk.attach.allowAttachSelf=") && !is_false(a.substr(29)))) {
            // The JDK reads the property without "=" as true.
            self_attach.push_back(r.findings.size());
            add(Kind::attach_enabling, "");
        } else if (starts(a, "-Djdk.attach.allowAttachSelf")) {
            // "=false" (and its spellings): nothing to attach with — still a listed option or not.
            if (!allowed_option(a)) add(Kind::unlisted, option_name(a));
        } else if (starts(a, "-XX:VMOptionsFile=") || starts(a, "-XX:Flags=")) {
            add(Kind::options_file, std::string(a.substr(a.find('=') + 1)));
        } else if (starts(a, "-XXaltjvm=") || starts(a, "-J-XXaltjvm=") || starts(a, "-Dsun.boot.library.path=")) {
            add(Kind::jvm_location, std::string(a.substr(a.find('=') + 1)));
        } else if (!allowed_option(a)) {
            add(Kind::unlisted, option_name(a));
        } else if (starts(a, "-Djava.library.path=")) {
            r.library_path = std::string(a.substr(20));
        } else if (starts(a, "-Dmebet.reports=")) {
            r.reports_enabled = !is_false(a.substr(16));
        } else if (starts(a, "-Dmebet.errors=")) {
            r.errors_enabled = !is_false(a.substr(15));
        } else if (starts(a, "-Dmebet.title=")) {
            r.window_title = std::string(a.substr(14));
        } else if (starts(a, "-Dmebet.icon=")) {
            r.window_icon = std::string(a.substr(13));
        } else if (starts(a, "-Dmebet.client=")) {
            r.client = lower_ascii(a.substr(15));
        } else if (starts(a, kModeKey)) {
            if (config::mode_by_id(a.substr(sizeof(kModeKey) - 1), named)) {
                named_at = i;
                named_arg = std::string(a);
            } else {
                add(Kind::unlisted, "-Dmebet.mode");
            }
        }
        if (a == "-XX:+DisableAttachMechanism") attach_off = true;
        if (a == "-XX:-DisableAttachMechanism") attach_off = false;
    }
    if (attach_off) {
        for (auto it = self_attach.rbegin(); it != self_attach.rend(); ++it)
            r.findings.erase(r.findings.begin() + static_cast<std::ptrdiff_t>(*it));
    }
    if (named != config::mode()) r.findings.push_back({Kind::unlisted, named_at, named_arg, "-Dmebet.mode"});
    return r;
}

config::Mode prescan_mode(const std::string& raw) {
    // The last mention decides, as the JVM takes the last of a repeated property. A value that names no
    // mode leaves the choice as it was: inspect() closes such a line once the JDK has parsed it.
    config::Mode mode = config::kDefaultMode;
    const std::size_t klen = sizeof(kModeKey) - 1;
    std::size_t pos = 0;
    while ((pos = raw.find(kModeKey, pos)) != std::string::npos) {
        pos += klen;
        std::size_t end = pos;
        while (end < raw.size() && raw[end] != ' ' && raw[end] != '"' && raw[end] != '\t') ++end;
        config::mode_by_id(std::string_view(raw).substr(pos, end - pos), mode);
    }
    return mode;
}

config::Mode prescan_mode(int argc, const char* const* argv) {
    config::Mode mode = config::kDefaultMode;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i] ? argv[i] : "";
        if (starts(a, kModeKey)) config::mode_by_id(a.substr(sizeof(kModeKey) - 1), mode);
    }
    return mode;
}

bool prescan_off(const std::string& raw, const char* key) {
    // Conservative: any mention of the switch with a false value turns the thing off.
    std::size_t pos = 0;
    const std::size_t klen = std::strlen(key);
    while ((pos = raw.find(key, pos)) != std::string::npos) {
        pos += klen;
        std::size_t end = pos;
        while (end < raw.size() && raw[end] != ' ' && raw[end] != '"' && raw[end] != '\t') ++end;
        if (is_false(std::string_view(raw).substr(pos, end - pos))) return true;
    }
    return false;
}

void prescan_switches(const std::string& raw, bool& reports_enabled, bool& errors_enabled) {
    if (prescan_off(raw, "-Dmebet.reports=")) reports_enabled = false;
    if (prescan_off(raw, "-Dmebet.errors=")) errors_enabled = false;
}

}  // namespace mebet::jvmargs
