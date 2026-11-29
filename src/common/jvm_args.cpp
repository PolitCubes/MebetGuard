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

// Options that take their value as the next argument (JDK java.c IsWhiteSpaceOption).
bool takes_separate_value(std::string_view a) {
    static const char* const kOpts[] = {
        "-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path",
        "--add-modules", "--enable-native-access", "--limit-modules", "--add-exports", "--add-opens",
        "--add-reads", "--patch-module", "--describe-module", "-d", "--source",
    };
    for (const char* o : kOpts)
        if (a == o) return true;
    return false;
}

// Options after which the next argument starts the application (-jar file, -m module).
bool ends_options(std::string_view a) { return a == "-jar" || a == "-m" || a == "--module"; }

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
    for (unsigned i = 0; i < config::kJvmOptionCount; ++i) {
        const config::JvmOptionDef& d = config::kJvmOptions[i];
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
    for (unsigned i = 0; i < config::kJvmOptionCount; ++i) {
        const config::JvmOptionDef& d = config::kJvmOptions[i];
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
    for (int i = 1; i < static_cast<int>(argv.size()); ++i) {
        const std::string_view a = argv[i];
        auto add = [&](Kind k, std::string target) { r.findings.push_back({k, i, std::string(a), std::move(target)}); };

        if (a.empty()) continue;
        if (a[0] != '-') {  // main class
            r.first_app_arg = i;
            break;
        }
        if (ends_options(a)) {
            r.first_app_arg = i + 1 < static_cast<int>(argv.size()) ? i + 1 : -1;
            break;
        }
        if (takes_separate_value(a)) {
            // The option and its value are judged together: the allowlist names the values an
            // option like --add-opens may take; -cp takes any (the files are another layer's).
            const bool has_value = i + 1 < static_cast<int>(argv.size());
            const std::string_view value = has_value ? std::string_view(argv[i + 1]) : std::string_view();
            if (!has_value || !allowed_value(a, value)) {
                r.findings.push_back({Kind::unlisted, i, std::string(a) + (has_value ? " " + std::string(value) : ""),
                                      std::string(a)});
            }
            if (has_value && (a == "-cp" || a == "-classpath" || a == "--class-path")) {
                r.classpath = std::string(value);
                r.has_classpath = true;
            }
            ++i;
            continue;
        }
        if (starts(a, "--module=")) {
            r.first_app_arg = i;
            break;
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
                   a == "-XX:-DisableAttachMechanism" ||
                   (starts(a, "-Djdk.attach.allowAttachSelf") && !starts(a, "-Djdk.attach.allowAttachSelf=")) ||
                   (starts(a, "-Djdk.attach.allowAttachSelf=") && !is_false(a.substr(29)))) {
            // The JDK reads the property without "=" as true.
            add(Kind::attach_enabling, "");
        } else if (starts(a, "-XX:VMOptionsFile=") || starts(a, "-XX:Flags=")) {
            add(Kind::options_file, std::string(a.substr(a.find('=') + 1)));
        } else if (starts(a, "-XXaltjvm=") || starts(a, "-J-XXaltjvm=") || starts(a, "-Dsun.boot.library.path=")) {
            add(Kind::jvm_location, std::string(a.substr(a.find('=') + 1)));
        } else if (!allowed_option(a)) {
            add(Kind::unlisted, option_name(a));
        } else if (starts(a, "-Djava.library.path=")) {
            r.library_path = std::string(a.substr(20));
        } else if (starts(a, "-Djava.class.path=")) {
            r.classpath = std::string(a.substr(18));
            r.has_classpath = true;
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
        }
    }
    // Minecraft's --gameDir among the application's arguments: not the JVM's, only read.
    if (r.first_app_arg > 0) {
        for (int j = r.first_app_arg + 1; j + 1 < static_cast<int>(argv.size()); ++j) {
            if (argv[j] == "--gameDir") r.game_dir = argv[j + 1];
        }
    }
    return r;
}

void prescan_switches(const std::string& raw, bool& reports_enabled, bool& errors_enabled) {
    // Conservative: any mention of the switch with a false value disables the channel.
    auto off = [&](const char* key) {
        std::size_t pos = 0;
        const std::size_t klen = std::strlen(key);
        while ((pos = raw.find(key, pos)) != std::string::npos) {
            pos += klen;
            std::size_t end = pos;
            while (end < raw.size() && raw[end] != ' ' && raw[end] != '"' && raw[end] != '\t') ++end;
            if (is_false(std::string_view(raw).substr(pos, end - pos))) return true;
        }
        return false;
    };
    if (off("-Dmebet.reports=")) reports_enabled = false;
    if (off("-Dmebet.errors=")) errors_enabled = false;
}

int java_major(const std::string& v) {
    std::size_t i = 0;
    auto number = [&]() {
        int n = 0;
        bool any = false;
        while (i < v.size() && v[i] >= '0' && v[i] <= '9' && n < 10000) {
            n = n * 10 + (v[i++] - '0');
            any = true;
        }
        return any ? n : -1;
    };
    const int first = number();
    if (first < 0) return 0;
    if (first != 1) return first;
    if (i >= v.size() || v[i] != '.') return 1;
    ++i;
    const int second = number();  // "1.8.0_402": the old scheme, the major is the second number
    return second < 0 ? 0 : second;
}

std::vector<std::string> guard_options(const std::string& java_version) {
    std::vector<std::string> out{"-XX:+DisableAttachMechanism"};
    if (java_major(java_version) >= 21) out.push_back("-XX:-EnableDynamicAgentLoading");
    return out;
}

}  // namespace mebet::jvmargs
