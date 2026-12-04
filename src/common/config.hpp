// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
// Accessors for the build configuration generated from config/ (tools/gen_config.py).
//
// The guard works in one of the modes of config/ — which program the process guards: the game
// (the default) or the launcher. A mode is a folder: config/<mode>/ says what that program may load, which
// JVM options its command line may carry and where its settings differ from config/common/. Everything
// below that depends on the mode — a module's level, an option, the JVM option list, and the trust lists
// of mebet_trust_data.hpp — answers for the mode of this process.
//
// The mode is the command line's to name (-Dmebet.mode=<mode>, jvm_args.hpp) and is decided once, by the
// wrapper as it starts; the agent takes it from the wrapper (BootInfo::mode). Whoever starts the guard
// picks the mode with the rest of the line, so a mode is never a way round a protection: the protections
// are the same in every mode (a mode has of its own only its lists and the splash — MODE_MODULES and
// MODE_OPTIONS in tools/gen_config.py), and each mode lets in its own program only — the launcher's list
// has none of the game's libraries.
#pragma once

#include <string_view>

#include "mebet_config.hpp"

namespace mebet::config {

static_assert(static_cast<int>(Module::count_) == sizeof(kModules) / sizeof(kModules[0]), "module table mismatch");
static_assert(static_cast<int>(Reason::count_) == sizeof(kReasons) / sizeof(kReasons[0]), "reason table mismatch");
static_assert(static_cast<int>(Mode::count_) == sizeof(kModes) / sizeof(kModes[0]), "mode table mismatch");

namespace detail {
inline Mode g_mode = kDefaultMode;  // one per binary: the wrapper's and the agent's
}

// Set once, before anything reads what a mode may have of its own: a list, the splash and its timings.
// (Every other level and option is the same in every mode — the generator refuses a config where it is
// not — and may be read earlier.)
inline void set_mode(Mode m) { detail::g_mode = m; }
inline Mode mode() { return detail::g_mode; }
inline const ModeDef& active() { return kModes[static_cast<int>(detail::g_mode)]; }

// The mode with this id ("game", "launcher"); false when there is none.
inline bool mode_by_id(std::string_view id, Mode& out) {
    for (int i = 0; i < static_cast<int>(Mode::count_); ++i) {
        if (id == kModes[i].id) {
            out = static_cast<Mode>(i);
            return true;
        }
    }
    return false;
}

inline Level level(Module m) { return active().levels[static_cast<int>(m)]; }
inline bool enabled(Module m) { return level(m) != Level::off; }
inline bool closes(Module m) { return level(m) == Level::close; }
inline const Options& opt() { return active().opt; }
inline constexpr const ModuleDef& module(Module m) { return kModules[static_cast<int>(m)]; }
inline constexpr const ReasonDef& reason(Reason r) { return kReasons[static_cast<int>(r)]; }

}  // namespace mebet::config
