// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PolitCubes
#include "window/reason_window.hpp"

#include "nt.hpp"

namespace mebet::reason_window {

void show(const std::wstring& title, const std::wstring& text, UINT* what, unsigned* last_error) {
    // Standard message box until the mockup of the custom window is chosen. MessageBoxW answers 0
    // for both "failed to create" (error 0) and "out of memory" (error E_OUTOFMEMORY), so the error
    // is cleared first: it is the only way to tell the reasons it failed apart.
    SetLastError(0);
    const int r = MessageBoxW(nullptr, text.c_str(), title.c_str(),
                              MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND | MB_TASKMODAL);
    *what = r;
    *last_error = GetLastError();
}

}  // namespace mebet::reason_window
