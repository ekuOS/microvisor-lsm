// SPDX-License-Identifier: GPL-2.0-only
#pragma once

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace test {

inline auto check(bool condition, const char* message) noexcept -> void {
    if (condition) {
        return;
    }

    const int error = errno;
    std::fprintf(stderr, "%s (errno %d: %s)\n", message, error, std::strerror(error));
    std::exit(EXIT_FAILURE);
}

}  // namespace test
