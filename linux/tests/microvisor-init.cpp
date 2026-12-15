// SPDX-License-Identifier: GPL-2.0-only
// PID 1 and the marked and unmarked native executables on the CI ext4 disk.
#include "check.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <string_view>

#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace {

using test::check;
using namespace std::string_view_literals;

constexpr uid_t desktop_uid = 1000;
constexpr gid_t desktop_gid = 1000;
constexpr int inherited_data_fd = 20;
constexpr int inherited_ordinary_fd = 21;
constexpr char label_name[] = "security.microvisor";

auto check_recursive_label() noexcept -> void {
    const int dir = open("/existing/a/b", O_DIRECTORY | O_RDONLY);
    check(dir >= 0, "could not open the existing subdirectory");
    const int file = openat(dir, "history", O_RDONLY);
    check(file >= 0, "could not open existing history");
    constexpr auto label = "data:1"sv;
    check(setxattr("/existing", label_name, label.data(), label.size(), 0) == 0,
          "could not protect the existing directory tree");
    char byte{};
    check(read(file, &byte, 1) == -1 && errno == EACCES,
          "an open descriptor ignored the new ancestor label");
    check(openat(dir, "history", O_RDONLY) == -1 && errno == EACCES,
          "an open directory bypassed ancestor protection");
    check(openat(dir, "new", O_CREAT | O_WRONLY, 0600) == -1 && errno == EACCES,
          "an open directory allowed creation under a protected ancestor");
    check(removexattr("/existing", label_name) == 0, "could not remove the ancestor label");
    check(read(file, &byte, 1) == 0, "removed ancestor label still restricted history");
    check(fgetxattr(file, label_name, nullptr, 0) == -1 && errno == ENODATA,
          "existing history acquired a persistent label");
    check(setxattr("/existing", label_name, label.data(), label.size(), 0) == 0,
          "could not restore ancestor protection");
    close(file);
    close(dir);
}

auto run_child(gid_t gid, const char* executable,
               const char* argument = nullptr) noexcept -> void {
    const pid_t child = fork();
    check(child >= 0, "fork failed");
    if (child == 0) {
        check(setgid(gid) == 0, "could not set the child GID");
        check(setuid(desktop_uid) == 0, "could not set the child UID");
        if (executable != nullptr) {
            if (argument != nullptr) {
                execl(executable, executable, argument, static_cast<const char*>(nullptr));
            } else {
                execl(executable, executable, static_cast<const char*>(nullptr));
            }
            check(false, executable);
        }
        check(open("/ordinary", O_RDONLY) >= 0, "unprofiled process could not open an ordinary file");
        check(open("/data", O_RDONLY) == -1 && errno == EACCES, "unprofiled process must not open protected data");
        check(open("/malformed", O_RDONLY) == -1 && errno == EACCES, "a malformed label must deny access");
        _exit(EXIT_SUCCESS);
    }

    int status{};
    check(waitpid(child, &status, 0) == child, "waitpid failed");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS) {
        std::fprintf(stderr, "%s (gid %u): wait status %#x\n", executable != nullptr ? executable : "unprofiled",
                     static_cast<unsigned>(gid), static_cast<unsigned>(status));
        std::exit(EXIT_FAILURE);
    }
}

auto check_browser_profile() noexcept -> void {
    check(open("/existing/a/b/history", O_RDONLY) >= 0, "browser could not open inherited data");
    check(link("/existing/a/b/history", "/scratch/export") == -1 && errno == EACCES,
          "hard link would strip inherited protection");
    check(rename("/existing/a/b/history", "/scratch/export") == -1 && errno == EACCES,
          "rename would strip inherited protection");
    check(rename("/scratch/incoming", "/existing/a/b/import") == -1 && errno == EACCES,
          "unlabeled import bypassed an ancestor label");
    check(rename("/existing/a/b/history", "/existing/a/b/saved") == 0,
          "browser could not rename within the same protected tree");
    check(getegid() == desktop_gid && getgid() == desktop_gid, "entering the profile changed the browser's GID");
    const int data = open("/data", O_RDONLY);
    check(data >= 0, "browser could not open its protected data");
    const int ordinary = open("/ordinary", O_RDONLY);
    check(ordinary >= 0, "browser could not open an ordinary file");
    char byte{};
    check(read(data, &byte, sizeof(byte)) == 0, "browser could not read its empty data file");

    check(open("/profile/cookies", O_CREAT | O_RDWR, 0600) >= 0, "browser could not create cookies");
    const int created = open("/existing/a/b/new", O_CREAT | O_RDWR, 0600);
    check(created >= 0, "browser could not create a file in its profile");
    std::array<char, 16> label{};
    constexpr auto expected_label = "data:1"sv;
    const auto length = fgetxattr(created, label_name, label.data(), label.size());
    check(length == static_cast<ssize_t>(expected_label.size()), "new file did not inherit a label of the expected size");
    check(std::string_view{label.data(), static_cast<std::size_t>(length)} == expected_label,
          "new file did not inherit the parent's profile ID");
    check(link("/existing/a/b/new", "/scratch/alias") == 0, "browser could not create a hard link to its data");
    constexpr auto cookie = "cookie"sv;
    check(write(created, cookie.data(), cookie.size()) == static_cast<ssize_t>(cookie.size()),
          "browser could not write to the inherited label");
    check(rename("/scratch/incoming", "/profile/import") == -1 && errno == EACCES,
          "renaming an unlabeled file into a protected directory must fail");
    check(ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1 && errno == EACCES,
          "browser must not grant tracing to its unprofiled parent");

    check(dup2(data, inherited_data_fd) == inherited_data_fd, "could not duplicate the protected descriptor");
    check(dup2(ordinary, inherited_ordinary_fd) == inherited_ordinary_fd, "could not duplicate the ordinary descriptor");
    execl("/helper", "/helper", static_cast<const char*>(nullptr));
    check(false, "browser could not execute the helper");
}

auto check_helper_profile() noexcept -> void {
    char byte{};
    check(read(inherited_data_fd, &byte, sizeof(byte)) == 0,
          "helper could not read the inherited protected descriptor");
    check(read(inherited_ordinary_fd, &byte, sizeof(byte)) == 0,
          "helper could not use an ordinary descriptor opened by the browser");
    check(open("/profile/cookies", O_RDONLY) >= 0,
          "helper lost access to the profile after exec");
    check(open("/scratch/alias", O_RDONLY) >= 0,
          "helper lost access through a hard link after exec");
    execl("/helper", "/helper", "grandchild", static_cast<const char*>(nullptr));
    check(false, "helper could not execute a grandchild");
}

auto check_grandchild_profile() noexcept -> void {
    check(open("/data", O_RDONLY) >= 0, "grandchild lost access to the protected data");
    check(open("/profile/cookies", O_RDONLY) >= 0, "grandchild lost access to the profile");
}

auto check_other_profile() noexcept -> void {
    check(open("/other-data", O_RDONLY) >= 0, "second profile could not open its own data");
    check(open("/data", O_RDONLY) == -1 && errno == EACCES, "second profile must not open the first profile's data");
}

auto check_unprofiled_app() noexcept -> void {
    check(open("/data", O_RDONLY) == -1 && errno == EACCES, "an unlabeled app must not open protected data");
    check(open("/other-data", O_RDONLY) == -1 && errno == EACCES,
          "an unlabeled app must not open another profile's data");
    check(open("/ordinary", O_RDONLY) >= 0, "an unlabeled app could not open an ordinary file");
}

auto check_unprivileged_label_change() noexcept -> void {
    const pid_t child = fork();
    check(child >= 0, "fork failed");
    if (child == 0) {
        constexpr auto label = "exec:2"sv;
        check(setgid(desktop_gid) == 0, "could not set the child GID");
        check(setuid(desktop_uid) == 0, "could not set the child UID");
        check(setxattr("/app", label_name, label.data(), label.size(), 0) == -1 && errno == EPERM,
              "non-root must not replace an active executable label");
        check(removexattr("/app", label_name) == -1 && errno == EPERM,
              "non-root must not remove an active executable label");
        _exit(EXIT_SUCCESS);
    }

    int status{};
    check(waitpid(child, &status, 0) == child, "waitpid failed");
    check(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS, "non-root label change test failed");
}

}  // namespace

auto main(int argc, char** argv) -> int {
    const std::string_view executable{argv[0]};
    if (executable == "/app") {
        if (argc > 1 && std::string_view{argv[1]} == "unprofiled") {
            check_unprofiled_app();
        } else {
            check_browser_profile();
        }
    } else if (executable == "/helper") {
        if (argc > 1 && std::string_view{argv[1]} == "grandchild") {
            check_grandchild_profile();
        } else {
            check_helper_profile();
        }
    } else if (executable == "/other") {
        check_other_profile();
    } else {
        check(getpid() == 1, "the test runner must run as PID 1");
        check_recursive_label();
        constexpr auto other_label = "exec:2"sv;
        constexpr auto original_label = "exec:1"sv;
        check(setxattr("/app", label_name, other_label.data(), other_label.size(), 0) == 0,
              "root must be able to replace an active executable label");
        check(removexattr("/app", label_name) == 0,
              "root must be able to remove an active executable label");
        run_child(desktop_gid, "/app", "unprofiled");
        check(setxattr("/app", label_name, original_label.data(), original_label.size(), 0) == 0,
              "root must be able to restore an executable label");
        check_unprivileged_label_change();
        run_child(desktop_gid, nullptr);
        run_child(61000, nullptr);  // The legacy profile GID must not grant access.
        run_child(desktop_gid, "/other");
        run_child(desktop_gid, "/app");
        std::puts("microvisor: runtime checks passed");
        std::fflush(stdout);
        reboot(RB_POWER_OFF);
        check(false, "VM power-off returned");
    }
    return EXIT_SUCCESS;
}
