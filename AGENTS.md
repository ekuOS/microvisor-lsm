# Contribution workflow

Split changes into small, reviewable units and use `git commit -S` to sign
each commit as you complete it.

Add or update CI to cover your changes. Run the checks you can locally before
pushing your working branch. Monitor the pushed commit's CI run until it
finishes. If it fails, inspect the logs, fix the issue, push again, and verify
the new run.

Use Clang and LLVM for kernel builds (`make LLVM=1`) and compile and link
the VM tests with `clang++ -fuse-ld=lld`.

Write C++ tests in C++23. Use four-space indentation, trailing return types
and `noexcept` for non-throwing helpers. Keep test helpers in an anonymous
namespace and use `test::check` from `linux/tests/check.hpp` with descriptive
failure messages.
