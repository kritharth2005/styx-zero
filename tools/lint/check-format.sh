#!/usr/bin/env bash
# Fail if any first-party C/C++ file differs from .clang-format's output.
# Vendored (third_party/) and generated (*/generated/) code is skipped.
#
# Usage: tools/lint/check-format.sh
#   CLANG_FORMAT  clang-format binary (default: clang-format-19, else clang-format)
set -euo pipefail

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
fmt=${CLANG_FORMAT:-$(command -v clang-format-19 || command -v clang-format)}

"$fmt" --version
cd "$root"
git ls-files -z --cached --others --exclude-standard -- '*.c' '*.cpp' '*.h' '*.hpp' ':!:third_party/' ':!:**/generated/**' |
    xargs -0 -r "$fmt" --dry-run --Werror
