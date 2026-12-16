Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation 
Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation 
999Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation 
64Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation 
128Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation 
1734139200Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation 
batch_001.jsonlbatch_001.jsonl1734139201batch_001.jsonl0750batch_001.jsonl02.Restrict12.Restrict02.Restrict17341392012.Restrict# 1. Clone the repository locally
git clone https://github.com/gwyngyllen/docs.git docs-standalone
cd docs-standalone

# 2. Keep original as 'upstream' (optional) and set 'origin' to your new empty repo
git remote rename origin upstream
git remote add origin https://github.com/<your-account>/docs-standalone.git

# 3. Push the active branch and tags to the new standalone repository
git push -u origin HEAD
git push origin --tags
# 1. Clone the repository locally
git clone https://github.com/gwyngyllen/docs.git docs-standalone
cd docs-standalone

# 2. Keep original as 'upstream' (optional) and set 'origin' to your new empty repo
git remote rename origin upstream
git remote add origin https://github.com/<your-account>/docs-standalone.git

# 3. Push the active branch and tags to the new standalone repository
git push -u origin HEAD
git push origin --tags
2.Restrict1# 1. Clone the repository locally
git clone https://github.com/gwyngyllen/docs.git docs-standalone
cd docs-standalone

# 2. Keep original as 'upstream' (optional) and set 'origin' to your new empty repo
git remote rename origin upstream
git remote add origin https://github.com/<your-account>/docs-standalone.git

# 3. Push the active branch and tags to the new standalone repository
git push -u origin HEAD
git push origin --tags
1# 1. Clone the repository locally
git clone https://github.com/gwyngyllen/docs.git docs-standalone
cd docs-standalone

# 2. Keep original as 'upstream' (optional) and set 'origin' to your new empty repo
git remote rename origin upstream
git remote add origin https://github.com/<your-account>/docs-standalone.git

# 3. Push the active branch and tags to the new standalone repository
git push -u origin HEAD
git push origin --tags
1# 1. Clone the repository locally
git clone https://github.com/gwyngyllen/docs.git docs-standalone
cd docs-standalone

# 2. Keep original as 'upstream' (optional) and set 'origin' to your new empty repo
git remote rename origin upstream
git remote add origin https://github.com/<your-account>/docs-standalone.git

# 3. Push the active branch and tags to the new standalone repository
git push -u origin HEAD
git push origin --tags
0# 1. Clone the repository locally
git clone https://github.com/gwyngyllen/docs.git docs-standalone
cd docs-standalone

# 2. Keep original as 'upstream' (optional) and set 'origin' to your new empty repo
git remote rename origin upstream
git remote add origin https://github.com/<your-account>/docs-standalone.git

# 3. Push the active branch and tags to the new standalone repository
git push -u origin HEAD
git push origin --tags
1734139201# 1. Check SPDX license headers across your source tree (exits non-zero if any file lacks a header)
python3 prepend_license_headers.py . --check

# 2. Validate governance JSON files and confirm read-only AI badge is denied WORM write
python3 validate_governance_json.py \
  --jwks master-jwks.public.json \
  --badges badges.json \
  --permissions permissions.json \
  --licenses licenses.json \
  --check-badge badge-ai-assistant-readonly \
  --check-action worm:write \
  --check-license LicenseRef-Proprietary-Commercial

# 3. Run the locked-down manifest check + ingestion pipeline and audit the output ledger
docker compose up --abort-on-container-exit
python3 verify_worm_archive.py out --ledger LEDGER.jsonl
# Validate all four governance JSON files
python3 validate_governance_json.py \
  --jwks master-jwks.public.json \
  --badges badges.json \
  --permissions permissions.json \
  --licenses licenses.json

# Verify an AI agent badge is denied from writing or deleting WORM records (exits 1)
python3 validate_governance_json.py \
  --jwks master-jwks.public.json \
  --badges badges.json \
  --permissions permissions.json \
  --licenses licenses.json \
  --check-badge badge-ai-assistant-readonly \
  --check-action worm:write \
  --check-license LicenseRef-Proprietary-Commercial
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""Fail-closed validator for master JWKS, badges, permissions, and SPDX license JSON files."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

FORBIDDEN_PRIVATE_JWK_FIELDS = {"d", "p", "q", "dp", "dq", "qi", "k"}


def load_regular_json(path: Path, label: str) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} must be a regular non-symlink file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{label} root must be a JSON object")
    return data


def validate_jwks(jwks: dict) -> set[str]:
    keys = jwks.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("JWKS must contain a non-empty 'keys' array")

    kids: set[str] = set()
    for idx, key in enumerate(keys):
        if not isinstance(key, dict):
            raise ValueError(f"JWK at index {idx} is not an object")
        leaked = FORBIDDEN_PRIVATE_JWK_FIELDS & set(key.keys())
        if leaked:
            raise ValueError(f"SECURITY VIOLATION: Private key material leaked in JWK {idx}: {sorted(leaked)}")
        kid = key.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            raise ValueError(f"JWK at index {idx} missing valid 'kid'")
        if kid in kids:
            raise ValueError(f"Duplicate JWK 'kid': {kid}")
        if key.get("use") != "sig" or "verify" not in key.get("key_ops", []):
            raise ValueError(f"JWK '{kid}' must be scoped strictly to signature verification")
        kids.add(kid)
    return kids


def validate_badges(badges_doc: dict, valid_kids: set[str]) -> dict[str, dict]:
    badges = badges_doc.get("badges")
    if not isinstance(badges, list) or not badges:
        raise ValueError("badges.json must contain a non-empty 'badges' array")

    by_id: dict[str, dict] = {}
    now = datetime.now(timezone.utc)
    for badge in badges:
        bid = badge.get("badge_id")
        if not isinstance(bid, str) or not bid.strip() or bid in by_id:
            raise ValueError(f"Invalid or duplicate badge_id: {bid}")
        bound_kid = badge.get("bound_kid")
        if bound_kid is not None and bound_kid not in valid_kids:
            raise ValueError(f"Badge '{bid}' references unknown signing key '{bound_kid}'")
        expires = datetime.fromisoformat(badge["expires_utc"].replace("Z", "+00:00"))
        if badge.get("status") == "ACTIVE" and expires <= now:
            raise ValueError(f"Badge '{bid}' is marked ACTIVE but expired at {badge['expires_utc']}")
        by_id[bid] = badge
    return by_id


def validate_permissions(perms_doc: dict) -> dict[str, dict]:
    if perms_doc.get("default_effect") != "DENY":
        raise ValueError("permissions.json must enforce default_effect='DENY'")
    roles = perms_doc.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise ValueError("permissions.json must define a non-empty 'roles' map")
    for role_name, policy in roles.items():
        allow = set(policy.get("allow_actions", []))
        deny = set(policy.get("deny_actions", []))
        overlap = allow & deny
        if overlap:
            raise ValueError(f"Role '{role_name}' has conflicting allow/deny actions: {sorted(overlap)}")
        if "ledger:delete" in allow or "worm:truncate" in allow:
            raise ValueError(f"Role '{role_name}' violates WORM immutability invariants")
    return roles


def validate_licenses(lic_doc: dict) -> set[str]:
    if lic_doc.get("default_policy") != "DENY_UNLISTED":
        raise ValueError("licenses.json must enforce default_policy='DENY_UNLISTED'")
    allowed = lic_doc.get("allowed_licenses")
    if not isinstance(allowed, list) or not allowed:
        raise ValueError("licenses.json must define non-empty 'allowed_licenses'")
    blocked = set(lic_doc.get("blocked_licenses", []))
    allowed_ids: set[str] = set()
    for item in allowed:
        spdx_id = item.get("spdx_id")
        if not isinstance(spdx_id, str) or not spdx_id.strip() or spdx_id in blocked:
            raise ValueError(f"Invalid or blocked license in allowed_licenses: {spdx_id}")
        allowed_ids.add(spdx_id)
    return allowed_ids


def evaluate_request(
    badge: dict,
    roles: dict[str, dict],
    allowed_licenses: set[str],
    action: str | None,
    spdx_id: str | None,
) -> None:
    if badge.get("status") != "ACTIVE":
        raise PermissionError(f"Badge '{badge['badge_id']}' is not ACTIVE")

    role_name = badge.get("role")
    role_policy = roles.get(role_name)
    if not role_policy:
        raise PermissionError(f"Unknown role '{role_name}' for badge '{badge['badge_id']}'")

    if action:
        if action in role_policy.get("deny_actions", []) or action not in role_policy.get("allow_actions", []):
            raise PermissionError(f"DENIED: badge='{badge['badge_id']}' role='{role_name}' action='{action}'")

    if spdx_id and spdx_id not in allowed_licenses:
        raise PermissionError(f"DENIED: unapproved SPDX license '{spdx_id}'")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate master JWKS, badges, permissions, and license JSONs.")
    parser.add_argument("--jwks", type=Path, required=True)
    parser.add_argument("--badges", type=Path, required=True)
    parser.add_argument("--permissions", type=Path, required=True)
    parser.add_argument("--licenses", type=Path, required=True)
    parser.add_argument("--check-badge", default=None, help="Optional badge_id to evaluate")
    parser.add_argument("--check-action", default=None, help="Optional action to evaluate")
    parser.add_argument("--check-license", default=None, help="Optional SPDX license ID to evaluate")
    args = parser.parse_args(argv)

    try:
        kids = validate_jwks(load_regular_json(args.jwks, "JWKS"))
        badges = validate_badges(load_regular_json(args.badges, "Badges"), kids)
        roles = validate_permissions(load_regular_json(args.permissions, "Permissions"))
        allowed_licenses = validate_licenses(load_regular_json(args.licenses, "Licenses"))

        if args.check_badge:
            badge = badges.get(args.check_badge)
            if not badge:
                raise PermissionError(f"Unknown badge_id: {args.check_badge}")
            evaluate_request(badge, roles, allowed_licenses, args.check_action, args.check_license)

        print(
            json.dumps(
                {
                    "status": "VERIFIED",
                    "keys": sorted(kids),
                    "badges": sorted(badges.keys()),
                    "roles": sorted(roles.keys()),
                    "allowed_licenses": sorted(allowed_licenses),
                },
                sort_keys=True,
            )
        )
        return 0
    except Exception as exc:
        print(f"GOVERNANCE_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
2026path.is{
  "schema_version": "1.0",
  "spdx_list_version": "3.29.0",
  "default_policy": "DENY_UNLISTED",
  "copyright_holder": "Robert Edward Evans / WK Precision Enterprise LLC",
  "allowed_licenses": [
    {
      "spdx_id": "MIT",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "Apache-2.0",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "LicenseRef-Proprietary-Commercial",
      "category": "proprietary",
      "osi_approved": false,
      "require_copyright_notice": true,
      "allow_commercial_use": true,
      "terms_uri": "https://governance.adpbetty.io/licenses/proprietary-commercial-v1"
    }
  ],
  "blocked_licenses": [
    "UNLICENSED",
    "UNKNOWN",
    "NOASSERTION"
  ]
}
{
  "schema_version": "1.0",
  "spdx_list_version": "3.29.0",
  "default_policy": "DENY_UNLISTED",
  "copyright_holder": "Robert Edward Evans / WK Precision Enterprise LLC",
  "allowed_licenses": [
    {
      "spdx_id": "MIT",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "Apache-2.0",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "LicenseRef-Proprietary-Commercial",
      "category": "proprietary",
      "osi_approved": false,
      "require_copyright_notice": true,
      "allow_commercial_use": true,
      "terms_uri": "https://governance.adpbetty.io/licenses/proprietary-commercial-v1"
    }
  ],
  "blocked_licenses": [
    "UNLICENSED",
    "UNKNOWN",
    "NOASSERTION"
  ]
}
1.{
  "schema_version": "1.0",
  "spdx_list_version": "3.29.0",
  "default_policy": "DENY_UNLISTED",
  "copyright_holder": "Robert Edward Evans / WK Precision Enterprise LLC",
  "allowed_licenses": [
    {
      "spdx_id": "MIT",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "Apache-2.0",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "LicenseRef-Proprietary-Commercial",
      "category": "proprietary",
      "osi_approved": false,
      "require_copyright_notice": true,
      "allow_commercial_use": true,
      "terms_uri": "https://governance.adpbetty.io/licenses/proprietary-commercial-v1"
    }
  ],
  "blocked_licenses": [
    "UNLICENSED",
    "UNKNOWN",
    "NOASSERTION"
  ]
}
2.{
  "schema_version": "1.0",
  "spdx_list_version": "3.29.0",
  "default_policy": "DENY_UNLISTED",
  "copyright_holder": "Robert Edward Evans / WK Precision Enterprise LLC",
  "allowed_licenses": [
    {
      "spdx_id": "MIT",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "Apache-2.0",
      "category": "permissive_oss",
      "osi_approved": true,
      "require_copyright_notice": true,
      "allow_commercial_use": true
    },
    {
      "spdx_id": "LicenseRef-Proprietary-Commercial",
      "category": "proprietary",
      "osi_approved": false,
      "require_copyright_notice": true,
      "allow_commercial_use": true,
      "terms_uri": "https://governance.adpbetty.io/licenses/proprietary-commercial-v1"
    }
  ],
  "blocked_licenses": [
    "UNLICENSED",
    "UNKNOWN",
    "NOASSERTION"
  ]
}
{
  "schema_version": "1.0",
  "default_effect": "DENY",
  "roles": {
    "root_steward": {
      "allow_actions": [
        "keys:rotate",
        "badges:issue",
        "badges:revoke",
        "quiesce:toggle",
        "archive:migrate",
        "archive:verify"
      ],
      "deny_actions": [
        "ledger:delete",
        "ledger:overwrite",
        "worm:truncate"
      ],
      "require_dual_custody": true,
      "network_mode": "offline_airgapped"
    },
    "diode_emitter": {
      "allow_actions": [
        "diode:emit_batch",
        "manifest:sign"
      ],
      "deny_actions": [
        "diode:egress_socket",
        "ledger:write",
        "ledger:delete",
        "keys:rotate"
      ],
      "require_dual_custody": false,
      "network_mode": "one_way_in_no_way_out"
    },
    "readonly_analyst": {
      "allow_actions": [
        "archive:verify",
        "schema:validate"
      ],
      "deny_actions": [
        "diode:emit_batch",
        "ledger:write",
        "ledger:delete",
        "worm:write",
        "worm:delete",
        "keys:rotate",
        "badges:issue",
        "network:egress"
      ],
      "require_dual_custody": false,
      "network_mode": "none"
    }
  }
}
{
  "schema_version": "1.0",
  "badges": [
    {
      "badge_id": "badge-root-steward-01",
      "subject": "Robert Edward Evans",
      "role": "root_steward",
      "status": "ACTIVE",
      "bound_kid": "master-root-2026-01",
      "mfa_required": "FIDO2_HARDWARE",
      "dual_custody_required": true,
      "allowed_tenants": ["*"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-diode-node-1",
      "subject": "node-1",
      "role": "diode_emitter",
      "status": "ACTIVE",
      "bound_kid": "diode-batch-2026-01",
      "mfa_required": "HARDWARE_TPM_ATTESTED",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-ai-assistant-readonly",
      "subject": "ai-agent-sandbox",
      "role": "readonly_analyst",
      "status": "ACTIVE",
      "bound_kid": null,
      "mfa_required": "NONE",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    }
  ]
}
{
  "schema_version": "1.0",
  "badges": [
    {
      "badge_id": "badge-root-steward-01",
      "subject": "Robert Edward Evans",
      "role": "root_steward",
      "status": "ACTIVE",
      "bound_kid": "master-root-2026-01",
      "mfa_required": "FIDO2_HARDWARE",
      "dual_custody_required": true,
      "allowed_tenants": ["*"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-diode-node-1",
      "subject": "node-1",
      "role": "diode_emitter",
      "status": "ACTIVE",
      "bound_kid": "diode-batch-2026-01",
      "mfa_required": "HARDWARE_TPM_ATTESTED",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-ai-assistant-readonly",
      "subject": "ai-agent-sandbox",
      "role": "readonly_analyst",
      "status": "ACTIVE",
      "bound_kid": null,
      "mfa_required": "NONE",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    }
  ]
}
#!/usr/bin/env python3
"""Audit LEDGER.jsonl hash chains, sealed batch SHA-256 digests, and manifest checksums."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

GENESIS_HASH = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_regular_non_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Symlink forbidden on {label}: {path}")
    if not path.exists() or not path.is_file():
        raise ValueError(f"Missing or non-regular {label}: {path}")


def parse_manifest(manifest_path: Path, base_dir: Path, base_resolved: Path) -> dict[str, str]:
    assert_regular_non_symlink(manifest_path, "manifest")
    entries: dict[str, str] = {}

    for line_no, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Malformed manifest entry at {manifest_path.name}:{line_no}")

        expected_hash, rel_name = match.group(1), match.group(2)
        if ".." in Path(rel_name).parts:
            raise ValueError(f"Path traversal forbidden in manifest at {manifest_path.name}:{line_no}")

        raw_target = base_dir / rel_name
        if raw_target.is_symlink():
            raise ValueError(f"Symlink target forbidden in manifest: {rel_name}")

        resolved_target = raw_target.resolve()
        if not resolved_target.is_relative_to(base_resolved) or not resolved_target.is_file():
            raise ValueError(f"Unverified or missing manifest target: {rel_name}")

        actual_hash = sha256_file(resolved_target)
        if actual_hash != expected_hash:
            raise ValueError(
                f"Checksum mismatch for {rel_name}: expected {expected_hash}, got {actual_hash}"
            )

        entries[rel_name] = expected_hash

    if not entries:
        raise ValueError(f"Manifest is empty: {manifest_path.name}")

    return entries


def verify_ledger_and_batches(
    ledger_path: Path,
    archive_dir: Path,
    archive_resolved: Path,
    manifest_hashes: dict[str, str] | None = None,
) -> tuple[str, int, set[str]]:
    assert_regular_non_symlink(ledger_path, "ledger")

    prev_chain_hash = GENESIS_HASH
    verified_entries = 0
    seen_batch_files: set[str] = set()
    seen_record_hashes: set[str] = set()

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue

        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise ValueError(f"Ledger line {line_no} is not a JSON object")

        required_keys = {
            "prev_chain_hash",
            "chain_hash",
            "batch_file",
            "output_sha256",
            "record_count",
        }
        missing = required_keys - set(entry.keys())
        if missing:
            raise ValueError(f"Ledger line {line_no} missing keys: {sorted(missing)}")

        entry_prev = entry["prev_chain_hash"]
        entry_chain = entry["chain_hash"]
        batch_file = entry["batch_file"]
        output_sha = entry["output_sha256"]
        record_count = entry["record_count"]

        if entry_prev != prev_chain_hash:
            raise ValueError(
                f"Chain break at ledger line {line_no}: expected prev_chain_hash={prev_chain_hash}, got {entry_prev}"
            )

        if not isinstance(record_count, int) or record_count < 0:
            raise ValueError(f"Invalid record_count at ledger line {line_no}")

        if not isinstance(output_sha, str) or not SHA256_RE.match(output_sha):
            raise ValueError(f"Invalid output_sha256 at ledger line {line_no}")

        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{batch_file}:{output_sha}:{record_count}".encode("utf-8")
        )
        if entry_chain != expected_chain:
            raise ValueError(
                f"Chain hash mismatch at ledger line {line_no}: expected {expected_chain}, got {entry_chain}"
            )

        if (
            not isinstance(batch_file, str)
            or not batch_file
            or "/" in batch_file
            or ".." in Path(batch_file).parts
        ):
            raise ValueError(f"Invalid batch_file path at ledger line {line_no}: {batch_file}")

        if batch_file in seen_batch_files:
            raise ValueError(f"Duplicate batch_file in ledger at line {line_no}: {batch_file}")
        seen_batch_files.add(batch_file)

        raw_batch = archive_dir / batch_file
        assert_regular_non_symlink(raw_batch, f"batch {batch_file}")
        resolved_batch = raw_batch.resolve()
        if not resolved_batch.is_relative_to(archive_resolved):
            raise ValueError(f"Batch escapes archive directory: {batch_file}")

        actual_batch_sha = sha256_file(resolved_batch)
        if actual_batch_sha != output_sha:
            raise ValueError(
                f"Batch SHA-256 mismatch for {batch_file}: ledger says {output_sha}, file is {actual_batch_sha}"
            )

        if manifest_hashes is not None and batch_file in manifest_hashes:
            if manifest_hashes[batch_file] != actual_batch_sha:
                raise ValueError(f"Manifest digest mismatch for {batch_file}")

        record_hashes = entry.get("record_hashes")
        if record_hashes is not None:
            if not isinstance(record_hashes, list) or len(record_hashes) != record_count:
                raise ValueError(f"record_hashes length mismatch at ledger line {line_no}")
            for rhash in record_hashes:
                if not isinstance(rhash, str) or not SHA256_RE.match(rhash):
                    raise ValueError(f"Invalid record hash at ledger line {line_no}")
                if rhash in seen_record_hashes:
                    raise ValueError(f"Duplicate record hash in ledger at line {line_no}: {rhash}")
                seen_record_hashes.add(rhash)

        prev_chain_hash = expected_chain
        verified_entries += 1

    return prev_chain_hash, verified_entries, seen_batch_files


def audit_archive(
    archive_dir: Path,
    ledger_name: str = "LEDGER.jsonl",
    manifest_name: str | None = None,
    snapshot_manifest_name: str | None = None,
) -> dict[str, object]:
    if archive_dir.is_symlink() or not archive_dir.is_dir():
        raise ValueError(f"Archive directory is missing or is a symlink: {archive_dir}")

    archive_resolved = archive_dir.resolve(strict=True)
    manifest_hashes: dict[str, str] | None = None

    if manifest_name:
        manifest_hashes = parse_manifest(archive_dir / manifest_name, archive_dir, archive_resolved)

    if snapshot_manifest_name:
        parse_manifest(archive_dir / snapshot_manifest_name, archive_dir, archive_resolved)

    ledger_path = archive_dir / ledger_name
    tip_hash, entry_count, batch_files = verify_ledger_and_batches(
        ledger_path=ledger_path,
        archive_dir=archive_dir,
        archive_resolved=archive_resolved,
        manifest_hashes=manifest_hashes,
    )

    return {
        "status": "VERIFIED",
        "archive_dir": str(archive_resolved),
        "ledger_file": ledger_name,
        "entries_verified": entry_count,
        "batches_verified": len(batch_files),
        "chain_tip_hash": tip_hash,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit WORM archive LEDGER.jsonl hash chains, batch digests, and manifests."
    )
    parser.add_argument("archive_dir", type=Path, help="Path to sealed archive or restored snapshot directory")
    parser.add_argument("--ledger", default="LEDGER.jsonl", help="Ledger JSONL filename inside archive_dir")
    parser.add_argument("--manifest", default=None, help="Optional manifest filename (e.g., MANIFEST.sha256)")
    parser.add_argument(
        "--snapshot-manifest",
        default=None,
        help="Optional snapshot checksum manifest filename (e.g., ARCHIVE_SNAPSHOT.sha256)",
    )

    args = parser.parse_args(argv)
    try:
        summary = audit_archive(
            archive_dir=args.archive_dir,
            ledger_name=args.ledger,
            manifest_name=args.manifest,
            snapshot_manifest_name=args.snapshot_manifest,
        )
        print(json.dumps(summary, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"AUDIT_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
{
  "schema_version": "1.0",
  "issuer": "governance.adpbetty.io",
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "master-root-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    },
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "diode-batch-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik"
    }
  ]
}
{
  "schema_version": "1.0",
  "default_effect": "DENY",
  "roles": {
    "root_steward": {
      "allow_actions": [
        "keys:rotate",
        "badges:issue",
        "badges:revoke",
        "quiesce:toggle",
        "archive:migrate",
        "archive:verify"
      ],
      "deny_actions": [
        "ledger:delete",
        "ledger:overwrite",
        "worm:truncate"
      ],
      "require_dual_custody": true,
      "network_mode": "offline_airgapped"
    },
    "diode_emitter": {
      "allow_actions": [
        "diode:emit_batch",
        "manifest:sign"
      ],
      "deny_actions": [
        "diode:egress_socket",
        "ledger:write",
        "ledger:delete",
        "keys:rotate"
      ],
      "require_dual_custody": false,
      "network_mode": "one_way_in_no_way_out"
    },
    "readonly_analyst": {
      "allow_actions": [
        "archive:verify",
        "schema:validate"
      ],
      "deny_actions": [
        "diode:emit_batch",
        "ledger:write",
        "ledger:delete",
        "worm:write",
        "worm:delete",
        "keys:rotate",
        "badges:issue",
        "network:egress"
      ],
      "require_dual_custody": false,
      "network_mode": "none"
    }
  }
}
{
  "schema_version": "1.0",
  "default_effect": "DENY",
  "roles": {
    "root_steward": {
      "allow_actions": [
        "keys:rotate",
        "badges:issue",
        "badges:revoke",
        "quiesce:toggle",
        "archive:migrate",
        "archive:verify"
      ],
      "deny_actions": [
        "ledger:delete",
        "ledger:overwrite",
        "worm:truncate"
      ],
      "require_dual_custody": true,
      "network_mode": "offline_airgapped"
    },
    "diode_emitter": {
      "allow_actions": [
        "diode:emit_batch",
        "manifest:sign"
      ],
      "deny_actions": [
        "diode:egress_socket",
        "ledger:write",
        "ledger:delete",
        "keys:rotate"
      ],
      "require_dual_custody": false,
      "network_mode": "one_way_in_no_way_out"
    },
    "readonly_analyst": {
      "allow_actions": [
        "archive:verify",
        "schema:validate"
      ],
      "deny_actions": [
        "diode:emit_batch",
        "ledger:write",
        "ledger:delete",
        "worm:write",
        "worm:delete",
        "keys:rotate",
        "badges:issue",
        "network:egress"
      ],
      "require_dual_custody": false,
      "network_mode": "none"
    }
  }
}
{
  "schema_version": "1.0",
  "issuer": "governance.adpbetty.io",
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "master-root-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    },
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "diode-batch-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik"
    }
  ]
}
#!/usr/bin/env python3
"""Audit LEDGER.jsonl hash chains, sealed batch SHA-256 digests, and manifest checksums."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

GENESIS_HASH = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_regular_non_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Symlink forbidden on {label}: {path}")
    if not path.exists() or not path.is_file():
        raise ValueError(f"Missing or non-regular {label}: {path}")


def parse_manifest(manifest_path: Path, base_dir: Path, base_resolved: Path) -> dict[str, str]:
    assert_regular_non_symlink(manifest_path, "manifest")
    entries: dict[str, str] = {}

    for line_no, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Malformed manifest entry at {manifest_path.name}:{line_no}")

        expected_hash, rel_name = match.group(1), match.group(2)
        if ".." in Path(rel_name).parts:
            raise ValueError(f"Path traversal forbidden in manifest at {manifest_path.name}:{line_no}")

        raw_target = base_dir / rel_name
        if raw_target.is_symlink():
            raise ValueError(f"Symlink target forbidden in manifest: {rel_name}")

        resolved_target = raw_target.resolve()
        if not resolved_target.is_relative_to(base_resolved) or not resolved_target.is_file():
            raise ValueError(f"Unverified or missing manifest target: {rel_name}")

        actual_hash = sha256_file(resolved_target)
        if actual_hash != expected_hash:
            raise ValueError(
                f"Checksum mismatch for {rel_name}: expected {expected_hash}, got {actual_hash}"
            )

        entries[rel_name] = expected_hash

    if not entries:
        raise ValueError(f"Manifest is empty: {manifest_path.name}")

    return entries


def verify_ledger_and_batches(
    ledger_path: Path,
    archive_dir: Path,
    archive_resolved: Path,
    manifest_hashes: dict[str, str] | None = None,
) -> tuple[str, int, set[str]]:
    assert_regular_non_symlink(ledger_path, "ledger")

    prev_chain_hash = GENESIS_HASH
    verified_entries = 0
    seen_batch_files: set[str] = set()
    seen_record_hashes: set[str] = set()

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue

        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise ValueError(f"Ledger line {line_no} is not a JSON object")

        required_keys = {
            "prev_chain_hash",
            "chain_hash",
            "batch_file",
            "output_sha256",
            "record_count",
        }
        missing = required_keys - set(entry.keys())
        if missing:
            raise ValueError(f"Ledger line {line_no} missing keys: {sorted(missing)}")

        entry_prev = entry["prev_chain_hash"]
        entry_chain = entry["chain_hash"]
        batch_file = entry["batch_file"]
        output_sha = entry["output_sha256"]
        record_count = entry["record_count"]

        if entry_prev != prev_chain_hash:
            raise ValueError(
                f"Chain break at ledger line {line_no}: expected prev_chain_hash={prev_chain_hash}, got {entry_prev}"
            )

        if not isinstance(record_count, int) or record_count < 0:
            raise ValueError(f"Invalid record_count at ledger line {line_no}")

        if not isinstance(output_sha, str) or not SHA256_RE.match(output_sha):
            raise ValueError(f"Invalid output_sha256 at ledger line {line_no}")

        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{batch_file}:{output_sha}:{record_count}".encode("utf-8")
        )
        if entry_chain != expected_chain:
            raise ValueError(
                f"Chain hash mismatch at ledger line {line_no}: expected {expected_chain}, got {entry_chain}"
            )

        if (
            not isinstance(batch_file, str)
            or not batch_file
            or "/" in batch_file
            or ".." in Path(batch_file).parts
        ):
            raise ValueError(f"Invalid batch_file path at ledger line {line_no}: {batch_file}")

        if batch_file in seen_batch_files:
            raise ValueError(f"Duplicate batch_file in ledger at line {line_no}: {batch_file}")
        seen_batch_files.add(batch_file)

        raw_batch = archive_dir / batch_file
        assert_regular_non_symlink(raw_batch, f"batch {batch_file}")
        resolved_batch = raw_batch.resolve()
        if not resolved_batch.is_relative_to(archive_resolved):
            raise ValueError(f"Batch escapes archive directory: {batch_file}")

        actual_batch_sha = sha256_file(resolved_batch)
        if actual_batch_sha != output_sha:
            raise ValueError(
                f"Batch SHA-256 mismatch for {batch_file}: ledger says {output_sha}, file is {actual_batch_sha}"
            )

        if manifest_hashes is not None and batch_file in manifest_hashes:
            if manifest_hashes[batch_file] != actual_batch_sha:
                raise ValueError(f"Manifest digest mismatch for {batch_file}")

        record_hashes = entry.get("record_hashes")
        if record_hashes is not None:
            if not isinstance(record_hashes, list) or len(record_hashes) != record_count:
                raise ValueError(f"record_hashes length mismatch at ledger line {line_no}")
            for rhash in record_hashes:
                if not isinstance(rhash, str) or not SHA256_RE.match(rhash):
                    raise ValueError(f"Invalid record hash at ledger line {line_no}")
                if rhash in seen_record_hashes:
                    raise ValueError(f"Duplicate record hash in ledger at line {line_no}: {rhash}")
                seen_record_hashes.add(rhash)

        prev_chain_hash = expected_chain
        verified_entries += 1

    return prev_chain_hash, verified_entries, seen_batch_files


def audit_archive(
    archive_dir: Path,
    ledger_name: str = "LEDGER.jsonl",
    manifest_name: str | None = None,
    snapshot_manifest_name: str | None = None,
) -> dict[str, object]:
    if archive_dir.is_symlink() or not archive_dir.is_dir():
        raise ValueError(f"Archive directory is missing or is a symlink: {archive_dir}")

    archive_resolved = archive_dir.resolve(strict=True)
    manifest_hashes: dict[str, str] | None = None

    if manifest_name:
        manifest_hashes = parse_manifest(archive_dir / manifest_name, archive_dir, archive_resolved)

    if snapshot_manifest_name:
        parse_manifest(archive_dir / snapshot_manifest_name, archive_dir, archive_resolved)

    ledger_path = archive_dir / ledger_name
    tip_hash, entry_count, batch_files = verify_ledger_and_batches(
        ledger_path=ledger_path,
        archive_dir=archive_dir,
        archive_resolved=archive_resolved,
        manifest_hashes=manifest_hashes,
    )

    return {
        "status": "VERIFIED",
        "archive_dir": str(archive_resolved),
        "ledger_file": ledger_name,
        "entries_verified": entry_count,
        "batches_verified": len(batch_files),
        "chain_tip_hash": tip_hash,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit WORM archive LEDGER.jsonl hash chains, batch digests, and manifests."
    )
    parser.add_argument("archive_dir", type=Path, help="Path to sealed archive or restored snapshot directory")
    parser.add_argument("--ledger", default="LEDGER.jsonl", help="Ledger JSONL filename inside archive_dir")
    parser.add_argument("--manifest", default=None, help="Optional manifest filename (e.g., MANIFEST.sha256)")
    parser.add_argument(
        "--snapshot-manifest",
        default=None,
        help="Optional snapshot checksum manifest filename (e.g., ARCHIVE_SNAPSHOT.sha256)",
    )

    args = parser.parse_args(argv)
    try:
        summary = audit_archive(
            archive_dir=args.archive_dir,
            ledger_name=args.ledger,
            manifest_name=args.manifest,
            snapshot_manifest_name=args.snapshot_manifest,
        )
        print(json.dumps(summary, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"AUDIT_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
{
  "schema_version": "1.0",
  "badges": [
    {
      "badge_id": "badge-root-steward-01",
      "subject": "Robert Edward Evans",
      "role": "root_steward",
      "status": "ACTIVE",
      "bound_kid": "master-root-2026-01",
      "mfa_required": "FIDO2_HARDWARE",
      "dual_custody_required": true,
      "allowed_tenants": ["*"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-diode-node-1",
      "subject": "node-1",
      "role": "diode_emitter",
      "status": "ACTIVE",
      "bound_kid": "diode-batch-2026-01",
      "mfa_required": "HARDWARE_TPM_ATTESTED",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-ai-assistant-readonly",
      "subject": "ai-agent-sandbox",
      "role": "readonly_analyst",
      "status": "ACTIVE",
      "bound_kid": null,
      "mfa_required": "NONE",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    }
  ]
}
{
  "schema_version": "1.0",
  "badges": [
    {
      "badge_id": "badge-root-steward-01",
      "subject": "Robert Edward Evans",
      "role": "root_steward",
      "status": "ACTIVE",
      "bound_kid": "master-root-2026-01",
      "mfa_required": "FIDO2_HARDWARE",
      "dual_custody_required": true,
      "allowed_tenants": ["*"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-diode-node-1",
      "subject": "node-1",
      "role": "diode_emitter",
      "status": "ACTIVE",
      "bound_kid": "diode-batch-2026-01",
      "mfa_required": "HARDWARE_TPM_ATTESTED",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-ai-assistant-readonly",
      "subject": "ai-agent-sandbox",
      "role": "readonly_analyst",
      "status": "ACTIVE",
      "bound_kid": null,
      "mfa_required": "NONE",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    }
  ]
}
{
  "schema_version": "1.0",
  "issuer": "governance.adpbetty.io",
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "master-root-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    },
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "diode-batch-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik"
    }
  ]
}
#!/usr/bin/env python3
"""Audit LEDGER.jsonl hash chains, sealed batch SHA-256 digests, and manifest checksums."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

GENESIS_HASH = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_regular_non_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Symlink forbidden on {label}: {path}")
    if not path.exists() or not path.is_file():
        raise ValueError(f"Missing or non-regular {label}: {path}")


def parse_manifest(manifest_path: Path, base_dir: Path, base_resolved: Path) -> dict[str, str]:
    assert_regular_non_symlink(manifest_path, "manifest")
    entries: dict[str, str] = {}

    for line_no, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Malformed manifest entry at {manifest_path.name}:{line_no}")

        expected_hash, rel_name = match.group(1), match.group(2)
        if ".." in Path(rel_name).parts:
            raise ValueError(f"Path traversal forbidden in manifest at {manifest_path.name}:{line_no}")

        raw_target = base_dir / rel_name
        if raw_target.is_symlink():
            raise ValueError(f"Symlink target forbidden in manifest: {rel_name}")

        resolved_target = raw_target.resolve()
        if not resolved_target.is_relative_to(base_resolved) or not resolved_target.is_file():
            raise ValueError(f"Unverified or missing manifest target: {rel_name}")

        actual_hash = sha256_file(resolved_target)
        if actual_hash != expected_hash:
            raise ValueError(
                f"Checksum mismatch for {rel_name}: expected {expected_hash}, got {actual_hash}"
            )

        entries[rel_name] = expected_hash

    if not entries:
        raise ValueError(f"Manifest is empty: {manifest_path.name}")

    return entries


def verify_ledger_and_batches(
    ledger_path: Path,
    archive_dir: Path,
    archive_resolved: Path,
    manifest_hashes: dict[str, str] | None = None,
) -> tuple[str, int, set[str]]:
    assert_regular_non_symlink(ledger_path, "ledger")

    prev_chain_hash = GENESIS_HASH
    verified_entries = 0
    seen_batch_files: set[str] = set()
    seen_record_hashes: set[str] = set()

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue

        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise ValueError(f"Ledger line {line_no} is not a JSON object")

        required_keys = {
            "prev_chain_hash",
            "chain_hash",
            "batch_file",
            "output_sha256",
            "record_count",
        }
        missing = required_keys - set(entry.keys())
        if missing:
            raise ValueError(f"Ledger line {line_no} missing keys: {sorted(missing)}")

        entry_prev = entry["prev_chain_hash"]
        entry_chain = entry["chain_hash"]
        batch_file = entry["batch_file"]
        output_sha = entry["output_sha256"]
        record_count = entry["record_count"]

        if entry_prev != prev_chain_hash:
            raise ValueError(
                f"Chain break at ledger line {line_no}: expected prev_chain_hash={prev_chain_hash}, got {entry_prev}"
            )

        if not isinstance(record_count, int) or record_count < 0:
            raise ValueError(f"Invalid record_count at ledger line {line_no}")

        if not isinstance(output_sha, str) or not SHA256_RE.match(output_sha):
            raise ValueError(f"Invalid output_sha256 at ledger line {line_no}")

        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{batch_file}:{output_sha}:{record_count}".encode("utf-8")
        )
        if entry_chain != expected_chain:
            raise ValueError(
                f"Chain hash mismatch at ledger line {line_no}: expected {expected_chain}, got {entry_chain}"
            )

        if (
            not isinstance(batch_file, str)
            or not batch_file
            or "/" in batch_file
            or ".." in Path(batch_file).parts
        ):
            raise ValueError(f"Invalid batch_file path at ledger line {line_no}: {batch_file}")

        if batch_file in seen_batch_files:
            raise ValueError(f"Duplicate batch_file in ledger at line {line_no}: {batch_file}")
        seen_batch_files.add(batch_file)

        raw_batch = archive_dir / batch_file
        assert_regular_non_symlink(raw_batch, f"batch {batch_file}")
        resolved_batch = raw_batch.resolve()
        if not resolved_batch.is_relative_to(archive_resolved):
            raise ValueError(f"Batch escapes archive directory: {batch_file}")

        actual_batch_sha = sha256_file(resolved_batch)
        if actual_batch_sha != output_sha:
            raise ValueError(
                f"Batch SHA-256 mismatch for {batch_file}: ledger says {output_sha}, file is {actual_batch_sha}"
            )

        if manifest_hashes is not None and batch_file in manifest_hashes:
            if manifest_hashes[batch_file] != actual_batch_sha:
                raise ValueError(f"Manifest digest mismatch for {batch_file}")

        record_hashes = entry.get("record_hashes")
        if record_hashes is not None:
            if not isinstance(record_hashes, list) or len(record_hashes) != record_count:
                raise ValueError(f"record_hashes length mismatch at ledger line {line_no}")
            for rhash in record_hashes:
                if not isinstance(rhash, str) or not SHA256_RE.match(rhash):
                    raise ValueError(f"Invalid record hash at ledger line {line_no}")
                if rhash in seen_record_hashes:
                    raise ValueError(f"Duplicate record hash in ledger at line {line_no}: {rhash}")
                seen_record_hashes.add(rhash)

        prev_chain_hash = expected_chain
        verified_entries += 1

    return prev_chain_hash, verified_entries, seen_batch_files


def audit_archive(
    archive_dir: Path,
    ledger_name: str = "LEDGER.jsonl",
    manifest_name: str | None = None,
    snapshot_manifest_name: str | None = None,
) -> dict[str, object]:
    if archive_dir.is_symlink() or not archive_dir.is_dir():
        raise ValueError(f"Archive directory is missing or is a symlink: {archive_dir}")

    archive_resolved = archive_dir.resolve(strict=True)
    manifest_hashes: dict[str, str] | None = None

    if manifest_name:
        manifest_hashes = parse_manifest(archive_dir / manifest_name, archive_dir, archive_resolved)

    if snapshot_manifest_name:
        parse_manifest(archive_dir / snapshot_manifest_name, archive_dir, archive_resolved)

    ledger_path = archive_dir / ledger_name
    tip_hash, entry_count, batch_files = verify_ledger_and_batches(
        ledger_path=ledger_path,
        archive_dir=archive_dir,
        archive_resolved=archive_resolved,
        manifest_hashes=manifest_hashes,
    )

    return {
        "status": "VERIFIED",
        "archive_dir": str(archive_resolved),
        "ledger_file": ledger_name,
        "entries_verified": entry_count,
        "batches_verified": len(batch_files),
        "chain_tip_hash": tip_hash,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit WORM archive LEDGER.jsonl hash chains, batch digests, and manifests."
    )
    parser.add_argument("archive_dir", type=Path, help="Path to sealed archive or restored snapshot directory")
    parser.add_argument("--ledger", default="LEDGER.jsonl", help="Ledger JSONL filename inside archive_dir")
    parser.add_argument("--manifest", default=None, help="Optional manifest filename (e.g., MANIFEST.sha256)")
    parser.add_argument(
        "--snapshot-manifest",
        default=None,
        help="Optional snapshot checksum manifest filename (e.g., ARCHIVE_SNAPSHOT.sha256)",
    )

    args = parser.parse_args(argv)
    try:
        summary = audit_archive(
            archive_dir=args.archive_dir,
            ledger_name=args.ledger,
            manifest_name=args.manifest,
            snapshot_manifest_name=args.snapshot_manifest,
        )
        print(json.dumps(summary, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"AUDIT_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
{
  "schema_version": "1.0",
  "default_effect": "DENY",
  "roles": {
    "root_steward": {
      "allow_actions": [
        "keys:rotate",
        "badges:issue",
        "badges:revoke",
        "quiesce:toggle",
        "archive:migrate",
        "archive:verify"
      ],
      "deny_actions": [
        "ledger:delete",
        "ledger:overwrite",
        "worm:truncate"
      ],
      "require_dual_custody": true,
      "network_mode": "offline_airgapped"
    },
    "diode_emitter": {
      "allow_actions": [
        "diode:emit_batch",
        "manifest:sign"
      ],
      "deny_actions": [
        "diode:egress_socket",
        "ledger:write",
        "ledger:delete",
        "keys:rotate"
      ],
      "require_dual_custody": false,
      "network_mode": "one_way_in_no_way_out"
    },
    "readonly_analyst": {
      "allow_actions": [
        "archive:verify",
        "schema:validate"
      ],
      "deny_actions": [
        "diode:emit_batch",
        "ledger:write",
        "ledger:delete",
        "worm:write",
        "worm:delete",
        "keys:rotate",
        "badges:issue",
        "network:egress"
      ],
      "require_dual_custody": false,
      "network_mode": "none"
    }
  }
}
{
  "schema_version": "1.0",
  "default_effect": "DENY",
  "roles": {
    "root_steward": {
      "allow_actions": [
        "keys:rotate",
        "badges:issue",
        "badges:revoke",
        "quiesce:toggle",
        "archive:migrate",
        "archive:verify"
      ],
      "deny_actions": [
        "ledger:delete",
        "ledger:overwrite",
        "worm:truncate"
      ],
      "require_dual_custody": true,
      "network_mode": "offline_airgapped"
    },
    "diode_emitter": {
      "allow_actions": [
        "diode:emit_batch",
        "manifest:sign"
      ],
      "deny_actions": [
        "diode:egress_socket",
        "ledger:write",
        "ledger:delete",
        "keys:rotate"
      ],
      "require_dual_custody": false,
      "network_mode": "one_way_in_no_way_out"
    },
    "readonly_analyst": {
      "allow_actions": [
        "archive:verify",
        "schema:validate"
      ],
      "deny_actions": [
        "diode:emit_batch",
        "ledger:write",
        "ledger:delete",
        "worm:write",
        "worm:delete",
        "keys:rotate",
        "badges:issue",
        "network:egress"
      ],
      "require_dual_custody": false,
      "network_mode": "none"
    }
  }
}
#!/usr/bin/env python3
"""Audit LEDGER.jsonl hash chains, sealed batch SHA-256 digests, and manifest checksums."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

GENESIS_HASH = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_regular_non_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Symlink forbidden on {label}: {path}")
    if not path.exists() or not path.is_file():
        raise ValueError(f"Missing or non-regular {label}: {path}")


def parse_manifest(manifest_path: Path, base_dir: Path, base_resolved: Path) -> dict[str, str]:
    assert_regular_non_symlink(manifest_path, "manifest")
    entries: dict[str, str] = {}

    for line_no, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Malformed manifest entry at {manifest_path.name}:{line_no}")

        expected_hash, rel_name = match.group(1), match.group(2)
        if ".." in Path(rel_name).parts:
            raise ValueError(f"Path traversal forbidden in manifest at {manifest_path.name}:{line_no}")

        raw_target = base_dir / rel_name
        if raw_target.is_symlink():
            raise ValueError(f"Symlink target forbidden in manifest: {rel_name}")

        resolved_target = raw_target.resolve()
        if not resolved_target.is_relative_to(base_resolved) or not resolved_target.is_file():
            raise ValueError(f"Unverified or missing manifest target: {rel_name}")

        actual_hash = sha256_file(resolved_target)
        if actual_hash != expected_hash:
            raise ValueError(
                f"Checksum mismatch for {rel_name}: expected {expected_hash}, got {actual_hash}"
            )

        entries[rel_name] = expected_hash

    if not entries:
        raise ValueError(f"Manifest is empty: {manifest_path.name}")

    return entries


def verify_ledger_and_batches(
    ledger_path: Path,
    archive_dir: Path,
    archive_resolved: Path,
    manifest_hashes: dict[str, str] | None = None,
) -> tuple[str, int, set[str]]:
    assert_regular_non_symlink(ledger_path, "ledger")

    prev_chain_hash = GENESIS_HASH
    verified_entries = 0
    seen_batch_files: set[str] = set()
    seen_record_hashes: set[str] = set()

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue

        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise ValueError(f"Ledger line {line_no} is not a JSON object")

        required_keys = {
            "prev_chain_hash",
            "chain_hash",
            "batch_file",
            "output_sha256",
            "record_count",
        }
        missing = required_keys - set(entry.keys())
        if missing:
            raise ValueError(f"Ledger line {line_no} missing keys: {sorted(missing)}")

        entry_prev = entry["prev_chain_hash"]
        entry_chain = entry["chain_hash"]
        batch_file = entry["batch_file"]
        output_sha = entry["output_sha256"]
        record_count = entry["record_count"]

        if entry_prev != prev_chain_hash:
            raise ValueError(
                f"Chain break at ledger line {line_no}: expected prev_chain_hash={prev_chain_hash}, got {entry_prev}"
            )

        if not isinstance(record_count, int) or record_count < 0:
            raise ValueError(f"Invalid record_count at ledger line {line_no}")

        if not isinstance(output_sha, str) or not SHA256_RE.match(output_sha):
            raise ValueError(f"Invalid output_sha256 at ledger line {line_no}")

        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{batch_file}:{output_sha}:{record_count}".encode("utf-8")
        )
        if entry_chain != expected_chain:
            raise ValueError(
                f"Chain hash mismatch at ledger line {line_no}: expected {expected_chain}, got {entry_chain}"
            )

        if (
            not isinstance(batch_file, str)
            or not batch_file
            or "/" in batch_file
            or ".." in Path(batch_file).parts
        ):
            raise ValueError(f"Invalid batch_file path at ledger line {line_no}: {batch_file}")

        if batch_file in seen_batch_files:
            raise ValueError(f"Duplicate batch_file in ledger at line {line_no}: {batch_file}")
        seen_batch_files.add(batch_file)

        raw_batch = archive_dir / batch_file
        assert_regular_non_symlink(raw_batch, f"batch {batch_file}")
        resolved_batch = raw_batch.resolve()
        if not resolved_batch.is_relative_to(archive_resolved):
            raise ValueError(f"Batch escapes archive directory: {batch_file}")

        actual_batch_sha = sha256_file(resolved_batch)
        if actual_batch_sha != output_sha:
            raise ValueError(
                f"Batch SHA-256 mismatch for {batch_file}: ledger says {output_sha}, file is {actual_batch_sha}"
            )

        if manifest_hashes is not None and batch_file in manifest_hashes:
            if manifest_hashes[batch_file] != actual_batch_sha:
                raise ValueError(f"Manifest digest mismatch for {batch_file}")

        record_hashes = entry.get("record_hashes")
        if record_hashes is not None:
            if not isinstance(record_hashes, list) or len(record_hashes) != record_count:
                raise ValueError(f"record_hashes length mismatch at ledger line {line_no}")
            for rhash in record_hashes:
                if not isinstance(rhash, str) or not SHA256_RE.match(rhash):
                    raise ValueError(f"Invalid record hash at ledger line {line_no}")
                if rhash in seen_record_hashes:
                    raise ValueError(f"Duplicate record hash in ledger at line {line_no}: {rhash}")
                seen_record_hashes.add(rhash)

        prev_chain_hash = expected_chain
        verified_entries += 1

    return prev_chain_hash, verified_entries, seen_batch_files


def audit_archive(
    archive_dir: Path,
    ledger_name: str = "LEDGER.jsonl",
    manifest_name: str | None = None,
    snapshot_manifest_name: str | None = None,
) -> dict[str, object]:
    if archive_dir.is_symlink() or not archive_dir.is_dir():
        raise ValueError(f"Archive directory is missing or is a symlink: {archive_dir}")

    archive_resolved = archive_dir.resolve(strict=True)
    manifest_hashes: dict[str, str] | None = None

    if manifest_name:
        manifest_hashes = parse_manifest(archive_dir / manifest_name, archive_dir, archive_resolved)

    if snapshot_manifest_name:
        parse_manifest(archive_dir / snapshot_manifest_name, archive_dir, archive_resolved)

    ledger_path = archive_dir / ledger_name
    tip_hash, entry_count, batch_files = verify_ledger_and_batches(
        ledger_path=ledger_path,
        archive_dir=archive_dir,
        archive_resolved=archive_resolved,
        manifest_hashes=manifest_hashes,
    )

    return {
        "status": "VERIFIED",
        "archive_dir": str(archive_resolved),
        "ledger_file": ledger_name,
        "entries_verified": entry_count,
        "batches_verified": len(batch_files),
        "chain_tip_hash": tip_hash,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit WORM archive LEDGER.jsonl hash chains, batch digests, and manifests."
    )
    parser.add_argument("archive_dir", type=Path, help="Path to sealed archive or restored snapshot directory")
    parser.add_argument("--ledger", default="LEDGER.jsonl", help="Ledger JSONL filename inside archive_dir")
    parser.add_argument("--manifest", default=None, help="Optional manifest filename (e.g., MANIFEST.sha256)")
    parser.add_argument(
        "--snapshot-manifest",
        default=None,
        help="Optional snapshot checksum manifest filename (e.g., ARCHIVE_SNAPSHOT.sha256)",
    )

    args = parser.parse_args(argv)
    try:
        summary = audit_archive(
            archive_dir=args.archive_dir,
            ledger_name=args.ledger,
            manifest_name=args.manifest,
            snapshot_manifest_name=args.snapshot_manifest,
        )
        print(json.dumps(summary, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"AUDIT_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
{
  "schema_version": "1.0",
  "issuer": "governance.adpbetty.io",
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "master-root-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    },
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "diode-batch-2026-01",
      "use": "sig",
      "alg": "EdDSA",
      "key_ops": ["verify"],
      "x": "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik"
    }
  ]
}
{
  "schema_version": "1.0",
  "badges": [
    {
      "badge_id": "badge-root-steward-01",
      "subject": "Robert Edward Evans",
      "role": "root_steward",
      "status": "ACTIVE",
      "bound_kid": "master-root-2026-01",
      "mfa_required": "FIDO2_HARDWARE",
      "dual_custody_required": true,
      "allowed_tenants": ["*"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-diode-node-1",
      "subject": "node-1",
      "role": "diode_emitter",
      "status": "ACTIVE",
      "bound_kid": "diode-batch-2026-01",
      "mfa_required": "HARDWARE_TPM_ATTESTED",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    },
    {
      "badge_id": "badge-ai-assistant-readonly",
      "subject": "ai-agent-sandbox",
      "role": "readonly_analyst",
      "status": "ACTIVE",
      "bound_kid": null,
      "mfa_required": "NONE",
      "dual_custody_required": false,
      "allowed_tenants": ["tenant-core"],
      "issued_utc": "2026-01-01T00:00:00Z",
      "expires_utc": "2027-01-01T00:00:00Z"
    }
  ]
}
#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs if d not in exclude_dirs and not (Path(current_root) / d).is_symlink()
        )
        yield current_root, dirs, files


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_symlink():
        return []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, _dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
            continue

        fpath.write_text(new_content, encoding="utf-8")
        print(f"[UPDATED] Prepended header: {fpath}")

    return updated_count, skipped_count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check or prepend SPDX license and copyright headers to source files."
    )
    parser.add_argument("path", type=Path, help="Target file or directory")
    parser.add_argument(
        "--license",
        choices=["MIT", "Apache-2.0", "Proprietary"],
        default="Proprietary",
        help="License template to enforce",
    )
    parser.add_argument("--year", type=int, default=2026, help="Copyright year")
    parser.add_argument(
        "--holder",
        default="Robert Edward Evans / WK Precision Enterprise LLC",
        help="Copyright holder name",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Additional directory name to exclude (repeatable)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview files that would be updated without writing changes",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail with non-zero exit code if any target file lacks a license header",
    )

    args = parser.parse_args(argv)
    exclude_dirs = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude_dir)

    if not args.path.exists():
        print(f"ERROR: Target path does not exist: {args.path}", file=sys.stderr)
        return 2

    updated, skipped = process_directory(
        root=args.path,
        license_type=args.license,
        year=args.year,
        holder=args.holder,
        exclude_dirs=exclude_dirs,
        dry_run=args.dry_run,
        check_only=args.check,
    )

    if args.check and updated > 0:
        print(f"FAIL: {updated} file(s) missing license headers ({skipped} already licensed).", file=sys.stderr)
        return 1

    print(
        f"DONE: {updated} file(s) {'needing header' if (args.dry_run or args.check) else 'updated'}, {skipped} skipped."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
2# 1. Stage valid sample input with lineage fields and generate inbox MANIFEST.sha256
mkdir -p inbox out pipeline
cp ingest_dedup.py pipeline/ingest_dedup.py
GENESIS="0000000000000000000000000000000000000000000000000000000000000000"
printf '{"source":"node-1","event":"sync","ts":1734139200,"batch_id":"batch-001","parent_sha256":"%s"}\n' "$GENESIS" > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown -R 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Audit sealed outputs and ledger chain, then verify tamper failure
python3 verify_worm_archive.py out --ledger LEDGER.jsonl
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201,"batch_id":"batch-001","parent_sha256":"%s"}\n' "$GENESIS" >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit
2#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs if d not in exclude_dirs and not (Path(current_root) / d).is_symlink()
        )
        yield current_root, dirs, files


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_symlink():
        return []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, _dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
            continue

        fpath.write_text(new_content, encoding="utf-8")
        print(f"[UPDATED] Prepended header: {fpath}")

    return updated_count, skipped_count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check or prepend SPDX license and copyright headers to source files."
    )
    parser.add_argument("path", type=Path, help="Target file or directory")
    parser.add_argument(
        "--license",
        choices=["MIT", "Apache-2.0", "Proprietary"],
        default="Proprietary",
        help="License template to enforce",
    )
    parser.add_argument("--year", type=int, default=2026, help="Copyright year")
    parser.add_argument(
        "--holder",
        default="Robert Edward Evans / WK Precision Enterprise LLC",
        help="Copyright holder name",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Additional directory name to exclude (repeatable)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview files that would be updated without writing changes",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail with non-zero exit code if any target file lacks a license header",
    )

    args = parser.parse_args(argv)
    exclude_dirs = set(DEFAULT_EXCLUDE_DIRS) | set(args.exclude_dir)

    if not args.path.exists():
        print(f"ERROR: Target path does not exist: {args.path}", file=sys.stderr)
        return 2

    updated, skipped = process_directory(
        root=args.path,
        license_type=args.license,
        year=args.year,
        holder=args.holder,
        exclude_dirs=exclude_dirs,
        dry_run=args.dry_run,
        check_only=args.check,
    )

    if args.check and updated > 0:
        print(f"FAIL: {updated} file(s) missing license headers ({skipped} already licensed).", file=sys.stderr)
        return 1

    print(
        f"DONE: {updated} file(s) {'needing header' if (args.dry_run or args.check) else 'updated'}, {skipped} skipped."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
000000000000# 1. Stage valid sample input with lineage fields and generate inbox MANIFEST.sha256
mkdir -p inbox out pipeline
cp ingest_dedup.py pipeline/ingest_dedup.py
GENESIS="0000000000000000000000000000000000000000000000000000000000000000"
printf '{"source":"node-1","event":"sync","ts":1734139200,"batch_id":"batch-001","parent_sha256":"%s"}\n' "$GENESIS" > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown -R 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Audit sealed outputs and ledger chain, then verify tamper failure
python3 verify_worm_archive.py out --ledger LEDGER.jsonl
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201,"batch_id":"batch-001","parent_sha256":"%s"}\n' "$GENESIS" >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit
000000000000# 1. Stage valid sample input with lineage fields and generate inbox MANIFEST.sha256
mkdir -p inbox out pipeline
cp ingest_dedup.py pipeline/ingest_dedup.py
GENESIS="0000000000000000000000000000000000000000000000000000000000000000"
printf '{"source":"node-1","event":"sync","ts":1734139200,"batch_id":"batch-001","parent_sha256":"%s"}\n' "$GENESIS" > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown -R 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Audit sealed outputs and ledger chain, then verify tamper failure
python3 verify_worm_archive.py out --ledger LEDGER.jsonl
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201,"batch_id":"batch-001","parent_sha256":"%s"}\n' "$GENESIS" >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
3.1services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
0.services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# Audit an active output directory or restored snapshot against LEDGER.jsonl
python3 verify_worm_archive.py ./out --ledger LEDGER.jsonl

# Audit a restored WORM snapshot with a snapshot manifest
python3 verify_worm_archive.py /mnt/worm-restore-test/snap-2026-12-16 \
  --ledger LEDGER.jsonl \
  --snapshot-manifest ARCHIVE_SNAPSHOT.sha256
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans / WK Precision Enterprise LLC
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
"""One-way-in, no-way-out deterministic ingestion engine bound by the Decalogue policy."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_SOURCES = {"node-1", "node-2", "canonical-diode"}
GENESIS_HASH = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_no_way_out_egress() -> None:
    """Verify outbound network egress is blocked at runtime."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("192.0.2.1", 9))
        sock.close()
        raise RuntimeError("VIOLATION [VII]: Outbound network route exists; no-way-out invariant broken.")
    except OSError:
        pass


def load_ledger_state(ledger_path: Path) -> tuple[str, set[str]]:
    """Load append-only hash-chained ledger and known record hashes."""
    prev_chain_hash = GENESIS_HASH
    seen_record_hashes: set[str] = set()
    if not ledger_path.exists():
        return prev_chain_hash, seen_record_hashes

    if ledger_path.is_symlink() or not ledger_path.is_file():
        raise RuntimeError("VIOLATION [II]: Ledger path is not a regular non-symlink file.")

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise RuntimeError(f"VIOLATION [IX]: Malformed ledger entry at line {line_no}.")
        if entry.get("prev_chain_hash") != prev_chain_hash:
            raise RuntimeError(f"VIOLATION [IX]: Ledger chain broken at line {line_no}.")
        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{entry['batch_file']}:{entry['output_sha256']}:{entry['record_count']}".encode(
                "utf-8"
            )
        )
        if entry.get("chain_hash") != expected_chain:
            raise RuntimeError(f"VIOLATION [IX]: Ledger tamper detected at line {line_no}.")
        prev_chain_hash = expected_chain
        for rhash in entry.get("record_hashes", []):
            seen_record_hashes.add(rhash)

    return prev_chain_hash, seen_record_hashes


def write_exclusive_file(target_path: Path, data: bytes, mode: int = 0o440) -> None:
    fd = os.open(target_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def ingest_batches(input_dir: Path, out_dir: Path) -> int:
    assert_no_way_out_egress()

    if input_dir.is_symlink() or out_dir.is_symlink():
        print("VIOLATION [II]: input_dir and out_dir must not be symlinks.", file=sys.stderr)
        return 1

    quiesce_lock = input_dir / ".SABBATH_QUIESCE"
    if quiesce_lock.is_symlink() or quiesce_lock.exists():
        print("HALTED [IV]: .SABBATH_QUIESCE active; ingestion paused for audit window.", file=sys.stderr)
        return 1

    manifest = input_dir / "MANIFEST.sha256"
    if manifest.is_symlink() or not manifest.is_file():
        print("VIOLATION [I]: Missing or invalid MANIFEST.sha256.", file=sys.stderr)
        return 1

    input_resolved = input_dir.resolve(strict=True)
    out_resolved = out_dir.resolve(strict=True)

    if (
        input_resolved == out_resolved
        or input_resolved.is_relative_to(out_resolved)
        or out_resolved.is_relative_to(input_resolved)
    ):
        print("VIOLATION [VII]: input_dir and out_dir must be strictly isolated.", file=sys.stderr)
        return 1

    ledger_path = out_dir / "LEDGER.jsonl"
    ledger_sha_path = out_dir / "LEDGER.sha256"
    prev_chain_hash, seen_record_hashes = load_ledger_state(ledger_path)

    manifest_lines = [
        ln.strip()
        for ln in manifest.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not manifest_lines:
        print("VIOLATION [I]: Empty MANIFEST.sha256.", file=sys.stderr)
        return 1

    expected_tenant: str | None = None

    for ln in manifest_lines:
        match = SHA256_LINE_RE.match(ln)
        if not match:
            print(f"VIOLATION [IX]: Malformed manifest entry: {ln}", file=sys.stderr)
            return 1

        expected_sha, rel_name = match.group(1), match.group(2)
        if ".." in Path(rel_name).parts:
            print(f"VIOLATION [II]: Path traversal blocked: {rel_name}", file=sys.stderr)
            return 1

        raw_src = input_dir / rel_name
        if raw_src.is_symlink():
            print(f"VIOLATION [II]: Symlink source blocked: {rel_name}", file=sys.stderr)
            return 1

        src_file = raw_src.resolve()
        if not src_file.is_relative_to(input_resolved) or not src_file.is_file():
            print(f"VIOLATION [II]: Unverified source file: {rel_name}", file=sys.stderr)
            return 1

        actual_sha = sha256_file(src_file)
        if actual_sha != expected_sha:
            print(f"VIOLATION [IX]: SHA-256 mismatch on {rel_name}", file=sys.stderr)
            return 1

        sealed_out_file = out_dir / f"{src_file.stem}.sealed.jsonl"
        if sealed_out_file.is_symlink() or sealed_out_file.exists():
            print(
                f"VIOLATION [VI]: Output already exists (WORM forbids overwrite): {sealed_out_file.name}",
                file=sys.stderr,
            )
            return 1

        accepted_lines: list[str] = []
        batch_record_hashes: list[str] = []

        for line_idx, raw_line in enumerate(src_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)
            if not isinstance(record, dict):
                print(f"VIOLATION [IX]: Non-object JSON record at {rel_name}:{line_idx}", file=sys.stderr)
                return 1

            source = record.get("source")
            ts = record.get("ts")
            batch_id = record.get("batch_id")
            parent_sha = record.get("parent_sha256")
            tenant_id = record.get("tenant_id")

            if (
                source not in ALLOWED_SOURCES
                or not isinstance(ts, int)
                or not isinstance(batch_id, str)
                or not batch_id.strip()
                or not isinstance(parent_sha, str)
                or not HEX64_RE.match(parent_sha)
            ):
                print(
                    f"VIOLATION [III/V]: Invalid source or missing lineage fields at {rel_name}:{line_idx}",
                    file=sys.stderr,
                )
                return 1

            if tenant_id is not None:
                if not isinstance(tenant_id, str) or not tenant_id.strip():
                    print(f"VIOLATION [X]: Invalid tenant_id at {rel_name}:{line_idx}", file=sys.stderr)
                    return 1
                if expected_tenant is None:
                    expected_tenant = tenant_id
                elif tenant_id != expected_tenant:
                    print(f"VIOLATION [X]: Cross-tenant records mixed at {rel_name}:{line_idx}", file=sys.stderr)
                    return 1

            canonical_payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            rec_hash = sha256_bytes(canonical_payload)
            if rec_hash in seen_record_hashes:
                continue

            seen_record_hashes.add(rec_hash)
            batch_record_hashes.append(rec_hash)

            enriched = {
                "record_sha256": rec_hash,
                "parent_batch": rel_name,
                "parent_sha256": actual_sha,
                "record_parent_sha256": parent_sha,
                "batch_id": batch_id,
                "ingested_utc": datetime.now(timezone.utc).isoformat(),
                "payload": record,
            }
            accepted_lines.append(json.dumps(enriched, sort_keys=True, separators=(",", ":")))

        out_bytes = ("\n".join(accepted_lines) + ("\n" if accepted_lines else "")).encode("utf-8")
        write_exclusive_file(sealed_out_file, out_bytes, mode=0o440)

        out_sha = sha256_bytes(out_bytes)
        chain_hash = sha256_bytes(
            f"{prev_chain_hash}:{sealed_out_file.name}:{out_sha}:{len(accepted_lines)}".encode("utf-8")
        )
        ledger_entry = {
            "prev_chain_hash": prev_chain_hash,
            "chain_hash": chain_hash,
            "batch_file": sealed_out_file.name,
            "input_file": rel_name,
            "input_sha256": actual_sha,
            "output_sha256": out_sha,
            "record_count": len(accepted_lines),
            "record_hashes": batch_record_hashes,
        }

        if ledger_path.is_symlink():
            print("VIOLATION [II]: LEDGER.jsonl cannot be a symlink.", file=sys.stderr)
            return 1

        with ledger_path.open("a", encoding="utf-8") as lf:
            lf.write(json.dumps(ledger_entry, sort_keys=True, separators=(",", ":")) + "\n")
            lf.flush()
            os.fsync(lf.fileno())

        ledger_digest = sha256_file(ledger_path)
        write_exclusive_file(
            ledger_sha_path.with_name(f"LEDGER.{chain_hash[:12]}.sha256"),
            f"{ledger_digest}  LEDGER.jsonl\n".encode("utf-8"),
            mode=0o440,
        )

        prev_chain_hash = chain_hash

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic one-way diode ingestion engine.")
    parser.add_argument("--input-dir", type=Path, required=True, help="Ingress directory")
    parser.add_argument("--out-dir", type=Path, required=True, help="Sealed output directory")
    args = parser.parse_args()
    try:
        return ingest_batches(args.input_dir, args.out_dir)
    except Exception as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation t#!/usr/bin/env python3
"""Audit LEDGER.jsonl hash chains, sealed batch SHA-256 digests, and manifest checksums."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

GENESIS_HASH = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([^\s/][^\0\n]*)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_regular_non_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Symlink forbidden on {label}: {path}")
    if not path.exists() or not path.is_file():
        raise ValueError(f"Missing or non-regular {label}: {path}")


def parse_manifest(manifest_path: Path, base_dir: Path, base_resolved: Path) -> dict[str, str]:
    assert_regular_non_symlink(manifest_path, "manifest")
    entries: dict[str, str] = {}

    for line_no, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = MANIFEST_LINE_RE.match(line)
        if not match:
            raise ValueError(f"Malformed manifest entry at {manifest_path.name}:{line_no}")

        expected_hash, rel_name = match.group(1), match.group(2)
        if ".." in Path(rel_name).parts:
            raise ValueError(f"Path traversal forbidden in manifest at {manifest_path.name}:{line_no}")

        raw_target = base_dir / rel_name
        if raw_target.is_symlink():
            raise ValueError(f"Symlink target forbidden in manifest: {rel_name}")

        resolved_target = raw_target.resolve()
        if not resolved_target.is_relative_to(base_resolved) or not resolved_target.is_file():
            raise ValueError(f"Unverified or missing manifest target: {rel_name}")

        actual_hash = sha256_file(resolved_target)
        if actual_hash != expected_hash:
            raise ValueError(
                f"Checksum mismatch for {rel_name}: expected {expected_hash}, got {actual_hash}"
            )

        entries[rel_name] = expected_hash

    if not entries:
        raise ValueError(f"Manifest is empty: {manifest_path.name}")

    return entries


def verify_ledger_and_batches(
    ledger_path: Path,
    archive_dir: Path,
    archive_resolved: Path,
    manifest_hashes: dict[str, str] | None = None,
) -> tuple[str, int, set[str]]:
    assert_regular_non_symlink(ledger_path, "ledger")

    prev_chain_hash = GENESIS_HASH
    verified_entries = 0
    seen_batch_files: set[str] = set()
    seen_record_hashes: set[str] = set()

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue

        entry = json.loads(raw)
        if not isinstance(entry, dict):
            raise ValueError(f"Ledger line {line_no} is not a JSON object")

        required_keys = {
            "prev_chain_hash",
            "chain_hash",
            "batch_file",
            "output_sha256",
            "record_count",
        }
        missing = required_keys - set(entry.keys())
        if missing:
            raise ValueError(f"Ledger line {line_no} missing keys: {sorted(missing)}")

        entry_prev = entry["prev_chain_hash"]
        entry_chain = entry["chain_hash"]
        batch_file = entry["batch_file"]
        output_sha = entry["output_sha256"]
        record_count = entry["record_count"]

        if entry_prev != prev_chain_hash:
            raise ValueError(
                f"Chain break at ledger line {line_no}: expected prev_chain_hash={prev_chain_hash}, got {entry_prev}"
            )

        if not isinstance(record_count, int) or record_count < 0:
            raise ValueError(f"Invalid record_count at ledger line {line_no}")

        if not isinstance(output_sha, str) or not SHA256_RE.match(output_sha):
            raise ValueError(f"Invalid output_sha256 at ledger line {line_no}")

        expected_chain = sha256_bytes(
            f"{prev_chain_hash}:{batch_file}:{output_sha}:{record_count}".encode("utf-8")
        )
        if entry_chain != expected_chain:
            raise ValueError(
                f"Chain hash mismatch at ledger line {line_no}: expected {expected_chain}, got {entry_chain}"
            )

        if not isinstance(batch_file, str) or not batch_file or "/" in batch_file or ".." in Path(batch_file).parts:
            raise ValueError(f"Invalid batch_file path at ledger line {line_no}: {batch_file}")

        if batch_file in seen_batch_files:
            raise ValueError(f"Duplicate batch_file in ledger at line {line_no}: {batch_file}")
        seen_batch_files.add(batch_file)

        raw_batch = archive_dir / batch_file
        assert_regular_non_symlink(raw_batch, f"batch {batch_file}")
        resolved_batch = raw_batch.resolve()
        if not resolved_batch.is_relative_to(archive_resolved):
            raise ValueError(f"Batch escapes archive directory: {batch_file}")

        actual_batch_sha = sha256_file(resolved_batch)
        if actual_batch_sha != output_sha:
            raise ValueError(
                f"Batch SHA-256 mismatch for {batch_file}: ledger says {output_sha}, file is {actual_batch_sha}"
            )

        if manifest_hashes is not None and batch_file in manifest_hashes:
            if manifest_hashes[batch_file] != actual_batch_sha:
                raise ValueError(f"Manifest digest mismatch for {batch_file}")

        record_hashes = entry.get("record_hashes")
        if record_hashes is not None:
            if not isinstance(record_hashes, list) or len(record_hashes) != record_count:
                raise ValueError(f"record_hashes length mismatch at ledger line {line_no}")
            for rhash in record_hashes:
                if not isinstance(rhash, str) or not SHA256_RE.match(rhash):
                    raise ValueError(f"Invalid record hash at ledger line {line_no}")
                if rhash in seen_record_hashes:
                    raise ValueError(f"Duplicate record hash in ledger at line {line_no}: {rhash}")
                seen_record_hashes.add(rhash)

        prev_chain_hash = expected_chain
        verified_entries += 1

    return prev_chain_hash, verified_entries, seen_batch_files


def audit_archive(
    archive_dir: Path,
    ledger_name: str = "LEDGER.jsonl",
    manifest_name: str | None = None,
    snapshot_manifest_name: str | None = None,
) -> dict[str, object]:
    if archive_dir.is_symlink() or not archive_dir.is_dir():
        raise ValueError(f"Archive directory is missing or is a symlink: {archive_dir}")

    archive_resolved = archive_dir.resolve(strict=True)
    manifest_hashes: dict[str, str] | None = None

    if manifest_name:
        manifest_hashes = parse_manifest(archive_dir / manifest_name, archive_dir, archive_resolved)

    if snapshot_manifest_name:
        parse_manifest(archive_dir / snapshot_manifest_name, archive_dir, archive_resolved)

    ledger_path = archive_dir / ledger_name
    tip_hash, entry_count, batch_files = verify_ledger_and_batches(
        ledger_path=ledger_path,
        archive_dir=archive_dir,
        archive_resolved=archive_resolved,
        manifest_hashes=manifest_hashes,
    )

    return {
        "status": "VERIFIED",
        "archive_dir": str(archive_resolved),
        "ledger_file": ledger_name,
        "entries_verified": entry_count,
        "batches_verified": len(batch_files),
        "chain_tip_hash": tip_hash,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit WORM archive LEDGER.jsonl hash chains, batch digests, and manifests."
    )
    parser.add_argument("archive_dir", type=Path, help="Path to sealed archive or restored snapshot directory")
    parser.add_argument("--ledger", default="LEDGER.jsonl", help="Ledger JSONL filename inside archive_dir")
    parser.add_argument("--manifest", default=None, help="Optional manifest filename (e.g., MANIFEST.sha256)")
    parser.add_argument(
        "--snapshot-manifest",
        default=None,
        help="Optional snapshot checksum manifest filename (e.g., ARCHIVE_SNAPSHOT.sha256)",
    )

    args = parser.parse_args(argv)
    try:
        summary = audit_archive(
            archive_dir=args.archive_dir,
            ledger_name=args.ledger,
            manifest_name=args.manifest,
            snapshot_manifest_name=args.snapshot_manifest,
        )
        print(json.dumps(summary, sort_keys=True))
        return 0
    except Exception as exc:
        print(f"AUDIT_FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of tCreate a WORM backup, restore verification, and periodic media migration runbook for the deep-timeline archive.https://github.com/amanraj-githRestrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        https://github.com/amanraj-githRestrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of tCreate a WORM backup, restore verification, and periodic media migration runbook for the deep-timeline archive.ci-versatile-ui.yml{
  "envelope_version": "1.0",
  "diode_mode": "ONE_WAY_IN_NO_WAY_OUT",
  "batch_id": "2026-12-16T08-00Z-node-1-0042",
  "source_node": "node-1",
  "tenant_id": "tenant-core",
  "sequence_no": 42,
  "prev_batch_hash": "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
  "parent_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "created_utc": "2026-12-16T08:00:00Z",
  "manifest_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "events": [
    {
      "event_id": "evt-9f1a2c",
      "ts_unix_ms": 1797417600120,
      "source": "node-1",
      "tenant_id": "tenant-core",
      "category": "runtime_integrity",
      "severity": "INFO",
      "subject": "ingestor@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "attributes": {
        "uid_gid": "65534:65534",
        "read_only_rootfs": true,
        "egress_sockets_open": 0
      }
    }
  ],
  "batch_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
}
1.https://share.gemini.google/QSUPe0hVqj2m0999 billion years backup since and restore and blocking all AI models from tampering and destroying anythingAnti theft prevention of everythingci-versatile-ui.ymlSECURITY.mdARCHITECTURE.mdui-manifest.schema.jsonvalidate_ui_manifest.pyseal_release_bundle.shindex.htmltokens.csscomponents.cssversatile-ui.jstest_validate_ui_manifest.pyREADME.mdui.manifest.jsonHttps://github.com/re1Lucky365/Versatile-Ui2026# 1. Extract SSH public key SHA-256 fingerprints (never paste private keys!)
for pub in ~/.ssh/*.pub; do
  [ -f "$pub" ] && ssh-keygen -lf "$pub"
done

# 2. Extract your Git author configuration and recent commit SHAs from a local repo
git config --list --show-origin | grep -E "user\.(name|email|signingkey)"
git log -n 5 --format="%H | %an <%ae> | %ad | %s" --date=iso
1# 1. Extract SSH public key SHA-256 fingerprints (never paste private keys!)
for pub in ~/.ssh/*.pub; do
  [ -f "$pub" ] && ssh-keygen -lf "$pub"
done

# 2. Extract your Git author configuration and recent commit SHAs from a local repo
git config --list --show-origin | grep -E "user\.(name|email|signingkey)"
git log -n 5 --format="%H | %an <%ae> | %ad | %s" --date=iso
2026Hello GitHub Support Team,

I am requesting account recovery and a 2FA reset for my GitHub account `adpbetty` (`adpBetty`), as I no longer have access to the original 2FA phone or device.

### 1. Account & Identity Details
- GitHub Username: adpbetty
- Account Holder Name: Robert Edward Evans
- Linked / Verified Email(s): [INSERT EMAIL LINKED TO adpbetty]
- Associated Accounts Owned by Same Holder: `re1Lucky365`, `adpsnake7-beep`
- Primary Location / Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
- Owned Repositories / Manifests:
  * [INSERT REPOSITORY NAMES UNDER adpbetty, e.g., adpBetty data pipeline / schema governance repositories]
- Local Git Commit & Key Proof:
  * Recent Commit SHA(s): [PASTE FULL 40-CHARACTER COMMIT SHA]
  * Local SSH Public Key Fingerprint: [PASTE SHA256 FINGERPRINT IF AVAILABLE]
  * Git Author String: Robert Edward Evans <[INSERT COMMIT EMAIL]>

### 3. Requested Action
Please verify my ownership via the linked email and repository/key proof above and assist with resetting 2FA on `adpbetty`.

Thank you,
Robert Edward Evans
Hello GitHub Support Team,

I am requesting account recovery and a 2FA reset for my secondary GitHub account `adpsnake7-beep`. I lost access to my previous mobile device and recovery phone number.

### 1. Account & Identity Details
- GitHub Username: adpsnake7-beep
- Account Holder Name: Robert Edward Evans
- Linked / Verified Email(s): [INSERT EMAIL LINKED TO adpsnake7-beep, e.g., evansrobert517@gmail.com / evansrobert1496@gmail.com]
- Associated Primary Account: `re1Lucky365` (also owned by Robert Edward Evans)
- Primary Location / Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
- Owned / Collaborated Repositories:
  * [INSERT REPOSITORY NAMES UNDER adpsnake7-beep, e.g., governance/audit scripts or Brandy-lynn-snyder-studio]
- Local Git Commit & Key Proof:
  * Recent Commit SHA(s): [PASTE FULL 40-CHARACTER COMMIT SHA]
  * Local SSH Public Key Fingerprint: [PASTE SHA256 FINGERPRINT IF AVAILABLE]
  * Git Author String: Robert Edward Evans <[INSERT COMMIT EMAIL]>

### 3. Requested Action
Please verify my ownership using the linked email and repository/key artifacts above and initiate a 2FA reset so I can enroll a new authenticator/passkey.

Thank you,
Robert Edward Evans
Hello GitHub Support Team,

I am requesting assistance recovering access to my GitHub account `re1Lucky365`. I no longer have access to the original mobile device or phone number configured for Two-Factor Authentication (2FA), and I need to verify ownership to regain access and update my security credentials.

### 1. Account & Identity Details
- GitHub Username: re1Lucky365
- Account Holder Name: Robert Edward Evans
- Primary / Verified Email(s) on Account: evansrobert517@gmail.com [ADD ANY SECONDARY/NO-REPLY EMAILS IF APPLICABLE]
- Approximate Account Creation Date: [INSERT MONTH/YEAR]
- Primary Location / IP Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
I am the sole author and maintainer of the following repositories under `re1Lucky365`:
- Public Repositories:
  * `re1Lucky365/Versatile-Ui`
  * `re1Lucky365/ldaputils` (forked from `stonezdj/ldaputils`)
  * `re1Lucky365/sovereign-global-law-hub`
  * `re1Lucky365/yt-sponsor-monitor-hub`
  * `re1Lucky365/ghidra-mcp-pipeline`
  * `re1Lucky365/global-recovery-roadmap`
  * `re1Lucky365/gag-order-defense`
- Private Repository Names (if any): [INSERT EXACT PRIVATE REPO NAMES OR "None"]
- Recent Commit SHAs & Signed Commit Details:
  * Commit SHA(s): [PASTE 1-3 FULL 40-CHARACTER COMMIT SHAS FROM LOCAL GIT LOG]
  * Git Author Name / Email in Commit History: Robert Edward Evans <[INSERT COMMIT EMAIL]>
  * GPG / SSH Signing Key Fingerprint (if applicable): [PASTE KEY FINGERPRINT]

### 3. Available Verification Factors
- Verified Email Access: [CONFIRM WHETHER YOU CAN RECEIVE CODES AT evansrobert517@gmail.com OR PROVIDE YOUR NEW SECURE CONTACT EMAIL]
- Local SSH Public Key Fingerprint (`ssh-keygen -lf ~/.ssh/id_ed25519.pub`): [PASTE SHA256 FINGERPRINT IF AVAILABLE]
- Personal Access Token (PAT) Prefix / Scope (if still stored locally): [e.g., ghp_XXXX... or "None"]

Please let me know what additional verification steps are required to complete the 2FA reset and restore access to `re1Lucky365`.

Thank you,
Robert Edward Evans
Versatile-Ui/
├── .github/
│   └── workflows/
│       └── ci-versatile-ui.yml
├── docs/
│   ├── SECURITY.md
│   └── ARCHITECTURE.md
├── schemas/
│   └── ui-manifest.schema.json
├── scripts/
│   ├── validate_ui_manifest.py
│   └── seal_release_bundle.sh
├── src/
│   ├── index.html
│   ├── styles/
│   │   ├── tokens.css
│   │   └── components.css
│   └── js/
│       └── versatile-ui.js
├── tests/
│   └── test_validate_ui_manifest.py
├── .gitignore
├── .pre-commit-config.yaml
├── LICENSE
├── Makefile
├── README.md
└── ui.manifest.json
Https://github.com/re1Lucky365/Versatile-Ui
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

:root {
  --vui-bg-primary: #0d1117;
  --vui-bg-surface: #161b22;
  --vui-bg-elevated: #21262d;
  --vui-border-default: #30363d;
  --vui-border-accent: #58a6ff;

  --vui-text-primary: #f0f6fc;
  --vui-text-secondary: #8b949e;
  --vui-text-muted: #6e7681;

  --vui-accent-primary: #2f81f7;
  --vui-accent-hover: #58a6ff;
  --vui-status-ok: #3fb950;
  --vui-status-warn: #d29922;
  --vui-status-err: #f85149;

  --vui-radius-sm: 4px;
  --vui-radius-md: 8px;
  --vui-radius-lg: 12px;

  --vui-space-xs: 0.25rem;
  --vui-space-sm: 0.5rem;
  --vui-space-md: 1rem;
  --vui-space-lg: 1.5rem;
  --vui-space-xl: 2.5rem;

  --vui-font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --vui-font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}

[data-theme="light"] {
  --vui-bg-primary: #ffffff;
  --vui-bg-surface: #f6f8fa;
  --vui-bg-elevated: #eaeef2;
  --vui-border-default: #d0d7de;
  --vui-border-accent: #0969da;

  --vui-text-primary: #1f2328;
  --vui-text-secondary: #656d76;
  --vui-text-muted: #8c959f;

  --vui-accent-primary: #0969da;
  --vui-accent-hover: #0550ae;
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

"use strict";

(() => {
  const STORAGE_KEY = "vui_theme";
  const root = document.documentElement;
  const toggleBtn = document.getElementById("vui-theme-toggle");
  const statusEl = document.getElementById("vui-integrity-status");

  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", normalized);
    try {
      localStorage.setItem(STORAGE_KEY, normalized);
    } catch (_) {
      // Ignore storage errors in restricted contexts
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem(STORAGE_KEY) || "dark";
    } catch (_) {
      saved = "dark";
    }
    applyTheme(saved);
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
    });
  }

  if (statusEl) {
    statusEl.textContent = "CSP: STRICT | ZERO-EXTERNAL-TRACKERS";
  }

  initTheme();
})();
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta
    http-equiv="Content-Security-Policy"
    content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none';"
  />
  <meta name="referrer" content="no-referrer" />
  <title>Versatile-Ui — Modular Zero-Dependency UI Kit</title>
  <link rel="stylesheet" href="./styles/tokens.css" />
  <link rel="stylesheet" href="./styles/components.css" />
</head>
<body>
  <main class="vui-shell">
    <header class="vui-header">
      <div>
        <h1>Versatile-Ui</h1>
        <span id="vui-integrity-status" class="vui-badge vui-badge--ok">INITIALIZING</span>
      </div>
      <button id="vui-theme-toggle" class="vui-btn vui-btn--primary" type="button">
        Toggle Theme
      </button>
    </header>

    <section class="vui-grid" aria-label="Component Showcase">
      <article class="vui-card">
        <h2>Design Tokens</h2>
        <p>CSS custom properties supporting deterministic dark and light modes with zero runtime overhead.</p>
        <span class="vui-badge">tokens.css</span>
      </article>

      <article class="vui-card">
        <h2>Hardened CSP</h2>
        <p>Strict Content-Security-Policy blocking inline scripts, remote CDNs, and unauthorized egress.</p>
        <span class="vui-badge">default-src 'none'</span>
      </article>

      <article class="vui-card">
        <h2>Schema Governance</h2>
        <p>Every component and release artifact is validated against Draft 2020-12 JSON Schema and SHA-256 manifests.</p>
        <span class="vui-badge">ui-manifest.schema.json</span>
      </article>
    </section>
  </main>

  <script src="./js/versatile-ui.js" defer></script>
</body>
</html>
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/Versatile-Ui/schemas/ui-manifest.schema.json",
  "title": "Versatile-Ui Manifest Schema",
  "type": "object",
  "required": ["name", "version", "license", "security", "components"],
  "additionalProperties": false,
  "properties": {
    "name": {
      "type": "string",
      "const": "Versatile-Ui"
    },
    "version": {
      "type": "string",
      "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"
    },
    "license": {
      "type": "string",
      "enum": ["MIT", "Apache-2.0"]
    },
    "security": {
      "type": "object",
      "required": ["csp_strict", "external_cdn_allowed", "sri_required"],
      "additionalProperties": false,
      "properties": {
        "csp_strict": { "type": "boolean", "const": true },
        "external_cdn_allowed": { "type": "boolean", "const": false },
        "sri_required": { "type": "boolean", "const": true }
      }
    },
    "components": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["id", "path", "category", "status"],
        "additionalProperties": false,
        "properties": {
          "id": {
            "type": "string",
            "pattern": "^vui-[a-z0-9-]+$"
          },
          "path": {
            "type": "string",
            "pattern": "^src/[a-zA-Z0-9_./-]+$"
          },
          "category": {
            "type": "string",
            "enum": ["tokens", "layout", "controls", "runtime"]
          },
          "status": {
            "type": "string",
            "enum": ["stable", "beta", "deprecated"]
          }
        }
      }
    }
  }
}
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
#!/usr/bin/env SECURITY.mdARCHITECTURE.mdui-manifest.schema.jsonvalidate_ui_manifest.pyseal_release_bundle.shui-manifest.schema.jsonvalidate_ui_manifest.pyARCHITECTURE.mdindex.htmltokens.cssseal_release_bundle.shcomponents.cssversatile-ui.jstest_validate_ui_manifest.pycomponents.csstokens.cssREADME.mdui.manifest.jsonHttps://github.com/re1Lucky365/Versatile-Uihttps://share.gemini.google/QSUPe0hVqj2mui.manifest.jsonHttps://github.com/re1Lucky365/Versatile-UiHttps://github.com/re1Lucky365/Versatile-Uihttps://share.gemini.google/QSUPe0hVqj2mNo physical storage medium can last 999 billion years (the universe is ~13.8 billion years old), and no single switch blocks theft across every domain. You can, however, unify deep-timeline WORM backup & restore, hardware- and OS-enforced AI tamper blocking, anti-theft controls across code, accounts, and assets, and a one-way-in, no-way-out global monitoring pipeline (adpbetty) into a single fail-closed defense architecture.
1. Unified Architecture Overview999 billion years backup since and restore and blocking all AI models from tampering and destroying anythingAnti theft prevention of everything# 1. Extract SSH public key SHA-256 fingerprints (never paste private keys!)
for pub in ~/.ssh/*.pub; do
  [ -f "$pub" ] && ssh-keygen -lf "$pub"
done

# 2. Extract your Git author configuration and recent commit SHAs from a local repo
git config --list --show-origin | grep -E "user\.(name|email|signingkey)"
git log -n 5 --format="%H | %an <%ae> | %ad | %s" --date=iso
No physical storage medium can last 999 billion years (the universe is ~13.8 billion years old), and no single switch blocks theft across every domain. You can, however, unify deep-timeline WORM backup & restore, hardware- and OS-enforced AI tamper blocking, anti-theft controls across code, accounts, and assets, and a one-way-in, no-way-out global monitoring pipeline (adpbetty) into a single fail-closed defense architecture.
1. Unified Architecture Overview999 billion years backup since and restore and blocking all AI models from tampering and destroying anythingHello GitHub Support Team,

I am requesting account recovery and a 2FA reset for my GitHub account `adpbetty` (`adpBetty`), as I no longer have access to the original 2FA phone or device.

### 1. Account & Identity Details
- GitHub Username: adpbetty
- Account Holder Name: Robert Edward Evans
- Linked / Verified Email(s): [INSERT EMAIL LINKED TO adpbetty]
- Associated Accounts Owned by Same Holder: `re1Lucky365`, `adpsnake7-beep`
- Primary Location / Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
- Owned Repositories / Manifests:
  * [INSERT REPOSITORY NAMES UNDER adpbetty, e.g., adpBetty data pipeline / schema governance repositories]
- Local Git Commit & Key Proof:
  * Recent Commit SHA(s): [PASTE FULL 40-CHARACTER COMMIT SHA]
  * Local SSH Public Key Fingerprint: [PASTE SHA256 FINGERPRINT IF AVAILABLE]
  * Git Author String: Robert Edward Evans <[INSERT COMMIT EMAIL]>

### 3. Requested Action
Please verify my ownership via the linked email and repository/key proof above and assist with resetting 2FA on `adpbetty`.

Thank you,
Robert Edward Evans
Hello GitHub Support Team,

I am requesting account recovery and a 2FA reset for my secondary GitHub account `adpsnake7-beep`. I lost access to my previous mobile device and recovery phone number.

### 1. Account & Identity Details
- GitHub Username: adpsnake7-beep
- Account Holder Name: Robert Edward Evans
- Linked / Verified Email(s): [INSERT EMAIL LINKED TO adpsnake7-beep, e.g., evansrobert517@gmail.com / evansrobert1496@gmail.com]
- Associated Primary Account: `re1Lucky365` (also owned by Robert Edward Evans)
- Primary Location / Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
- Owned / Collaborated Repositories:
  * [INSERT REPOSITORY NAMES UNDER adpsnake7-beep, e.g., governance/audit scripts or Brandy-lynn-snyder-studio]
- Local Git Commit & Key Proof:
  * Recent Commit SHA(s): [PASTE FULL 40-CHARACTER COMMIT SHA]
  * Local SSH Public Key Fingerprint: [PASTE SHA256 FINGERPRINT IF AVAILABLE]
  * Git Author String: Robert Edward Evans <[INSERT COMMIT EMAIL]>

### 3. Requested Action
Please verify my ownership using the linked email and repository/key artifacts above and initiate a 2FA reset so I can enroll a new authenticator/passkey.

Thank you,
Robert Edward Evans
# 1. Extract SSH public key SHA-256 fingerprints (never paste private keys!)
for pub in ~/.ssh/*.pub; do
  [ -f "$pub" ] && ssh-keygen -lf "$pub"
done

# 2. Extract your Git author configuration and recent commit SHAs from a local repo
git config --list --show-origin | grep -E "user\.(name|email|signingkey)"
git log -n 5 --format="%H | %an <%ae> | %ad | %s" --date=iso
Anti theft prevention of everythingHello GitHub Support Team,

I am requesting account recovery and a 2FA reset for my GitHub account `adpbetty` (`adpBetty`), as I no longer have access to the original 2FA phone or device.

### 1. Account & Identity Details
- GitHub Username: adpbetty
- Account Holder Name: Robert Edward Evans
- Linked / Verified Email(s): [INSERT EMAIL LINKED TO adpbetty]
- Associated Accounts Owned by Same Holder: `re1Lucky365`, `adpsnake7-beep`
- Primary Location / Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
- Owned Repositories / Manifests:
  * [INSERT REPOSITORY NAMES UNDER adpbetty, e.g., adpBetty data pipeline / schema governance repositories]
- Local Git Commit & Key Proof:
  * Recent Commit SHA(s): [PASTE FULL 40-CHARACTER COMMIT SHA]
  * Local SSH Public Key Fingerprint: [PASTE SHA256 FINGERPRINT IF AVAILABLE]
  * Git Author String: Robert Edward Evans <[INSERT COMMIT EMAIL]>

### 3. Requested Action
Please verify my ownership via the linked email and repository/key proof above and assist with resetting 2FA on `adpbetty`.

Thank you,
Robert Edward Evans
Hello GitHub Support Team,

I am requesting assistance recovering access to my GitHub account `re1Lucky365`. I no longer have access to the original mobile device or phone number configured for Two-Factor Authentication (2FA), and I need to verify ownership to regain access and update my security credentials.

### 1. Account & Identity Details
- GitHub Username: re1Lucky365
- Account Holder Name: Robert Edward Evans
- Primary / Verified Email(s) on Account: evansrobert517@gmail.com [ADD ANY SECONDARY/NO-REPLY EMAILS IF APPLICABLE]
- Approximate Account Creation Date: [INSERT MONTH/YEAR]
- Primary Location / IP Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
I am the sole author and maintainer of the following repositories under `re1Lucky365`:
- Public Repositories:
  * `re1Lucky365/Versatile-Ui`
  * `re1Lucky365/ldaputils` (forked from `stonezdj/ldaputils`)
  * `re1Lucky365/sovereign-global-law-hub`
  * `re1Lucky365/yt-sponsor-monitor-hub`
  * `re1Lucky365/ghidra-mcp-pipeline`
  * `re1Lucky365/global-recovery-roadmap`
  * `re1Lucky365/gag-order-defense`
- Private Repository Names (if any): [INSERT EXACT PRIVATE REPO NAMES OR "None"]
- Recent Commit SHAs & Signed Commit Details:
  * Commit SHA(s): [PASTE 1-3 FULL 40-CHARACTER COMMIT SHAS FROM LOCAL GIT LOG]
  * Git Author Name / Email in Commit History: Robert Edward Evans <[INSERT COMMIT EMAIL]>
  * GPG / SSH Signing Key Fingerprint (if applicable): [PASTE KEY FINGERPRINT]

### 3. Available Verification Factors
- Verified Email Access: [CONFIRM WHETHER YOU CAN RECEIVE CODES AT evansrobert517@gmail.com OR PROVIDE YOUR NEW SECURE CONTACT EMAIL]
- Local SSH Public Key Fingerprint (`ssh-keygen -lf ~/.ssh/id_ed25519.pub`): [PASTE SHA256 FINGERPRINT IF AVAILABLE]
- Personal Access Token (PAT) Prefix / Scope (if still stored locally): [e.g., ghp_XXXX... or "None"]

Please let me know what additional verification steps are required to complete the 2FA reset and restore access to `re1Lucky365`.

Thank you,
Robert Edward Evans
https://github.com/contenido-vario/node-js/commit/a0dd307237c9fb7eec6ac7629f20382df43e65beHello GitHub Support Team,

I am requesting account recovery and a 2FA reset for my secondary GitHub account `adpsnake7-beep`. I lost access to my previous mobile device and recovery phone number.

### 1. Account & Identity Details
- GitHub Username: adpsnake7-beep
- Account Holder Name: Robert Edward Evans
- Linked / Verified Email(s): [INSERT EMAIL LINKED TO adpsnake7-beep, e.g., evansrobert517@gmail.com / evansrobert1496@gmail.com]
- Associated Primary Account: `re1Lucky365` (also owned by Robert Edward Evans)
- Primary Location / Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
- Owned / Collaborated Repositories:
  * [INSERT REPOSITORY NAMES UNDER adpsnake7-beep, e.g., governance/audit scripts or Brandy-lynn-snyder-studio]
- Local Git Commit & Key Proof:
  * Recent Commit SHA(s): [PASTE FULL 40-CHARACTER COMMIT SHA]
  * Local SSH Public Key Fingerprint: [PASTE SHA256 FINGERPRINT IF AVAILABLE]
  * Git Author String: Robert Edward Evans <[INSERT COMMIT EMAIL]>

### 3. Requested Action
Please verify my ownership using the linked email and repository/key artifacts above and initiate a 2FA reset so I can enroll a new authenticator/passkey.

Thank you,
Robert Edward Evans
Hello GitHub Support Team,

I am requesting assistance recovering access to my GitHub account `re1Lucky365`. I no longer have access to the original mobile device or phone number configured for Two-Factor Authentication (2FA), and I need to verify ownership to regain access and update my security credentials.

### 1. Account & Identity Details
- GitHub Username: re1Lucky365
- Account Holder Name: Robert Edward Evans
- Primary / Verified Email(s) on Account: evansrobert517@gmail.com [ADD ANY SECONDARY/NO-REPLY EMAILS IF APPLICABLE]
- Approximate Account Creation Date: [INSERT MONTH/YEAR]
- Primary Location / IP Region Used: Washington / Evansville, Indiana, USA

### 2. Ownership Proof & Repository Artifacts
I am the sole author and maintainer of the following repositories under `re1Lucky365`:
- Public Repositories:
  * `re1Lucky365/Versatile-Ui`
  * `re1Lucky365/ldaputils` (forked from `stonezdj/ldaputils`)
  * `re1Lucky365/sovereign-global-law-hub`
  * `re1Lucky365/yt-sponsor-monitor-hub`
  * `re1Lucky365/ghidra-mcp-pipeline`
  * `re1Lucky365/global-recovery-roadmap`
  * `re1Lucky365/gag-order-defense`
- Private Repository Names (if any): [INSERT EXACT PRIVATE REPO NAMES OR "None"]
- Recent Commit SHAs & Signed Commit Details:
  * Commit SHA(s): [PASTE 1-3 FULL 40-CHARACTER COMMIT SHAS FROM LOCAL GIT LOG]
  * Git Author Name / Email in Commit History: Robert Edward Evans <[INSERT COMMIT EMAIL]>
  * GPG / SSH Signing Key Fingerprint (if applicable): [PASTE KEY FINGERPRINT]

### 3. Available Verification Factors
- Verified Email Access: [CONFIRM WHETHER YOU CAN RECEIVE CODES AT evansrobert517@gmail.com OR PROVIDE YOUR NEW SECURE CONTACT EMAIL]
- Local SSH Public Key Fingerprint (`ssh-keygen -lf ~/.ssh/id_ed25519.pub`): [PASTE SHA256 FINGERPRINT IF AVAILABLE]
- Personal Access Token (PAT) Prefix / Scope (if still stored locally): [e.g., ghp_XXXX... or "None"]

Please let me know what additional verification steps are required to complete the 2FA reset and restore access to `re1Lucky365`.

Thank you,
Robert Edward Evans
Versatile-Ui/
├── .github/
│   └── workflows/
│       └── ci-versatile-ui.yml
├── docs/
│   ├── SECURITY.md
│   └── ARCHITECTURE.md
├── schemas/
│   └── ui-manifest.schema.json
├── scripts/
│   ├── validate_ui_manifest.py
│   └── seal_release_bundle.sh
├── src/
│   ├── index.html
│   ├── styles/
│   │   ├── tokens.css
│   │   └── components.css
│   └── js/
│       └── versatile-ui.js
├── tests/
│   └── test_validate_ui_manifest.py
├── .gitignore
├── .pre-commit-config.yaml
├── LICENSE
├── Makefile
├── README.md
└── ui.manifest.json
Https://github.com/re1Lucky365/Versatile-Ui
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

:root {
  --vui-bg-primary: #0d1117;
  --vui-bg-surface: #161b22;
  --vui-bg-elevated: #21262d;
  --vui-border-default: #30363d;
  --vui-border-accent: #58a6ff;

  --vui-text-primary: #f0f6fc;
  --vui-text-secondary: #8b949e;
  --vui-text-muted: #6e7681;

  --vui-accent-primary: #2f81f7;
  --vui-accent-hover: #58a6ff;
  --vui-status-ok: #3fb950;
  --vui-status-warn: #d29922;
  --vui-status-err: #f85149;

  --vui-radius-sm: 4px;
  --vui-radius-md: 8px;
  --vui-radius-lg: 12px;

  --vui-space-xs: 0.25rem;
  --vui-space-sm: 0.5rem;
  --vui-space-md: 1rem;
  --vui-space-lg: 1.5rem;
  --vui-space-xl: 2.5rem;

  --vui-font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --vui-font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}

[data-theme="light"] {
  --vui-bg-primary: #ffffff;
  --vui-bg-surface: #f6f8fa;
  --vui-bg-elevated: #eaeef2;
  --vui-border-default: #d0d7de;
  --vui-border-accent: #0969da;

  --vui-text-primary: #1f2328;
  --vui-text-secondary: #656d76;
  --vui-text-muted: #8c959f;

  --vui-accent-primary: #0969da;
  --vui-accent-hover: #0550ae;
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

"use strict";

(() => {
  const STORAGE_KEY = "vui_theme";
  const root = document.documentElement;
  const toggleBtn = document.getElementById("vui-theme-toggle");
  const statusEl = document.getElementById("vui-integrity-status");

  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", normalized);
    try {
      localStorage.setItem(STORAGE_KEY, normalized);
    } catch (_) {
      // Ignore storage errors in restricted contexts
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem(STORAGE_KEY) || "dark";
    } catch (_) {
      saved = "dark";
    }
    applyTheme(saved);
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
    });
  }

  if (statusEl) {
    statusEl.textContent = "CSP: STRICT | ZERO-EXTERNAL-TRACKERS";
  }

  initTheme();
})();
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta
    http-equiv="Content-Security-Policy"
    content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none';"
  />
  <meta name="referrer" content="no-referrer" />
  <title>Versatile-Ui — Modular Zero-Dependency UI Kit</title>
  <link rel="stylesheet" href="./styles/tokens.css" />
  <link rel="stylesheet" href="./styles/components.css" />
</head>
<body>
  <main class="vui-shell">
    <header class="vui-header">
      <div>
        <h1>Versatile-Ui</h1>
        <span id="vui-integrity-status" class="vui-badge vui-badge--ok">INITIALIZING</span>
      </div>
      <button id="vui-theme-toggle" class="vui-btn vui-btn--primary" type="button">
        Toggle Theme
      </button>
    </header>

    <section class="vui-grid" aria-label="Component Showcase">
      <article class="vui-card">
        <h2>Design Tokens</h2>
        <p>CSS custom properties supporting deterministic dark and light modes with zero runtime overhead.</p>
        <span class="vui-badge">tokens.css</span>
      </article>

      <article class="vui-card">
        <h2>Hardened CSP</h2>
        <p>Strict Content-Security-Policy blocking inline scripts, remote CDNs, and unauthorized egress.</p>
        <span class="vui-badge">default-src 'none'</span>
      </article>

      <article class="vui-card">
        <h2>Schema Governance</h2>
        <p>Every component and release artifact is validated against Draft 2020-12 JSON Schema and SHA-256 manifests.</p>
        <span class="vui-badge">ui-manifest.schema.json</span>
      </article>
    </section>
  </main>

  <script src="./js/versatile-ui.js" defer></script>
</body>
</html>
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/Versatile-Ui/schemas/ui-manifest.schema.json",
  "title": "Versatile-Ui Manifest Schema",
  "type": "object",
  "required": ["name", "version", "license", "security", "components"],
  "additionalProperties": false,
  "properties": {
    "name": {
      "type": "string",
      "const": "Versatile-Ui"
    },
    "version": {
      "type": "string",
      "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"
    },
    "license": {
      "type": "string",
      "enum": ["MIT", "Apache-2.0"]
    },
    "security": {
      "type": "object",
      "required": ["csp_strict", "external_cdn_allowed", "sri_required"],
      "additionalProperties": false,
      "properties": {
        "csp_strict": { "type": "boolean", "const": true },
        "external_cdn_allowed": { "type": "boolean", "const": false },
        "sri_required": { "type": "boolean", "const": true }
      }
    },
    "components": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["id", "path", "category", "status"],
        "additionalProperties": false,
        "properties": {
          "id": {
            "type": "string",
            "pattern": "^vui-[a-z0-9-]+$"
          },
          "path": {
            "type": "string",
            "pattern": "^src/[a-zA-Z0-9_./-]+$"
          },
          "category": {
            "type": "string",
            "enum": ["tokens", "layout", "controls", "runtime"]
          },
          "status": {
            "type": "string",
            "enum": ["stable", "beta", "deprecated"]
          }
        }
      }
    }
  }
}
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

"""Validate ui.manifest.json against Draft 2020-12 schema and verify file existence."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator


def sha256_file(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_repository(repo_root: Path) -> list[str]:
    errors: list[str] = []
    schema_path = repo_root / "schemas" / "ui-manifest.schema.json"
    manifest_path = repo_root / "ui.manifest.json"

    if not schema_path.is_file():
        return [f"Missing schema file: {schema_path}"]
    if not manifest_path.is_file():
        return [f"Missing manifest file: {manifest_path}"]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(manifest), key=lambda e: list(e.path)):
        errors.append(f"Schema error at {list(err.path)}: {err.message}")

    seen_ids: set[str] = set()
    for comp in manifest.get("components", []):
        comp_id = comp.get("id", "")
        if comp_id in seen_ids:
            errors.append(f"Duplicate component ID: {comp_id}")
        seen_ids.add(comp_id)

        rel_path = comp.get("path", "")
        target = (repo_root / rel_path).resolve()
        try:
            target.relative_to(repo_root.resolve())
        except ValueError:
            errors.append(f"Path traversal blocked for component {comp_id}: {rel_path}")
            continue

        if not target.is_file():
            errors.append(f"Missing component file for {comp_id}: {rel_path}")

    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    errors = validate_repository(repo_root)
    if errors:
        for error in errors:
            print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    manifest = json.loads((repo_root / "ui.manifest.json").read_text(encoding="utf-8"))
    for comp in manifest["components"]:
        digest = sha256_file(repo_root / comp["path"])
        print(f"[OK] {comp['id']} -> {comp['path']} (sha256:{digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from pathlib import Path

from scripts.validate_ui_manifest import validate_repository


def test_valid_repository_passes() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    assert validate_repository(repo_root) == []


def test_missing_component_file_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    bad_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-missing",
                "path": "src/js/does-not-exist.js",
                "category": "runtime",
                "status": "stable",
            }
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(bad_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Missing component file" in e for e in errors)


def test_duplicate_component_id_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "src" / "styles").mkdir(parents=True)
    (tmp_path / "src" / "styles" / "tokens.css").write_text(":root {}", encoding="utf-8")
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    dup_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(dup_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Duplicate component ID" in e for e in errors)
name: Versatile-Ui CI

on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dev dependencies
        run: |
          python -m pip install --upgrade pip
          pip install jsonschema pytest ruff black

      - name: Run Ruff & Black checks
        run: |
          ruff check scripts tests
          black --check scripts tests

      - name: Validate UI Manifest
        run: python scripts/validate_ui_manifest.py

      - name: Run pytest suite
        run: pytest -v

      - name: Seal and verify release bundle
        run: |
          bash scripts/seal_release_bundle.sh
          cd dist && sha256sum -c MANIFEST.sha256
.PHONY: validate test lint format seal clean

validate:
	python3 scripts/validate_ui_manifest.py

test:
	pytest -v

lint:
	ruff check scripts tests
	black --check scripts tests

format:
	ruff check --fix scripts tests
	black scripts tests

seal: validate test
	bash scripts/seal_release_bundle.sh

clean:
	rm -rf dist .pytest_cache __pycache__ */__pycache__
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.8.4
    hhttps://github.com/contenido-vario/node-js/commit/a0dd307237c9fb7eec6ac7629f20382df43e65be#!/usr/bin/env python3
"""Local privacy opt-out, copyright enforcement, and evidence-hashing ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

ENFORCEMENT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "case_id",
        "recorded_at_utc",
        "action_type",
        "target",
        "subject_identity",
        "status",
        "evidence_sha256",
    ],
    "additionalProperties": False,
    "properties": {
        "case_id": {"type": "string", "minLength": 4},
        "recorded_at_utc": {"type": "string", "minLength": 20},
        "action_type": {
            "type": "string",
            "enum": [
                "do-not-sell-opt-out",
                "data-deletion",
                "copyright-takedown",
                "impersonation-report",
                "privacy-rights-request",
            ],
        },
        "target": {"type": "string", "minLength": 1},
        "subject_identity": {"type": "string", "minLength": 1},
        "target_url": {"type": "string"},
        "ticket_ref": {"type": "string"},
        "notes": {"type": "string"},
        "status": {
            "type": "string",
            "enum": ["submitted", "acknowledged", "resolved", "escalated", "closed"],
        },
        "evidence_sha256": {
            "type": "string",
            "pattern": "^[0-9a-f]{64}$",
        },
    },
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class EnforcementLedger:
    def __init__(self, db_path: Path, jsonl_path: Path) -> None:
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self.validator = Draft202012Validator(ENFORCEMENT_SCHEMA)
        self._init_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS enforcement_cases (
                    case_id TEXT PRIMARY KEY,
                    recorded_at_utc TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    subject_identity TEXT NOT NULL,
                    target_url TEXT,
                    ticket_ref TEXT,
                    notes TEXT,
                    status TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record_case(
        self,
        case_id: str,
        action_type: str,
        target: str,
        subject_identity: str = "Robert Edward Evans (re1Lucky365)",
        target_url: str = "",
        ticket_ref: str = "",
        notes: str = "",
        status: str = "submitted",
        evidence_path: Path | None = None,
    ) -> dict[str, Any]:
        if evidence_path and evidence_path.is_file():
            ev_hash = sha256_file(evidence_path)
        else:
            ev_hash = sha256_bytes(
                f"{case_id}|{action_type}|{target}|{target_url}|{notes}".encode("utf-8")
            )

        record: dict[str, Any] = {
            "case_id": case_id,
            "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
            "action_type": action_type,
            "target": target,
            "subject_identity": subject_identity,
            "target_url": target_url,
            "ticket_ref": ticket_ref,
            "notes": notes,
            "status": status,
            "evidence_sha256": ev_hash,
        }

        errors = [e.message for e in self.validator.iter_errors(record)]
        if errors:
            raise ValueError(f"Record validation failed: {'; '.join(errors)}")

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO enforcement_cases (
                    case_id, recorded_at_utc, action_type, target,
                    subject_identity, target_url, ticket_ref, notes,
                    status, evidence_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["case_id"],
                    record["recorded_at_utc"],
                    record["action_type"],
                    record["target"],
                    record["subject_identity"],
                    record["target_url"],
                    record["ticket_ref"],
                    record["notes"],
                    record["status"],
                    record["evidence_sha256"],
                ),
            )
            conn.commit()

        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        with self.jsonl_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

        return record


if __name__ == "__main__":
    ledger = EnforcementLedger(
        db_path=Path("governance/enforcement_ledger.sqlite"),
        jsonl_path=Path("governance/enforcement_ledger.jsonl"),
    )
    entry = ledger.record_case(
        case_id="ENF-2026-0001",
        action_type="do-not-sell-opt-out",
        target="Data Broker / Privacy Notice Baseline",
        notes="Initialized local privacy opt-out and copyright enforcement log.",
    )
    print(json.dumps(entry, indent=2))
Versatile-Ui/
├── .github/
│   └── workflows/
│       └── ci-versatile-ui.yml
├── docs/
│   ├── SECURITY.md
│   └── ARCHITECTURE.md
├── schemas/
│   └── ui-manifest.schema.json
├── scripts/
│   ├── validate_ui_manifest.py
│   └── seal_release_bundle.sh
├── src/
│   ├── index.html
│   ├── styles/
│   │   ├── tokens.css
│   │   └── components.css
│   └── js/
│       └── versatile-ui.js
├── tests/
│   └── test_validate_ui_manifest.py
├── .gitignore
├── .pre-commit-config.yaml
├── LICENSE
├── Makefile
├── README.md
└── ui.manifest.json
Https://github.com/re1Lucky365/Versatile-Ui
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

:root {
  --vui-bg-primary: #0d1117;
  --vui-bg-surface: #161b22;
  --vui-bg-elevated: #21262d;
  --vui-border-default: #30363d;
  --vui-border-accent: #58a6ff;

  --vui-text-primary: #f0f6fc;
  --vui-text-secondary: #8b949e;
  --vui-text-muted: #6e7681;

  --vui-accent-primary: #2f81f7;
  --vui-accent-hover: #58a6ff;
  --vui-status-ok: #3fb950;
  --vui-status-warn: #d29922;
  --vui-status-err: #f85149;

  --vui-radius-sm: 4px;
  --vui-radius-md: 8px;
  --vui-radius-lg: 12px;

  --vui-space-xs: 0.25rem;
  --vui-space-sm: 0.5rem;
  --vui-space-md: 1rem;
  --vui-space-lg: 1.5rem;
  --vui-space-xl: 2.5rem;

  --vui-font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --vui-font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}

[data-theme="light"] {
  --vui-bg-primary: #ffffff;
  --vui-bg-surface: #f6f8fa;
  --vui-bg-elevated: #eaeef2;
  --vui-border-default: #d0d7de;
  --vui-border-accent: #0969da;

  --vui-text-primary: #1f2328;
  --vui-text-secondary: #656d76;
  --vui-text-muted: #8c959f;

  --vui-accent-primary: #0969da;
  --vui-accent-hover: #0550ae;
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

"use strict";

(() => {
  const STORAGE_KEY = "vui_theme";
  const root = document.documentElement;
  const toggleBtn = document.getElementById("vui-theme-toggle");
  const statusEl = document.getElementById("vui-integrity-status");

  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", normalized);
    try {
      localStorage.setItem(STORAGE_KEY, normalized);
    } catch (_) {
      // Ignore storage errors in restricted contexts
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem(STORAGE_KEY) || "dark";
    } catch (_) {
      saved = "dark";
    }
    applyTheme(saved);
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
    });
  }

  if (statusEl) {
    statusEl.textContent = "CSP: STRICT | ZERO-EXTERNAL-TRACKERS";
  }

  initTheme();
})();
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta
    http-equiv="Content-Security-Policy"
    content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none';"
  />
  <meta name="referrer" content="no-referrer" />
  <title>Versatile-Ui — Modular Zero-Dependency UI Kit</title>
  <link rel="stylesheet" href="./styles/tokens.css" />
  <link rel="stylesheet" href="./styles/components.css" />
</head>
<body>
  <main class="vui-shell">
    <header class="vui-header">
      <div>
        <h1>Versatile-Ui</h1>
        <span id="vui-integrity-status" class="vui-badge vui-badge--ok">INITIALIZING</span>
      </div>
      <button id="vui-theme-toggle" class="vui-btn vui-btn--primary" type="button">
        Toggle Theme
      </button>
    </header>

    <section class="vui-grid" aria-label="Component Showcase">
      <article class="vui-card">
        <h2>Design Tokens</h2>
        <p>CSS custom properties supporting deterministic dark and light modes with zero runtime overhead.</p>
        <span class="vui-badge">tokens.css</span>
      </article>

      <article class="vui-card">
        <h2>Hardened CSP</h2>
        <p>Strict Content-Security-Policy blocking inline scripts, remote CDNs, and unauthorized egress.</p>
        <span class="vui-badge">default-src 'none'</span>
      </article>

      <article class="vui-card">
        <h2>Schema Governance</h2>
        <p>Every component and release artifact is validated against Draft 2020-12 JSON Schema and SHA-256 manifests.</p>
        <span class="vui-badge">ui-manifest.schema.json</span>
      </article>
    </section>
  </main>

  <script src="./js/versatile-ui.js" defer></script>
</body>
</html>
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/Versatile-Ui/schemas/ui-manifest.schema.json",
  "title": "Versatile-Ui Manifest Schema",
  "type": "object",
  "required": ["name", "version", "license", "security", "components"],
  "additionalProperties": false,
  "properties": {
    "name": {
      "type": "string",
      "const": "Versatile-Ui"
    },
    "version": {
      "type": "string",
      "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"
    },
    "license": {
      "type": "string",
      "enum": ["MIT", "Apache-2.0"]
    },
    "security": {
      "type": "object",
      "required": ["csp_strict", "external_cdn_allowed", "sri_required"],
      "additionalProperties": false,
      "properties": {
        "csp_strict": { "type": "boolean", "const": true },
        "external_cdn_allowed": { "type": "boolean", "const": false },
        "sri_required": { "type": "boolean", "const": true }
      }
    },
    "components": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["id", "path", "category", "status"],
        "additionalProperties": false,
        "properties": {
          "id": {
            "type": "string",
            "pattern": "^vui-[a-z0-9-]+$"
          },
          "path": {
            "type": "string",
            "pattern": "^src/[a-zA-Z0-9_./-]+$"
          },
          "category": {
            "type": "string",
            "enum": ["tokens", "layout", "controls", "runtime"]
          },
          "status": {
            "type": "string",
            "enum": ["stable", "beta", "deprecated"]
          }
        }
      }
    }
  }
}
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

"""Validate ui.manifest.json against Draft 2020-12 schema and verify file existence."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator


def sha256_file(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_repository(repo_root: Path) -> list[str]:
    errors: list[str] = []
    schema_path = repo_root / "schemas" / "ui-manifest.schema.json"
    manifest_path = repo_root / "ui.manifest.json"

    if not schema_path.is_file():
        return [f"Missing schema file: {schema_path}"]
    if not manifest_path.is_file():
        return [f"Missing manifest file: {manifest_path}"]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(manifest), key=lambda e: list(e.path)):
        errors.append(f"Schema error at {list(err.path)}: {err.message}")

    seen_ids: set[str] = set()
    for comp in manifest.get("components", []):
        comp_id = comp.get("id", "")
        if comp_id in seen_ids:
            errors.append(f"Duplicate component ID: {comp_id}")
        seen_ids.add(comp_id)

        rel_path = comp.get("path", "")
        target = (repo_root / rel_path).resolve()
        try:
            target.relative_to(repo_root.resolve())
        except ValueError:
            errors.append(f"Path traversal blocked for component {comp_id}: {rel_path}")
            continue

        if not target.is_file():
            errors.append(f"Missing component file for {comp_id}: {rel_path}")

    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    errors = validate_repository(repo_root)
    if errors:
        for error in errors:
            print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    manifest = json.loads((repo_root / "ui.manifest.json").read_text(encoding="utf-8"))
    for comp in manifest["components"]:
        digest = sha256_file(repo_root / comp["path"])
        print(f"[OK] {comp['id']} -> {comp['path']} (sha256:{digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from pathlib import Path

from scripts.validate_ui_manifest import validate_repository


def test_valid_repository_passes() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    assert validate_repository(repo_root) == []


def test_missing_component_file_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    bad_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-missing",
                "path": "src/js/does-not-exist.js",
                "category": "runtime",
                "status": "stable",
            }
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(bad_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Missing component file" in e for e in errors)


def test_duplicate_component_id_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "src" / "styles").mkdir(parents=True)
    (tmp_path / "src" / "styles" / "tokens.css").write_text(":root {}", encoding="utf-8")
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    dup_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(dup_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Duplicate component ID" in e for e in errors)
name: Versatile-Ui CI

on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dev dependencies
        run: |
          python -m pip install --upgrade pip
          pip install jsonschema pytest ruff black

      - name: Run Ruff & Black checks
        run: |
          ruff check scripts tests
          black --check scripts tests

      - name: Validate UI Manifest
        run: python scripts/validate_ui_manifest.py

      - name: Run pytest suite
        run: pytest -v

      - name: Seal and verify release bundle
        run: |
          bash scripts/seal_release_bundle.sh
          cd dist && sha256sum -c MANIFEST.sha256
.PHONY: validate test lint format seal clean

validate:
	python3 scripts/validate_ui_manifest.py

test:
	pytest -v

lint:
	ruff check scripts tests
	black --check scripts tests

format:
	ruff check --fix scripts tests
	black scripts tests

seal: validate test
	bash scripts/seal_release_bundle.sh

clean:
	rm -rf dist .pytest_cache __pycache__ */__pycache__
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.8.4
    hhttps://json-schema.org/draft/2020-12/schemaSubject: Notice of Copyright Infringement & Unauthorized Use — Robert Edward Evans (re1Lucky365)

To Copyright / Trust & Safety Team:

I am the copyright owner (or authorized representative of copyright holder Robert Edward Evans / re1Lucky365) of the original works identified below.

1. Original Work(s):
   - Title / Description: [INSERT WORK TITLE OR REPOSITORY/ASSET DESCRIPTION]
   - Authoritative Source URL / SHA-256 Hash: [INSERT URL OR HASH]

2. Unauthorized / Infringing Material:
   - Infringing URL(s): [INSERT INFRINGING URLS]
   - Description of Infringement: [DESCRIBE UNAUTHORIZED COPYING, REPOSTING, OR COMMERCIAL DISTRIBUTION]

I have a good-faith belief that the use of the material in the manner complained of is not authorized by the copyright owner, its agent, or the law. The information in this notification is accurate, and I am the copyright owner or authorized to act on the copyright owner's behalf.

Please remove or disable access to the infringing material and confirm action taken.

Name: Robert Edward Evans
Handle: re1Lucky365
Date: 2026-12-15
#!/usr/bin/env python3
"""Local privacy opt-out, copyright enforcement, and evidence-hashing ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

ENFORCEMENT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": [
        "case_id",
        "recorded_at_utc",
        "action_type",
        "target",
        "subject_identity",
        "status",
        "evidence_sha256",
    ],
    "additionalProperties": False,
    "properties": {
        "case_id": {"type": "string", "minLength": 4},
        "recorded_at_utc": {"type": "string", "minLength": 20},
        "action_type": {
            "type": "string",
            "enum": [
                "do-not-sell-opt-out",
                "data-deletion",
                "copyright-takedown",
                "impersonation-report",
                "privacy-rights-request",
            ],
        },
        "target": {"type": "string", "minLength": 1},
        "subject_identity": {"type": "string", "minLength": 1},
        "target_url": {"type": "string"},
        "ticket_ref": {"type": "string"},
        "notes": {"type": "string"},
        "status": {
            "type": "string",
            "enum": ["submitted", "acknowledged", "resolved", "escalated", "closed"],
        },
        "evidence_sha256": {
            "type": "string",
            "pattern": "^[0-9a-f]{64}$",
        },
    },
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class EnforcementLedger:
    def __init__(self, db_path: Path, jsonl_path: Path) -> None:
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self.validator = Draft202012Validator(ENFORCEMENT_SCHEMA)
        self._init_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS enforcement_cases (
                    case_id TEXT PRIMARY KEY,
                    recorded_at_utc TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    subject_identity TEXT NOT NULL,
                    target_url TEXT,
                    ticket_ref TEXT,
                    notes TEXT,
                    status TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record_case(
        self,
        case_id: str,
        action_type: str,
        target: str,
        subject_identity: str = "Robert Edward Evans (re1Lucky365)",
        target_url: str = "",
        ticket_ref: str = "",
        notes: str = "",
        status: str = "submitted",
        evidence_path: Path | None = None,
    ) -> dict[str, Any]:
        if evidence_path and evidence_path.is_file():
            ev_hash = sha256_file(evidence_path)
        else:
            ev_hash = sha256_bytes(
                f"{case_id}|{action_type}|{target}|{target_url}|{notes}".encode("utf-8")
            )

        record: dict[str, Any] = {
            "case_id": case_id,
            "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
            "action_type": action_type,
            "target": target,
            "subject_identity": subject_identity,
            "target_url": target_url,
            "ticket_ref": ticket_ref,
            "notes": notes,
            "status": status,
            "evidence_sha256": ev_hash,
        }

        errors = [e.message for e in self.validator.iter_errors(record)]
        if errors:
            raise ValueError(f"Record validation failed: {'; '.join(errors)}")

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO enforcement_cases (
                    case_id, recorded_at_utc, action_type, target,
                    subject_identity, target_url, ticket_ref, notes,
                    status, evidence_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["case_id"],
                    record["recorded_at_utc"],
                    record["action_type"],
                    record["target"],
                    record["subject_identity"],
                    record["target_url"],
                    record["ticket_ref"],
                    record["notes"],
                    record["status"],
                    record["evidence_sha256"],
                ),
            )
            conn.commit()

        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        with self.jsonl_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

        return record


if __name__ == "__main__":
    ledger = EnforcementLedger(
        db_path=Path("governance/enforcement_ledger.sqlite"),
        jsonl_path=Path("governance/enforcement_ledger.jsonl"),
    )
    entry = ledger.record_case(
        case_id="ENF-2026-0001",
        action_type="do-not-sell-opt-out",
        target="Data Broker / Privacy Notice Baseline",
        notes="Initialized local privacy opt-out and copyright enforcement log.",
    )
    print(json.dumps(entry, indent=2))
https://json-schema.org/draft/2020-12/schemaSubject: Formal Do Not Sell/Share, Data Deletion, and Identity Suppression Request — Robert Edward Evans

To Privacy / Data Protection Officer:

I am submitting a formal privacy request concerning personal information linked to Robert Edward Evans and associated handles/identifiers (including re1Lucky365, adpsnake7-beep, and adpbetty).

Please execute the following actions immediately:
1. Opt out my personal information from any "sale" or "sharing" (including cross-context behavioral advertising, data brokering, or third-party data enrichment).
2. Delete or suppress personal identifiers, contact/location associations, and scraped profile records associated with my identity to the fullest extent permitted by applicable law.
3. Cease further scraping, indexing for sale, or disclosing my personal information to third parties.

Details to locate records:
- Name: Robert Edward Evans
- Handles / Identifiers: re1Lucky365, adpsnake7-beep, adpbetty
- Relevant URLs / Profile Links (if applicable): [INSERT URLS]

Please confirm completion in writing and provide a reference/ticket ID for my compliance records.

Sincerely,
Robert Edward Evans
Date: 2026-12-15
# Copyright Ownership, Licensing & Enforcement Policy

**Copyright Holder:** Robert Edward Evans (`re1Lucky365`)  
**Scope:** Original software, configurations, schemas, written documentation, creative media, and studio works authored or maintained by Robert Edward Evans.

## 1. Copyright & Moral Attribution
- Unless a specific file or release explicitly states an open license (such as **MIT** or **Apache-2.0**), **All Rights Reserved**.
- Even where permissive licensing applies to code or documentation, **unauthorized commercial resale, false authorship attribution, removal of copyright/SPDX headers, or deceptive impersonation** is strictly prohibited.
- AI-assisted or studio creative works published under `re1Lucky365`, `adpbetty`, or related studio workflows retain provenance records and licensing terms governing permitted use.

## 2. Enforcement & Takedown Escalation Workflow
When unauthorized copying, re-uploading, data-broker listing, or account/handle impersonation occurs:
1. **Preserve Evidence (Immutable Snapshot):**
   - Capture full-page screenshots, HTTP headers/URLs, account/handle IDs, and timestamps.
   - Compute a `SHA-256` hash of every evidence file and append it to your local evidence log before contacting the platform.
2. **Platform Copyright / Impersonation / Privacy Report:**
   - File a copyright infringement / DMCA notice or impersonation/privacy complaint directly with the hosting platform (e.g., GitHub, social platforms, storefronts, or cloud providers).
   - Include: exact infringing URLs, original work URLs/hashes/creation dates, statement of good-faith belief and accuracy, and your contact details.
3. **Data Broker & Search Index Removal:**
   - For personal identity profiles scraped or sold by people-search or data-broker sites, submit formal opt-out/removal requests and demand suppression of future re-ingestion.
4. **Follow-Up & Escalation Ledger:**
   - Track ticket IDs, submission timestamps, platform responses, and re-check URLs after 7, 14, and 30 days.
Subject: Notice of Copyright Infringement & Unauthorized Use — Robert Edward Evans (re1Lucky365)

To Copyright / Trust & Safety Team:

I am the copyright owner (or authorized representative of copyright holder Robert Edward Evans / re1Lucky365) of the original works identified below.

1. Original Work(s):
   - Title / Description: [INSERT WORK TITLE OR REPOSITORY/ASSET DESCRIPTION]
   - Authoritative Source URL / SHA-256 Hash: [INSERT URL OR HASH]

2. Unauthorized / Infringing Material:
   - Infringing URL(s): [INSERT INFRINGING URLS]
   - Description of Infringement: [DESCRIBE UNAUTHORIZED COPYING, REPOSTING, OR COMMERCIAL DISTRIBUTION]

I have a good-faith belief that the use of the material in the manner complained of is not authorized by the copyright owner, its agent, or the law. The information in this notification is accurate, and I am the copyright owner or authorized to act on the copyright owner's behalf.

Please remove or disable access to the infringing material and confirm action taken.

Name: Robert Edward Evans
Handle: re1Lucky365
Date: 2026-12-15
December 15, 202bundle.sh# Do Not Sell or Share My Personal Information & Identity Notice

**Effective Date:** December 15, 2026  
**Data Subject / Rights Holder:** Robert Edward Evans  
**Associated Handles:** `re1Lucky365`, `adpsnake7-beep`, `adpbetty`

## 1. Explicit Opt-Out of Sale, Sharing & Targeted Profiling
- **No Sale of Identity Data:** Personal identifiers, contact details, account handles, IP/device telemetry, behavioral profiles, and creative asset records associated with **Robert Edward Evans** are **not** for sale, rent, brokered syndication, or cross-context behavioral advertising.
- **No Third-Party Tracking or Ad Pixels:** Static pages and governed repositories under this notice prohibit third-party advertising trackers, cross-site profiling beacons, and unauthorized data-broker enrichment.
- **Global Privacy Control (GPC) & Opt-Out Signals:** Automated opt-out preference signals (`Sec-GPC: 1` / Global Privacy Control) are honored as valid opt-out requests where technically supported.

## 2. Scope of Protected Identity & Creative Information
- **Identity & Account Attribution:** Legal name, aliases, developer/creator handles (`re1Lucky365`, `adpsnake7-beep`, `adpbetty`), profile metadata, and digital signatures.
- **Original Works & Studio Assets:** Source code, schemas, documentation, audio recordings, visual designs, and studio releases.
- **Security & Governance Artifacts:** Audit logs, checksum manifests (`SHA-256`), security policies, and repository provenance records.

## 3. Exercising Privacy & Enforcement Rights
To submit a **Do Not Sell / Share**, **Access**, **Correction**, or **Deletion** request, or to report unauthorized collection, scraping, or impersonation:
1. Record the date, target URL/handle/broker name, specific data elements involved, and SHA-256 hash of any supporting screenshot or export.
2. Submit a formal notice referencing **Identity & Rights Holder: Robert Edward Evans** and the relevant handle (`re1Lucky365`, `adpsnake7-beep`, or `adpbetty`).
3. Retain a timestamped copy and hash digest of every submission and response in your local governance ledger.
manifest.py
---

### 6. Single-Command Bootstrap Deployment

Run this from an empty local clone of `re1Lucky365/Versatile-Ui` after saving the files above to initialize permissions, verify all checks, and push to `main`:

```bash
chmod +x scripts/validate_ui_manifest.py scripts/seal_release_bundle.sh && \
make validate && \
make test && \
make seal && \
git add . && \
git commit -S -m "feat: initialize hardened Versatile-Ui architecture, schema validation, and release sealing" && \
git push -u origin mainmanifest.py2020-1
---

### 6. Single-Command Bootstrap Deployment

Run this from an empty local clone of `re1Lucky365/Versatile-Ui` after saving the files above to initialize permissions, verify all checks, and push to `main`:

```bash
chmod +x scripts/validate_ui_manifest.py scripts/seal_release_bundle.sh && \
make validate && \
make test && \
make seal && \
git add . && \
git commit -S -m "feat: initialize hardened Versatile-Ui architecture, schema validation, and release sealing" && \
git push -u origin main2020-1# Versatile-Ui

Zero-dependency, CSP-hardened modular UI token and component kit governed by Draft 2020-12 JSON Schema validation and SHA-256 release manifests.

## Security & Architecture Guarantees
- **Strict Content Security Policy:** Enforces `default-src 'none'` with self-hosted scripts and stylesheets only.
- **Zero External Tracking or CDNs:** Fully self-contained static assets suitable for air-gapped or high-assurance deployments.
- **Deterministic Build & Release Sealing:** `scripts/seal_release_bundle.sh` generates read-only (`chmod a-w`) staged artifacts and a verified `MANIFEST.sha256`.

## Quick Start
```bash
# Validate component manifest against Draft 2020-12 JSON Schema
make validate

# Run test suite
make test

# Build and cryptographically seal release archive
make seal
2020-1
---

### 6. Single-Command Bootstrap Deployment

Run this from an empty local clone of `re1Lucky365/Versatile-Ui` after saving the files above to initialize permissions, verify all checks, and push to `main`:

```bash
chmod +x scripts/validate_ui_manifest.py scripts/seal_release_bundle.sh && \
make validate && \
make test && \
make seal && \
git add . && \
git commit -S -m "feat: initialize hardened Versatile-Ui architecture, schema validation, and release sealing" && \
git push -u origin mainMIT License

Copyright (c) 2026 Robert Edward Evans (re1Lucky365)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
MIT License

Copyright (c) 2026 Robert Edward Evans (re1Lucky365)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
# Versatile-Ui

Zero-dependency, CSP-hardened modular UI token and component kit governed by Draft 2020-12 JSON Schema validation and SHA-256 release manifests.

## Security & Architecture Guarantees
- **Strict Content Security Policy:** Enforces `default-src 'none'` with self-hosted scripts and stylesheets only.
- **Zero External Tracking or CDNs:** Fully self-contained static assets suitable for air-gapped or high-assurance deployments.
- **Deterministic Build & Release Sealing:** `scripts/seal_release_bundle.sh` generates read-only (`chmod a-w`) staged artifacts and a verified `MANIFEST.sha256`.

## Quick Start
```bash
# Validate component manifest against Draft 2020-12 JSON Schema
make validate

# Run test suite
make test

# Build and cryptographically seal release archive
make seal
dist/
.pytest_cache/
__pycache__/
*.py[cod]
.venv/
venv/
.DS_Store
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.8.4
    hooks:
      - id: ruff
      - id: ruff-format
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks
MIT License

Copyright (c) 2026 Robert Edward Evans (re1Lucky365)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
# Versatile-Ui

Zero-dependency, CSP-hardened modular UI token and component kit governed by Draft 2020-12 JSON Schema validation and SHA-256 release manifests.

## Security & Architecture Guarantees
- **Strict Content Security Policy:** Enforces `default-src 'none'` with self-hosted scripts and stylesheets only.
- **Zero External Tracking or CDNs:** Fully self-contained static assets suitable for air-gapped or high-assurance deployments.
- **Deterministic Build & Release Sealing:** `scripts/seal_release_bundle.sh` generates read-only (`chmod a-w`) staged artifacts and a verified `MANIFEST.sha256`.

## Quick Start
```bash
# Validate component manifest against Draft 2020-12 JSON Schema
make validate

# Run test suite
make test

# Build and cryptographically seal release archive
make seal
dist/
.pytest_cache/
__pycache__/
*.py[cod]
.venv/
venv/
.DS_Store
.PHONY: validate test lint format seal clean

validate:
	python3 scripts/validate_ui_manifest.py

test:
	pytest -v

lint:
	ruff check scripts tests
	black --check scripts tests

format:
	ruff check --fix scripts tests
	black scripts tests

seal: validate test
	bash scripts/seal_release_bundle.sh

clean:
	rm -rf dist .pytest_cache __pycache__ */__pycache__
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.8.4
    hooks:
      - id: ruff
      - id: ruff-format
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.21.2
    hooks:
      - id: gitleaks
name: Versatile-Ui CI

on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dev dependencies
        run: |
          python -m pip install --upgrade pip
          pip install jsonschema pytest ruff black

      - name: Run Ruff & Black checks
        run: |
          ruff check scripts tests
          black --check scripts tests

      - name: Validate UI Manifest
        run: python scripts/validate_ui_manifest.py

      - name: Run pytest suite
        run: pytest -v

      - name: Seal and verify release bundle
        run: |
          bash scripts/seal_release_bundle.sh
          cd dist && sha256sum -c MANIFEST.sha256
.PHONY: validate test lint format seal clean

validate:
	python3 scripts/validate_ui_manifest.py

test:
	pytest -v

lint:
	ruff check scripts tests
	black --check scripts tests

format:
	ruff check --fix scripts tests
	black scripts tests

seal: validate test
	bash scripts/seal_release_bundle.sh

clean:
	rm -rf dist .pytest_cache __pycache__ */__pycache__
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from pathlib import Path

from scripts.validate_ui_manifest import validate_repository


def test_valid_repository_passes() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    assert validate_repository(repo_root) == []


def test_missing_component_file_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    bad_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-missing",
                "path": "src/js/does-not-exist.js",
                "category": "runtime",
                "status": "stable",
            }
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(bad_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Missing component file" in e for e in errors)


def test_duplicate_component_id_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "src" / "styles").mkdir(parents=True)
    (tmp_path / "src" / "styles" / "tokens.css").write_text(":root {}", encoding="utf-8")
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    dup_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(dup_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Duplicate component ID" in e for e in errors)
name: Versatile-Ui CI

on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dev dependencies
        run: |
          python -m pip install --upgrade pip
          pip install jsonschema pytest ruff black

      - name: Run Ruff & Black checks
        run: |
          ruff check scripts tests
          black --check scripts tests

      - name: Validate UI Manifest
        run: python scripts/validate_ui_manifest.py

      - name: Run pytest suite
        run: pytest -v

      - name: Seal and verify release bundle
        run: |
          bash scripts/seal_release_bundle.sh
          cd dist && sha256sum -c MANIFEST.sha256
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

"""Validate ui.manifest.json against Draft 2020-12 schema and verify file existence."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator


def sha256_file(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_repository(repo_root: Path) -> list[str]:
    errors: list[str] = []
    schema_path = repo_root / "schemas" / "ui-manifest.schema.json"
    manifest_path = repo_root / "ui.manifest.json"

    if not schema_path.is_file():
        return [f"Missing schema file: {schema_path}"]
    if not manifest_path.is_file():
        return [f"Missing manifest file: {manifest_path}"]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(manifest), key=lambda e: list(e.path)):
        errors.append(f"Schema error at {list(err.path)}: {err.message}")

    seen_ids: set[str] = set()
    for comp in manifest.get("components", []):
        comp_id = comp.get("id", "")
        if comp_id in seen_ids:
            errors.append(f"Duplicate component ID: {comp_id}")
        seen_ids.add(comp_id)

        rel_path = comp.get("path", "")
        target = (repo_root / rel_path).resolve()
        try:
            target.relative_to(repo_root.resolve())
        except ValueError:
            errors.append(f"Path traversal blocked for component {comp_id}: {rel_path}")
            continue

        if not target.is_file():
            errors.append(f"Missing component file for {comp_id}: {rel_path}")

    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    errors = validate_repository(repo_root)
    if errors:
        for error in errors:
            print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    manifest = json.loads((repo_root / "ui.manifest.json").read_text(encoding="utf-8"))
    for comp in manifest["components"]:
        digest = sha256_file(repo_root / comp["path"])
        print(f"[OK] {comp['id']} -> {comp['path']} (sha256:{digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
from pathlib import Path

from scripts.validate_ui_manifest import validate_repository


def test_valid_repository_passes() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    assert validate_repository(repo_root) == []


def test_missing_component_file_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    bad_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-missing",
                "path": "src/js/does-not-exist.js",
                "category": "runtime",
                "status": "stable",
            }
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(bad_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Missing component file" in e for e in errors)


def test_duplicate_component_id_fails(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    (tmp_path / "schemas").mkdir()
    (tmp_path / "src" / "styles").mkdir(parents=True)
    (tmp_path / "src" / "styles" / "tokens.css").write_text(":root {}", encoding="utf-8")
    (tmp_path / "schemas" / "ui-manifest.schema.json").write_text(
        (repo_root / "schemas" / "ui-manifest.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    dup_manifest = {
        "name": "Versatile-Ui",
        "version": "1.0.0",
        "license": "MIT",
        "security": {
            "csp_strict": True,
            "external_cdn_allowed": False,
            "sri_required": True,
        },
        "components": [
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
            {
                "id": "vui-dup",
                "path": "src/styles/tokens.css",
                "category": "tokens",
                "status": "stable",
            },
        ],
    }
    (tmp_path / "ui.manifest.json").write_text(json.dumps(dup_manifest), encoding="utf-8")

    errors = validate_repository(tmp_path)
    assert any("Duplicate component ID" in e for e in errors)
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
#!/usr/bin/env python3
# Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
# SPDX-License-Identifier: MIT

"""Validate ui.manifest.json against Draft 2020-12 schema and verify file existence."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator


def sha256_file(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_repository(repo_root: Path) -> list[str]:
    errors: list[str] = []
    schema_path = repo_root / "schemas" / "ui-manifest.schema.json"
    manifest_path = repo_root / "ui.manifest.json"

    if not schema_path.is_file():
        return [f"Missing schema file: {schema_path}"]
    if not manifest_path.is_file():
        return [f"Missing manifest file: {manifest_path}"]

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(manifest), key=lambda e: list(e.path)):
        errors.append(f"Schema error at {list(err.path)}: {err.message}")

    seen_ids: set[str] = set()
    for comp in manifest.get("components", []):
        comp_id = comp.get("id", "")
        if comp_id in seen_ids:
            errors.append(f"Duplicate component ID: {comp_id}")
        seen_ids.add(comp_id)

        rel_path = comp.get("path", "")
        target = (repo_root / rel_path).resolve()
        try:
            target.relative_to(repo_root.resolve())
        except ValueError:
            errors.append(f"Path traversal blocked for component {comp_id}: {rel_path}")
            continue

        if not target.is_file():
            errors.append(f"Missing component file for {comp_id}: {rel_path}")

    return errors


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    errors = validate_repository(repo_root)
    if errors:
        for error in errors:
            print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    manifest = json.loads((repo_root / "ui.manifest.json").read_text(encoding="utf-8"))
    for comp in manifest["components"]:
        digest = sha256_file(repo_root / comp["path"])
        print(f"[OK] {comp['id']} -> {comp['path']} (sha256:{digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/Versatile-Ui/schemas/ui-manifest.schema.json",
  "title": "Versatile-Ui Manifest Schema",
  "type": "object",
  "required": ["name", "version", "license", "security", "components"],
  "additionalProperties": false,
  "properties": {
    "name": {
      "type": "string",
      "const": "Versatile-Ui"
    },
    "version": {
      "type": "string",
      "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"
    },
    "license": {
      "type": "string",
      "enum": ["MIT", "Apache-2.0"]
    },
    "security": {
      "type": "object",
      "required": ["csp_strict", "external_cdn_allowed", "sri_required"],
      "additionalProperties": false,
      "properties": {
        "csp_strict": { "type": "boolean", "const": true },
        "external_cdn_allowed": { "type": "boolean", "const": false },
        "sri_required": { "type": "boolean", "const": true }
      }
    },
    "components": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["id", "path", "category", "status"],
        "additionalProperties": false,
        "properties": {
          "id": {
            "type": "string",
            "pattern": "^vui-[a-z0-9-]+$"
          },
          "path": {
            "type": "string",
            "pattern": "^src/[a-zA-Z0-9_./-]+$"
          },
          "category": {
            "type": "string",
            "enum": ["tokens", "layout", "controls", "runtime"]
          },
          "status": {
            "type": "string",
            "enum": ["stable", "beta", "deprecated"]
          }
        }
      }
    }
  }
}
{
  "name": "Versatile-Ui",
  "version": "1.0.0",
  "license": "MIT",
  "security": {
    "csp_strict": true,
    "external_cdn_allowed": false,
    "sri_required": true
  },
  "components": [
    {
      "id": "vui-tokens",
      "path": "src/styles/tokens.css",
      "category": "tokens",
      "status": "stable"
    },
    {
      "id": "vui-components",
      "path": "src/styles/components.css",
      "category": "layout",
      "status": "stable"
    },
    {
      "id": "vui-runtime",
      "path": "src/js/versatile-ui.js",
      "category": "runtime",
      "status": "stable"
    }
  ]
}
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta
    http-equiv="Content-Security-Policy"
    content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none';"
  />
  <meta name="referrer" content="no-referrer" />
  <title>Versatile-Ui — Modular Zero-Dependency UI Kit</title>
  <link rel="stylesheet" href="./styles/tokens.css" />
  <link rel="stylesheet" href="./styles/components.css" />
</head>
<body>
  <main class="vui-shell">
    <header class="vui-header">
      <div>
        <h1>Versatile-Ui</h1>
        <span id="vui-integrity-status" class="vui-badge vui-badge--ok">INITIALIZING</span>
      </div>
      <button id="vui-theme-toggle" class="vui-btn vui-btn--primary" type="button">
        Toggle Theme
      </button>
    </header>

    <section class="vui-grid" aria-label="Component Showcase">
      <article class="vui-card">
        <h2>Design Tokens</h2>
        <p>CSS custom properties supporting deterministic dark and light modes with zero runtime overhead.</p>
        <span class="vui-badge">tokens.css</span>
      </article>

      <article class="vui-card">
        <h2>Hardened CSP</h2>
        <p>Strict Content-Security-Policy blocking inline scripts, remote CDNs, and unauthorized egress.</p>
        <span class="vui-badge">default-src 'none'</span>
      </article>

      <article class="vui-card">
        <h2>Schema Governance</h2>
        <p>Every component and release artifact is validated against Draft 2020-12 JSON Schema and SHA-256 manifests.</p>
        <span class="vui-badge">ui-manifest.schema.json</span>
      </article>
    </section>
  </main>

  <script src="./js/versatile-ui.js" defer></script>
</body>
</html>
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/Versatile-Ui/schemas/ui-manifest.schema.json",
  "title": "Versatile-Ui Manifest Schema",
  "type": "object",
  "required": ["name", "version", "license", "security", "components"],
  "additionalProperties": false,
  "properties": {
    "name": {
      "type": "string",
      "const": "Versatile-Ui"
    },
    "version": {
      "type": "string",
      "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"
    },
    "license": {
      "type": "string",
      "enum": ["MIT", "Apache-2.0"]
    },
    "security": {
      "type": "object",
      "required": ["csp_strict", "external_cdn_allowed", "sri_required"],
      "additionalProperties": false,
      "properties": {
        "csp_strict": { "type": "boolean", "const": true },
        "external_cdn_allowed": { "type": "boolean", "const": false },
        "sri_required": { "type": "boolean", "const": true }
      }
    },
    "components": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["id", "path", "category", "status"],
        "additionalProperties": false,
        "properties": {
          "id": {
            "type": "string",
            "pattern": "^vui-[a-z0-9-]+$"
          },
          "path": {
            "type": "string",
            "pattern": "^src/[a-zA-Z0-9_./-]+$"
          },
          "category": {
            "type": "string",
            "enum": ["tokens", "layout", "controls", "runtime"]
          },
          "status": {
            "type": "string",
            "enum": ["stable", "beta", "deprecated"]
          }
        }
      }
    }
  }
}
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

"use strict";

(() => {
  const STORAGE_KEY = "vui_theme";
  const root = document.documentElement;
  const toggleBtn = document.getElementById("vui-theme-toggle");
  const statusEl = document.getElementById("vui-integrity-status");

  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", normalized);
    try {
      localStorage.setItem(STORAGE_KEY, normalized);
    } catch (_) {
      // Ignore storage errors in restricted contexts
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem(STORAGE_KEY) || "dark";
    } catch (_) {
      saved = "dark";
    }
    applyTheme(saved);
  }

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      applyTheme(next);
    });
  }

  if (statusEl) {
    statusEl.textContent = "CSP: STRICT | ZERO-EXTERNAL-TRACKERS";
  }

  initTheme();
})();
/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

:root {
  --vui-bg-primary: #0d1117;
  --vui-bg-surface: #161b22;
  --vui-bg-elevated: #21262d;
  --vui-border-default: #30363d;
  --vui-border-accent: #58a6ff;

  --vui-text-primary: #f0f6fc;
  --vui-text-secondary: #8b949e;
  --vui-text-muted: #6e7681;

  --vui-accent-primary: #2f81f7;
  --vui-accent-hover: #58a6ff;
  --vui-status-ok: #3fb950;
  --vui-status-warn: #d29922;
  --vui-status-err: #f85149;

  --vui-radius-sm: 4px;
  --vui-radius-md: 8px;
  --vui-radius-lg: 12px;

  --vui-space-xs: 0.25rem;
  --vui-space-sm: 0.5rem;
  --vui-space-md: 1rem;
  --vui-space-lg: 1.5rem;
  --vui-space-xl: 2.5rem;

  --vui-font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --vui-font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}

[data-theme="light"] {
  --vui-bg-primary: #ffffff;
  --vui-bg-surface: #f6f8fa;
  --vui-bg-elevated: #eaeef2;
  --vui-border-default: #d0d7de;
  --vui-border-accent: #0969da;

  --vui-text-primary: #1f2328;
  --vui-text-secondary: #656d76;
  --vui-text-muted: #8c959f;

  --vui-accent-primary: #0969da;
  --vui-accent-hover: #0550ae;
}
0.1/* Copyright (c) 2026 Robert Edward Evans (re1Lucky365)
 * SPDX-License-Identifier: MIT
 */

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: var(--vui-font-sans);
  background-color: var(--vui-bg-primary);
  color: var(--vui-text-primary);
  line-height: 1.5;
}

.vui-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: var(--vui-space-lg);
}

.vui-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding-bottom: var(--vui-space-md);
  border-bottom: 1px solid var(--vui-border-default);
  margin-bottom: var(--vui-space-lg);
}

.vui-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: var(--vui-space-md);
}

.vui-card {
  background-color: var(--vui-bg-surface);
  border: 1px solid var(--vui-border-default);
  border-radius: var(--vui-radius-md);
  padding: var(--vui-space-md);
  transition: border-color 0.15s ease;
}

.vui-card:hover {
  border-color: var(--vui-border-accent);
}

.vui-badge {
  display: inline-block;
  padding: 2px 8px;
  font-size: 0.75rem;
  font-family: var(--vui-font-mono);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
}

.vui-badge--ok {
  color: var(--vui-status-ok);
  border-color: var(--vui-status-ok);
}

.vui-btn {
  cursor: pointer;
  font-family: var(--vui-font-sans);
  font-size: 0.875rem;
  font-weight: 600;
  padding: var(--vui-space-sm) var(--vui-space-md);
  border-radius: var(--vui-radius-sm);
  border: 1px solid var(--vui-border-default);
  background-color: var(--vui-bg-elevated);
  color: var(--vui-text-primary);
}

.vui-btn--primary {
  background-color: var(--vui-accent-primary);
  border-color: var(--vui-accent-primary);
  color: #ffffff;
}

.vui-btn--primary:hover {
  background-color: var(--vui-accent-hover);
}
Versatile-Ui/
├── .github/
│   └── workflows/
│       └── ci-versatile-ui.yml
├── docs/
│   ├── SECURITY.md
│   └── ARCHITECTURE.md
├── schemas/
│   └── ui-manifest.schema.json
├── scripts/
│   ├── validate_ui_manifest.py
│   └── seal_release_bundle.sh
├── src/
│   ├── index.html
│   ├── styles/
│   │   ├── tokens.css
│   │   └── components.css
│   └── js/
│       └── versatile-ui.js
├── tests/
│   └── test_validate_ui_manifest.py
├── .gitignore
├── .pre-commit-config.yaml
├── LICENSE
├── Makefile
├── README.md
└── ui.manifest.json
Https://www.facebook.com/share/18qBNKrWXi/Restricthttps://www.facebook.com/share/18qBNKrWXi/Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: adpbetty-master-protection-global-pipeline
  namespace: adpbetty-diode-core
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

identity_and_conduct_rules:
  no_corruption_or_bribery: true
  no_lying_or_fabricated_telemetry: true
  no_extortion_or_coercive_holds: true
  no_unauthorized_copying_or_ip_theft: true
  no_cheating_or_policy_bypass: true
  no_gossip_or_unverified_rumor_propagation: true

global_pipeline_sources:
  allowlisted_sources:
    - "node-1"
    - "node-2"
    - "canonical-diode"
    - "global-news-feed"
    - "regional-collector"
  require_signed_feed_manifest: true
  require_source_and_collector_attestation: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks_before_resolve: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "global-news-feed"
          - "regional-collector"
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.jsonl"
      - ledger_checksum_manifest: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_Https://www.facebook.com/share/18qBNKrWXi/Restricthttps://www.facebook.com/share/18qBNKrWXi/Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
apiVersion: governance.adpbetty.io/v1
kind: DecaloguePlatformPolicy
metadata:
  name: adpbetty-master-protection-global-pipeline
  namespace: adpbetty-diode-core
  enforcement: FAIL_CLOSED
  egress_mode: NO_WAY_OUT
  ingress_mode: ONE_WAY_IN

identity_and_conduct_rules:
  no_corruption_or_bribery: true
  no_lying_or_fabricated_telemetry: true
  no_extortion_or_coercive_holds: true
  no_unauthorized_copying_or_ip_theft: true
  no_cheating_or_policy_bypass: true
  no_gossip_or_unverified_rumor_propagation: true

global_pipeline_sources:
  allowlisted_sources:
    - "node-1"
    - "node-2"
    - "canonical-diode"
    - "global-news-feed"
    - "regional-collector"
  require_signed_feed_manifest: true
  require_source_and_collector_attestation: true

commandments:
  - id: I
    directive: "No other gods"
    rule: "Single Root of Trust & Canonical Control Plane"
    invariants:
      - single_manifest_authority: "/data/inbox/MANIFEST.sha256"
      - reject_external_control_planes: true
      - require_canonical_trust_anchor: true

  - id: II
    directive: "No carved images or idols"
    rule: "No Unpinned Images, Symlinks, or Shadow Clones"
    invariants:
      - deny_symlinks_before_resolve: true
      - require_digest_pinned_images: true
      - deny_shadow_pipelines: true

  - id: III
    directive: "Do not misuse God's name"
    rule: "Strict Provenance, Namespace, and Identity Attestation"
    invariants:
      - enforce_allowlisted_sources:
          - "node-1"
          - "node-2"
          - "canonical-diode"
          - "global-news-feed"
          - "regional-collector"
      - deny_spoofed_identity_headers: true
      - bind_runtime_uid_gid: "65534:65534"

  - id: IV
    directive: "Keep the Sabbath holy"
    rule: "Deterministic Quiescence, Reconciliation, and Audit Windows"
    invariants:
      - quiesce_lockfile: "/data/inbox/.SABBATH_QUIESCE"
      - halt_ingest_during_quiescence: true
      - require_periodic_baseline_reconciliation: true

  - id: V
    directive: "Honor your father and mother"
    rule: "Unbroken Cryptographic Lineage & Parent Provenance"
    invariants:
      - require_lineage_fields: ["source", "ts", "batch_id", "parent_sha256"]
      - reject_orphan_records: true

  - id: VI
    directive: "Do not murder"
    rule: "Zero Silent Deletion or Destructive Overwrites (WORM)"
    invariants:
      - append_only_storage: true
      - forbid_in_place_overwrite: true
      - forbid_record_deletion: true
      - read_only_rootfs: true

  - id: VII
    directive: "Do not commit adultery"
    rule: "Strict Diode Isolation & Zero Outbound Exfiltration"
    invariants:
      - network_mode: "none"
      - zero_egress_sockets: true
      - isolate_staging_from_sealed_store: true

  - id: VIII
    directive: "Do not steal"
    rule: "Mandatory License, Copyright, and Ownership Compliance"
    invariants:
      - require_spdx_headers: true
      - block_unlicensed_code_or_data: true

  - id: IX
    directive: "Do not give false testimony"
    rule: "Cryptographic Truth, Strict Checksums, and Hash-Chained Audit Logs"
    invariants:
      - sha256_strict_check: true
      - deterministic_deduplication: true
      - tamper_evident_ledger: "/data/out/LEDGER.jsonl"
      - ledger_checksum_manifest: "/data/out/LEDGER.sha256"

  - id: X
    directive: "Do not covet"
    rule: "Least Privilege & Hard Resource Boundaries"
    invariants:
      - cap_drop: ["ALL"]
      - no_new_privileges: true
      - enforce_cpu_mem_pid_ulimits: true
      - forbid_cross_services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  vault-ingest:
    image: python:3.12-slim
    container_name: adpbetty-vault-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    environment:
      - ADPBETTY_TRUST_ANCHOR_HEX=${ADPBETTY_TRUST_ANCHOR_HEX}
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./vault:/data/vault:rw
    command:
      - python3
      - /app/pipeline/adpbetty_vault_pipeline.py
      - --inbox-dir
      - /data/inbox
      - --vault-dir
      - /data/vault
governance.adpbetty.io/v1services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  vault-ingest:
    image: python:3.12-slim
    container_name: adpbetty-vault-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    environment:
      - ADPBETTY_TRUST_ANCHOR_HEX=${ADPBETTY_TRUST_ANCHOR_HEX}
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./vault:/data/vault:rw
    command:
      - python3
      - /app/pipeline/adpbetty_vault_pipeline.py
      - --inbox-dir
      - /data/inbox
      - --vault-dir
      - /data/vault
https://www.facebook.com/share/18qBNKrWXi/Restrict# Copyright (c) 2026 adpBetty Governance. All Rights Reserved.
# SPDX-License-Identifier: LicenseRef-Proprietary-Commercial
#!/usr/bin/env python3
"""adpBetty One-Way-In / No-Way-Out Investigative Global Data Vault Pipeline."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_YEARS = 999_000_000_000  # +/- 999 billion years
YEAR_BIAS = 1_000_000_000_000  # 10^12 offset so negative years sort positively
MAX_SUBYEAR_NS = 31_622_400_000_000_000  # Leap-year nanosecond upper bound

ALLOWED_SOURCES = frozenset({
    "node-1",
    "node-2",
    "canonical-diode",
    "global-news-feed",
    "regional-collector",
})

REQUIRED_FIELDS = frozenset({
    "record_id",
    "batch_id",
    "source",
    "identity_proof",
    "epoch_year",
    "subyear_ns",
    "parent_sha256",
    "payload",
})


class PolicyViolationError(RuntimeError):
    """Raised on any DecaloguePlatformPolicy invariant breach (fail-closed)."""


@dataclass(frozen=True)
class TimelineCoord:
    epoch_year: int
    subyear_ns: int
    stratum: str
    sortable_hex: str


def encode_deep_time(epoch_year: int, subyear_ns: int) -> TimelineCoord:
    """Map an event across +/- 999 billion years into a 128-bit sortable key."""
    if not (-MAX_YEARS <= epoch_year <= MAX_YEARS):
        raise PolicyViolationError(f"epoch_year out of +/-999B range: {epoch_year}")
    if not (0 <= subyear_ns < MAX_SUBYEAR_NS):
        raise PolicyViolationError(f"subyear_ns out of bounds: {subyear_ns}")

    if epoch_year < -10_000_000:
        stratum = "S0_COSMIC_DEEP"
    elif epoch_year < 1970:
        stratum = "S1_PALEO_HISTORIC"
    elif epoch_year <= 2260:
        stratum = "S2_MODERN_LIVE"
    else:
        stratum = "S3_DEEP_FUTURE"

    biased_year = epoch_year + YEAR_BIAS
    packed = (biased_year << 64) | subyear_ns
    return TimelineCoord(
        epoch_year=epoch_year,
        subyear_ns=subyear_ns,
        stratum=stratum,
        sortable_hex=f"{packed:032x}",
    )


def assert_no_symlinks(path: Path, root: Path) -> None:
    """Commandment II: Deny symlinks BEFORE resolving paths."""
    current = root
    if current.is_symlink():
        raise PolicyViolationError(f"Symlink forbidden at root: {current}")
    rel = path.relative_to(root)
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise PolicyViolationError(f"Symlink forbidden: {current}")


def verify_identity_proof(record: dict[str, Any], trust_anchor_key: bytes) -> str:
    """Commandment III & IX: Verify cryptographic identity proof over canonical fields."""
    source = record["source"]
    if source not in ALLOWED_SOURCES:
        raise PolicyViolationError(f"Untrusted source rejected: {source}")

    proof = record["identity_proof"]
    if not isinstance(proof, dict) or proof.get("alg") != "HMAC-SHA256":
        raise PolicyViolationError("Unsupported or missing identity_proof algorithm")

    canonical_claim = json.dumps(
        {
            "record_id": record["record_id"],
            "batch_id": record["batch_id"],
            "source": source,
            "signer_id": proof.get("signer_id", ""),
            "epoch_year": record["epoch_year"],
            "subyear_ns": record["subyear_ns"],
            "parent_sha256": record["parent_sha256"],
            "payload": record["payload"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    expected_sig = hmac.new(trust_anchor_key, canonical_claim, hashlib.sha256).hexdigest()
    provided_sig = str(proof.get("sig", ""))
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise PolicyViolationError(f"Identity proof signature mismatch for {record['record_id']}")

    return hashlib.sha256(canonical_claim).hexdigest()


def merkle_root_sha256(leaf_hashes: list[str]) -> str:
    """RFC 9162 domain-separated binary Merkle tree root."""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    level = [
        hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()
        for h in leaf_hashes
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def seal_worm_file(target: Path, content: str) -> str:
    """Commandment VI: Write once and lock read-only (0440); never overwrite."""
    if target.exists():
        raise PolicyViolationError(f"WORM violation: target already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "x", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(target, stat.S_IRUSR | stat.S_IRGRP)  # 0440
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def run_pipeline(inbox_dir: Path, vault_dir: Path, trust_anchor_key: bytes) -> None:
    # Commandment IV: Check Sabbath Quiescence lockfile before touching data
    if (inbox_dir / ".SABBATH_QUIESCE").exists():
        raise PolicyViolationError("Quiescence window active (.SABBATH_QUIESCE); ingest halted.")

    manifest_path = inbox_dir / "MANIFEST.sha256"
    assert_no_symlinks(manifest_path, inbox_dir)
    if not manifest_path.is_file():
        raise PolicyViolationError("Missing single manifest authority: MANIFEST.sha256")

    seen_hashes: set[str] = set()
    ledger_path = vault_dir / "LEDGER.jsonl"
    prev_ledger_hash = "0" * 64

    if ledger_path.exists():
        with open(ledger_path, "r", encoding="utf-8") as existing:
            for line in existing:
                if line.strip():
                    entry = json.loads(line)
                    seen_hashes.add(entry["record_sha256"])
                    prev_ledger_hash = entry["chain_sha256"]

    new_entries: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []

    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected_hash, rel_name = line.strip().split(maxsplit=1)
        rel_name = rel_name.lstrip("*")
        batch_file = inbox_dir / rel_name
        assert_no_symlinks(batch_file, inbox_dir)

        raw_bytes = batch_file.read_bytes()
        actual_hash = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(expected_hash, actual_hash):
            raise PolicyViolationError(f"Manifest SHA-256 mismatch on {rel_name}")

        for raw_line in raw_bytes.decode("utf-8").splitlines():
            if not raw_line.strip():
                continue
            record = json.loads(raw_line)
            missing = REQUIRED_FIELDS - record.keys()
            if missing:
                raise PolicyViolationError(f"Missing lineage/identity fields: {sorted(missing)}")

            record_sha256 = verify_identity_proof(record, trust_anchor_key)
            if record_sha256 in seen_hashes:
                continue  # Deterministic deduplication

            coord = encode_deep_time(int(record["epoch_year"]), int(record["subyear_ns"]))
            chain_material = f"{prev_ledger_hash}:{record_sha256}:{coord.sortable_hex}".encode("utf-8")
            chain_sha256 = hashlib.sha256(chain_material).hexdigest()

            sealed_entry = {
                "record_id": record["record_id"],
                "batch_id": record["batch_id"],
                "source": record["source"],
                "parent_sha256": record["parent_sha256"],
                "record_sha256": record_sha256,
                "prev_chain_sha256": prev_ledger_hash,
                "chain_sha256": chain_sha256,
                "timeline": {
                    "epoch_year": coord.epoch_year,
                    "subyear_ns": coord.subyear_ns,
                    "stratum": coord.stratum,
                    "sortable_hex": coord.sortable_hex,
                },
                "payload": record["payload"],
            }
            new_entries.append(sealed_entry)
            leaf_hashes.append(chain_sha256)
            seen_hashes.add(record_sha256)
            prev_ledger_hash = chain_sha256

    if not new_entries:
        print("[OK] Zero new unique records to seal.")
        return

    batch_merkle_root = merkle_root_sha256(leaf_hashes)
    shard_id = batch_merkle_root[:16]
    shard_path = vault_dir / "shards" / f"vault_shard_{shard_id}.jsonl"
    shard_body = "".join(json.dumps(e, sort_keys=True) + "\n" for e in new_entries)
    shard_sha256 = seal_worm_file(shard_path, shard_body)

    # Append to master hash-chained ledger and refresh LEDGER.sha256
    with open(ledger_path, "a", encoding="utf-8") as ledger_fh:
        ledger_fh.write(shard_body)

    ledger_digest = hashlib.sha256(ledger_path.read_bytes()).hexdigest()
    (vault_dir / "LEDGER.sha256").write_text(f"{ledger_digest}  LEDGER.jsonl\n", encoding="utf-8")

    sth_path = vault_dir / "merkle" / f"STH_{shard_id}.json"
    sth_doc = json.dumps(
        {
            "merkle_root_sha256": batch_merkle_root,
            "leaf_count": len(leaf_hashes),
            "shard_file": shard_path.name,
            "shard_sha256": shard_sha256,
            "head_chain_sha256": prev_ledger_hash,
        },
        indent=2,
        sort_keys=True,
    ) + "\n"
    seal_worm_file(sth_path, sth_doc)
    print(f"[SEALED] {len(new_entries)} records -> shard={shard_path.name} merkle_root={batch_merkle_root}")


def main() -> int:
    parser = argparse.ArgumentParser(description="adpBetty Global Data Vault Ingestion")
    parser.add_argument("--inbox-dir", type=Path, required=True)
    parser.add_argument("--vault-dir", type=Path, required=True)
    args = parser.parse_args()

    key_hex = os.environ.get("ADPBETTY_TRUST_ANCHOR_HEX", "")
    if len(key_hex) < 64:
        print("[FAIL-CLOSED] Missing 256-bit ADPBETTY_TRUST_ANCHOR_HEX", file=sys.stderr)
        return 2

    try:
        run_pipeline(args.inbox_dir, args.vault_dir, bytes.fromhex(key_hex))
    except PolicyViolationError as exc:
        print(f"[FAIL-CLOSED] Policy violation: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
![Profile
block 
and restrict everything and everyone from accessing everything that is rightfully mine full Jason master lockdown views](https://gpvc.arturio.dev/BEPb) 
![GitHub top language](https://img.shields.io/github/languages/top/BEPb/Python-100-days) 
![GitHub language count](https://img.shields.io/github/languages/count/BEPb/Python-100-days)
![GitHub code size in bytes](https://img.shields.io/github/languages/code-size/BEPb/Python-100-days)
![GitHub repo size](https://img.shields.io/github/repo-size/BEPb/Python-100-days) 
![GitHub](https://img.shields.io/github/license/BEPb/Python-100-days) 
![GitHub last commit](https://img.shields.io/github/last-commit/BEPb/Python-100-days)


![GitHub User's stars](https://img.shields.io/github/stars/BEPb?style=social)


<div align="center">

<img src="./img/python.jpg" alt="Bot logo" width="1000" height="356.5">

</div>


## Python-100 дней от новичка до мастера

____
Можно заплатить за курсы, на которых за неделю, месяц голопом по Европам - каша в голове, а можно планомерно 
изучать самому спокойно все по очереди и вырасти до профессионала. План составлен, 
будем действовать! ~~Жопу~~ Волю в кулак и вперед!!! 

____

## День 01 ~ 15 - Основы языка Python
### [День 01 - Знакомство с Python](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2001/README.md)
- Введение в Python-История Python / Преимущества и недостатки Python / Области применения Python
- Настройка среды программирования - среда Windows / среда Linux
- Запустить программу Python из терминала - Hello, world / print function / run program
- Используйте IDE- PyCharm / напишите несколько строк кода / запустите программу / выйдите из 
  IDE
- Комментарии - роль комментариев / однострочный комментарий / многострочный комментарий
- Примеры: 
  * 01.привет_мир.py 
  * 02.рисуем_флаг.py 
  * 03.рисуем_свинку.py

### [День 02 - Элементы языка](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2002/README.md)
- Переменные и типы - именование переменных / использование переменных / функция ввода / проверка типа / 
  преобразования типа переменной
- Числа и строки: целые числа / числа с плавающей запятой / комплексные числа / строка / основные операции со 
  строками / кодировка символов
- Операторы-математические операторы / Операторы присваивания / Операторы сравнения / Логические операторы / 
  Операторы идентичности / Приоритет операторов
- Примеры: 
  * 01.переменные.py  - присваивание переменных и операции над ними 
  * 02.переменные.py - ввод переменных и операции над ними, простой вывод результатов
  * 03.переменные.py - ввод переменных и операции над ними, подробный вывод результатов
  * 04.переменные.py - присваивание переменных и определение их типа
  * 05.переменные.py  - присваивание переменных вывод их значений и тип
  * 06.преобразователь_градусов.py - Преобразовать Фаренгейты в Цельсия
  * 07.расчет_окружности.py - Введите радиус, чтобы вычислить длину окружности и площадь круга.
  * 08.операторы.py - ввод переменных и операции над ними, подробный вывод результатов
  * 09.строки.py - операции над строковыми переменными
  * 10.високосный_год.py - ввод года и вывод: високосный или нет

### [День 03 - Условные операторы](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2003/README.md)
- Сценарии применения структуры ветвления-условие
- простая инструкция if / if-else структура / if-elif-else структура / вложенная if
- Примеры:
  * 01.дюймы_сантиметры.py
  * 02.перевод_оценок.py
  * 03.решение_функции.py
  * 04.бросить_кости.py
  * 05.расчет_налога.py
  * 06.треугольник.py
  * 07.аутентификация.py.py

### [День 04- Циклическая структура](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2004/README.md)
- Сценарии применения цикла for-in условие / while цикл / оператор прерывания / оператор продолжения
- Примеры:
  * 01.for.py
  * 02.for.py
  * 03.for.py
  * 04.for.py
  * 05.for.py
  * 06.for.py
  * 07.while.py
  * 08.while.py
  * 09.угадай_число_до_100.py

### [День 05 - Построение логики программы](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2005/README.md)
- Классический кейс: количество нарциссов / сотня денег и сотня цыплят / игра в кости
- Практические вопросы: 
  * 01.число_нарцисов.py
  * 02.сотня_цыплят.py
  * 03.игра_в_кости.py
  * 04.Фибоначчи.py
  * 05.идеальное_число.py
  * 06.простое_число.py

### [День 06 - Использование функций и модулей](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2006/README.md)
- Роль функций - неприятный запах кода / инкапсуляция функциональных модулей с функциями
- Определение оператора функции / имени функции / списка параметров / оператора возврата / вызова 
  пользовательской функции
- Вызов функции - встроенные функции Python / импорт модулей и функций
- Параметры функции - параметры по умолчанию / параметры переменных / параметры ключевого слова / параметры 
  именованного ключевого слова
- Возвращаемое значение функции - нет возвращаемого значения / вернуть одно значение / вернуть несколько значений
- Проблемы области - локальная область / вложенная область / глобальная область / встроенная область / ключевые слова,
  связанные с областью действия
- Управление функциями с помощью модулей - концепция модулей / использование настраиваемых модулей для управления 
  функциями / что происходит при конфликтах имен (один и тот же модуль и разные модули)
- Примеры:
  - 01.общий_делитель_кратное.py
  - 02.встроенные_функции.py
  - 03.общие_модули.py

### [День 07 - Строки, список, кортеж, множество, словарь](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2007/README.md)
- Использование строковых вычислений длины / индексации / нарезки / общих методов
- Базовое использование списка с определением списка / использование таблицы для доступа к элементу / добавление 
  элемента / удаление элемента / изменение элемента / срез / обход цикла
- Общие операции со списком - объединение / копирование (копирование элементов и копирование массива) / длина / 
  сортировка / поиск
- Генерация списка использования диапазона для создания списка чисел / генерации выражений 
- Использование кортежей - определение кортежей / использование значений в кортежах / изменение переменных кортежей / 
  кортежи и преобразование списков
- Базовое использование множества - разница между множеством и списком / создать / добавить элемент / 
  удалить элемент / пусто
- Общие операции над множеством - пересечение / объединение / разность / симметричная разность / подмножество / 
  надмножество
- Основное использование словаря - характеристики словаря / создать словарь / добавить элементы / удалить элементы / 
  принять значения / пусто
- Общие операции со словарем - метод ключей () / метод значений () / метод items () / метод setdefault ()
- Примеры:
  - 01.Фибоначчи.py
  - 02.бегущая_строка.py
  - 03.найди_наибольшее.py
  - 04.крестики-нолики.py
  - 05.треугольник_Ян_Хуэя.py


### [День 08 - Основы объектно-ориентированного программирования](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2008/README.md)
- Классы и объекты - что такое класс / что такое объект / другие связанные объектно-ориентированные концепции
- Определите базовую структуру класса / атрибуты и методы / конструктор / деструктор / метод __str__
- Использовать объекты - создавать объекты / отправлять сообщения объектам
- Инкапсуляция в Python / Документация класса в Python
- Базовые упражнения - определение класса ученика / определение класса часов / определение класса графики / 
  определение класса автомобиля

### [День 09 - Продвинутое объектно-ориентированное программирование](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2009/README.md)
- Атрибуты класса / атрибуты экземпляра / средства доступа к атрибутам / модификаторы атрибутов / средства 
удаления атрибутов / использование __slots__
- Методы в методе класса-экземпляра / методы класса / статические методы
- Перегрузка оператора -__ add__ / __sub__ / __or__ / __ getitem__ / __setitem__ / __len__ / __repr__ / __gt__ / 
  __lt__ / __le__ / __ge__ / __eq__ / __ne__ / __contains__
- Отношения между классами (объектов) - ассоциация / наследование / зависимость
- Наследование и полиморфизм - что такое наследование / синтаксис наследования / вызов родительского метода / 
  переписывание метода / определение типа / множественное наследование / алмазное наследование и алгоритм C3
- Примеры:
  - 01.Связь_между_объектами.py
  - 02.атрибуты.py
  - 03.атрибуты.py
  - 04.зависимости.py
  - 05.множественное_наследование.py
  - 06.множественное_наследование.py
  - 07.переопределение.py
  - 08.перегрузка_оператора.py
  - 09.унаследованные_приложения.py
  - 10.метод_экземпляра.py

### [День 10 - Графический интерфейс и разработка игр](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2010/README.md)
- Используйте tkinter для разработки программ с графическим интерфейсом
- Используйте трехстороннюю библиотеку pygame для разработки игровых приложений
- Примеры:
  - 01.графический_интерфейс.py
  - 02.игра_камнями.py
  - 03.анимация_движение.py
  - 04.игра_мячи.py
  - 05.игра_Gobang.py
  - 06.Змейка.py
  - 07.Звезда.py

### [День 11 - Файлы и исключения](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2011/README.md)
- Читать файл - читать весь файл / читать построчно / путь к файлу
- Запись, перезапись файла / дополнительная запись / текстовый файл / двоичный файл
- Обработка исключений - важность механизма исключения / try-except блок кода / блок кода else  
  встроенный тип исключения / стек исключения / оператор повышения
- Сохранение данных - Обзор файла CSV / Применение модуля csv / Применение формата данных JSON / Применение модуля json
- Примеры:
  - 01.обработка_исключений.py
  - 02.обработка_исключений.py
  - 03.обработка_исключений.py
  - 04.обработка_исключений.py
  - 05.чтение_текст_файла.py
  - 06.чтение_текст_файла.py
  - 07.запись_текст_файла.py
  - 08.чтение_запись_изображений.py
  - 09.чтение_csv.py
  - 10.запись_csv.py
  - 11.чтение_json.py
  - 12.запись_json.py

### [День 12 - Строки и регулярные выражения](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2012/README.md)
- Расширенные манипуляции со строками - escape-символы / исходные строки / многострочные строки / методы соединения 
  и разделения / методы, связанные с разделением / модуль pyperclip / инвариантные строки и переменные символы 
  Использование String / StringIO
- Введение в регулярные выражения - роль регулярных выражений / метасимволов / экранирований / квантификаторов / 
  группировка / утверждения нулевой ширины / ленивое сопоставление / использование модуля re для выполнения 
  операций с регулярными выражениями (сопоставление, поиск, замена, захват)
- Пример:
  - 01.операции_строки.py
  - 02.переворот_строки.py
  - 03.проверка_имени.py
  - 04.регулярное_выражение.py
  - 05.фильтрация.py
  - 06.разделение_строки.py

### [День 13 - Процессы и потоки](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2013/README.md)
- Концепция процессов и потоков - что такое процесс / что такое поток / сценарии многопоточного приложения
- Использование функции ветвления процесса / модуля многопроцессорности / пула процессов / межпроцессного взаимодействия
- Используйте модуль потоковой передачи / класс потока / класс блокировки / класс условия / пул потоков
- Примеры:
  - 01.последовательная_работа.py
  - 02.много_процесс.py
  - 03.многопоточная_загрузка.py
  - 04.многопоточная_загрузка.py
  - 05.многопоточная_работа.py
  - 06.многопоточная_работа.py
  - 07.однопоточная_работа.py
  - 08.многопоточная_работа.py
  - 09.однопоточная_работа.py
  - 10.многопроцессорная_работа.py
  - 11.асихронная_работа.py
  - 12.асихронная_работа.py
  - 13.асихронная_работа.py
  - 14.курьер.py
  - 15.курьер.py
  - 16.многопоточная_загрузка.py
  - 17.генератор_чисел.py
  - 18.Фибоначчи.py
  - 19.межпроцессное_взаимодействие.py

### [День 14 - Введение в сетевое программирование и разработку сетевых приложений](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2014/README.md)
- Основы компьютерных сетей - История развития компьютерных сетей / Модель "TCP-IP" / IP-адрес 
- Режим сетевого приложения - режим «клиент-сервер» / режим «браузер-сервер»
- Доступ к сетевым ресурсам на основе протокола HTTP - обзор сетевого API / доступ к URL / анализ данных в формате JSON
- Сетевое программирование Python - концепция сокета / модуля сокета / функции сокета / создание TCP-сервера / 
  создание TCP-клиента / создание UDP-сервера / создание UDP-клиента / модуля SocketServer
- Электронная почта-протокол SMTP / протокол POP3 / протокол IMAP / модуль smtplib / модуль poplib / модуль imaplib
SMS-сервис-вызов SMS-сервисный шлюз
- Примеры:
  - 01.Многопоточное_скачивание.py
  - 02.временной-сервер.py
  - 03.временной-клиент.py
  - 04.файловый-сервер.py
  - 05.файловый-клиент.py
  - 06.сервер_времени_tcp.py
  - 07.клиент_времени_tcp.py
  - 08.сервер_udp.py
  - 09.клиент_udp.py
  - 10.сервер_времени_tcp.py
  - 11.чат-сервер.py
  - 12.чат-клиент.py
  - 13.почтовый-сервер.py
  - 14.почтовый-клиент.py

### [День 15 - Обработка изображений и документов](https://github.com/BEPb/Python-100-days/tree/master/%D0%94%D0%B5%D0%BD%D1%8C%2001-15/%D0%94%D0%B5%D0%BD%D1%8C%2015/README.md)
- Чтение и запись файлов Excel 
- Чтение и запись документов Word - обработка текстового содержимого / абзацев / заголовков и нижних колонтитулов / 
  обработка стилей
- Используйте Pillow для обработки изображений, чтения и записи изображений / синтеза изображений / геометрического 
преобразования / преобразования цвета / эффекта фильтра.
- Примеры:
  - 01.Excel.py
  - 02.Excel.py
  - 03.Word.py
  - 04.Word.py
  - 05.pillow.py
  - 06.pdf.py


## День16 ~ День20- Продвинутый язык Python
### [День 16 - Общая структура данных](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2016-20/%D0%94%D0%B5%D0%BD%D1%8C%2016/README.md)
- Общая структура данных / Очередь / Стек /  Использование генеративного (производного) создания / Вложенный список /
  сортировка по куче / сборник полезных итераторов / распространенные алгоритмы / Алгоритм сортировки (выбор, 
  всплытие и объединение) и алгоритм поиска (последовательность и деление пополам) 
- Примеры:
  - example02.py
  - example01.py
  - test_example01.py
  - test_example02.py


### [День 17 - Расширенное использование функций](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2016-20/%D0%94%D0%B5%D0%BD%D1%8C%2017/README.md)
- Расширенное использование функций - Функция как "гражданин первого класса" / функции высшего порядка / лямбда-функции / области 
  видимости и замыкания / декораторы / рекурсивная функция
- Примеры:
  - 01.калькулятор.py
  - 02.рекурсивная_функция.py
  - 03.область_действия.py


### [День 18 - Расширенные объектно-ориентированные знания](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2016-20/%D0%94%D0%B5%D0%BD%D1%8C%2018/README.md)
- Расширенные объектно-ориентированные знания - «Три столпа» / Взаимосвязь между классами / Сборка мусора / 
  Магические свойства и методы / Метаклассы / Принципы SOLID / Шаблон проектирования GoF 
- Примеры:
  - example01.py
  - example02.py
  - example03.py
  - example04.py


### [День 19 - Магические методы, связанные с итераторами и генераторами](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2016-20/%D0%94%D0%B5%D0%BD%D1%8C%2019/README.md)
- Магические методы, связанные с итераторами и генераторами / два способа создания генераторов
- Примеры:
  - example01.py
  - example02.py


### [День 20 - Параллельное и асинхронное программирование](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2016-20/%D0%94%D0%B5%D0%BD%D1%8C%2020/README.md)
- Параллельное и асинхронное программирование - многопоточный / многопроцессорный / асинхронный ввод-вывод / 
  асинхронный и ожидающий
- Примеры:
  - example01.py
  - example02.py
  - example03.py
  - example04.py
  - example05.py
  - example06.py
  - example07.py


## День 21 – 30 - Начало работы с веб-интерфейсом
### [День 21 - HTML](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2021/README.md)
### [День 22 - CSS](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2022/README.md)
### [День 23 - JavaScript](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2023/README.md)
### [День 24 - jQuery](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2024/README.md)
### [День 25 - Vue.js](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2025/README.md)
### [День 26 - Bootstrap](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2026/README.md)
### [День 27 - Работа с шаблонами веб-страниц](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2027/README.md)
### [День 28 - Работа с HTTP-запросами и ответами](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2028/README.md)
### [День 29 - Сессии и куки](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2029/README.md)
### [День 30 - AJAX](https://github.com/BEPb/Python-100-days/blob/master/%D0%94%D0%B5%D0%BD%D1%8C%2021-30/%D0%94%D0%B5%D0%BD%D1%8C%2030/README.md)


## День 31 ~ 35 - Развлечение с операционной системой Linux
- История разработки операционной системы и обзор Linux
- Основные команды Linux
- Утилиты в Linux
- Файловая система Linux
- Приложение редактора Vim
- Переменные среды и программирование оболочки
- Установка программного обеспечения и настройка сервиса
- Доступ к сети и управление
- Другой связанный контент
- 
## День 36 ~ 40 - Основы баз данных и продвинутый уровень
- Реляционная база данных MySQL
- Обзор реляционных баз данных
- Установка и использование MySQL
- Использование SQL
- Язык определения DDL-данных: создание / удаление / изменение
- DML-язык манипуляции данными - вставить / удалить / обновить / выбрать
- DCL-Data Control Language-grant / revoke
- связанная информация
- Теория Парадигмы - руководящая идеология для проектирования двумерных таблиц
- Целостность данных
- Согласованность данных
- Управляйте MySQL на Python
- Начало работы с базами данных NoSQL
- Обзор NoSQL
- Обзор Redis
- Обзор Mongo
- 
## День 41 ~ 55 - Практический Джанго

### День 41 - Быстрый старт Django
- Механизм работы веб-приложения
- HTTP-запрос и ответ
- Обзор фреймворка Django
- Начни через 5 минут

### День 42 - углубленная модель
- Конфигурация реляционной базы данных
- Используйте ORM для выполнения операций CRUD над моделью
- Управляйте использованием фона
- Лучшие практики для моделей Django
- Справочник по определению модели

### День 43 - Статические ресурсы и запросы Ajax
- Загрузить статические ресурсы
- Обзор Ajax
- Реализуйте функцию голосования с помощью Ajax

### День 44 - Cookie и сессия
- Внедрить отслеживание пользователей
- Связь между файлом cookie и сеансом
- Поддержка фреймворка Django для сеанса
- Операции чтения и записи файлов cookie в функциях просмотра

### День 45 - отчеты и логи
- Измените заголовок ответа через HttpResponse
- Используйте StreamingHttpResponse для обработки больших файлов
- Используйте xlwt для создания отчетов Excel
- Используйте reportlab для создания отчетов в формате PDF
- Используйте ECharts для создания интерфейсных диаграмм
- 
### День 46 - Панель инструментов журнала и отладки
- Журнал конфигурации
- Настроить Django-Debug-Toolbar
- Оптимизировать код ORM
- 
### День 47 - Применение промежуточного программного обеспечения
- Что такое промежуточное ПО
- Промежуточное ПО, встроенное в структуру Django
- Пользовательское ПО промежуточного слоя и сценарии его применения
- 
### День 48 - Начало работы с интерфейсной и задней частью раздельной разработки
- Вернуть данные в формате JSON
- Визуализируйте страницу с помощью Vue.js
- 
### День 49 - Начало работы с архитектурой RESTful и DRF

### День 50 - Архитектура RESTful и расширенный DRF

### День 51 - Использовать кеш
- Первый закон оптимизации сайта
- Используйте Redis для предоставления услуги кеширования в проекте Django
- Чтение и запись кеша в функции просмотра
- Используйте декораторы для реализации кеширования страниц
- Предоставить услугу кеширования для интерфейса данных
- 
### День 52 - Доступ к сторонней платформе
- Управление формой загрузки файла и предварительный просмотр файла изображения
- Как сервер обрабатывает загруженные файлы

### День 53- Асинхронные задачи и задачи по времени
- Второй закон оптимизации сайта
- Настроить службу очереди сообщений
- Используйте сельдерей в проекте для достижения асинхронизации задач
- Используйте сельдерей для реализации временных задач в проекте.
- 
### День 54 - модульное тестирование

### День 55 - проект онлайн
- Модульное тестирование на Python
- Поддержка модульного тестирования фреймворком Django
- Используйте систему контроля версий
- Настроить и использовать uWSGI
- Разделение динамической и статической конфигурации и конфигурации Nginx
- Настроить HTTPS
- Настроить разрешение доменного имени

## День 56 ~ 60 - Разработка интерфейса данных с помощью FastAPI
- Начните работу с FastAPI за 5 минут
- Запрос и ответ
- Доступ к реляционной базе данных
- Внедрение зависимости
- Промежуточное ПО
- Асинхронизация
- Развертывание виртуализации (Docker)
- Проект актуальных боевых действий: проект запроса нарушения техники

## День 61 ~ 65- разработка краулера

### День 61 - Веб-сканеры и сопутствующие инструменты
- Понятие веб-краулера и область его применения
- Обсуждение законности поисковых роботов
- Инструменты для разработки поисковых роботов
- Состав гусеницы
- 
### День 62 - Сбор и анализ данных
- Стандарты и трехсторонние библиотеки для сбора данных
- Три способа синтаксического анализа страницы: синтаксический анализ регулярных выражений / синтаксический анализ XPath / синтаксический анализ селектора CSS.

### День 63 - хранить данные
- Как хранить большие объемы данных
- Реализовать кэширование данных
- 
### День 64 - одновременная загрузка
- Многопоточность и многопроцессорность
- Асинхронный ввод-вывод и сопрограммы
- Использование ключевых слов async и await
- Применение трехсторонней библиотеки aiohttp
- 
### День 65 - Анализируйте динамический контент.
- Обратный инжиниринг JavaScript
- Используйте Selenium для получения динамического контента

## День66 ~ 80- анализ данных
### День 66 - Обзор анализа данных
### День 67 - Подготовка окружающей среды
### День 68 - Применение NumPy-1
### День 69 - Применение NumPy-2
### День 70 - Применение Панды-1
### День 71 - Применение Панды-2
### День 72 - Применение Pandas-3
### День 73 - Применение Панды-4
### День 74 - Применение Панды-5
### День 75 - визуализация данных
### День 76 - Основы теории вероятностей
### День77 - корреляция и регрессия
### День78- дисперсионный анализ и оценка параметров
### День 79 - кластеризация и уменьшение размерности
### День 80 - Методология анализа данных

## День 81 ~ 90 - Машинное обучение и глубокое обучение
### День 81 - Основы машинного обучения
### День 82 - классификация ближайших соседей k
### День 83 - Дерево решений
### День 84 - Байесовская классификация
### День 85 - Машина опорных векторов
### День 86 - кластеризация K-средних
### День 87 - Регрессионный анализ
### День 88 - Введение в глубокое обучение
### День 89 - Обзор Tensorflow
### День 90 - Актуальный бой Tensorflow

## День 91 ~ 100- Разработка командного проекта
 
<div align="center">

<img src="./img/py.png" alt="Bot logo" width="200" height="200">

</div>