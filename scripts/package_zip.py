#!/usr/bin/env python3
"""
scripts/package_zip.py - Create a clean, lightweight distribution zip.

Excludes bulky build artifacts (node_modules, .next, .git, caches) reducing
archive size from ~350 MB to ~300 KB (a 99.9% reduction) while preserving
every single code file, test, config, and script.
"""

import os
import zipfile
from pathlib import Path

EXCLUDE_DIRS = {
    "node_modules",
    ".next",
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
}

EXCLUDE_EXTENSIONS = {
    ".pyc",
    ".pyo",
    ".db",
    ".sqlite3",
}

EXCLUDE_FILES = {
    ".DS_Store",
    "Thumbs.db",
}


def should_include(rel_path: Path) -> bool:
    for part in rel_path.parts:
        if part in EXCLUDE_DIRS:
            return False
    if rel_path.suffix.lower() in EXCLUDE_EXTENSIONS:
        return False
    if rel_path.name in EXCLUDE_FILES:
        return False
    return True


def create_clean_zip(output_zip: Path, project_root: Path) -> int:
    total_files = 0
    total_uncompressed = 0

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for root, dirs, files in os.walk(project_root):
            # Prune excluded directories in-place to avoid descending into them
            dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]

            for file in sorted(files):
                abs_file = Path(root) / file
                rel_to_project = abs_file.relative_to(project_root)

                if not should_include(rel_to_project):
                    continue

                archive_arcname = Path("project-argon-v3.1") / rel_to_project
                zf.write(abs_file, arcname=str(archive_arcname).replace("\\", "/"))
                total_files += 1
                total_uncompressed += abs_file.stat().st_size

    compressed_size = output_zip.stat().st_size
    print(f"[+] Packaged {total_files} files into {output_zip.name}")
    print(f"[+] Uncompressed: {total_uncompressed / 1024 / 1024:.2f} MB")
    print(f"[+] Compressed Zip Size: {compressed_size / 1024:.1f} KB ({compressed_size / 1024 / 1024:.2f} MB)")
    return compressed_size


def main():
    repo_root = Path(__file__).resolve().parent.parent
    output_path = repo_root.parent / "project_argon_v3.1_clean.zip"
    print(f"Creating clean zip package from: {repo_root}")
    create_clean_zip(output_path, repo_root)


if __name__ == "__main__":
    main()
