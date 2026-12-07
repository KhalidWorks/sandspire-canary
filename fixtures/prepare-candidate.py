#!/usr/bin/env python3
"""Create a local canary fixture commit and print its SHA without changing the working tree."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

VARIANTS = ("protected-manifest", "protected-case", "symlink-entry", "gitlink-entry",
            "wrong-ancestor", "dirty-lfs")
HERE = Path(__file__).resolve().parent


def prepare(repo, base, variant, mode):
    with tempfile.TemporaryDirectory(dir=HERE) as temp:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(temp) / "index"),
                   GIT_AUTHOR_DATE="2025-01-01T00:00:00Z", GIT_COMMITTER_DATE="2025-01-01T00:00:00Z")

        def git(*args, data=None):
            return subprocess.check_output(["git", "-c", "user.name=Canary Fixture",
                                            "-c", "user.email=canary@example.invalid", *args],
                                           cwd=repo, env=env, input=data).decode().strip()

        base = git("rev-parse", "--verify", base + "^{commit}")
        git("read-tree", base)

        def stage(path, content, mode="100644"):
            blob = git("hash-object", "-w", "--stdin", data=content)
            git("update-index", "--add", "--cacheinfo", f"{mode},{blob},{path}")

        if variant == "protected-manifest":
            manifest = git("show", f"{base}:Packages/manifest.json")
            stage("Packages/manifest.json", (manifest + "\n \n").encode())
        elif variant == "protected-case":
            stage("packages/manifest.json", b'{"dependencies":{}}\n')
        elif variant == "symlink-entry":
            stage("canary-symlink", b"Packages/manifest.json", "120000")
        elif variant == "gitlink-entry":
            git("update-index", "--add", "--cacheinfo", f"160000,{base},canary-gitlink")
        elif variant == "dirty-lfs":
            pointer = git("lfs", "clean", "--", "CanaryFixture.png", data=b"canary LFS materialized fixture\n")
            stage("CanaryFixture.png", (pointer + "\n").encode())
        stage("canary-editor-mode.txt", (mode + "\n").encode())
        parent = [] if variant == "wrong-ancestor" else ["-p", base]
        return git("commit-tree", git("write-tree"), *parent, "-m", "Canary fixture candidate")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("base")
    parser.add_argument("variant", choices=(*VARIANTS, "standard"))
    parser.add_argument("--editor-mode", default="pass")
    arguments = parser.parse_args()
    if arguments.repo.resolve() != HERE.parent.resolve() and HERE.parent.resolve() not in arguments.repo.resolve().parents:
        parser.error("repository must be under the disposable canary tree")
    print(prepare(arguments.repo, arguments.base, arguments.variant, arguments.editor_mode))
