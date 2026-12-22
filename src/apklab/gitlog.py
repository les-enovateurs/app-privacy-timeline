"""Read the site's git history. The only module that runs git."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

# Git writes these separators itself (%x00, %x1f): argv cannot contain a null byte.
_REC = "\x00"
_FLD = "\x1f"
_FORMAT = "--format=%x00%H%x1f%aI"


class GitError(RuntimeError):
    pass


@dataclass(frozen=True)
class Revision:
    sha: str
    authored_at: str
    path: str


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise GitError(f"git {' '.join(args)}: {proc.stderr.strip()}")
    return proc.stdout


def revisions(repo: Path, relpath: str) -> list[Revision]:
    """Revisions that touched a file, oldest first.

    No `--follow`: site records look so alike that it reports false renames, and it drops
    real revisions without an error. `--diff-merges=first-parent` (git >= 2.31) is needed
    because git shows no diff for merges by default, which hides records changed only there.
    """
    out = _git(repo, "log", "--diff-merges=first-parent", "--name-only", _FORMAT,
               "--", relpath)
    revs: list[Revision] = []
    for record in out.split(_REC):
        record = record.strip("\n")
        if not record:
            continue
        head, *rest = record.split("\n")
        sha, authored_at = head.split(_FLD)
        names = [line for line in rest if line.strip()]
        if not names:
            continue
        revs.append(Revision(sha=sha, authored_at=authored_at, path=names[0]))
    revs.reverse()
    return revs


def blob(repo: Path, sha: str, path: str) -> bytes:
    """A file's raw content at a revision. Decoding is up to the caller."""
    proc = subprocess.run(["git", "-C", str(repo), "show", f"{sha}:{path}"],
                          capture_output=True)
    if proc.returncode != 0:
        raise GitError(proc.stderr.decode("utf-8", "replace").strip())
    return proc.stdout


def head(repo: Path) -> str:
    return _git(repo, "rev-parse", "--short", "HEAD").strip()
