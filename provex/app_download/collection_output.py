"""Publish a collection snapshot with rollback on ordinary write failures.

Each file is replaced atomically; the group is not a filesystem transaction.
Concurrent writers and abrupt process/machine termination require external coordination.
"""
import os
from pathlib import Path
import shutil
import stat
import tempfile

from provex.common import paths


class CollectionWriteError(OSError):
    """Rollback failed; retain the previous files for manual recovery."""

    def __init__(self, recovery_directories):
        self.recovery_directories = tuple(str(path) for path in recovery_directories)
        super().__init__("Collection rollback failed; backups retained in: "
                         + ", ".join(self.recovery_directories))


def write_snapshot(documents):
    """Stage all bytes and backups before replacing any destination.

    Catchable write failures restore published files. If restoration fails,
    preserve all remaining staging directories and report their locations.
    """
    destinations = [Path(path).absolute() for path in documents]
    paths.validate_distinct_files(destinations)
    staged, backups = {}, {}
    directories, published = [], []
    has_recovery_failure = False
    try:
        for destination, content in zip(destinations, documents.values()):
            if destination.is_symlink() or (destination.exists() and not destination.is_file()):
                raise ValueError("Collection output must be a regular file, not a symlink or directory")
            temporary = Path(tempfile.mkdtemp(prefix=".provex-collection-", dir=destination.parent))
            directories.append(temporary)
            (temporary / "destination.txt").write_text(str(destination) + "\n", encoding="utf-8")
            previous = temporary / "previous"
            if destination.exists():
                shutil.copy2(destination, previous)
                backups[destination] = previous
            else:
                backups[destination] = None
            staged[destination] = temporary / "new"
            with staged[destination].open("wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            if backups[destination] is not None:
                staged[destination].chmod(stat.S_IMODE(previous.stat().st_mode))

        for destination in destinations:
            published.append(destination)
            os.replace(staged[destination], destination)
    except BaseException:
        # Keep backups unless the entire rollback is known to have finished,
        # including when an interrupt arrives during rollback itself.
        has_recovery_failure = True
        has_restore_errors = False
        try:
            for destination in reversed(published):
                try:
                    previous = backups[destination]
                    if previous is None:
                        destination.unlink(missing_ok=True)
                    else:
                        os.replace(previous, destination)
                except OSError:
                    has_restore_errors = True
        except BaseException:
            raise CollectionWriteError(directories) from None
        if has_restore_errors:
            raise CollectionWriteError(directories) from None
        has_recovery_failure = False
        raise
    finally:
        if not has_recovery_failure:
            for directory in directories:
                shutil.rmtree(directory, ignore_errors=True)
