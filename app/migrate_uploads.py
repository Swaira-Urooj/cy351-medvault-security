"""Copy recoverable legacy reports from an explicitly supplied read-only export.

Database paths are untrusted: resolve them relative to --old-root, then constrain
the result to --source-dir. Do not point source-dir at an unrestricted filesystem.
"""

import argparse
import hashlib
from pathlib import Path, PurePosixPath
from uuid import UUID

from app.db import connect_db
from app.labs import ALLOWED_TYPES, MAX_UPLOAD_BYTES, UPLOAD_DIR


def recover_report(row, source_dir, old_root, target_dir):
    relative = PurePosixPath(row['file_path']).relative_to(PurePosixPath(old_root))
    if not relative.parts or any(part in ('..', '.') or '\\' in part for part in relative.parts):
        raise ValueError('Unsafe legacy report path')
    source_root = Path(source_dir).resolve()
    source = source_root.joinpath(*relative.parts).resolve()
    if source_root not in source.parents:
        raise ValueError('Legacy report escapes the supplied export')
    with source.open('rb') as handle:
        content = handle.read(MAX_UPLOAD_BYTES + 1)
    if not content or len(content) > MAX_UPLOAD_BYTES:
        raise ValueError('Legacy file is empty or exceeds 5 MiB')
    extension = next((ext for ext, prefix in ALLOWED_TYPES.values() if content.startswith(prefix)), None)
    if extension is None:
        raise ValueError('Legacy file signature is unsupported')
    target_dir = Path(target_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = target_dir / f'{UUID(str(row["id"]))}{extension}'
    if target.exists():
        if hashlib.sha256(target.read_bytes()).digest() != hashlib.sha256(content).digest():
            raise ValueError('Destination already contains different data; refusing overwrite')
    else:
        with target.open('xb') as handle:
            handle.write(content)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--old-root', required=True)
    args = parser.parse_args()
    with connect_db() as connection:
        reports = connection.execute('SELECT id,file_path FROM lab_reports').fetchall()
    failed = 0
    for row in reports:
        try:
            if UPLOAD_DIR in Path(row['file_path']).resolve().parents and Path(row['file_path']).is_file():
                continue
            target = recover_report(row, args.source_dir, args.old_root, UPLOAD_DIR)
            with connect_db() as connection:
                connection.execute('UPDATE lab_reports SET file_path=%s WHERE id=%s AND file_path=%s',
                                   (str(target), row['id'], row['file_path']))
            print(f'Recovered report {row["id"]}')
        except (OSError, ValueError) as exc:
            failed += 1
            print(f'Report {row["id"]} requires review: {exc}')
    # Copies are idempotent. Keep source exports and backups until verified.
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
