"""Download LogHub OpenSSH sample logs into data/samples/.

LogHub: https://github.com/logpai/loghub
Please cite: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu.
Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics.
In ISSRE, 2023.

Usage:
    python scripts/download_data.py          # 2k-line sample only (~200 KB)
    python scripts/download_data.py --full   # also the full SSH log (~70 MB unpacked)

Downloaded files are gitignored. Never commit raw logs.
"""

from __future__ import annotations

import argparse
import sys
import tarfile
from pathlib import Path

import requests

SAMPLE_URL = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
FULL_URL = "https://zenodo.org/records/8196385/files/SSH.tar.gz?download=1"
LICENSE_URL = "https://raw.githubusercontent.com/logpai/loghub/master/LICENSE"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"


def download(url: str, dest: Path, timeout: int = 60) -> Path:
    """Stream a URL to a local file. Skips the download if the file exists."""
    if dest.exists() and dest.stat().st_size > 0:
        print(f"Already have {dest.name}, skipping.")
        return dest
    print(f"Downloading {url}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    with requests.get(url, stream=True, timeout=timeout) as resp:
        resp.raise_for_status()
        with open(tmp, "wb") as fh:
            for chunk in resp.iter_content(chunk_size=1 << 16):
                fh.write(chunk)
    tmp.replace(dest)
    print(f"Saved {dest} ({dest.stat().st_size:,} bytes)")
    return dest


def safe_extract(archive: Path, out_dir: Path) -> None:
    """Extract a .tar.gz, refusing any member that would escape out_dir."""
    out_dir = out_dir.resolve()
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            target = (out_dir / member.name).resolve()
            if not target.is_relative_to(out_dir):
                raise ValueError(f"Unsafe path in archive: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"Refusing non-regular archive member: {member.name}")
        tar.extractall(out_dir, filter="data")  # extra safety (Python 3.12+)
    print(f"Extracted {archive.name} into {out_dir}")


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--full", action="store_true", help="also download the full SSH log from Zenodo")
    args = parser.parse_args(argv)

    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    download(LICENSE_URL, SAMPLES_DIR / "LOGHUB_LICENSE.txt")
    download(SAMPLE_URL, SAMPLES_DIR / "OpenSSH_2k.log")

    if args.full:
        archive = download(FULL_URL, SAMPLES_DIR / "SSH.tar.gz", timeout=300)
        safe_extract(archive, SAMPLES_DIR / "SSH_full")
    return 0


if __name__ == "__main__":
    sys.exit(main())
