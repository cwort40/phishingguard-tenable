"""Standalone entry point for the dataset download, for a plain Python install without uv.

Same as `uv run phishingguard-download`, but runs with a plain Python install:
python scripts/fetch_data.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishingguard.download import main  # noqa: E402

if __name__ == "__main__":
    main()
