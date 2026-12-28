"""Load trusted local artifacts and verify their recorded model identity."""
import json
from pathlib import Path
import joblib

from phishingguard.text import file_digest


def load_local_model(path):
    path = Path(path)
    metadata = path.with_suffix(".json")
    if metadata.is_file():
        info = json.loads(metadata.read_text(encoding="utf-8"))
        expected = info.get("model_sha256")
        if expected is not None and file_digest(path) != expected:
            raise ValueError("Model file differs from its recorded metadata; retrain or reinstall the local model.")
    try:
        return joblib.load(path)
    except ModuleNotFoundError as error:
        if (error.name or "").split(".")[0] == "phishguard":
            raise ValueError(
                "This model was trained before the package was renamed to phishingguard; "
                "retrain it with phishingguard-train."
            ) from error
        raise
