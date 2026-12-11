import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TMP = Path(tempfile.mkdtemp(prefix="triage-test-"))
os.environ.update({
    "TRIAGE_STATE_DIR": str(TMP), "TRIAGE_POLICY": str(ROOT / "policy.yml"), "TRIAGE_PROMPTS": str(ROOT / "prompts"),
    "TRIAGE_SCHEMA": str(ROOT / "schema.json"), "TRIAGE_WORKER": "false", "TRIAGE_SECRET": "s3cret",
    "KEEP_KEY_TRIAGE": "", "KEEP_KEY_TRIAGE_READ": "", "SMTP_HOST": "", "TRIAGE_STORM_N": "3", "TRIAGE_STORM_WINDOW_MIN": "10",
})
sys.path.insert(0, str(ROOT))
