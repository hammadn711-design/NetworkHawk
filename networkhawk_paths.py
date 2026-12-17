from pathlib import Path

APP_NAME = "NetworkHawk"
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path.home() / ".local" / "share" / "networkhawk"
DATA_DIR.mkdir(parents=True, exist_ok=True)

try:
    DATA_DIR.chmod(0o700)
except OSError:
    pass

DB_PATH = DATA_DIR / "networkhawk_security.db"
