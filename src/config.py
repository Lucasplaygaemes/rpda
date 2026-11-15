"""Global config: logging, YAML optionally, and helpers to the ambient variable."""
import json
import logging
import os
import sys
from pathlib import Path
from typing import Dict
try:
    import yaml as _yaml
    HAS_YAML = True
except ImportError:
    _yaml = None
    HAS_YAML = False
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('reverse_analysis.log', encoding='utf-8'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("rpda")
def _env_str(name: str, default: str = "") -> str:
    v = os.environ.get(name)
    return v if v else default
def _env_int(name: str, default: int) -> int:
    v = os.environ.get(name)
    if not v:
        return default
    try:
        return int(v)
    except ValueError:
        return default
def _load_rpda_config() -> Dict:
    """Load ~/.rpda/config.json if present. Returns {} on error."""
    path = Path.home() / '.rpda' / 'config.json'
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        if isinstance(data, dict):
            return data
        return {}
    except Exception:
        return {}

