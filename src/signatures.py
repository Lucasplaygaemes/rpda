"""Loader for data-driven signatures: families + behavioral patterns."""
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from .config import HAS_YAML, _yaml, logger

# Fallback when no signatures dir is available. Expanded to cover the
# most important behavioral patterns (cmd.exe, vssadmin, lateral).
_BUILTIN_BEHAVIORAL = {
    'cmdline': {
        'description': 'Windows command execution',
        'weight': 20,
        'regex': [
            r'(?i)\bcmd(?:\.exe)?\s+/[ckr]\b',
            r'(?i)\bpowershell(?:\.exe)?\s+.*?(?:-enc|-e\s|iex|invoke-)',
            r'(?i)\bwscript(?:\.exe)?\s',
            r'(?i)\bcscript(?:\.exe)?\s',
            r'(?i)\bmshta(?:\.exe)?\s',
            r'(?i)\brundll32(?:\.exe)?\s',
        ],
    },
    'antirecovery': {
        'description': 'Anti-recovery command',
        'weight': 20,
        'regex': [
            r'(?i)vssadmin(?:\.exe)?\s+delete\s+shadows',
            r'(?i)wbadmin\s+delete',
            r'(?i)bcdedit\s+/set\s+.*?recoveryenabled\s+no',
            r'(?i)wevtutil\s+cl',
        ],
    },
    'lateral': {
        'description': 'Lateral movement',
        'weight': 15,
        'regex': [
            # Fixed: uppercase share name + ${} anchor
            r'\\\\[^\\\s]{2,64}\\(?:(?i:IPC|ADMIN)|[A-Z])\$',
            r'(?i)\bnet\s+use\b',
            r'(?i)\bpsexec(?:\.exe)?\b',
            r'(?i)\bwmic\s+/node:',
        ],
    },
    'format': {
        'description': 'Dangerous format specifier',
        'weight': 1,
        'regex': [r'%[0-9]*[nsx]'],
    },
}


class SignatureDB:
    """Loaded signature database.
    Attributes:
        families: list of dicts (name, aliases, mitre, severity, artifacts, ...)
        behavioral: dict of kind -> {description, weight, regex: [compiled]}
        _artifact_index: {artifact_lower: [family_entry, ...]}
    """
    def __init__(self, signatures_dir: Optional[str] = None):
        self.families: List[Dict] = []
        self.behavioral: Dict[str, Dict] = {}
        self._artifact_index: Dict[str, List[Dict]] = {}
        self._loaded_files: List[str] = []
        base = Path(signatures_dir) if signatures_dir else Path('signatures')
        self._load(base)

    # ------------------------------------------------------------------

    def _load(self, base: Path):
        if not base.is_dir():
            logger.warning(
                f"Signatures directory not found: {base} — using built-in "
                f"behavioral fallback. Known-malware family detection is disabled."
            )
            self.behavioral = self._compile_behavioral(_BUILTIN_BEHAVIORAL)
            return

        families_file = self._pick_file(base, 'malware_families')
        if families_file:
            self._load_families(families_file)

        behavioral_file = self._pick_file(base, 'behavioral_patterns')
        if behavioral_file:
            raw = self._read_file(behavioral_file)
            if raw and isinstance(raw.get('patterns'), dict):
                self._loaded_files.append(behavioral_file.name)
                self.behavioral = self._compile_behavioral(raw['patterns'])
            else:
                self.behavioral = self._compile_behavioral(_BUILTIN_BEHAVIORAL)
        else:
            self.behavioral = self._compile_behavioral(_BUILTIN_BEHAVIORAL)

        logger.info(
            f"Signatures loaded: {len(self.families)} families, "
            f"{len(self.behavioral)} behavioral patterns "
            f"(files: {', '.join(self._loaded_files) or 'none'})"
        )

    @staticmethod
    def _pick_file(base: Path, stem: str) -> Optional[Path]:
        """Prefer YAML, fall back to JSON if pyyaml is missing."""
        yaml_candidates = [base / f'{stem}.yaml', base / f'{stem}.yml']
        json_candidate = base / f'{stem}.json'
        for p in yaml_candidates:
            if p.exists():
                if HAS_YAML:
                    return p
                # YAML exists but pyyaml missing → try JSON alternative
                if json_candidate.exists():
                    logger.warning(
                        f"PyYAML missing — {p.name} exists but cannot be read. "
                        f"Using {json_candidate.name} instead. "
                        f"(pip install pyyaml to use YAML)"
                    )
                    return json_candidate
                logger.error(
                    f"PyYAML NOT installed — cannot read {p.name}. "
                    f"Install with: pip install pyyaml   "
                    f"OR create {json_candidate.name}"
                )
                return None
        if json_candidate.exists():
            return json_candidate
        return None

    def _read_file(self, path: Path) -> Optional[Dict]:
        try:
            text = path.read_text(encoding='utf-8')
            if path.suffix == '.json':
                return json.loads(text)
            if path.suffix in ('.yaml', '.yml'):
                if not HAS_YAML:
                    logger.error(
                        f"Cannot read {path.name}: pyyaml not installed"
                    )
                    return None
                return _yaml.safe_load(text) or {}
            return None
        except Exception as e:
            logger.warning(f"Failed to read {path.name}: {e}")
            return None

    def _load_families(self, path: Path):
        data = self._read_file(path)
        if not data:
            return
        self._loaded_files.append(path.name)
        families = data.get('families') or []
        for fam in families:
            if not isinstance(fam, dict) or not fam.get('name'):
                continue
            name = fam['name']
            mitre = fam.get('mitre') or []
            if isinstance(mitre, str):
                mitre = [mitre]
            for art in fam.get('artifacts') or []:
                if not isinstance(art, dict):
                    continue
                value = art.get('value')
                if not value or len(value) < 6:
                    continue  # too short → FP-prone
                entry = {
                    'family': name,
                    'mitre': mitre,
                    'confidence': art.get('confidence', 'medium'),
                    'note': art.get('note', ''),
                    'severity': fam.get('severity', 'medium'),
                    'description': fam.get('description', ''),
                    'aliases': fam.get('aliases', []),
                }
                self._artifact_index.setdefault(value.lower(), []).append(entry)
            self.families.append({
                'name': name,
                'aliases': fam.get('aliases', []),
                'mitre': mitre,
                'severity': fam.get('severity', 'medium'),
                'description': fam.get('description', ''),
                'artifacts_count': len(fam.get('artifacts') or []),
            })

    @staticmethod
    def _compile_behavioral(raw: Dict) -> Dict[str, Dict]:
        out: Dict[str, Dict] = {}
        for kind, spec in raw.items():
            if not isinstance(spec, dict):
                continue
            regexes = spec.get('regex') or []
            compiled = []
            for r in regexes:
                try:
                    compiled.append(re.compile(r))
                except re.error as e:
                    logger.warning(f"Invalid regex in pattern '{kind}': {e}")
            if not compiled:
                continue
            out[kind] = {
                'description': spec.get('description', kind),
                'weight': int(spec.get('weight', 5)),
                'regex': compiled,
            }
        return out

    # ------------------------------------------------------------------

    def match_artifacts(self, text: str) -> List[Dict]:
        """Return list of family matches (may be empty) for this string."""
        if not text or not self._artifact_index:
            return []
        text_l = text.lower()
        # Fast reject: one regex pass instead of N substring scans. Most
        # strings match nothing, so the full loop below rarely runs.
        rx = getattr(self, '_artifact_prefilter', None)
        if rx is None or getattr(self, '_artifact_prefilter_n', -1) != len(self._artifact_index):
            keys = sorted(self._artifact_index, key=len, reverse=True)
            rx = re.compile('|'.join(re.escape(k) for k in keys)) if keys else False
            self._artifact_prefilter = rx
            self._artifact_prefilter_n = len(self._artifact_index)
        if rx is not False and not rx.search(text_l):
            return []
        hits: List[Dict] = []
        seen: set = set()
        for artifact, entries in self._artifact_index.items():
            if artifact in text_l:
                # Short artifacts (<10 chars) must not match inside a larger
                # word ("lockbit" in "unlockbitmap").
                if len(artifact) < 10 and not re.search(
                        r'(?<![a-z0-9])' + re.escape(artifact) + r'(?![a-z0-9])',
                        text_l):
                    continue
                for e in entries:
                    key = (e['family'], artifact)
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append({
                        'family': e['family'],
                        'artifact': artifact,
                        'mitre': e['mitre'],
                        'confidence': e['confidence'],
                        'note': e['note'],
                        'severity': e['severity'],
                    })
        return hits

    def get_behavioral(self) -> Dict[str, Dict]:
        return self.behavioral

    def get_weight(self, kind: str, default: int = 5) -> int:
        spec = self.behavioral.get(kind)
        return spec.get('weight', default) if spec else default
