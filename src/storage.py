"""SQLite-backed report storage for history and cross-report search."""
import contextlib
import dataclasses
import json
import logging
import os
import re
import sqlite3
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional
_log = logging.getLogger('rpda.storage')
_SHA_RE = re.compile(r'^[0-9a-f]{64}$')
def _json_default(obj):
    """Same as ReportMixin._json_default — critical to keep dataclasses."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)
    if isinstance(obj, Enum):
        return obj.value
    return str(obj)
def _like_escape(value: str) -> str:
    """Escape LIKE wildcards so user input is matched literally."""
    return (value.replace('\\', '\\\\').replace('%', '\\%')
            .replace('_', '\\_'))
class ReportStore:
    def __init__(self, root: Optional[str] = None):
        self.root = Path(root) if root else Path.home() / '.rpda'
        self.reports_dir = self.root / 'reports'
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / 'db.sqlite'
        self._init_db()
    def _connect(self):
        """Connection context manager that COMMITS and CLOSES.

        `with sqlite3.connect(...)` only manages the transaction; it never
        closes the connection, leaking a file handle per call."""
        con = sqlite3.connect(self.db_path, timeout=30)
        return contextlib.closing(con)
    def _init_db(self):
        with self._connect() as con, con:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript("""
                CREATE TABLE IF NOT EXISTS samples (
                    sha256 TEXT PRIMARY KEY,
                    name TEXT,
                    path TEXT,
                    verdict TEXT,
                    score REAL,
                    family TEXT,
                    evidence_support INTEGER,
                    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS iocs (
                    sha256 TEXT,
                    kind TEXT,
                    value TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
                CREATE INDEX IF NOT EXISTS idx_iocs_sha ON iocs(sha256);
                CREATE VIRTUAL TABLE IF NOT EXISTS strings_fts
                USING fts5(sha256, text);
                CREATE INDEX IF NOT EXISTS idx_samples_family ON samples(family);
                CREATE INDEX IF NOT EXISTS idx_samples_verdict ON samples(verdict);
            """)
            # Migration: add evidence_support column if missing
            try:
                con.execute("SELECT evidence_support FROM samples LIMIT 1")
            except sqlite3.OperationalError:
                try:
                    con.execute(
                        "ALTER TABLE samples ADD COLUMN "
                        "evidence_support INTEGER DEFAULT 0")
                except Exception:
                    pass
    def save(self, sha256: str, report: dict, name: str, path: str):
        if not _SHA_RE.match(sha256 or ''):
            return  # refuse to save invalid SHA
        rpath = self.reports_dir / f"{sha256}.json"
        try:
            # Atomic write — critical for reopen
            tmp = rpath.with_suffix('.json.tmp')
            tmp.write_text(
                json.dumps(report, default=_json_default,
                           indent=2, ensure_ascii=False),
                encoding='utf-8',
            )
            os.replace(tmp, rpath)
        except Exception as e:
            _log.warning("could not write report %s: %s", rpath, e)
        threat = report.get('threat_analysis') or {}
        top_pb = {}
        if isinstance(threat.get('playbook_matches'), list) and threat['playbook_matches']:
            top_pb = threat['playbook_matches'][0] or {}
        try:
            with self._connect() as con, con:
                con.execute(
                    "INSERT OR REPLACE INTO samples "
                    "(sha256, name, path, verdict, score, family, evidence_support) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (sha256, name, path,
                     threat.get('verdict'), threat.get('score'),
                     top_pb.get('category'), threat.get('evidence_support', 0)))
                con.execute("DELETE FROM iocs WHERE sha256=?", (sha256,))
                iocs = threat.get('iocs') or {}
                ioc_rows = []
                for kind, items in iocs.items():
                    if not isinstance(items, list):
                        continue
                    for it in items:
                        val = it.get('value') if isinstance(it, dict) else str(it)
                        if val:
                            ioc_rows.append((sha256, kind, val))
                con.executemany(
                    "INSERT INTO iocs (sha256, kind, value) VALUES (?, ?, ?)",
                    ioc_rows)
                con.execute("DELETE FROM strings_fts WHERE sha256=?", (sha256,))
                str_rows = []
                for s in report.get('interesting_strings', []) or []:
                    txt = s.get('string', '') if isinstance(s, dict) else ''
                    if txt:
                        str_rows.append((sha256, txt))
                con.executemany(
                    "INSERT INTO strings_fts (sha256, text) VALUES (?, ?)",
                    str_rows)
        except Exception as e:
            _log.warning("could not index report %s: %s", sha256, e)
    def load(self, sha256: str) -> Optional[dict]:
        if not _SHA_RE.match(sha256 or ''):
            return None
        rpath = self.reports_dir / f"{sha256}.json"
        if not rpath.exists():
            return None
        try:
            data = json.loads(rpath.read_text(encoding='utf-8'))
        except Exception as e:
            _log.warning("corrupt report %s: %s", rpath, e)
            return None
        if isinstance(data, dict):
            data.setdefault('schema_version', 1)   # pre-versioning reports
        return data
    def history(self, limit: int = 20) -> List[dict]:
        with self._connect() as con:
            con.row_factory = sqlite3.Row
            rows = con.execute(
                "SELECT sha256, name, verdict, score, family, "
                "evidence_support, analyzed_at "
                "FROM samples ORDER BY analyzed_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
    def search_strings(self, query: str, limit: int = 50) -> List[dict]:
        with self._connect() as con:
            con.row_factory = sqlite3.Row
            try:
                # Quote query to escape FTS5 special chars
                safe_query = '"' + query.replace('"', '""') + '"'
                rows = con.execute(
                    "SELECT s.sha256, s.name, s.verdict, s.score, "
                    "s.family, f.text "
                    "FROM strings_fts f JOIN samples s ON s.sha256 = f.sha256 "
                    "WHERE strings_fts MATCH ? LIMIT ?",
                    (safe_query, limit)
                ).fetchall()
            except sqlite3.OperationalError:
                return []
        return [dict(r) for r in rows]
    def search_ioc(self, value: str, limit: int = 50) -> List[dict]:
        with self._connect() as con:
            con.row_factory = sqlite3.Row
            rows = con.execute(
                "SELECT s.sha256, s.name, s.verdict, s.score, s.family, "
                "i.kind "
                "FROM iocs i JOIN samples s ON s.sha256 = i.sha256 "
                "WHERE i.value LIKE ? ESCAPE '\\' LIMIT ?",
                (f'%{_like_escape(value)}%', limit)
            ).fetchall()
        return [dict(r) for r in rows]
    def search_family(self, family: str, limit: int = 100) -> List[dict]:
        with self._connect() as con:
            con.row_factory = sqlite3.Row
            rows = con.execute(
                "SELECT sha256, name, verdict, score, family, analyzed_at "
                "FROM samples WHERE family LIKE ? ESCAPE '\\' "
                "ORDER BY analyzed_at DESC LIMIT ?",
                (f'%{_like_escape(family)}%', limit)
            ).fetchall()
        return [dict(r) for r in rows]

