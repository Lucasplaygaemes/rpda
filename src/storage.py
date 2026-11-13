"""SQLite-backed report storage for history and cross-report search."""
import json
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional
class ReportStore:
    def __init__(self, root: Optional[str] = None):
        self.root = Path(root) if root else Path.home() / '.rpda'
        self.reports_dir = self.root / 'reports'
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / 'db.sqlite'
        self._init_db()
    def _init_db(self):
        with sqlite3.connect(self.db_path) as con:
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
                CREATE VIRTUAL TABLE IF NOT EXISTS strings_fts
                USING fts5(sha256, text);
                CREATE INDEX IF NOT EXISTS idx_samples_family ON samples(family);
                CREATE INDEX IF NOT EXISTS idx_samples_verdict ON samples(verdict);
            """)
    def save(self, sha256: str, report: dict, name: str, path: str):
        rpath = self.reports_dir / f"{sha256}.json"
        try:
            rpath.write_text(json.dumps(report, default=str, indent=2),
                             encoding='utf-8')
        except Exception:
            pass
        threat = report.get('threat_analysis') or {}
        top_pb = {}
        if isinstance(threat.get('playbook_matches'), list) and threat['playbook_matches']:
            top_pb = threat['playbook_matches'][0] or {}
        with sqlite3.connect(self.db_path) as con:
            con.execute(
                "INSERT OR REPLACE INTO samples "
                "(sha256, name, path, verdict, score, family, evidence_support) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sha256, name, path,
                 threat.get('verdict'), threat.get('score'),
                 top_pb.get('category'), threat.get('evidence_support', 0)))
            con.execute("DELETE FROM iocs WHERE sha256=?", (sha256,))
            iocs = threat.get('iocs') or {}
            for kind, items in iocs.items():
                if not isinstance(items, list):
                    continue
                for it in items:
                    val = it.get('value') if isinstance(it, dict) else str(it)
                    if val:
                        con.execute(
                            "INSERT INTO iocs (sha256, kind, value) VALUES (?, ?, ?)",
                            (sha256, kind, val))
            con.execute("DELETE FROM strings_fts WHERE sha256=?", (sha256,))
            for s in report.get('interesting_strings', []):
                txt = s.get('string', '') if isinstance(s, dict) else ''
                if txt:
                    con.execute(
                        "INSERT INTO strings_fts (sha256, text) VALUES (?, ?)",
                        (sha256, txt))
    def load(self, sha256: str) -> Optional[dict]:
        rpath = self.reports_dir / f"{sha256}.json"
        if not rpath.exists():
            return None
        try:
            return json.loads(rpath.read_text(encoding='utf-8'))
        except Exception:
            return None
    def history(self, limit: int = 20) -> List[dict]:
        with sqlite3.connect(self.db_path) as con:
            con.row_factory = sqlite3.Row
            rows = con.execute(
                "SELECT sha256, name, verdict, score, family, "
                "evidence_support, analyzed_at "
                "FROM samples ORDER BY analyzed_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
    def search_strings(self, query: str, limit: int = 50) -> List[dict]:
        with sqlite3.connect(self.db_path) as con:
            con.row_factory = sqlite3.Row
            try:
                rows = con.execute(
                    "SELECT s.sha256, s.name, s.verdict, s.score, s.family, f.text "
                    "FROM strings_fts f JOIN samples s ON s.sha256 = f.sha256 "
                    "WHERE strings_fts MATCH ? LIMIT ?", (query, limit)
                ).fetchall()
            except sqlite3.OperationalError:
                return []
        return [dict(r) for r in rows]
    def search_ioc(self, value: str, limit: int = 50) -> List[dict]:
        with sqlite3.connect(self.db_path) as con:
            con.row_factory = sqlite3.Row
            rows = con.execute(
                "SELECT s.sha256, s.name, s.verdict, s.score, s.family, i.kind "
                "FROM iocs i JOIN samples s ON s.sha256 = i.sha256 "
                "WHERE i.value LIKE ? LIMIT ?", (f"%{value}%", limit)
            ).fetchall()
        return [dict(r) for r in rows]
    
