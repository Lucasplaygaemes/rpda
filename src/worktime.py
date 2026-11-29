"""Persistent work-time tracking for rpda sessions.
Records every session (TUI or CLI) to ~/.rpda/worktime.json and provides
aggregated reports (today / week / month / semester / year / total), with
a split between TUI time and total time (CLI = total - TUI).
Schema (v1):
  {
    "sessions": [
      {"start": "ISO8601Z", "end": "ISO8601Z",
       "seconds": 933.14, "kind": "tui"|"cli",
       "mode": "explore", "sha256": "..."}
    ]
  }
Design:
  - Atomic write (tmp + os.replace) — never truncates on interrupt.
  - Corrupt file backed up, not overwritten.
  - Sessions stored individually; aggregation is computed on read.
  - `kind` = "tui" or "cli" (batch/analysis).
  - Total = sum(all). TUI = sum(kind=="tui"). CLI = Total - TUI (implicit).
  - Bounded to last 5000 sessions to avoid unbounded growth.
"""
from __future__ import annotations
import datetime as _dt
import json
import os
from pathlib import Path
from typing import Dict, Optional
_PT_WEEKDAYS = ['segunda', 'terça', 'quarta', 'quinta', 'sexta',
                'sábado', 'domingo']
_PT_MONTHS = ['janeiro', 'fevereiro', 'março', 'abril', 'maio', 'junho',
              'julho', 'agosto', 'setembro', 'outubro', 'novembro',
              'dezembro']
def _fmt_duration(seconds: float) -> str:
    seconds = int(max(0.0, seconds))
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h}h {m:02d}m {s:02d}s"
def _parse_iso(s: str) -> Optional[_dt.datetime]:
    if not s:
        return None
    try:
        if s.endswith('Z'):
            s = s[:-1] + '+00:00'
        return _dt.datetime.fromisoformat(s)
    except (ValueError, TypeError):
        return None
class WorkTimeStore:
    """Read/write the worktime.json session log and aggregate reports."""
    def __init__(self, root: Optional[Path] = None):
        self.root = Path(root) if root else Path.home() / '.rpda'
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / 'worktime.json'
        self._data: Dict = self._load()
    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _load(self) -> Dict:
        if not self.path.exists():
            return {'sessions': []}
        try:
            data = json.loads(self.path.read_text(encoding='utf-8'))
            if not isinstance(data, dict):
                raise ValueError("worktime.json root is not a dict")
            if not isinstance(data.get('sessions'), list):
                data['sessions'] = []
            return data
        except Exception:
            try:
                ts = _dt.datetime.now().strftime('%Y%m%d-%H%M%S')
                backup = self.path.with_suffix(f'.json.corrupt-{ts}')
                self.path.rename(backup)
            except Exception:
                pass
            return {'sessions': []}
    def _save(self):
        try:
            tmp = self.path.with_suffix('.json.tmp')
            tmp.write_text(
                json.dumps(self._data, indent=2, ensure_ascii=False),
                encoding='utf-8',
            )
            os.replace(tmp, self.path)
        except Exception:
            try:
                if tmp.exists():
                    os.remove(tmp)
            except Exception:
                pass
    # ------------------------------------------------------------------
    # Recording
    # ------------------------------------------------------------------
    def record_session(self, start: float, end: float,
                       kind: str = 'tui',
                       mode: Optional[str] = None,
                       sha256: Optional[str] = None) -> None:
        """Append one session. start/end are unix timestamps (floats)."""
        seconds = max(0.0, float(end) - float(start))
        if seconds < 1.0:
            return  # ignore sub-second noise (avoid file churn)
        try:
            start_dt = _dt.datetime.fromtimestamp(float(start),
                                                 tz=_dt.timezone.utc)
            end_dt = _dt.datetime.fromtimestamp(float(end),
                                               tz=_dt.timezone.utc)
        except (ValueError, OSError, OverflowError):
            return
        entry = {
            'start': start_dt.strftime('%Y-%m-%dT%H:%M:%SZ'),
            'end': end_dt.strftime('%Y-%m-%dT%H:%M:%SZ'),
            'seconds': round(seconds, 2),
            'kind': kind if kind in ('tui', 'cli') else 'tui',
        }
        if mode:
            entry['mode'] = str(mode)
        if sha256 and sha256 != '?':
            entry['sha256'] = str(sha256)
        self._data.setdefault('sessions', []).append(entry)
        if len(self._data['sessions']) > 5000:
            self._data['sessions'] = self._data['sessions'][-5000:]
        self._save()
    # ------------------------------------------------------------------
    # Aggregation
    # ------------------------------------------------------------------
    def _bounds(self, now: _dt.datetime):
        """Return (today, week, month, semester, year) boundaries in local
        time as timezone-aware datetimes at 00:00:00."""
        local = now.astimezone()
        today = local.replace(hour=0, minute=0, second=0, microsecond=0)
        week = today - _dt.timedelta(days=today.weekday())
        month = today.replace(day=1)
        sem_start_month = 1 if local.month <= 6 else 7
        semester = today.replace(month=sem_start_month, day=1)
        year = today.replace(month=1, day=1)
        return today, week, month, semester, year
    def summary(self, now: Optional[_dt.datetime] = None) -> Dict:
        """Aggregate sessions. now defaults to current local time."""
        if now is None:
            now = _dt.datetime.now().astimezone()
        if now.tzinfo is None:
            now = now.astimezone()
        today, week, month, semester, year = self._bounds(now)
        b_today = today.timestamp()
        b_week = week.timestamp()
        b_month = month.timestamp()
        b_sem = semester.timestamp()
        b_year = year.timestamp()
        sums = {
            'today_total': 0.0, 'today_tui': 0.0,
            'week_total': 0.0, 'week_tui': 0.0,
            'month_total': 0.0, 'month_tui': 0.0,
            'semester_total': 0.0, 'semester_tui': 0.0,
            'year_total': 0.0, 'year_tui': 0.0,
            'total': 0.0, 'tui_total': 0.0,
        }
        for entry in self._data.get('sessions', []):
            try:
                sec = float(entry.get('seconds', 0) or 0)
            except (ValueError, TypeError):
                continue
            if sec <= 0:
                continue
            start_dt = _parse_iso(entry.get('start', ''))
            if start_dt is None:
                continue
            start_ts = start_dt.timestamp()
            is_tui = (entry.get('kind') == 'tui')
            sums['total'] += sec
            if is_tui:
                sums['tui_total'] += sec
            if start_ts >= b_year:
                sums['year_total'] += sec
                if is_tui:
                    sums['year_tui'] += sec
                if start_ts >= b_sem:
                    sums['semester_total'] += sec
                    if is_tui:
                        sums['semester_tui'] += sec
                    if start_ts >= b_month:
                        sums['month_total'] += sec
                        if is_tui:
                            sums['month_tui'] += sec
                        if start_ts >= b_week:
                            sums['week_total'] += sec
                            if is_tui:
                                sums['week_tui'] += sec
                            if start_ts >= b_today:
                                sums['today_total'] += sec
                                if is_tui:
                                    sums['today_tui'] += sec
        sums['date_label'] = (
            f"{_PT_WEEKDAYS[now.weekday()]}, "
            f"{_PT_MONTHS[now.month - 1]} {now.day}, {now.year}")
        return sums
    def format_report(self, now: Optional[_dt.datetime] = None) -> str:
        """Return the two-column work time report."""
        s = self.summary(now=now)
        lines = [
            '--- Work Time Report ---',
            f"Date: {s['date_label']}",
            f"{'':>12}   {'Total':>13}   {'TUI':>13}",
            f"{'Today':>12}:  {_fmt_duration(s['today_total']):>13}   "
            f"{_fmt_duration(s['today_tui']):>13}",
            f"{'Week':>12}:  {_fmt_duration(s['week_total']):>13}   "
            f"{_fmt_duration(s['week_tui']):>13}",
            f"{'Month':>12}:  {_fmt_duration(s['month_total']):>13}   "
            f"{_fmt_duration(s['month_tui']):>13}",
            f"{'Semester':>12}:  {_fmt_duration(s['semester_total']):>13}   "
            f"{_fmt_duration(s['semester_tui']):>13}",
            f"{'Year':>12}:  {_fmt_duration(s['year_total']):>13}   "
            f"{_fmt_duration(s['year_tui']):>13}",
            f"{'Total Timer':>12}:  {_fmt_duration(s['total']):>13}   "
            f"{_fmt_duration(s['tui_total']):>13}",
        ]
        return '\n'.join(lines)

