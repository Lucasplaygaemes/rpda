"""rpda_core — análise reversa de binários com Radare2 (pacote modular)."""

from .analyzer import ReverseEngineerAnalyzer
from .batch import run_batch_mode
from .cli import main
from .constants import *
from .models import (DecryptedString, FunctionAnalysis, PlaybookMatch, ThreatReport,
                     Vulnerability, VulnerabilityType)

__all__ = [
    "ReverseEngineerAnalyzer", "run_batch_mode", "main",
    "DecryptedString", "FunctionAnalysis", "PlaybookMatch", "ThreatReport",
    "Vulnerability", "VulnerabilityType",
]
