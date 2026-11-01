#!/usr/bin/env python3
"""
llm_verify.py — Passo 3 do rpda (com tool calling + verbose + stream + audit).
Duas passadas:
  1. verify : confirma/refuta o achado estático (prompt v1_verify)
  2. audit  : busca OUTRAS vulnerabilidades que o estático perdeu (v1_audit)
Configuração sensível via variáveis de ambiente (flags têm precedência):
  RPDA_LLM_URL      URL base        (default: http://127.0.0.1:8000/v1)
  RPDA_LLM_API_KEY  API key         (default: vazio = sem Authorization)
  RPDA_LLM_MODEL    modelo          (default: qwen3-colibri)
  RPDA_LLM_CTX      context window  (default: 16384)
  RPDA_LLM_TIMEOUT  timeout (seg)   (default: 600)
"""
import json
import sys
import time
import re
import os
import hashlib
import argparse
import urllib.request
import urllib.error
from pathlib import Path
from dataclasses import dataclass, field, asdict, is_dataclass
from enum import Enum
from typing import List, Dict, Optional, Tuple, Any
# ---------------------------------------------------------------------------
# Defaults vindos do ambiente (evita credenciais hardcoded no código).
# ---------------------------------------------------------------------------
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
DEFAULT_BASE_URL = _env_str("RPDA_LLM_URL", "http://127.0.0.1:8000/v1")
DEFAULT_API_KEY  = _env_str("RPDA_LLM_API_KEY", "")
DEFAULT_MODEL    = _env_str("RPDA_LLM_MODEL", "qwen3-colibri")
DEFAULT_CTX      = _env_int("RPDA_LLM_CTX", 16384)
DEFAULT_TIMEOUT  = _env_int("RPDA_LLM_TIMEOUT", 600)
DEFAULT_MAX_CODE_LINES = 300
DEFAULT_TOP_N = 10
DEFAULT_MAX_TOOL_ROUNDS = 3
CACHE_FILE = "verified_cache.json"
PROMPT_VERSION_VERIFY = "v1_verify"
PROMPT_VERSION_AUDIT = "v1_audit"
_DIM = "\033[2m"
_RESET = "\033[0m"
_CYAN = "\033[36m"
_YELLOW = "\033[33m"
_GREEN = "\033[32m"
_MAGENTA = "\033[35m"
def _normalize_data(obj: Any) -> Any:
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return {k: _normalize_data(v) for k, v in asdict(obj).items()}
    if isinstance(obj, dict):
        return {str(k): _normalize_data(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_normalize_data(x) for x in obj]
    try:
        return str(obj)
    except Exception:
        return None
TOOL_DEFINITIONS: List[Dict] = [
    {"type": "function", "function": {
        "name": "get_stack_layout",
        "description": "Stack layout (variáveis e tamanhos) de uma função.",
        "parameters": {"type": "object",
                       "properties": {"addr": {"type": "string"}},
                       "required": ["addr"]}}},
    {"type": "function", "function": {
        "name": "get_call_xrefs",
        "description": "Callers e callees de uma função.",
        "parameters": {"type": "object",
                       "properties": {"addr": {"type": "string"}},
                       "required": ["addr"]}}},
    {"type": "function", "function": {
        "name": "get_decompiled",
        "description": "Pseudocódigo de OUTRA função (caller/callee).",
        "parameters": {"type": "object",
                       "properties": {"addr": {"type": "string"},
                                      "decompiler": {"type": "string",
                                                     "enum": ["pdg", "pdd", "pdc", "pdf"]}},
                       "required": ["addr"]}}},
    {"type": "function", "function": {
        "name": "get_strings_used_by",
        "description": "Strings referenciadas por uma função.",
        "parameters": {"type": "object",
                       "properties": {"addr": {"type": "string"}},
                       "required": ["addr"]}}},
    {"type": "function", "function": {
        "name": "check_mitigations",
        "description": "Mitigações do binário.",
        "parameters": {"type": "object", "properties": {}}}},
]
@dataclass
class FindingRef:
    function_name: str
    function_address: str
    decompiler: str
    vuln_type: str
    line_number: int
    line_content: str
    confidence: float
    severity: float
    description: str
    remediation: str
    taint_flow: Optional[str] = None
    context_notes: List[str] = field(default_factory=list)
    code_lines: List[str] = field(default_factory=list)
@dataclass
class Verdict:
    function_name: str
    vuln_type: str
    original_line: int
    verdict: str
    confidence: float
    reasoning: str
    remediation: str
    snippet: str = ""
    line: int = 0
    valid_grounding: bool = True
    error: Optional[str] = None
    extra_findings: List[Dict] = field(default_factory=list)
def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
def _load_cache(path: Path) -> Dict:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}
def _save_cache(path: Path, cache: Dict) -> None:
    try:
        path.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass
def _extract_json(text: str) -> Optional[dict]:
    if not text:
        return None
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*", "", text)
    text = re.sub(r"\s*```$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    depth, in_string, escape, start = 0, False, False, None
    for i, ch in enumerate(text):
        if escape:
            escape = False
            continue
        if ch == "\\" and in_string:
            escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start is not None:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    start = None
                    depth = 0
    return None
def _snippet_in_code(snippet: str, code_lines: List[str]) -> bool:
    if not snippet:
        return False
    norm = re.sub(r"\s+", " ", snippet.strip())
    for line in code_lines:
        nl = re.sub(r"\s+", " ", line.strip())
        if norm in nl or (len(nl) > 8 and nl in norm):
            return True
    return False
def _recortar_codigo(code_lines: List[str], sink_line: int,
                     max_lines: int) -> Tuple[List[str], bool]:
    if len(code_lines) <= max_lines:
        return code_lines, False
    if sink_line <= 0:
        return code_lines[:max_lines], True
    center = sink_line - 1
    half = max_lines // 2
    start = max(0, center - half)
    end = min(len(code_lines), start + max_lines)
    if end - start < max_lines:
        start = max(0, end - max_lines)
    return code_lines[start:end], True
class LLMVerifier:
    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str = DEFAULT_API_KEY,
        model: str = DEFAULT_MODEL,
        ctx: int = DEFAULT_CTX,
        timeout: int = DEFAULT_TIMEOUT,
        max_code_lines: int = DEFAULT_MAX_CODE_LINES,
        top_n: int = DEFAULT_TOP_N,
        output_dir: str = ".",
        analyzer: Any = None,
        use_tools: bool = True,
        max_tool_rounds: int = DEFAULT_MAX_TOOL_ROUNDS,
        verbose: bool = False,
        stream: bool = False,
        audit: bool = False,
        audit_only: bool = False,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.ctx = ctx
        self.timeout = timeout
        self.max_code_lines = max_code_lines
        self.top_n = top_n
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.cache_path = self.output_dir / CACHE_FILE
        self.cache = _load_cache(self.cache_path)
        self.analyzer = analyzer
        self.use_tools = use_tools and (analyzer is not None)
        self.max_tool_rounds = max_tool_rounds
        self.verbose = verbose
        self.stream = stream
        self.audit = audit or audit_only
        self.audit_only = audit_only
        if not self.api_key and not self.base_url.startswith(
                ("http://127.", "http://localhost", "http://[::1]")):
            print(
                "Aviso: API key vazia e URL não-local. "
                "Defina RPDA_LLM_API_KEY (ou --api-key).",
                file=sys.stderr,
            )
    # ---------------- HTTP ----------------
    def _post_chat(self, payload: Dict) -> Optional[str]:
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            print(f"  [HTTP {e.code}] {e.read().decode(errors='replace')[:300]}", file=sys.stderr)
            return None
        except Exception as e:
            print(f"  [rede] {e}", file=sys.stderr)
            return None
    def _post_chat_stream(self, payload: Dict) -> Optional[Tuple[str, List[Dict]]]:
        payload = dict(payload)
        payload["stream"] = True
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            print(f"  [stream HTTP {e.code}]", file=sys.stderr)
            return None
        except Exception as e:
            print(f"  [stream rede] {e}", file=sys.stderr)
            return None
        try:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "text/event-stream" not in ctype and "json" in ctype:
                body = resp.read().decode("utf-8", errors="replace")
                try:
                    obj = json.loads(body)
                    msg = obj["choices"][0]["message"]
                    return msg.get("content", "") or "", msg.get("tool_calls") or []
                except Exception:
                    return None
            content_parts: List[str] = []
            tc_acc: Dict[int, Dict] = {}
            printed = False
            for raw in resp:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line.startswith("data: "):
                    continue
                chunk_data = line[6:]
                if chunk_data == "[DONE]":
                    break
                try:
                    chunk = json.loads(chunk_data)
                except json.JSONDecodeError:
                    continue
                try:
                    delta = chunk["choices"][0].get("delta", {}) or {}
                except (KeyError, IndexError):
                    continue
                if self.verbose and delta.get("content"):
                    if not printed:
                        print(f"    {_CYAN}── raciocínio ──{_RESET}")
                        printed = True
                    print(delta["content"], end="", flush=True)
                if delta.get("content"):
                    content_parts.append(delta["content"])
                for tc in (delta.get("tool_calls") or []):
                    idx = tc.get("index", 0)
                    if idx not in tc_acc:
                        tc_acc[idx] = {"id": "", "type": "function",
                                       "function": {"name": "", "arguments": ""}}
                    if tc.get("id"):
                        tc_acc[idx]["id"] = tc["id"]
                    fn = tc.get("function") or {}
                    if fn.get("name"):
                        tc_acc[idx]["function"]["name"] += fn["name"]
                    if fn.get("arguments"):
                        tc_acc[idx]["function"]["arguments"] += fn["arguments"]
            if self.verbose and printed:
                print(f"\n    {_CYAN}──────────────────{_RESET}")
            return "".join(content_parts), [tc_acc[k] for k in sorted(tc_acc)]
        finally:
            try:
                resp.close()
            except Exception:
                pass
    def _chat(self, messages: List[Dict], max_tokens: int = 2048) -> Optional[str]:
        payload = {"model": self.model, "messages": messages,
                   "temperature": 0.1, "max_tokens": max_tokens, "stream": False}
        raw = self._post_chat(payload)
        if raw is None:
            return None
        try:
            return json.loads(raw)["choices"][0]["message"]["content"]
        except Exception:
            return None
    # ---------------- Tools ----------------
    def _execute_tool(self, name: str, args: Dict) -> Any:
        a = self.analyzer
        if a is None:
            return {"error": "analyzer indisponível"}
        if name == "get_stack_layout":
            return a._get_stack_layout(args.get("addr", ""))
        if name == "check_mitigations":
            return dict(a.mitigations or {})
        if name == "get_call_xrefs":
            addr = args.get("addr", "")
            try:
                callers, callees = [], []
                raw1 = a._execute_radare2_command(f'axtj @ {addr}')
                raw2 = a._execute_radare2_command(f'axfj @ {addr}')
                if raw1:
                    for r in json.loads(raw1):
                        if isinstance(r, dict):
                            nm = r.get('fcn_name') or r.get('name') or r.get('from')
                            if nm:
                                callers.append(str(nm))
                if raw2:
                    for r in json.loads(raw2):
                        if isinstance(r, dict):
                            nm = r.get('fcn_name') or r.get('name') or r.get('to')
                            if nm:
                                callees.append(str(nm))
                return {"callers": callers[:10], "callees": callees[:10]}
            except Exception as e:
                return {"error": str(e)}
        if name == "get_decompiled":
            addr = args.get("addr", "")
            dec = args.get("decompiler")
            try:
                a._execute_radare2_command(f's {addr}')
                if dec:
                    code = a._execute_radare2_command(dec, timeout=45)
                else:
                    code, _ = a._get_decompiled_code(addr)
                return {"addr": addr, "code": (code or "")[:8000]}
            except Exception as e:
                return {"error": str(e)}
        if name == "get_strings_used_by":
            return self._get_strings_for_function(args.get("addr", ""))
        return {"error": f"tool desconhecida: {name}"}
    def _get_strings_for_function(self, addr: str) -> List[Dict]:
        a = self.analyzer
        if a is None:
            return []
        result, seen = [], set()
        try:
            a._execute_radare2_command(f's {addr}')
            raw = a._execute_radare2_command('pdfj')
            if not raw:
                return result
            data = json.loads(raw)
            for op in data.get('ops', []):
                disasm = op.get('disasm', '') or ''
                for m in re.finditer(r'str\.([A-Za-z0-9_]+)', disasm):
                    ref = m.group(1)
                    if ref in seen:
                        continue
                    seen.add(ref)
                    if re.fullmatch(r'[0-9a-fA-F]+', ref):
                        vaddr = int(ref, 16)
                        raw_s = a._execute_radare2_command(f'ps @ {vaddr}')
                        if raw_s:
                            result.append({'addr': hex(vaddr),
                                           'string': raw_s.strip()[:200]})
                    if len(result) >= 20:
                        return result
        except Exception:
            pass
        return result
    def _chat_with_tools(self, messages: List[Dict],
                         max_tokens: int = 2048) -> Optional[str]:
        if not self.use_tools:
            return self._chat(messages, max_tokens=max_tokens)
        current = list(messages)
        for round_num in range(self.max_tool_rounds + 1):
            payload = {"model": self.model, "messages": current,
                       "temperature": 0.1, "max_tokens": max_tokens, "stream": False,
                       "tools": TOOL_DEFINITIONS, "tool_choice": "auto"}
            content, tool_calls = "", []
            if self.stream:
                res = self._post_chat_stream(payload)
                if res is not None:
                    content, tool_calls = res
                else:
                    raw = self._post_chat({**payload, "stream": False})
                    if raw is None:
                        return None
                    try:
                        msg = json.loads(raw)["choices"][0]["message"]
                        content = msg.get("content", "") or ""
                        tool_calls = msg.get("tool_calls") or []
                    except Exception:
                        return None
            else:
                raw = self._post_chat(payload)
                if raw is None:
                    payload.pop("tools", None); payload.pop("tool_choice", None)
                    raw = self._post_chat(payload)
                    if raw is None:
                        return None
                    try:
                        return json.loads(raw)["choices"][0]["message"].get("content", "")
                    except Exception:
                        return None
                try:
                    msg = json.loads(raw)["choices"][0]["message"]
                    content = msg.get("content", "") or ""
                    tool_calls = msg.get("tool_calls") or []
                except Exception:
                    return None
                if self.verbose and content:
                    print(f"    {_CYAN}── raciocínio ──{_RESET}")
                    print("    " + content.replace("\n", "\n    "))
                    print(f"    {_CYAN}──────────────────{_RESET}")
            if not tool_calls:
                return content
            if round_num >= self.max_tool_rounds:
                current.append({"role": "user",
                                "content": "Responda agora em JSON estrito, sem chamar ferramentas."})
                return self._chat(current, max_tokens=max_tokens)
            assistant_msg = {"role": "assistant", "content": content or "",
                             "tool_calls": tool_calls}
            current.append(assistant_msg)
            for tc in tool_calls:
                fn = tc.get("function", {}) or {}
                tname = fn.get("name", "")
                try:
                    targs = json.loads(fn.get("arguments", "{}") or "{}")
                except Exception:
                    targs = {}
                if self.verbose:
                    print(f"    {_YELLOW}→ tool: {tname}("
                          + ", ".join(f"{k}={v}" for k, v in targs.items())
                          + f"){_RESET}")
                else:
                    print(f"    [tool] {tname}("
                          + ", ".join(f"{k}={v}" for k, v in targs.items()) + ")")
                res = self._execute_tool(tname, targs)
                sres = json.dumps(res, ensure_ascii=False, default=str)
                if len(sres) > 4000:
                    sres = sres[:4000] + "...(truncado)"
                if self.verbose:
                    prev = sres if len(sres) <= 600 else sres[:600] + "..."
                    print(f"    {_DIM}  resultado: {prev}{_RESET}")
                current.append({"role": "tool",
                                "tool_call_id": tc.get("id", ""),
                                "content": sres})
        return None
    # ---------------- Prompts ----------------
    def _build_verify_prompt(self, f: FindingRef, code_block: str,
                             truncated: bool) -> List[Dict]:
        sistema = (
            "Você é um auditor de segurança especializado em código decompilado de binários. "
            "Analise APENAS a função fornecida. O decompilador pode ter introduzido ruído; "
            "não reporte issues de estilo ou artefatos. "
            "Você tem ferramentas para consultar stack layout, call xrefs, pseudocódigo de "
            "outras funções, strings e mitigações. Use-as quando precisar. "
            "Responda em JSON estrito, sem markdown, sem prosa."
        )
        trunc = ""
        if truncated:
            trunc = (f"\n[Pseudocódigo recortado para {self.max_code_lines} linhas. "
                     "Use get_decompiled(addr) se precisar da função inteira.]\n")
        ctx = (
            f"Função '{f.function_name}' @ {f.function_address} (decompilador: {f.decompiler}).\n"
            f"Achado do analisador estático:\n"
            f"- Tipo: {f.vuln_type}\n"
            f"- Linha: {f.line_number}\n"
            f"- Trecho: {f.line_content}\n"
            f"- Confiança: {f.confidence:.2f} | Severidade: {f.severity:.1f}/10\n"
            f"- Descrição: {f.description}\n"
            f"- Remediação: {f.remediation}\n"
        )
        if f.taint_flow:
            ctx += f"- Fluxo de taint: {f.taint_flow}\n"
        if f.context_notes:
            ctx += f"- Notas: {'; '.join(f.context_notes)}\n"
        instr = (
            "\nSua tarefa (APENAS verificar o achado acima):\n"
            "1. Confirmar, refutar ou declarar incerteza.\n"
            "2. Citar a linha exata e um trecho literal (≤80 chars) do código.\n\n"
            "Formato (JSON estrito):\n"
            '{"function":"nome","findings":[{"type":"tipo","line":42,'
            '"snippet":"strcpy(buf, argv[1]);","verdict":"confirmed"|"refuted"|"unsure",'
            '"confidence":0.0,"reasoning":"1-3 frases","remediation":"..."}]}\n'
        )
        return [{"role": "system", "content": sistema},
                {"role": "user", "content": ctx + trunc
                 + "\nCÓDIGO:\n```c\n" + code_block + "\n```\n" + instr}]
    def _build_audit_prompt(self, f: FindingRef, code_block: str,
                            truncated: bool,
                            static_findings: List[Dict]) -> List[Dict]:
        sistema = (
            "Você é um auditor de segurança especializado em código decompilado de binários. "
            "O analisador estático JÁ encontrou os achados listados abaixo. "
            "Sua tarefa é encontrar OUTRAS vulnerabilidades que ele pode ter perdido. "
            "NÃO repita os achados já listados. "
            "Use as ferramentas para verificar tamanhos de buffer, callers e strings. "
            "Responda em JSON estrito, sem markdown."
        )
        trunc = ""
        if truncated:
            trunc = (f"\n[Pseudocódigo recortado para {self.max_code_lines} linhas. "
                     "Use get_decompiled(addr) se precisar.]\n")
        lista = "\n".join(
            f"- {x.get('type')} na linha {x.get('line_number')}: {x.get('line_content', '')[:80]}"
            for x in static_findings[:20]
        )
        ctx = (
            f"Função '{f.function_name}' @ {f.function_address}.\n"
            f"Achados já identificados pelo analisador estático:\n{lista or '(nenhum)'}\n"
        )
        instr = (
            "\nSua tarefa (APENAS audit — encontre novos achados):\n"
            "1. NÃO repita os achados já listados acima.\n"
            "2. Encontre OUTRAS vulnerabilidades reais (buffer overflow, "
            "command injection, format string, integer overflow, use-after-free, "
            "null deref, race condition, logic bugs).\n"
            "3. Para cada achado novo, cite linha exata e trecho literal (≤80 chars).\n"
            "4. Se não houver nada novo, retorne lista vazia.\n\n"
            "Formato (JSON estrito):\n"
            '{"function":"nome","extra_findings":[{"type":"tipo","line":42,'
            '"snippet":"...","confidence":0.0,"reasoning":"1-3 frases",'
            '"remediation":"..."}]}\n'
        )
        return [{"role": "system", "content": sistema},
                {"role": "user", "content": ctx + trunc
                 + "\nCÓDIGO:\n```c\n" + code_block + "\n```\n" + instr}]
    # ---------------- Verify (pass 1) ----------------
    def verify_finding(self, f: FindingRef) -> Verdict:
        cache_key = _sha256(
            f.function_name + f.decompiler + "".join(f.code_lines)
            + str(f.line_number) + f.vuln_type + PROMPT_VERSION_VERIFY
            + ("tools" if self.use_tools else "no-tools")
            + ("stream" if self.stream else "no-stream")
        )
        if cache_key in self.cache:
            print(f"  [cache] verify {f.function_name} — {f.vuln_type}")
            try:
                return Verdict(**self.cache[cache_key])
            except TypeError:
                pass
        code_window, truncated = _recortar_codigo(
            f.code_lines, f.line_number, self.max_code_lines)
        if not code_window:
            return Verdict(function_name=f.function_name, vuln_type=f.vuln_type,
                           original_line=f.line_number, verdict="unsure",
                           confidence=0.0, reasoning="", remediation="",
                           error="pseudocódigo vazio")
        messages = self._build_verify_prompt(f, "\n".join(code_window), truncated)
        print(f"  [verify] {f.function_name} ({f.vuln_type}) — {len(code_window)} linhas"
              f"{' [truncado]' if truncated else ''}")
        raw = self._chat_with_tools(messages)
        if raw is None:
            print("  retry enxuto...")
            raw = self._chat(messages, max_tokens=1024)
        if raw is None:
            v = Verdict(function_name=f.function_name, vuln_type=f.vuln_type,
                        original_line=f.line_number, verdict="unsure",
                        confidence=0.0, reasoning="", remediation="",
                        error="falha LLM")
            self.cache[cache_key] = asdict(v)
            return v
        parsed = _extract_json(raw)
        if self.verbose and parsed is None:
            print(f"    {_DIM}── raw ──{_RESET}\n    "
                  + raw[:1500].replace("\n", "\n    ") + f"\n    {_DIM}──────{_RESET}")
        if not parsed or "findings" not in parsed:
            v = Verdict(function_name=f.function_name, vuln_type=f.vuln_type,
                        original_line=f.line_number, verdict="unsure",
                        confidence=0.0, reasoning="", remediation="",
                        error=f"JSON inválido: {raw[:200]}")
            self.cache[cache_key] = asdict(v)
            return v
        best = None
        for item in parsed.get("findings", []):
            if isinstance(item, dict) and f.vuln_type.lower() in str(item.get("type", "")).lower():
                best = item
                break
        if best is None and parsed.get("findings"):
            best = parsed["findings"][0]
        if best is None:
            v = Verdict(function_name=f.function_name, vuln_type=f.vuln_type,
                        original_line=f.line_number, verdict="unsure",
                        confidence=0.0, reasoning="", remediation="",
                        error="nenhum finding")
            self.cache[cache_key] = asdict(v)
            return v
        snippet = str(best.get("snippet", "")).strip()
        try:
            line = int(best.get("line", 0))
        except Exception:
            line = 0
        grounding = _snippet_in_code(snippet, code_window) if snippet else False
        vs = str(best.get("verdict", "unsure")).strip().lower()
        if vs in ("confirmed", "confirm", "true", "yes"):
            vs = "confirmed"
        elif vs in ("refuted", "refute", "false", "no"):
            vs = "refuted"
        else:
            vs = "unsure"
        try:
            conf = float(best.get("confidence", 0.0))
        except Exception:
            conf = 0.0
        v = Verdict(function_name=f.function_name,
                    vuln_type=str(best.get("type", f.vuln_type)),
                    original_line=f.line_number, verdict=vs, confidence=conf,
                    reasoning=str(best.get("reasoning", "")),
                    remediation=str(best.get("remediation", "")),
                    snippet=snippet, line=line, valid_grounding=grounding)
        if snippet and not grounding:
            v.verdict = "unsure"
            v.reasoning += " [snippet não encontrado literal]"
        self.cache[cache_key] = asdict(v)
        return v
    # ---------------- Audit (pass 2) ----------------
    def audit_finding(self, f: FindingRef,
                      static_findings: List[Dict]) -> List[Dict]:
        cache_key = _sha256(
            f.function_name + f.decompiler + "".join(f.code_lines)
            + PROMPT_VERSION_AUDIT
            + ("tools" if self.use_tools else "no-tools")
        )
        if cache_key in self.cache:
            cached = self.cache[cache_key]
            if isinstance(cached, dict) and 'extra_findings' in cached:
                print(f"  [cache] audit {f.function_name} "
                      f"({len(cached['extra_findings'])} extras)")
                return cached['extra_findings']
        code_window, truncated = _recortar_codigo(
            f.code_lines, 0, self.max_code_lines)
        if not code_window:
            return []
        messages = self._build_audit_prompt(
            f, "\n".join(code_window), truncated, static_findings)
        print(f"  [audit] {f.function_name} — {len(code_window)} linhas"
              f"{' [truncado]' if truncated else ''}")
        raw = self._chat_with_tools(messages)
        if raw is None:
            self.cache[cache_key] = {'extra_findings': []}
            return []
        parsed = _extract_json(raw)
        if not parsed:
            self.cache[cache_key] = {'extra_findings': []}
            return []
        valid = []
        for ex in parsed.get("extra_findings", []):
            if not isinstance(ex, dict):
                continue
            snippet = str(ex.get("snippet", "")).strip()
            if not snippet or not _snippet_in_code(snippet, code_window):
                continue
            try:
                ex["line"] = int(ex.get("line", 0))
            except Exception:
                ex["line"] = 0
            try:
                ex["confidence"] = float(ex.get("confidence", 0.0))
            except Exception:
                ex["confidence"] = 0.0
            ex["source"] = "audit"
            valid.append(ex)
        if self.verbose:
            print(f"    {_MAGENTA}── audit extras ({len(valid)}) ──{_RESET}")
            for ex in valid:
                print(f"    {_MAGENTA}[+] {ex.get('type')} linha {ex.get('line')}: "
                      f"{str(ex.get('reasoning', ''))[:120]}{_RESET}")
            print(f"    {_MAGENTA}────────────────────────{_RESET}")
        self.cache[cache_key] = {'extra_findings': valid}
        return valid
    # ---------------- Runner ----------------
    def run_from_dict(self, analysis_results: Any,
                      out_json: str = "verified.json",
                      out_txt: str = "resume_verified.txt") -> List[Verdict]:
        if isinstance(analysis_results, str):
            try:
                analysis_results = json.loads(analysis_results)
            except json.JSONDecodeError:
                print("Erro: string não-JSON em run_from_dict")
                return []
        analysis_results = _normalize_data(analysis_results)
        if not isinstance(analysis_results, dict):
            print(f"Erro: estrutura inesperada: {type(analysis_results).__name__}")
            return []
        # Coleta achados
        findings: List[Tuple[Dict, Dict, List[Dict]]] = []
        for func in analysis_results.get("functions", []):
            if not isinstance(func, dict):
                continue
            static_in_func = [
                v for v in (func.get("vulnerabilities") or [])
                if isinstance(v, dict) and v.get("confidence", 0) > 0.5
            ]
            for v in static_in_func:
                findings.append((v, func, static_in_func))
        findings.sort(
            key=lambda x: (x[0].get("severity", 0), x[0].get("confidence", 0)),
            reverse=True)
        findings = findings[: self.top_n]
        print(f"Achados selecionados: {len(findings)} (top {self.top_n})")
        verdicts: List[Verdict] = []
        for i, (v, func, static_in_func) in enumerate(findings, 1):
            print(f"\n[{i}/{len(findings)}] {func.get('name', '?')} — {v.get('type', '?')}")
            ref = FindingRef(
                function_name=func.get("name", "unknown"),
                function_address=func.get("address", "0x0"),
                decompiler=func.get("decompiler_used", "unknown"),
                vuln_type=v.get("type", "Unknown"),
                line_number=int(v.get("line_number", 0) or 0),
                line_content=v.get("line_content", ""),
                confidence=float(v.get("confidence", 0.0) or 0.0),
                severity=float(v.get("severity", 0.0) or 0.0),
                description=v.get("description", ""),
                remediation=v.get("remediation", ""),
                taint_flow=v.get("taint_flow"),
                context_notes=list(v.get("context_notes", []) or []),
                code_lines=list(func.get("code_lines", []) or []),
            )
            # Pass 1: verify (ou placeholder se audit_only)
            if self.audit_only:
                verdict = Verdict(
                    function_name=ref.function_name, vuln_type=ref.vuln_type,
                    original_line=ref.line_number, verdict="unsure",
                    confidence=ref.confidence, reasoning="(verify pulado — audit-only)",
                    remediation=ref.remediation,
                )
                print("  (verify pulado — audit-only)")
            else:
                verdict = self.verify_finding(ref)
            # Pass 2: audit
            if self.audit:
                extras = self.audit_finding(ref, static_in_func)
                verdict.extra_findings = extras
            verdicts.append(verdict)
            _save_cache(self.cache_path, self.cache)
            mark = {"confirmed": f"{_GREEN}[CONFIRMADO]{_RESET}",
                    "refuted": f"{_YELLOW}[REFUTADO]{_RESET}",
                    "unsure": "[INCERTO]"}.get(verdict.verdict, "[?]")
            n_extras = len(verdict.extra_findings)
            extra_note = f" (+{n_extras} extras do audit)" if n_extras else ""
            print(f"  → {mark} conf={verdict.confidence:.2f} "
                  f"grounding={'OK' if verdict.valid_grounding else 'NÃO'}{extra_note}")
        out_path = self.output_dir / out_json
        out_path.write_text(
            json.dumps([asdict(v) for v in verdicts], ensure_ascii=False, indent=2),
            encoding="utf-8")
        print(f"\nVereditos salvos em: {out_path}")
        self._write_verified_txt(verdicts, self.output_dir / out_txt)
        print(f"Resumo verificado: {self.output_dir / out_txt}")
        return verdicts
    def run(self, analysis_json: str,
            out_json: str = "verified.json",
            out_txt: str = "resume_verified.txt") -> List[Verdict]:
        data = json.loads(Path(analysis_json).read_text(encoding="utf-8"))
        return self.run_from_dict(data, out_json=out_json, out_txt=out_txt)
    def _write_verified_txt(self, verdicts: List[Verdict], path: Path) -> None:
        lines = []
        lines.append("=" * 80)
        lines.append("RESUME VERIFICADO POR LLM")
        lines.append("=" * 80)
        lines.append(f"Modelo   : {self.model}")
        lines.append(f"Tools    : {'on' if self.use_tools else 'off'}")
        lines.append(f"Stream   : {'on' if self.stream else 'off'}")
        lines.append(f"Audit    : {'on' if self.audit else 'off'}")
        lines.append(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        c = [v for v in verdicts if v.verdict == "confirmed"]
        r = [v for v in verdicts if v.verdict == "refuted"]
        u = [v for v in verdicts if v.verdict == "unsure"]
        total_extras = sum(len(v.extra_findings) for v in verdicts)
        lines.append(f"Total: {len(verdicts)} | Confirmados: {len(c)} | "
                     f"Refutados: {len(r)} | Incertos: {len(u)} | "
                     f"Extras (audit): {total_extras}")
        lines.append("")
        for i, v in enumerate(verdicts, 1):
            mark = {"confirmed": "[CONFIRMADO]",
                    "refuted": "[REFUTADO]",
                    "unsure": "[INCERTO]"}.get(v.verdict, "[?]")
            lines.append(f"[{i:02d}] {mark} {v.vuln_type} — {v.function_name}")
            lines.append(f"     Linha orig.: {v.original_line}")
            lines.append(f"     Confiança  : {v.confidence:.2f}")
            if v.snippet:
                g = "OK" if v.valid_grounding else "NÃO ENCONTRADO"
                lines.append(f"     Snippet    : {v.snippet}  (grounding: {g})")
            if v.reasoning:
                lines.append(f"     Raciocínio : {v.reasoning}")
            if v.remediation:
                lines.append(f"     Remediação : {v.remediation}")
            if v.extra_findings:
                lines.append(f"     Extras do audit ({len(v.extra_findings)}):")
                for ex in v.extra_findings:
                    lines.append(
                        f"       [+] {ex.get('type')} — linha {ex.get('line')} "
                        f"(conf {ex.get('confidence', 0):.2f})")
                    if ex.get("reasoning"):
                        lines.append(f"           raciocínio: {str(ex['reasoning'])[:160]}")
                    if ex.get("snippet"):
                        lines.append(f"           snippet  : {str(ex['snippet'])[:100]}")
            if v.error:
                lines.append(f"     Erro       : {v.error}")
            lines.append("")
        path.write_text("\n".join(lines), encoding="utf-8")
def main():
    p = argparse.ArgumentParser(
        description="Verifica achados estáticos do rpda com um LLM local.",
    )
    p.add_argument("analysis_json")
    p.add_argument("--base-url", default=DEFAULT_BASE_URL,
                   help="URL base do servidor LLM (ou RPDA_LLM_URL)")
    p.add_argument("--api-key", default=DEFAULT_API_KEY,
                   help="API key (ou RPDA_LLM_API_KEY). Vazio = sem Authorization")
    p.add_argument("--model", default=DEFAULT_MODEL,
                   help="Modelo (ou RPDA_LLM_MODEL)")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                   help="Timeout em segundos (ou RPDA_LLM_TIMEOUT)")
    p.add_argument("--max-lines", type=int, default=DEFAULT_MAX_CODE_LINES)
    p.add_argument("--top", type=int, default=DEFAULT_TOP_N)
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--stream", action="store_true")
    p.add_argument("--audit", action="store_true")
    p.add_argument("--audit-only", action="store_true")
    args = p.parse_args()
    v = LLMVerifier(
        base_url=args.base_url, api_key=args.api_key, model=args.model,
        timeout=args.timeout, max_code_lines=args.max_lines, top_n=args.top,
        output_dir=str(Path(args.analysis_json).parent),
        analyzer=None, use_tools=False,
        verbose=args.verbose, stream=args.stream,
        audit=args.audit, audit_only=args.audit_only,
    )
    v.run(args.analysis_json)
if __name__ == "__main__":
    main()

