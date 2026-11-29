"""Static extraction of .NET metadata and CIL method bodies."""
import json
import os
from typing import Dict, List, Optional, Set, Tuple

try:
    import dnfile
    from dnfile.enums import MetadataTables
    from dncil.cil.body import CilMethodBody
    from dncil.cil.body.reader import CilMethodBodyReaderBase
    from dncil.cil.error import MethodBodyFormatError
    from dncil.clr.token import InvalidToken, StringToken, Token
    _DOTNET_DEPS_OK = True
    _DOTNET_DEPS_ERR = ""
except ImportError as exc:
    _DOTNET_DEPS_OK = False
    _DOTNET_DEPS_ERR = str(exc)
    dnfile = None
    MetadataTables = ()

    class Token:
        pass

    class StringToken(Token):
        pass

    class InvalidToken:
        def __init__(self, value):
            self.value = value

        def __str__(self):
            return f"invalid_{self.value}"

    class CilMethodBody:
        pass

    class CilMethodBodyReaderBase:
        pass

    class MethodBodyFormatError(Exception):
        pass


_COMIMAGE_FLAGS_NATIVE_ENTRYPOINT = 0x10
_MAX_METHODS = 10000
_MAX_METHOD_BODY_BYTES = 2 * 1024 * 1024
_MAX_INSTRUCTIONS_PER_METHOD = 20000
_CALL_OPCODES = frozenset({
    "call", "calli", "callvirt", "jmp", "newobj", "ldftn", "ldvirtftn",
})
_TABLE_NAMES = {
    table.value: table.name for table in MetadataTables
}


class DotNetParseError(Exception):
    """Raised when a PE file advertises CLR metadata that cannot be parsed."""


class _DnfileMethodBodyReader(CilMethodBodyReaderBase):
    def __init__(self, pe, rva: int):
        self.pe = pe
        self.offset = pe.get_offset_from_rva(rva)
        if self.offset is None or self.offset < 0:
            raise MethodBodyFormatError(f"invalid method RVA 0x{rva:x}")
        self.start = self.offset
        self.file_size = os.path.getsize(pe.__data__.name) if hasattr(
            pe.__data__, "name") else len(pe.__data__)

    def read(self, n: int) -> bytes:
        if n < 0 or self.offset + n > self.file_size:
            raise MethodBodyFormatError("method body extends beyond the file")
        if self.offset + n - self.start > _MAX_METHOD_BODY_BYTES:
            raise MethodBodyFormatError("method body exceeds the 2 MiB safety limit")
        rva = self.pe.get_rva_from_offset(self.offset)
        data = self.pe.get_data(rva, n)
        if len(data) != n:
            raise MethodBodyFormatError("truncated method body")
        self.offset += n
        return data

    def tell(self) -> int:
        return self.offset

    def seek(self, offset: int) -> int:
        if offset < self.start or offset > self.file_size:
            raise MethodBodyFormatError("method body seek is outside the file")
        self.offset = offset
        return self.offset


def _text(value) -> str:
    if value is None:
        return ""
    try:
        return str(value)
    except Exception:
        return ""


def _type_name(row) -> str:
    if row is None:
        return ""
    name = _text(getattr(row, "TypeName", None))
    namespace = _text(getattr(row, "TypeNamespace", None))
    if name:
        return f"{namespace}.{name}" if namespace else name
    return ""


def _format_row(row, owners: Dict[int, str], row_ids: Dict[int, int]) -> str:
    name = _text(getattr(row, "Name", None))
    row_type = type(row).__name__
    if row_type == "MethodDefRow":
        owner = owners.get(row_ids.get(id(row), 0), "")
        return f"{owner}::{name}" if owner else name
    if row_type == "MemberRefRow":
        parent = getattr(getattr(row, "Class", None), "row", None)
        type_name = _type_name(parent)
        return f"{type_name}::{name}" if type_name else name
    if row_type == "MethodSpecRow":
        method = getattr(getattr(row, "Method", None), "row", None)
        return _format_row(method, owners, row_ids) if method is not None else name
    if row_type in ("TypeDefRow", "TypeRefRow"):
        return _type_name(row) or name
    if row_type in ("FieldRow", "FieldRvaRow"):
        return name
    return name or row_type


def _resolve_token(pe, token: Token, owners: Dict[int, str],
                   row_ids: Dict[int, int]) -> Tuple[str, Optional[int]]:
    if isinstance(token, StringToken):
        try:
            item = pe.net.user_strings.get(token.rid)
            value = getattr(item, "value", None) if item is not None else None
            return json.dumps(value, ensure_ascii=False) if isinstance(value, str) else str(token), None
        except Exception:
            return str(token), None

    table_name = _TABLE_NAMES.get(token.table)
    if not table_name or token.rid <= 0:
        return str(InvalidToken(token.value)), None
    table = getattr(pe.net.mdtables, table_name, None)
    rows = getattr(table, "rows", []) if table is not None else []
    if token.rid > len(rows):
        return str(InvalidToken(token.value)), None
    row = rows[token.rid - 1]
    method_rid = None
    if table_name == "MethodDef":
        method_rid = token.rid
    elif table_name == "MethodSpec":
        method_row = getattr(getattr(row, "Method", None), "row", None)
        method_rid = row_ids.get(id(method_row))
    return _format_row(row, owners, row_ids), method_rid


def _format_operand(pe, operand, mnemonic: str, body: CilMethodBody,
                    owners: Dict[int, str], row_ids: Dict[int, int]
                    ) -> Tuple[str, Optional[int]]:
    if isinstance(operand, Token):
        value, method_rid = _resolve_token(pe, operand, owners, row_ids)
        if isinstance(operand, StringToken):
            return value, method_rid
        if mnemonic in _CALL_OPCODES:
            return f"{value}()", method_rid
        return value, method_rid
    if isinstance(operand, int):
        if mnemonic in ("br", "br.s", "leave", "leave.s") or mnemonic.startswith("beq") \
                or mnemonic.startswith("bge") or mnemonic.startswith("bgt") \
                or mnemonic.startswith("ble") or mnemonic.startswith("blt") \
                or mnemonic.startswith("bne") or mnemonic.startswith("brtrue") \
                or mnemonic.startswith("brfalse"):
            il_offset = operand - body.offset - body.header_size
            return f"IL_{il_offset:04X}", None
        return hex(operand), None
    if isinstance(operand, list):
        offsets = [
            (f"IL_{item - body.offset - body.header_size:04X}"
             if mnemonic == "switch" and isinstance(item, int) else str(item))
            for item in operand
        ]
        return "[" + ", ".join(offsets) + "]", None
    if operand is None:
        return "", None
    return str(operand), None


def _decode_method_body(pe, row, owners: Dict[int, str],
                        row_ids: Dict[int, int]
                        ) -> Tuple[List[Dict], List[str], List[str], List[str],
                                   List[str], Set[int], Optional[str], bool, int]:
    if not row.Rva:
        return [], [], [], [], [], set(), None, False, 0
    try:
        body = CilMethodBody(_DnfileMethodBodyReader(pe, row.Rva))
    except Exception as exc:
        return [], [], [], [], [], set(), f"{type(exc).__name__}: {exc}"[:240], False, 0

    instructions = []
    code_lines = []
    internal_calls: Set[int] = set()
    call_names: Set[str] = set()
    external_calls: Set[str] = set()
    string_values: Set[str] = set()
    for instruction in body.instructions[:_MAX_INSTRUCTIONS_PER_METHOD]:
        operand_text, method_rid = _format_operand(
            pe, instruction.operand, instruction.mnemonic, body, owners, row_ids)
        il_offset = instruction.offset - body.offset - body.header_size
        mnemonic = instruction.mnemonic
        line = f"IL_{il_offset:04X}: {mnemonic}"
        if operand_text:
            line += f" {operand_text}"
        code_lines.append(line)
        bytes_hex = " ".join(f"{byte:02x}" for byte in instruction.get_bytes())
        instructions.append({
            "offset": il_offset,
            "bytes": bytes_hex,
            "mnemonic": mnemonic,
            "operand": operand_text,
            "line": line,
        })
        if mnemonic in _CALL_OPCODES:
            if method_rid:
                internal_calls.add(method_rid)
            else:
                external_calls.add(operand_text.removesuffix("()"))
            call_names.add(operand_text.removesuffix("()"))
        if isinstance(instruction.operand, StringToken):
            try:
                string_item = pe.net.user_strings.get(instruction.operand.rid)
                value = getattr(string_item, "value", None)
                if isinstance(value, str) and value:
                    string_values.add(value)
            except Exception:
                pass

    output_truncated = len(body.instructions) > _MAX_INSTRUCTIONS_PER_METHOD
    return (
        instructions, code_lines, sorted(call_names), sorted(external_calls),
        sorted(string_values), internal_calls, None, output_truncated,
        body.code_size,
    )


def _method_body(pe, row, owners: Dict[int, str],
                 row_ids: Dict[int, int]
                 ) -> Tuple[List[Dict], List[str], List[str], List[str],
                            List[str], Set[int], Optional[str], bool, int]:
    try:
        return _decode_method_body(pe, row, owners, row_ids)
    except Exception as exc:
        return [], [], [], [], [], set(), (
            f"{type(exc).__name__}: {exc}"[:240]), False, 0


def _parse_dotnet_assembly(path: str, max_methods: int = _MAX_METHODS) -> Optional[Dict]:
    """Return methods, CIL bodies, CLR entry point, and parse diagnostics.

    Returns ``None`` for a non-CLR PE. It never loads or executes the sample.
    """
    if not _DOTNET_DEPS_OK:
        raise DotNetParseError(
            f"dnfile/dncil not installed ({_DOTNET_DEPS_ERR}); "
            "install with: pip install dnfile dncil to analyze .NET assemblies"
        )
    try:
        pe = dnfile.dnPE(path)
    except Exception as exc:
        raise DotNetParseError(f"dnfile could not parse PE metadata: {exc}") from exc
    if pe.net is None or pe.net.mdtables is None:
        return None

    method_table = getattr(pe.net.mdtables, "MethodDef", None)
    type_table = getattr(pe.net.mdtables, "TypeDef", None)
    if method_table is None or type_table is None:
        raise DotNetParseError("CLR metadata is missing MethodDef or TypeDef tables")

    method_rows = method_table.rows
    row_ids = {id(row): index for index, row in enumerate(method_rows, start=1)}
    owners: Dict[int, str] = {}
    for type_row in type_table.rows:
        type_name = _type_name(type_row)
        for method_index in getattr(type_row, "MethodList", []) or []:
            rid = getattr(method_index, "row_index", 0)
            if 1 <= rid <= len(method_rows):
                owners[rid] = type_name

    flags = int(getattr(pe.net.struct, "Flags", 0) or 0)
    entry_token_or_rva = int(
        getattr(pe.net.struct, "EntryPointTokenOrRva", 0) or 0)
    is_native_entrypoint = bool(flags & _COMIMAGE_FLAGS_NATIVE_ENTRYPOINT)
    entrypoint_rid = (
        entry_token_or_rva & 0x00FFFFFF
        if not is_native_entrypoint and (entry_token_or_rva >> 24) == 0x06
        else 0
    )
    if entrypoint_rid > len(method_rows):
        entrypoint_rid = 0

    selected_rids = list(range(1, min(len(method_rows), max_methods) + 1))
    if entrypoint_rid and entrypoint_rid not in selected_rids:
        selected_rids.append(entrypoint_rid)

    image_base = int(getattr(getattr(pe, "OPTIONAL_HEADER", None), "ImageBase", 0) or 0)
    functions_by_rid: Dict[int, Dict] = {}
    body_count = 0
    body_errors = 0
    body_output_truncations = 0
    all_strings = []
    for rid in selected_rids:
        row = method_rows[rid - 1]
        name = _text(getattr(row, "Name", None)) or f"method_{rid}"
        owner = owners.get(rid, "")
        function_name = f"{owner}::{name}" if owner else name
        rva = int(getattr(row, "Rva", 0) or 0)
        has_body = bool(
            rva
            and getattr(getattr(row, "ImplFlags", None), "miIL", False)
            and not getattr(getattr(row, "Flags", None), "mdAbstract", False)
            and not getattr(getattr(row, "Flags", None), "mdPinvokeImpl", False)
        )
        instructions: List[Dict] = []
        code_lines: List[str] = []
        calls: List[str] = []
        external_calls: List[str] = []
        strings: List[str] = []
        call_rids: Set[int] = set()
        parse_error = None
        instruction_truncated = False
        code_size = 0
        if has_body:
            (instructions, code_lines, calls, external_calls, strings,
             call_rids, parse_error, instruction_truncated, code_size) = _method_body(
                pe, row, owners, row_ids)
            body_count += int(bool(instructions))
            body_errors += int(bool(parse_error))
            body_output_truncations += int(instruction_truncated)

        addr = hex(image_base + rva) if rva else f"md:{rid:08x}"
        token = 0x06000000 | rid
        functions_by_rid[rid] = {
            "name": function_name,
            "addr": addr,
            "offset": addr,
            "size": code_size,
            "managed": True,
            "managed_rva": hex(rva) if rva else None,
            "metadata_token": f"0x{token:08x}",
            "method_rid": rid,
            "entrypoint": rid == entrypoint_rid,
            "has_body": has_body,
            "code_lines": code_lines,
            "cil_instructions": instructions,
            "calls": calls,
            "external_calls": external_calls,
            "strings": strings,
            "call_target_rids": sorted(call_rids),
            "parse_error": parse_error,
            "instruction_truncated": instruction_truncated,
        }
        for value in strings:
            all_strings.append({
                "value": value,
                "method": function_name,
                "method_addr": addr,
                "method_rva": hex(rva) if rva else None,
            })

    rid_to_addr = {rid: item["addr"] for rid, item in functions_by_rid.items()}
    for item in functions_by_rid.values():
        item["call_targets"] = [
            rid_to_addr[rid] for rid in item.pop("call_target_rids")
            if rid in rid_to_addr
        ]
    ordered_rids = sorted(
        functions_by_rid,
        key=lambda rid: (rid != entrypoint_rid, rid),
    )
    entrypoint = functions_by_rid.get(entrypoint_rid)
    return {
        "runtime_version": (
            f"{getattr(pe.net.struct, 'MajorRuntimeVersion', '?')}."
            f"{getattr(pe.net.struct, 'MinorRuntimeVersion', '?')}"
        ),
        "method_count": len(method_rows),
        "analyzed_method_count": len(functions_by_rid),
        "methods_with_body": sum(
            bool(item["has_body"]) for item in functions_by_rid.values()),
        "decoded_method_bodies": body_count,
        "method_body_errors": body_errors,
        "instruction_output_truncations": body_output_truncations,
        "truncated": len(functions_by_rid) < len(method_rows),
        "entrypoint_kind": (
            "native_rva" if is_native_entrypoint
            else "managed_method" if entrypoint else "missing_or_invalid"
        ),
        "entrypoint": ({
            "name": entrypoint["name"],
            "addr": entrypoint["addr"],
            "rva": entrypoint["managed_rva"],
            "metadata_token": entrypoint["metadata_token"],
        } if entrypoint else None),
        "strings": all_strings[:(5000 if max_methods <= _MAX_METHODS else 200000)],
        "functions": [functions_by_rid[rid] for rid in ordered_rids],
    }


def parse_dotnet_assembly(path: str, max_methods: int = _MAX_METHODS) -> Optional[Dict]:
    try:
        return _parse_dotnet_assembly(path, max_methods)
    except DotNetParseError:
        raise
    except Exception as exc:
        raise DotNetParseError(
            f"CLR metadata extraction failed: {type(exc).__name__}: {exc}"
        ) from exc
