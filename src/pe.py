"""Pure-Python PE parser. No r2 dependency — parses the file directly.
Covers: DOS header, PE headers, sections, imports (imphash), exports,
debug directory (PDB path), resources (.rsrc tree), Rich header.
"""
import datetime
import hashlib
import struct
from typing import Dict, List, Optional
MACHINE_MAP = {
    0x014c: 'x86', 0x8664: 'x64', 0x01c0: 'arm', 0xaa64: 'arm64',
    0x0200: 'ia64', 0x01c4: 'armv7', 0x01c2: 'thumb',
}
SUBSYSTEM_MAP = {
    1: 'native', 2: 'gui', 3: 'console', 5: 'os2', 7: 'posix',
    9: 'win-ce', 10: 'efi-app', 11: 'efi-boot', 12: 'efi-rt',
    13: 'xbox', 14: 'windows-boot', 16: 'windows-boot',
}
RESOURCE_TYPE_NAMES = {
    1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG',
    6: 'STRING', 7: 'FONTDIR', 8: 'FONT', 9: 'ACCELERATOR',
    10: 'RCDATA', 11: 'MESSAGETABLE', 12: 'GROUP_CURSOR',
    14: 'GROUP_ICON', 16: 'VERSION', 17: 'DLGINCLUDE',
    19: 'PLUGPLAY', 20: 'VXD', 21: 'ANICURSOR', 22: 'ANIICON',
    23: 'HTML', 24: 'MANIFEST',
}
def classify_resource_blob(data: bytes) -> str:
    if not data:
        return 'empty'
    if data[:2] == b'MZ':
        return 'PE_EXECUTABLE'
    if data[:4] == b'\x7fELF':
        return 'ELF_EXECUTABLE'
    if data[:4] == b'PK\x03\x04':
        return 'ZIP'
    if data[:4] == b'\x89PNG':
        return 'PNG'
    if data[:2] == b'\xff\xd8':
        return 'JPEG'
    if data[:4] == b'\x00\x00\x01\x00':
        return 'ICO'
    if data[:4] == b'RIFF':
        return 'RIFF'
    if data[:3] == b'GIF':
        return 'GIF'
    if data[:5] == b'<?xml':
        return 'XML'
    if data[:1] in (b'{', b'['):
        return 'JSON_LIKE'
    return 'unknown'
class PE:
    def __init__(self, path: str, max_read: int = 128 * 1024 * 1024):
        self.path = path
        self.max_read = max_read
        self.data: Optional[bytes] = None
        self.headers: Dict = {}
        self.sections: List[Dict] = []
        self.imports: List[Dict] = []
        self.exports: List[Dict] = []
        self.resources: List[Dict] = []
        self.version_info: Dict[str, str] = {}
        self.debug: Dict = {}
        self.rich: Dict = {}
        self.is_valid = False
    def parse(self) -> 'PE':
        try:
            with open(self.path, 'rb') as f:
                self.data = f.read(self.max_read)
        except Exception:
            return self
        try:
            self._parse_headers()
            self._parse_sections()
            self._parse_rich_header()
            self._parse_imports()
            self._parse_exports()
            self._parse_debug()
            self._parse_resources()
            self._parse_version_info()
        except Exception:
            pass
        # Valid only if the mandatory headers were actually parsed; a failure
        # in an optional table (resources, debug...) must not invalidate it.
        self.is_valid = bool(self.headers)
        return self
    # ------------------------------------------------------------------
    def _parse_headers(self):
        d = self.data
        if not d or len(d) < 64 or d[:2] != b'MZ':
            return
        pe_off = struct.unpack('<I', d[0x3C:0x40])[0]
        if pe_off + 24 > len(d) or d[pe_off:pe_off+4] != b'PE\x00\x00':
            return
        coff = pe_off + 4
        machine = struct.unpack('<H', d[coff:coff+2])[0]
        nsections = struct.unpack('<H', d[coff+2:coff+4])[0]
        timestamp = struct.unpack('<I', d[coff+4:coff+8])[0]
        opt_size = struct.unpack('<H', d[coff+16:coff+18])[0]
        characteristics = struct.unpack('<H', d[coff+18:coff+20])[0]
        opt_off = coff + 20
        if opt_off + 2 > len(d):
            return
        magic = struct.unpack('<H', d[opt_off:opt_off+2])[0]
        self.headers = {
            'pe_offset': pe_off,
            'machine': machine,
            'arch': MACHINE_MAP.get(machine, f'unknown({hex(machine)})'),
            'nsections': nsections,
            'timestamp': timestamp,
            'characteristics': hex(characteristics),
            'is_dll': bool(characteristics & 0x2000),
            'opt_size': opt_size,
        }
        if magic == 0x10b:
            self.headers['magic'] = 'PE32'
            entry_rva_off = opt_off + 16
            image_base_off = opt_off + 28
            subsystem_off = opt_off + 68
            dd_off = opt_off + 96
            image_base = struct.unpack('<I', d[image_base_off:image_base_off+4])[0]
        elif magic == 0x20b:
            self.headers['magic'] = 'PE32+'
            entry_rva_off = opt_off + 16
            image_base_off = opt_off + 24
            subsystem_off = opt_off + 68
            dd_off = opt_off + 112
            image_base = struct.unpack('<Q', d[image_base_off:image_base_off+8])[0]
        else:
            return
        entry_rva = struct.unpack('<I', d[entry_rva_off:entry_rva_off+4])[0]
        subsystem = struct.unpack('<H', d[subsystem_off:subsystem_off+2])[0]
        self.headers['entry_rva'] = entry_rva
        self.headers['entry_va'] = image_base + entry_rva
        self.headers['image_base'] = image_base
        self.headers['subsystem'] = SUBSYSTEM_MAP.get(subsystem, f'unknown({subsystem})')
        dds = []
        for i in range(16):
            off = dd_off + i * 8
            if off + 8 > len(d):
                break
            rva = struct.unpack('<I', d[off:off+4])[0]
            size = struct.unpack('<I', d[off+4:off+8])[0]
            dds.append({'rva': rva, 'size': size})
        self.headers['data_directories'] = dds
    def _parse_sections(self):
        d = self.data
        if not self.headers:
            return
        opt_off = self.headers['pe_offset'] + 24
        sec_off = opt_off + self.headers['opt_size']
        for i in range(self.headers['nsections']):
            s = sec_off + i * 40
            if s + 40 > len(d):
                break
            name = d[s:s+8].rstrip(b'\x00').decode('ascii', errors='ignore')
            vsize = struct.unpack('<I', d[s+8:s+12])[0]
            vaddr = struct.unpack('<I', d[s+12:s+16])[0]
            rawsize = struct.unpack('<I', d[s+16:s+20])[0]
            rawptr = struct.unpack('<I', d[s+20:s+24])[0]
            characteristics = struct.unpack('<I', d[s+36:s+40])[0]
            perm = ''
            if characteristics & 0x40000000: perm += 'r'
            if characteristics & 0x80000000: perm += 'w'
            if characteristics & 0x20000000: perm += 'x'
            self.sections.append({
                'name': name, 'vsize': vsize, 'vaddr': vaddr,
                'rawsize': rawsize, 'rawptr': rawptr, 'perm': perm,
            })
    def rva_to_off(self, rva: int) -> Optional[int]:
        for sec in self.sections:
            if sec['vaddr'] <= rva < sec['vaddr'] + max(sec['vsize'], sec['rawsize']):
                return sec['rawptr'] + (rva - sec['vaddr'])
        return None
    def _parse_rich_header(self):
        d = self.data
        rich_idx = d.find(b'Rich', 0x40, 0x400)
        if rich_idx <= 0 or rich_idx + 8 > len(d):
            return
        xor_key = struct.unpack('<I', d[rich_idx+4:rich_idx+8])[0]
        dans_idx = d.find(b'DanS', 0x40, rich_idx)
        if dans_idx <= 0:
            return
        entries = []
        start = dans_idx + 16  # skip DanS + 3 padding DWORDs
        while start + 8 <= rich_idx:
            prod_enc = struct.unpack('<I', d[start:start+4])[0]
            cnt_enc = struct.unpack('<I', d[start+4:start+8])[0]
            prod = prod_enc ^ xor_key
            cnt = cnt_enc ^ xor_key
            if prod or cnt:
                entries.append({
                    'product_id': prod,
                    'build_id': (prod >> 16) & 0xFFFF,
                    'product_id_low': prod & 0xFFFF,
                    'count': cnt,
                })
            start += 8
        self.rich = {
            'xor_key': hex(xor_key),
            'entries': entries[:30],
            'present': True,
        }
    def _parse_imports(self):
        d = self.data
        if not self.headers or len(self.headers.get('data_directories', [])) < 2:
            return
        imp_dd = self.headers['data_directories'][1]
        if imp_dd['rva'] == 0:
            return
        imp_off = self.rva_to_off(imp_dd['rva'])
        if imp_off is None:
            return
        is_pe32plus = self.headers['magic'] == 'PE32+'
        ptr_size = 8 if is_pe32plus else 4
        thunk_fmt = '<Q' if is_pe32plus else '<I'
        ord_flag = 0x8000000000000000 if is_pe32plus else 0x80000000
        for i in range(100):
            entry_off = imp_off + i * 20
            if entry_off + 20 > len(d):
                break
            orig_thunk = struct.unpack('<I', d[entry_off:entry_off+4])[0]
            name_rva = struct.unpack('<I', d[entry_off+12:entry_off+16])[0]
            first_thunk = struct.unpack('<I', d[entry_off+16:entry_off+20])[0]
            if name_rva == 0 and first_thunk == 0:
                break
            dll_name = self._read_cstr_at_rva(name_rva) or f'lib_{i}'
            funcs = []
            thunk_rva = orig_thunk if orig_thunk else first_thunk
            thunk_off = self.rva_to_off(thunk_rva) if thunk_rva else None
            if thunk_off is not None:
                for j in range(10000):
                    t_off = thunk_off + j * ptr_size
                    if t_off + ptr_size > len(d):
                        break
                    val = struct.unpack(thunk_fmt, d[t_off:t_off+ptr_size])[0]
                    if val == 0:
                        break
                    if val & ord_flag:
                        funcs.append({'ordinal': val & 0xFFFF, 'name': None})
                    else:
                        fname = self._read_hint_name_at_rva(val & 0x7FFFFFFF)
                        funcs.append({'ordinal': None, 'name': fname})
            self.imports.append({'dll': dll_name, 'functions': funcs})
    def _read_cstr_at_rva(self, rva: int) -> Optional[str]:
        off = self.rva_to_off(rva)
        if off is None:
            return None
        end = self.data.find(b'\x00', off, off + 256)
        if end < 0:
            return None
        try:
            return self.data[off:end].decode('ascii', errors='ignore')
        except Exception:
            return None
    def _read_hint_name_at_rva(self, rva: int) -> Optional[str]:
        off = self.rva_to_off(rva)
        if off is None:
            return None
        name_off = off + 2
        end = self.data.find(b'\x00', name_off, name_off + 256)
        if end < 0:
            return None
        try:
            return self.data[name_off:end].decode('ascii', errors='ignore')
        except Exception:
            return None
    def _parse_exports(self):
        d = self.data
        if not self.headers or len(self.headers.get('data_directories', [])) < 1:
            return
        exp_dd = self.headers['data_directories'][0]
        if exp_dd['rva'] == 0:
            return
        exp_off = self.rva_to_off(exp_dd['rva'])
        if exp_off is None or exp_off + 40 > len(d):
            return
        try:
            name_rva = struct.unpack('<I', d[exp_off+12:exp_off+16])[0]
            num_funcs = struct.unpack('<I', d[exp_off+20:exp_off+24])[0]
            num_names = struct.unpack('<I', d[exp_off+24:exp_off+28])[0]
            addr_funcs = struct.unpack('<I', d[exp_off+28:exp_off+32])[0]
            addr_names = struct.unpack('<I', d[exp_off+32:exp_off+36])[0]
            addr_ords = struct.unpack('<I', d[exp_off+36:exp_off+40])[0]
            dll_name = self._read_cstr_at_rva(name_rva) or ''
            self.headers['export_dll_name'] = dll_name
            funcs_off = self.rva_to_off(addr_funcs)
            names_off = self.rva_to_off(addr_names)
            ords_off = self.rva_to_off(addr_ords)
            if funcs_off is None or num_funcs > 10000:
                return
            for i in range(min(num_funcs, 2000)):
                f_off = funcs_off + i * 4
                if f_off + 4 > len(d):
                    break
                func_rva = struct.unpack('<I', d[f_off:f_off+4])[0]
                fname = None
                if names_off is not None and ords_off is not None and i < num_names:
                    n_off = names_off + i * 4
                    o_off = ords_off + i * 2
                    if n_off + 4 <= len(d) and o_off + 2 <= len(d):
                        name_ptr = struct.unpack('<I', d[n_off:n_off+4])[0]
                        ordinal = struct.unpack('<H', d[o_off:o_off+2])[0]
                        fname = self._read_cstr_at_rva(name_ptr)
                        self.exports.append({
                            'name': fname, 'ordinal': ordinal,
                            'rva': hex(func_rva),
                            'va': hex(self.headers['image_base'] + func_rva),
                        })
                        continue
                self.exports.append({
                    'name': None, 'ordinal': i,
                    'rva': hex(func_rva),
                    'va': hex(self.headers['image_base'] + func_rva),
                })
        except Exception:
            pass
    def _parse_debug(self):
        d = self.data
        if not self.headers or len(self.headers.get('data_directories', [])) < 7:
            return
        dbg_dd = self.headers['data_directories'][6]
        if dbg_dd['rva'] == 0:
            return
        dbg_off = self.rva_to_off(dbg_dd['rva'])
        if dbg_off is None:
            return
        num = dbg_dd['size'] // 28
        for i in range(min(num, 20)):
            de = dbg_off + i * 28
            if de + 28 > len(d):
                break
            d_type = struct.unpack('<I', d[de+12:de+16])[0]
            d_size = struct.unpack('<I', d[de+16:de+20])[0]
            d_ptr = struct.unpack('<I', d[de+24:de+28])[0]
            if d_type == 2:  # CODEVIEW
                cv = d[d_ptr:d_ptr+d_size]
                if cv[:4] == b'RSDS' and len(cv) >= 24:
                    pdb_path = cv[24:].split(b'\x00')[0]
                    try:
                        self.debug['pdb_path'] = pdb_path.decode('utf-8', errors='ignore')
                        self.debug['pdb_guid'] = cv[4:20].hex()
                        self.debug['pdb_age'] = struct.unpack('<I', cv[20:24])[0]
                    except Exception:
                        pass
                elif cv[:4] == b'NB10' and len(cv) >= 16:
                    pdb_path = cv[16:].split(b'\x00')[0]
                    try:
                        self.debug['pdb_path'] = pdb_path.decode('utf-8', errors='ignore')
                        self.debug['pdb_format'] = 'NB10'
                    except Exception:
                        pass
    def _parse_resources(self):
        d = self.data
        rsrc_sec = None
        for sec in self.sections:
            if sec['name'] == '.rsrc':
                rsrc_sec = sec
                break
        if not rsrc_sec or rsrc_sec['rawsize'] == 0:
            return
        try:
            base_off = rsrc_sec['rawptr']
            base_va = rsrc_sec['vaddr']
            size = min(rsrc_sec['rawsize'], 32 * 1024 * 1024)
            rsrc_data = d[base_off:base_off+size]
        except Exception:
            return
        if not rsrc_data:
            return
        def parse_dir(off, depth, path):
            if depth > 3 or off + 16 > len(rsrc_data):
                return
            try:
                named = struct.unpack('<H', rsrc_data[off+12:off+14])[0]
                ids = struct.unpack('<H', rsrc_data[off+14:off+16])[0]
            except struct.error:
                return
            total = named + ids
            for i in range(min(total, 1000)):
                e_off = off + 16 + i * 8
                if e_off + 8 > len(rsrc_data):
                    break
                try:
                    name_id = struct.unpack('<I', rsrc_data[e_off:e_off+4])[0]
                    data_off = struct.unpack('<I', rsrc_data[e_off+4:e_off+8])[0]
                except struct.error:
                    break
                if name_id & 0x80000000:
                    str_off = name_id & 0x7FFFFFFF
                    if str_off + 2 < len(rsrc_data):
                        try:
                            s_len = struct.unpack('<H', rsrc_data[str_off:str_off+2])[0]
                            s = rsrc_data[str_off+2:str_off+2+s_len*2].decode(
                                'utf-16-le', errors='ignore')
                            current_name = s
                        except Exception:
                            current_name = f'name_{name_id:08x}'
                    else:
                        current_name = f'name_{name_id:08x}'
                else:
                    current_name = name_id
                    if depth == 0:
                        current_name = RESOURCE_TYPE_NAMES.get(name_id, str(name_id))
                if data_off & 0x80000000:
                    sub_off = data_off & 0x7FFFFFFF
                    parse_dir(sub_off, depth+1, path + [current_name])
                else:
                    if data_off + 16 > len(rsrc_data):
                        continue
                    try:
                        data_rva = struct.unpack('<I', rsrc_data[data_off:data_off+4])[0]
                        data_size = struct.unpack('<I', rsrc_data[data_off+4:data_off+8])[0]
                    except struct.error:
                        continue
                    file_off = base_off + (data_rva - base_va)
                    if file_off < 0 or data_size > 10*1024*1024:
                        continue
                    try:
                        head = d[file_off:file_off+min(data_size, 128)]
                    except Exception:
                        head = b''
                    self.resources.append({
                        'path': path + [current_name],
                        'type': path[0] if path else current_name,
                        'name': path[-1] if path else current_name,
                        'size': data_size,
                        'rva': hex(data_rva),
                        'offset': file_off,
                        'magic': classify_resource_blob(head),
                        'head_hex': head[:32].hex() if head else '',
                    })
        parse_dir(0, 0, [])
    def _parse_version_info(self):
        field_names = {
            'companyname': 'company_name',
            'filedescription': 'file_description',
            'fileversion': 'file_version',
            'internalname': 'internal_name',
            'legalcopyright': 'legal_copyright',
            'originalfilename': 'original_filename',
            'productname': 'product_name',
            'productversion': 'product_version',
        }

        def align4(offset):
            return (offset + 3) & ~3

        def parse_block(data, offset, limit):
            if offset + 6 > limit:
                return None
            length, value_length, value_type = struct.unpack_from(
                '<HHH', data, offset)
            block_end = offset + length
            if length < 6 or block_end > limit:
                return None
            key_end = offset + 6
            while key_end + 1 < block_end:
                if data[key_end:key_end + 2] == b'\x00\x00':
                    break
                key_end += 2
            else:
                return None
            key = data[offset + 6:key_end].decode(
                'utf-16-le', errors='ignore')
            value_start = align4(key_end + 2)
            value_size = value_length * (2 if value_type == 1 else 1)
            value_end = value_start + value_size
            if value_end > block_end:
                return None
            value = data[value_start:value_end]
            children = []
            child_offset = align4(value_end)
            while child_offset + 6 <= block_end:
                if not any(data[child_offset:block_end]):
                    break
                child = parse_block(data, child_offset, block_end)
                if child is None:
                    break
                children.append(child)
                next_offset = align4(child['end'])
                if next_offset <= child_offset:
                    break
                child_offset = next_offset
            return {
                'key': key,
                'value': value,
                'children': children,
                'end': block_end,
            }

        def collect(block, in_string_info=False):
            is_string_info = (
                in_string_info or block['key'].casefold() == 'stringfileinfo')
            if is_string_info:
                field = field_names.get(block['key'].casefold())
                if field and block['value']:
                    value = block['value'].decode(
                        'utf-16-le', errors='ignore').split('\x00', 1)[0].strip()
                    if value:
                        self.version_info.setdefault(field, value)
            for child in block['children']:
                collect(child, is_string_info)

        for resource in self.resources:
            if str(resource.get('type', '')).upper() != 'VERSION':
                continue
            offset = resource.get('offset')
            size = resource.get('size')
            if not isinstance(offset, int) or not isinstance(size, int):
                continue
            if offset < 0 or size <= 0 or offset + size > len(self.data or b''):
                continue
            block = parse_block(self.data, offset, offset + size)
            if block:
                collect(block)
    # ------------------------------------------------------------------
    def imphash(self) -> Optional[str]:
        if not self.imports:
            return None
        exts = ('ocx', 'sys', 'dll')
        parts = []
        for entry in self.imports:
            libname = (entry['dll'] or '').lower()
            base, _, ext = libname.rpartition('.')
            if ext in exts:
                libname = base
            for fn in entry.get('functions', []):
                fname = fn.get('name')
                if not fname:
                    fname = f'ord{fn.get("ordinal", 0)}'
                parts.append(f'{libname}.{fname.lower()}')
        if not parts:
            return None
        return hashlib.md5(','.join(parts).encode('utf-8')).hexdigest()
    def section_hashes(self) -> List[Dict]:
        out = []
        file_size = len(self.data)
        for sec in self.sections:
            if sec['rawsize'] == 0:
                continue
            end = sec['rawptr'] + sec['rawsize']
            if end > file_size:
                available = max(0, file_size - sec['rawptr'])
                if available == 0:
                    out.append({
                        'name': sec['name'],
                        'size': sec['rawsize'],
                        'md5': None,
                        'truncated': True,
                        'note': 'section entirely beyond EOF',
                    })
                else:
                    data = self.data[sec['rawptr']:sec['rawptr']+available]
                    out.append({
                        'name': sec['name'],
                        'size': sec['rawsize'],
                        'md5': hashlib.md5(data).hexdigest(),
                        'truncated': True,
                        'available': available,
                    })
                continue
            try:
                data = self.data[sec['rawptr']:end]
                h = hashlib.md5(data).hexdigest()
            except Exception:
                h = None
            out.append({'name': sec['name'], 'size': sec['rawsize'], 'md5': h})
        return out
    def toolchain_summary(self) -> Dict:
        dlls = {(i['dll'] or '').lower() for i in self.imports}
        compiler = 'unknown'
        if self.debug.get('pdb_path'):
            compiler = 'MSVC (via PDB)'
        elif self.rich.get('present'):
            compiler = 'MSVC (via Rich header)'
        elif ('msvcr120.dll' in dlls or 'vcruntime140.dll' in dlls
                or 'msvcp140.dll' in dlls):
            compiler = 'MSVC'
        elif 'cygwin1.dll' in dlls:
            compiler = 'Cygwin/MinGW'
        elif 'libc.so.6' in dlls or any('libc.musl' in d for d in dlls):
            compiler = 'GCC/glibc'
        elif any('go.' in d for d in dlls) or any(
                'runtime.' in (e.get('name') or '') for e in self.exports):
            compiler = 'Go'
        out = {
            'arch': self.headers.get('arch'),
            'is_dll': self.headers.get('is_dll'),
            'subsystem': self.headers.get('subsystem'),
            'magic': self.headers.get('magic'),
            'compiled_at': None,
            'pdb_path': self.debug.get('pdb_path'),
            'rich_present': self.rich.get('present', False),
            'rich_xor_key': self.rich.get('xor_key'),
            'imports_count': len(self.imports),
            'exports_count': len(self.exports),
            'compiler': compiler,
        }
        ts = self.headers.get('timestamp', 0)
        if ts:
            try:
                dt = datetime.datetime.utcfromtimestamp(ts)
                if 1990 <= dt.year <= 2030:
                    out['compiled_at'] = dt.isoformat() + 'Z'
                else:
                    out['compiled_at'] = f'{dt.isoformat()}Z'
                    out['compiled_at_note'] = (
                        'out-of-range — likely reproducible-build hash')
            except Exception:
                pass
        try:
            file_size = len(self.data)
            max_needed = max(
                (s['rawptr'] + s['rawsize'] for s in self.sections),
                default=0)
            out['file_size'] = file_size
            out['truncated'] = max_needed > file_size
            out['truncated_bytes'] = max(0, max_needed - file_size)
        except Exception:
            pass
        return out

