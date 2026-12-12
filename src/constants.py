"""Constantes: semântica de sinks, categorias de classificação semântica,
padrões de crypto/persistência/anti-debug/shellcode e playbooks."""
import re
from typing import Dict
# URLs que aparecem em assembly-qualified names / namespaces .NET
ASSEMBLY_URL_CONTEXT_RE = re.compile(
    r'(version=|culture=|publickeytoken=|xmlns=|schema|namespace)',
    re.IGNORECASE,
)
# Domínios genéricos de ferramentas legítimas .NET (reduz FP em 90%)
GENERIC_TOOL_DOMAINS = {
    'github.com', 'gitlab.com', 'bitbucket.org',
    'samfw.com', 'samfw.org', 'samfirm.com', 'samsung.com', 'sammobile.com',
    'sourceforge.net', 'nuget.org', 'microsoft.com',
    'stackoverflow.com', 'youtube.com', 'twitter.com',
    'drive.google.com', 'mega.nz', 'mediafire.com',
}
SINK_SEMANTICS: Dict[str, Dict] = {
    'strcpy':   {'dst_arg': 0, 'src_arg': 1, 'check': 'unbounded_src'},
    'strcat':   {'dst_arg': 0, 'src_arg': 1, 'check': 'unbounded_src'},
    'sprintf':  {'dst_arg': 0, 'fmt_arg': 1, 'check': 'format_string'},
    'gets':     {'dst_arg': 0, 'check': 'unbounded_input'},
    'memcpy':   {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'unbounded_len'},
    'memmove':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'unbounded_len'},
    'strncpy':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'safe'},
    'strlcpy':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'safe'},
    'strncat':  {'dst_arg': 0, 'src_arg': 1, 'len_arg': 2, 'check': 'safe'},
    'snprintf': {'dst_arg': 0, 'len_arg': 1, 'fmt_arg': 2, 'check': 'safe'},
    'vsnprintf': {'dst_arg': 0, 'len_arg': 1, 'fmt_arg': 2, 'check': 'safe'},
    'system':   {'cmd_arg': 0, 'check': 'tainted_cmd'},
    'popen':    {'cmd_arg': 0, 'check': 'tainted_cmd'},
    'execve':   {'cmd_arg': 0, 'check': 'tainted_cmd'},
    'open':     {'path_arg': 0, 'check': 'tainted_path'},
    'fopen':    {'path_arg': 0, 'check': 'tainted_path'},
    'sqlite3_exec': {'sql_arg': 1, 'check': 'tainted_sql'},
}
DANGEROUS_CALLS_GENERIC = [
    'system', 'exec', 'execve', 'execl', 'execv', 'execvp', 'fork',
    'popen', 'shell', 'strcpy', 'strcat', 'sprintf', 'vsprintf', 'gets', 'scanf', 'memcpy'
]
DANGEROUS_CALLS_BY_LANG = {
    'c': [
        'strcpy', 'strcat', 'gets', 'sprintf', 'vsprintf',
        'scanf', 'sscanf', 'memcpy', 'alloca',
    ],
    'cpp': [
        'strcpy', 'strcat', 'gets', 'sprintf', 'vsprintf', 'memcpy',
    ],
    'dotnet': [
        'process.start', 'processstartinfo',
        'assembly.load', 'assembly.loadfrom',
    ],
    'go': [
        'os/exec', 'syscall.exec',
    ],
    'rust': [
        'std::process::command', 'libc::system',
    ],
}
BENIGN_CALL_CATEGORIES = frozenset({
    'SERIAL_IO', 'FILE_IO', 'MEMORY_ALLOC', 'NETWORK_IO', 'CONSOLE_IO',
})
LEGACY_DANGEROUS_CALLS = frozenset({
    'open', 'openat', 'open64', 'creat', 'fopen', 'freopen',
    'read', 'readline', 'fread',
    'write', 'writeline', 'fwrite',
    'delete', 'remove', 'unlink', 'deletefile',
    'rename', 'movefile',
    'chmod', 'chown',
    'socket', 'connect', 'bind', 'listen', 'accept',
    'send', 'recv', 'sendto', 'recvfrom',
})
SIGNATURE_URL_PATTERNS = [
    r'^https?://ocsp\.',
    r'^https?://crl\.',
    r'^https?://crl\d+\.',
    r'^https?://cacerts\.',
    r'^https?://www\.digicert\.com/CPS',
    r'^https?://schemas\.microsoft\.com',
    r'^https?://docs\.microsoft\.com',
    r'^https?://go\.microsoft\.com',
    r'^https?://www\.w3\.org',
    r'^https?://schemas\.',
    r'^https?://ns\.adobe\.com',
]
SIGNATURE_URL_SUFFIXES = ('.crt', '.pem', '.cer', '.sig', '.p7b', '.p7s', '.p7c', '.p7m', '.crl', '.der')
# Infraestrutura de autoridades certificadoras: URLs de AIA/CRL/OCSP de assinaturas Authenticode
CA_INFRA_DOMAINS = {
    'sectigo.com', 'ssl.com', 'comodoca.com', 'usertrust.com', 'digicert.com',
    'globalsign.com', 'verisign.com', 'symcb.com', 'symcd.com', 'entrust.net',
    'letsencrypt.org', 'godaddy.com', 'identrust.com', 'certum.pl', 'thawte.com',
    'geotrust.com', 'amazontrust.com', 'pki.goog', 'msocsp.com',
}
SIGNATURE_DOMAIN_WHITELIST = {
    'schemas.microsoft.com', 'docs.microsoft.com', 'go.microsoft.com',
    'ocsp.digicert.com', 'cacerts.digicert.com', 'crl.digicert.com',
    'ocsp.verisign.com', 'ocsp.sectigo.com', 'ocsp.globalsign.com',
    'ocsp.comodoca.com', 'ocsp.usertrust.com',
    'www.w3.org', 'www.xml.org', 'json.org', 'schema.org',
    'www.inkscape.org', 'www.apache.org', 'www.gnu.org',
    'www.python.org', 'golang.org', 'www.rust-lang.org',
    'www.apple.com', 'www.microsoft.com', 'www.windows.com',
    'ns.adobe.com',
    'valvesoftware.com', 'steamstatic.com', 'steamcontent.com',
    'steampowered.com', 'steamcommunity.com', 'steamserver.net',
    'openssl.org', 'fakecaptiveportal.org', 'curl.se', 'haxx.se',
    'zlib.net', 'sqlite.org', 'mozilla.org', 'google.com',
    'googleapis.com', 'gstatic.com', 'protobuf.dev', 'abseil.io',
    'autoitscript.com',
}
CRYPTO_HEX_PATTERNS = [
    # Padrões LONGOS (>= 8 bytes) de tabelas reais. Constantes de 4 bytes
    # (MD5 IV 01234567, TEA delta, SHA256 IV) casam por acaso em MBs de
    # .text e geravam falsos positivos em binários grandes (ex.: Steam).
    ('AES S-box',         '637c777bf26b6fc53001672bfed7ab76'),
    ('AES inverse S-box', '52096ad53036a538bf40a39e81f3d7fb'),
    ('SHA256 K table',    '982f8a4291443771'),
    ('MD5 T table',       '78a46ad756b7c7e8'),
    ('CRC32 table',       '0000000096300777'),
]
# SHA256 IVs — agrupar como 1 algo só se TODAS as 4 variantes (original ou alt)
# estiverem presentes. Isoladas não contam.
SHA256_IV_LABELS = frozenset({
    'SHA256 IV-h0 (LE)', 'SHA256 IV-h1 (LE)',
    'SHA256 IV-h2 (LE)', 'SHA256 IV-h3 (LE)',
    'SHA256 Alt IV-h0 (LE)', 'SHA256 Alt IV-h1 (LE)',
    'SHA256 Alt IV-h2 (LE)', 'SHA256 Alt IV-h3 (LE)',
})
CRYPTO_STRING_PATTERNS = [
    ('ChaCha20',      'expand 32-byte k'),
    ('Salsa20',       'expand 16-byte k'),
]
# Base64 é codificação, não criptografia: tratado à parte (não pontua).
ENCODING_STRING_PATTERNS = [
    ('Base64',        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'),
]
# "Domínios" que na verdade são nomes de arquivos-fonte (arena.cc, strutil.h)
SOURCE_FILE_TLDS = frozenset({
    'cc', 'h', 'c', 'cpp', 'hpp', 'py', 'js', 'rs', 'go', 'md', 'cs', 'rb',
    'pl', 'sh', 'ts', 'cxx', 'hxx', 'inc', 'pdb', 'obj',
})
# Número de algoritmos distintos a partir do qual consideramos que se trata
# de uma biblioteca criptográfica embutida (TLS/OpenSSL/BoringSSL), não malware.
EMBEDDED_CRYPTO_LIB_MIN_ALGOS = 3
PERSISTENCE_PATTERNS = [
    (r'(?i)CurrentVersion\\+Run',                'Registry Run key',    'T1547.001'),
    (r'(?i)CurrentVersion\\+RunOnce',            'Registry RunOnce',    'T1547.001'),
    (r'(?i)Winlogon\\+Userinit',                 'Winlogon Userinit',   'T1547.004'),
    (r'(?i)Winlogon\\+Shell',                    'Winlogon Shell',      'T1547.004'),
    (r'(?i)schtasks',                            'Scheduled tasks',     'T1053.005'),
    (r'(?i)TaskScheduler',                       'Task Scheduler',      'T1053.005'),
    (r'(?i)/etc/cron',                           'Cron',                'T1053.003'),
    (r'(?i)systemd/.*\.service',                 'Systemd service',     'T1543.002'),
    (r'(?i)/etc/init\.d',                        'Init.d',              'T1543.002'),
    (r'(?i)\.bashrc',                            'bashrc',              'T1546.004'),
    (r'(?i)Start Menu\\+Programs\\+Startup',     'Startup folder',      'T1547.001'),
]
ANTI_DEBUG_PATTERNS = [
    (r'(?i)\bIsDebuggerPresent\b',          'IsDebuggerPresent',      'T1622'),
    (r'(?i)\bCheckRemoteDebuggerPresent\b',  'CheckRemoteDebugger',    'T1622'),
    (r'(?i)\bNtQueryInformationProcess\b',   'NtQueryInformation',     'T1622'),
    (r'(?i)\bptrace\b',                      'ptrace',                 'T1622'),
    (r'(?i)\bOutputDebugString\b',           'OutputDebugString',      'T1622'),
    (r'(?i)\bVMware\b',                      'VMware detection',       'T1497.001'),
    (r'(?i)\bVirtualBox\b',                  'VirtualBox detection',   'T1497.001'),
    (r'(?i)\bVBoxService\b',                 'VBoxService',            'T1497.001'),
    (r'(?i)\bQEMU\b',                        'QEMU detection',         'T1497.001'),
    (r'(?i)\bhypervisor\b',                  'Hypervisor detection',   'T1497.001'),
]
INJECTION_APIS = {
    'VirtualAllocEx':        'T1055.002',
    'WriteProcessMemory':    'T1055.002',
    'CreateRemoteThread':    'T1055.002',
    'NtCreateThreadEx':      'T1055.002',
    'QueueUserAPC':          'T1055.004',
    'SetThreadContext':      'T1055.003',
    'NtUnmapViewOfSection':  'T1055.012',
    'process_vm_writev':     'T1055',
}
STEALER_CREDENTIAL_APIS = frozenset({
    'CredEnumerateA', 'CredEnumerateW', 'CredReadA', 'CredReadW',
    'LsaEnumerateLogonSessions', 'SamQueryInformationUser',
})
MINING_STRING_PATTERNS = (
    (r'(?i)\bstratum\+(?:tcp|ssl)://', 'Stratum mining endpoint'),
    (r'(?i)\bmining\.(?:subscribe|authorize|submit)\b',
     'Stratum mining protocol'),
    (r'(?i)\beth_submitWork\b|\bgetwork\b', 'Proof-of-work submission'),
)
SHELLCODE_BYTE_PATTERNS = [
    ('e800000000',   'GetPC via call $+5'),
    ('d9eed97424',   'fnstenv GetPC (fldz + fnstenv)'),
    ('64a130000000', 'mov eax, fs:[0x30] (PEB access)'),
    ('cd80',         'int 0x80 (Linux syscall)'),
    ('cd2e',         'int 0x2e (Windows syscall)'),
    ('0f34',         'sysenter'),
    ('0f05',         'syscall'),
    ('6681caff0f',   'Egg hunter (access)'),
]
DOTNET_NOISE_PATTERNS = frozenset({
    'e800000000', '0f05', '0f34', 'cd80', 'cd2e',
    'd9eed97424', 'd9ee', 'd9d9',
})
SHELLCODE_CONTEXT_VALIDATORS = {
    'e800000000': 'getpc',
    '0f05':       'syscall',
    '0f34':       'syscall',
}
SHELLCODE_INSTR_PATTERNS = [
    (r'\bcall\s+\$\+5', 'GetPC via call'),
    (r'\bfnstenv\b',    'fnstenv GetPC'),
    (r'fs:\[0x30\]',    'PEB walk'),
    (r'\bint\s+0x2e\b', 'Win syscall'),
    (r'\bint\s+0x80\b', 'Linux syscall'),
    (r'\bsysenter\b',   'sysenter'),
    (r'\bsyscall\b',    'syscall'),
]
INSTALLER_FRAMEWORKS = frozenset({'nsis', 'inno_setup'})
DEFAULT_PLAYBOOKS: Dict = {
    'playbooks': [
        {
            'name': 'rat',
            'category': 'RAT',
            'description': 'Remote Access Trojan — C2 + persistence/injection',
            'requires_all': [
                'network',
                {'any_of': ['persistence', 'injection']},
            ],
            'confidence_range': [0.65, 0.95],
        },
        {
            'name': 'ransomware',
            'category': 'Ransomware',
            'description': 'Ransomware — crypto + file operations + anti-recovery',
            'requires_all': [
                'crypto',
                'file_io',
                {'any_of': ['anti_debug', 'registry', 'persistence']},
            ],
            'confidence_range': [0.70, 0.95],
        },
        {
            'name': 'dropper',
            'category': 'Dropper',
            'description': 'Dropper — writes/executes payload + packed/executable overlay',
            'requires_all': [
                {'any_of': ['file_io', 'shellcode']},
                {'any_of': ['packing', 'overlay']},
            ],
            'confidence_range': [0.60, 0.90],
        },
        {
            'name': 'loader',
            'category': 'Loader',
            'description': 'Loader — packed + shellcode, no persistence',
            'requires_all': ['packing', 'shellcode'],
            'confidence_range': [0.75, 0.95],
        },
        {
            'name': 'stealer',
            'category': 'Stealer',
            'description': 'Infostealer — network + credential access',
            'requires_all': [
                'network',
                'credential_access',
            ],
            'confidence_range': [0.60, 0.90],
        },
        {
            'name': 'coinminer',
            'category': 'Coinminer',
            'description': 'Coinminer — crypto mining + network',
            'requires_all': ['mining', 'network'],
            'confidence_range': [0.60, 0.85],
        },
        {
            'name': 'backdoor',
            'category': 'Backdoor',
            'description': 'Backdoor — network listener + persistence',
            'requires_all': [
                'network',
                'persistence',
                {'any_of': ['injection', 'mutex']},
            ],
            'confidence_range': [0.70, 0.95],
        },
        {
            'name': 'rootkit',
            'category': 'Rootkit',
            'description': 'Rootkit — injection + anti-debug + persistence',
            'requires_all': ['injection', 'anti_debug', 'persistence'],
            'confidence_range': [0.75, 0.95],
        },
        {
            'name': 'legit_firmware_tool',
            'category': 'Firmware / Diagnostic Tool',
            'description': 'Serial/firmware tool — no persistence, no injection, no shellcode',
            'requires_all': [{'any_of': ['serial_io']}],
            'boosts': [
                {'category': 'overlay_benign', 'weight': 0.15},
                {'category': 'file_io', 'weight': 0.05},
            ],
            'when_absent': ['persistence', 'injection', 'shellcode',
                            'profile_installer'],
            'confidence_range': [0.75, 0.95],
        },
        {
            'name': 'legit_installer',
            'category': 'Legitimate Installer',
            'description': 'Installer with known framework, no malicious signals',
            'requires_all': ['profile_installer'],
            'when_absent': ['persistence', 'injection', 'shellcode'],
            'confidence_range': [0.75, 0.95],
        },
    ]
}

# ======================================================================
# Onda 17 — Delivery 1: entry chain (Eixo A) + origin classification (Eixo F)
# ======================================================================
# Symbol names → role in the startup chain (lowercased keys, matched on
# the short name after stripping module prefixes like sym./dbg./fcn.).
ENTRY_CHAIN_SYMBOLS = {
    # CRT startup (usually 1-3 hops from PE entry)
    '__scrt_common_main_seh': 'crt_startup',
    '__scrt_common_main':     'crt_startup',
    'maincrtstartup':         'crt_startup',
    'wmaincrtstartup':        'crt_startup',
    'winmaincrtstartup':      'crt_startup',
    'wwinmaincrtstartup':     'crt_startup',
    '__libc_start_main':      'crt_startup',
    '__libc_csu_init':        'crt_startup',
    'invoke_main':            'crt_main_thunk',
    '__scrt_invoke_main':     'crt_main_thunk',
    # Application entry (last hop)
    'main':     'app_entry',
    'wmain':    'app_entry',
    'winmain':  'app_entry',
    'wwinmain': 'app_entry',
    # DLL entry
    'dllmain':           'dll_entry',
    '_dllmain':          'dll_entry',
    'dllentrypoint':     'dll_entry',
    '_dllmaincrtstartup': 'crt_startup',
}
ENTRY_CHAIN_MAX_DEPTH = 12
# Origin: CRT name patterns (Eixo F). Ordered from strongest to weakest;
# first match wins in fast mode.
CRT_NAME_PATTERNS = [
    r'^__scrt_', r'^__crt_', r'^__security_', r'^_security_init',
    r'^_initterm', r'^_initterm_e',
    r'^__libc_', r'^_start$', r'^__start$',
    r'^(?:w?maincrtstartup|w?winmaincrtstartup)$',
    r'^__mingw_', r'^__gcc_',
    r'^entry0?$',                    # PE entry stub
    r'^_(?:init|fini|initterm)$',
    r'^_(?:malloc|free|heap|mem|str|wcs|sprintf|snprintf|printf|scanf'
    r'|fopen|fclose|fread|fwrite)',
]
# Origin: third-party library name patterns (Eixo F).
LIBRARY_PATTERNS = {
    'openssl':  [r'^SSL_', r'^EVP_', r'^BIO_', r'^X509_', r'^CRYPTO_',
                 r'^RSA_', r'^EC_', r'^BN_', r'^HMAC_', r'^SHA1_', r'^SHA256_',
                 r'^AES_', r'^RAND_', r'^ERR_'],
    'zlib':     [r'^inflate', r'^deflate', r'^compress', r'^uncompress',
                 r'^zlib', r'^crc32', r'^adler32'],
    'libpng':   [r'^png_'],
    'libjpeg':  [r'^jpeg_', r'^jinit_', r'^jdiv_round_up'],
    'sqlite':   [r'^sqlite3_'],
    'curl':     [r'^curl_'],
    'pcre':     [r'^pcre_', r'^pcre2_'],
    'lzma':     [r'^lzma_', r'^Lzma'],
    'bzip2':    [r'^BZ2_', r'^BZ_'],
    'libssh':   [r'^ssh_', r'^SSH_'],
    'libxml':   [r'^xml[A-Z]', r'^xmlParse', r'^xmlRead'],
    'libxslt':  [r'^xslt'],
    'protobuf': [r'^google::protobuf', r'^_ZN6google8protobuf'],
}
# Origin: high-level framework name patterns (Eixo F).
FRAMEWORK_PATTERNS = {
    'qt':         [r'^qt_', r'^_ZN.*?6Q[A-Z]', r'^_ZNK.*?6Q[A-Z]',
                   r'QtCore', r'QtGui', r'QtWidgets', r'QtNetwork'],
    'mfc':        [r'^_?Afx', r'^CWnd::', r'^CMFC', r'^CDialog'],
    'atl':        [r'^_?Atl', r'^CAtl'],
    'cef':        [r'^cef_', r'^Cef[A-Z]', r'Chromium', r'CefBrowser'],
    'chromium':   [r'^_ZN7content', r'^base::', r'^_ZN4base'],
    'v8':         [r'^v8::', r'^_ZN2v8'],
    'skia':       [r'^sk_', r'^Sk[A-Z]'],
    'cocos':      [r'^cocos2d'],
    'boost':      [r'^boost::', r'^_ZN5boost'],
    'wxwidgets':  [r'^wx[A-Z]', r'^wxWidgets'],
    'electron':   [r'^_ZN8electron', r'^electron::'],
    'dotnet':     [r'^System\.', r'^Microsoft\.', r'^mscorlib'],
    'go_runtime': [r'^runtime\.', r'^internal/', r'^syscall\.'],
    'rust_std':   [r'^std::', r'^core::', r'^alloc::', r'^_ZN3std'],
}

# C++ runtime patterns for stripped release binaries.
FRAMEWORK_PATTERNS['cpp_runtime'] = [
    r'^_ZN',
    r'^_ZSt', r'^_ZNS', r'^_ZNK',
    r'^_ZTI', r'^_ZTV', r'^_ZThn',
    r'^__cxa_', r'^_Unwind_',
    r'^\?__', r'^\?_', r'^\?0',
    r'^\.\?AV', r'^\.\?AU',
]

ORIGIN_HUB_CALLERS = 30
ORIGIN_HUB_CALLERS_STRONG = 100
# Order used by fast mode (first match wins).
ORIGIN_PRIORITY_FAST = ('crt', 'framework', 'library', 'app', 'unknown')
# Capability families (Eixo C — used in Delivery 2 but defined here so both
# deliveries share the source of truth).
CAPABILITY_FAMILIES = {
    'NETWORK': [
        'socket', 'connect', 'send', 'recv', 'sendto', 'recvfrom',
        'WinHttpOpen', 'WinHttpConnect', 'WinHttpSendRequest',
        'InternetOpenW', 'InternetOpenA', 'InternetOpenUrlW', 'InternetOpenUrlA',
        'InternetConnectW', 'InternetConnectA', 'HttpOpenRequest',
        'URLDownloadToFile', 'URLDownloadToCacheFile',
        'getaddrinfo', 'gethostbyname',
        'WSAStartup', 'WSASocket',
        'inet_addr', 'inet_ntoa', 'htons', 'ntohs',
    ],
    'FILE_IO': [
        'CreateFileW', 'CreateFileA', 'CreateFile2',
        'ReadFile', 'WriteFile', 'ReadFileEx', 'WriteFileEx',
        'DeleteFileW', 'DeleteFileA', 'CopyFileW', 'CopyFileA',
        'MoveFileW', 'MoveFileA', 'MoveFileExW',
        'FindFirstFileW', 'FindNextFileW',
        'SetFileAttributesW', 'GetFileAttributesW',
        'fopen', 'fread', 'fwrite', 'fclose', 'open', 'read', 'write',
    ],
    'CRYPTO': [
        'CryptEncrypt', 'CryptDecrypt', 'CryptHashData', 'CryptAcquireContext',
        'BCryptEncrypt', 'BCryptDecrypt', 'BCryptGenerateSymmetricKey',
        'BCryptHashData', 'BCryptOpenAlgorithmProvider',
        'EVP_EncryptInit', 'EVP_DecryptInit', 'EVP_DigestInit',
        'AES_encrypt', 'AES_decrypt', 'RSA_public_encrypt', 'RSA_private_decrypt',
        'SHA256_Init', 'SHA256_Update', 'SHA256_Final',
        'MD5_Init', 'MD5_Update', 'MD5_Final',
    ],
    'REGISTRY': [
        'RegOpenKeyExW', 'RegOpenKeyExA', 'RegCreateKeyExW', 'RegCreateKeyExA',
        'RegSetValueExW', 'RegSetValueExA', 'RegQueryValueExW', 'RegQueryValueExA',
        'RegDeleteKeyW', 'RegDeleteValueW',
        'RegEnumKeyExW', 'RegEnumValueW',
    ],
    'PROCESS': [
        'CreateProcessW', 'CreateProcessA', 'CreateProcessAsUserW',
        'ShellExecuteW', 'ShellExecuteA', 'ShellExecuteExW',
        'WinExec',
        'OpenProcess', 'TerminateProcess', 'ExitProcess',
        'GetCurrentProcess', 'GetCurrentProcessId',
        'CreateThread', 'CreateRemoteThread', 'ResumeThread',
    ],
    'LOADER': [
        'LoadLibraryW', 'LoadLibraryA', 'LoadLibraryExW', 'LoadLibraryExA',
        'GetProcAddress', 'FreeLibrary',
        'LdrLoadDll', 'LdrGetProcedureAddress',
        'dlopen', 'dlsym', 'dlclose',
    ],
    'GUI': [
        'CreateWindowExW', 'CreateWindowExA', 'RegisterClassExW', 'RegisterClassExA',
        'ShowWindow', 'UpdateWindow', 'SetWindowTextW', 'GetWindowTextW',
        'MessageBoxW', 'MessageBoxA', 'DialogBoxParamW', 'CreateDialogParamW',
        'GetMessageW', 'DispatchMessageW', 'TranslateMessage',
        'PostMessageW', 'SendMessageW',
    ],
    'IPC': [
        'CreateMutexW', 'CreateMutexA', 'OpenMutexW', 'OpenMutexA',
        'CreateEventW', 'CreateEventA', 'OpenEventW', 'OpenEventA',
        'CreateSemaphoreW', 'CreateSemaphoreA',
        'CreatePipe', 'CreateNamedPipeW', 'CreateNamedPipeA',
        'ConnectNamedPipe', 'WaitNamedPipe',
        'MapViewOfFile', 'CreateFileMappingW', 'CreateFileMappingA',
    ],
    'DEBUG': [
        'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
        'NtQueryInformationProcess', 'OutputDebugStringW', 'OutputDebugStringA',
        'DebugActiveProcess', 'WaitForDebugEvent',
        'ptrace',
    ],
    'ANTI_ANALYSIS': [
        'GetTickCount', 'QueryPerformanceCounter',
        'GetSystemTime', 'GetLocalTime',
        'GetComputerNameW', 'GetUserNameW',
        'GetVolumeInformationW',
        'IsProcessorFeaturePresent',
    ],
    'INJECTION': [
        'VirtualAllocEx', 'WriteProcessMemory',
        'CreateRemoteThread', 'NtCreateThreadEx', 'QueueUserAPC',
        'SetThreadContext', 'NtUnmapViewOfSection', 'process_vm_writev',
    ],
    'PERSISTENCE': [
        'RegSetValueExW', 'RegCreateKeyExW', 'RegSetValueExA', 'RegCreateKeyExA',
        'CreateServiceW', 'CreateServiceA', 'ChangeServiceConfigW',
        'StartServiceW', 'StartServiceA',
    ],
    'CREDENTIALS': [
        'CryptUnprotectData', 'CryptProtectData',
        'LsaOpenPolicy', 'LsaEnumerateLogonSessions',
        'SamQueryInformationUser',
    ],
}

