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
    'popen', 'shell',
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
# Nomes que costumavam estar em `dangerous_calls` e agora são classificados
# semanticamente. Usado por _scan_benign_capacity_calls para popular o
# suppressed_log (senão o usuário não vê o que foi filtrado).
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
    r'^https?://cacerts\.',
    r'^https?://schemas\.microsoft\.com',
    r'^https?://docs\.microsoft\.com',
    r'^https?://go\.microsoft\.com',
    r'^https?://www\.w3\.org',
    r'^https?://schemas\.',
    r'^https?://ns\.adobe\.com',
]
SIGNATURE_URL_SUFFIXES = ('.crt', '.pem', '.cer', '.sig', '.p7b', '.p7s')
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
}
CRYPTO_HEX_PATTERNS = [
    ('AES S-box',               '637c777bf26b6fc5'),
    ('AES inverse S-box',       '52096ad53036a538'),
    ('TEA delta (LE)',          'b979379e'),
    ('TEA delta (BE)',          '9e3779b9'),
    ('TEA negated delta (LE)',  '4788c861'),
    ('TEA negated delta (BE)',  '61c88647'),
    ('MD5 IV-A (LE)',           '01234567'),
    ('MD5 IV-B (LE)',           '89abcdef'),
    ('SHA256 IV-h0 (LE)',       '67e6096a'),
    ('SHA256 IV-h1 (LE)',       '85ae67bb'),
    ('SHA256 IV-h2 (LE)',       '72f36e3c'),
    ('SHA256 IV-h3 (LE)',       '3af54fa5'),
    ('CRC32 polynomial',        'edb88320'),
]
CRYPTO_STRING_PATTERNS = [
    ('ChaCha20',      'expand 32-byte k'),
    ('Salsa20',       'expand 32-byte'),
    ('Base64',        'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'),
    ('Base64 URL',    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'),
]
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
    'OpenProcess':           'T1055',
    'VirtualAllocEx':        'T1055.002',
    'WriteProcessMemory':    'T1055.002',
    'CreateRemoteThread':    'T1055.002',
    'NtCreateThreadEx':      'T1055.002',
    'QueueUserAPC':          'T1055.004',
    'SetThreadContext':      'T1055.003',
    'NtUnmapViewOfSection':  'T1055.012',
    'process_vm_writev':     'T1055',
}
# d9ee (fldz) sozinho é usado em código matemático normal. O GetPC real
# precisa de fldz + fnstenv [esp+disp]: d9 ee d9 74 24 [xx].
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
# Padrões que são RUIDO em .NET (o JIT emite x86 nativo só em runtime;
# qualquer match é código nativo embutido acidentalmente).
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
# Installers NSIS/Inno carregam o payload como overlay — é esperado.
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
                {'any_of': ['crypto', 'registry', 'file_io']},
            ],
            'confidence_range': [0.60, 0.90],
        },
        {
            'name': 'coinminer',
            'category': 'Coinminer',
            'description': 'Coinminer — crypto mining + network',
            'requires_all': ['crypto', 'network'],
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
            # Network IOCs alone (docs URLs, samsung.com) are common in
            # firmware tools — they should NOT disqualify this playbook.
            # Only actual behaviors (persistence/injection/shellcode) matter.
            'when_absent': ['persistence', 'injection', 'shellcode'],
            'confidence_range': [0.75, 0.95],
        },
        {
            'name': 'legit_installer',
            'category': 'Legitimate Installer',
            'description': 'Installer with known framework, no malicious signals',
            # Require actual installer framework (NSIS/Inno), not just any
            # signed overlay — a signed .NET app is not an "installer".
            'requires_all': ['profile_installer'],
            'when_absent': ['persistence', 'injection', 'shellcode'],
            'confidence_range': [0.75, 0.95],
        },
    ]
}

