"""Constantes: semântica de sinks, padrões de crypto/persistência/anti-debug/shellcode e playbooks."""

from typing import Dict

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
SHELLCODE_BYTE_PATTERNS = [
    ('e800000000',   'GetPC via call $+5'),
    ('d9ee',         'fnstenv GetPC (FPU)'),
    ('d9d9',         'fnstcw GetPC'),
    ('64a130000000', 'mov eax, fs:[0x30] (PEB access)'),
    ('cd80',         'int 0x80 (Linux syscall)'),
    ('cd2e',         'int 0x2e (Windows syscall)'),
    ('0f34',         'sysenter'),
    ('0f05',         'syscall'),
    ('6681caff0f',   'Egg hunter (access)'),
]
SHELLCODE_INSTR_PATTERNS = [
    (r'\bcall\s+\$\+5', 'GetPC via call'),
    (r'\bfnstenv\b',    'fnstenv GetPC'),
    (r'fs:\[0x30\]',    'PEB walk'),
    (r'\bint\s+0x2e\b', 'Win syscall'),
    (r'\bint\s+0x80\b', 'Linux syscall'),
    (r'\bsysenter\b',   'sysenter'),
    (r'\bsyscall\b',    'syscall'),
]
DEFAULT_PLAYBOOKS: Dict = {
    'playbooks': [
        {
            'name': 'rat',
            'category': 'RAT',
            'description': 'Remote Access Trojan — C2 + persistence + injection',
            'requires_any': ['network', 'persistence'],
            'boosts': [
                {'category': 'injection', 'weight': 0.15},
                {'category': 'anti_debug', 'weight': 0.10},
                {'category': 'mutex', 'weight': 0.05},
            ],
            'min_signals': 2,
        },
        {
            'name': 'ransomware',
            'category': 'Ransomware',
            'description': 'Ransomware — crypto + file operations + anti-recovery',
            'requires_any': ['crypto', 'file_io'],
            'boosts': [
                {'category': 'anti_debug', 'weight': 0.10},
                {'category': 'registry', 'weight': 0.05},
                {'category': 'persistence', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'dropper',
            'category': 'Dropper',
            'description': 'Dropper — packed/obfuscated binary that writes payloads',
            'requires_any': ['packing', 'overlay'],
            'boosts': [
                {'category': 'file_io', 'weight': 0.15},
                {'category': 'shellcode', 'weight': 0.15},
                {'category': 'crypto', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'loader',
            'category': 'Loader',
            'description': 'Loader — packed + shellcode, no persistence',
            'requires_any': ['packing', 'shellcode'],
            'boosts': [
                {'category': 'anomalous_sections', 'weight': 0.10},
                {'category': 'entrypoint_anomaly', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'stealer',
            'category': 'Stealer',
            'description': 'Infostealer — credential access + network exfiltration',
            'requires_any': ['network'],
            'boosts': [
                {'category': 'crypto', 'weight': 0.10},
                {'category': 'registry', 'weight': 0.05},
                {'category': 'file_io', 'weight': 0.10},
            ],
            'min_signals': 1,
        },
        {
            'name': 'coinminer',
            'category': 'Coinminer',
            'description': 'Coinminer — crypto mining + network + threading',
            'requires_any': ['crypto', 'network'],
            'boosts': [
                {'category': 'persistence', 'weight': 0.10},
            ],
            'min_signals': 2,
        },
        {
            'name': 'backdoor',
            'category': 'Backdoor',
            'description': 'Backdoor — network listener + persistence',
            'requires_any': ['network', 'persistence'],
            'boosts': [
                {'category': 'injection', 'weight': 0.10},
                {'category': 'mutex', 'weight': 0.05},
            ],
            'min_signals': 2,
        },
        {
            'name': 'rootkit',
            'category': 'Rootkit',
            'description': 'Rootkit — injection + anti-debug + persistence',
            'requires_any': ['injection', 'anti_debug'],
            'boosts': [
                {'category': 'persistence', 'weight': 0.10},
                {'category': 'network', 'weight': 0.05},
            ],
            'min_signals': 2,
        },
    ]
}
