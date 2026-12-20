# Verificação dinâmica (Valgrind, emulação e Wine) — rpda

Executa o binário (ELF) sob Valgrind, dentro de um sandbox, e anexa **evidência de runtime** aos achados estáticos.
Nunca altera o score estático (`threat_analysis`); só preenche `dynamic_status`, `dynamic_evidence`, `triage` em cada `Vulnerability`
e sobe a confiança para ≥0.90 quando há erro de memória compatível dentro da função.

## Uso
    python rpda.py ./alvo --dynamic-verify [--dynamic-sandbox auto|bwrap|firejail|docker|none]
        [--dynamic-input seed.bin ...] [--dynamic-args "-f @@"] [--dynamic-timeout 60]
        [--dynamic-yes] [--dynamic-unsafe] [--dynamic-allow-malware]
        [--dynamic-backend auto|valgrind|emulate|wine] [--dynamic-no-mutations] [--dynamic-max-scenarios 8] [--dynamic-image rpda-valgrind] [--dynamic-base 0x...]
        [--dynamic-wine] [--dynamic-wine-gui] [--dynamic-no-deep] [--show-all-data]

## Portas de segurança
- Valgrind: só ELF nativo em Linux; Mach-O → `UNSUPPORTED`. PE → emulação (sem execução nativa) ou, com `--dynamic-wine`, execução real no Wine dentro do sandbox; .NET → `UNSUPPORTED`.
- Wine (execução real): exige **bwrap** (docker não é suportado; sem sandbox só com `--dynamic-unsafe` e nunca para amostra suspeita). Amostras suspeitas só com `--dynamic-allow-malware`. O Wine **não é uma barreira de segurança**: para malware real use uma VM descartável.
- Sem sandbox disponível → recusa, a menos que `--dynamic-unsafe`.
- Veredito SUSPICIOUS/POSSIBLY_INFECTED/LIKELY_MALWARE → exige `--dynamic-allow-malware` **e** sandbox real (nunca roda sem sandbox).
- Pergunta confirmação antes de executar (`--dynamic-yes` pula).
- Sandboxes: bwrap (ro-bind /, sem rede, só o workdir é gravável), firejail (net=none, seccomp, caps drop), docker (network none, read-only, memória/cpu/pids). Docker exige imagem com valgrind.
- O binário é copiado para um workdir 0700 temporário; ambiente mínimo; setrlimit (CPU, FSIZE, NOFILE, CORE=0); timeout mata o grupo de processos inteiro; stdout/stderr vão para arquivos limitados por FSIZE.

## Como funciona
1. Cenários: sem entrada; seeds (`--dynamic-input`, `@@` = caminho do arquivo); mutações leves (vazio, longo, `%s%n`, inteiros limite, truncado); deduplicados e limitados.
2. Por cenário: **callgrind** (`--dump-instr=yes`, posições/strings sem compressão) → cobertura; **memcheck** (`--xml=yes`) → erros estruturados (XML, tolera arquivo truncado).
3. Endereços: o callgrind reporta endereços relativos ao objeto neste Valgrind; o XML do memcheck, absolutos (PIE ≈ 0x108000). A base é calibrada por votação (`calibrate_base`, `calibrate_error_base`); se ambígua → `NOT_RUN` em vez de chute. `--dynamic-base` força.
4. Correlação por achado (apenas frames do objeto principal; libc não é atribuída ao achado):

| Estado | Significado |
|---|---|
| CONFIRMED | erro de memcheck de tipo compatível dentro da função (UAF exige bloco "free'd") |
| ERROR_OTHER | erro de outro tipo na função |
| REACHED_CLEAN | call site da API suspeita (xrefs do r2) executou sem erro — evidência **fraca** |
| FUNCTION_REACHED | função executou; call site não provado |
| NOT_REACHED | não exercitada pelos cenários — não diz nada sobre exploração |
| NOT_RUN / UNSUPPORTED | não rodou (motivo no relatório) |

Triagem: T1 evidência de runtime · T2 alcançável · T3 não exercitado · T4 não verificado. Erros sem função correspondente aparecem como `[unattributed]`.

## Limites conhecidos
Cobertura depende das entradas; ausência de erro ≠ segurança; Valgrind não vê overflow dentro de objeto de pilha sem redzone; binários estáticos/stripped reduzem a precisão de xrefs; RLIMIT_AS não é usado (Valgrind precisa de espaço de endereços grande).

## Testes
`tests/test_dynamic.py` (12) e `tests/test_dynamic_emu.py` (parser Speakeasy, estados, gates, seção, markdown): parsers, calibração, estados, portas de segurança, comandos de sandbox, cenários, kill por timeout e fluxo ponta a ponta com gcc+valgrind reais (PIE).

## Windows / PE: backend de emulação (Speakeasy)
`--dynamic-backend auto` escolhe: ELF → Valgrind; PE → emulação. O PE **não é executado nativamente**: é emulado
(Speakeasy/Unicorn) num processo worker separado (rlimits, timeout, bwrap/firejail se existirem). Instalação:
`pip install speakeasy-emulator`. .NET gerenciado → `UNSUPPORTED` (use a análise estática com CIL).

Mesmos estados, com semântica própria:

| Estado | Na emulação |
|---|---|
| CONFIRMED | achado comportamental (COMMAND_INJECTION, CODE_EXECUTION, INJECTION, SHELLCODE) cuja API suspeita foi realmente chamada pela função |
| REACHED_CLEAN | achado de memória cuja API suspeita executou (a emulação não detecta corrupção: evidência fraca) |
| FUNCTION_REACHED | a função chamou APIs, mas não a suspeita |
| NOT_REACHED | nenhuma chamada de API da função foi observada (só APIs são registradas, não cobertura de instruções: mais fraco que no Valgrind) |
| ERROR_OTHER | falha do emulador dentro da função (pode ser limitação do emulador) |

O relatório mostra também um resumo comportamental: categorias de API (rede, registro, processo, injeção, persistência, anti-debug...),
APIs mais chamadas, eventos de rede/arquivo/registro e falhas do emulador. O endereço é mapeado por `base carregada − ImageBase`.
Limitações: o emulador cobre parte da API do Windows; malware que depende de rede real ou de anti-emulação pode parar cedo;
não há detecção de bugs de memória. O worker foi validado pelo mantenedor em programas reais; o parser e a correlação também
são testados com relatórios sintéticos.

### O que a emulação reporta
- **Esquema**: lê o formato `runs`/`events` do Speakeasy (api, mem_alloc, mem_free, process_create, file_open/read, module_load, reg_open_key, thread_create, exception), com fallback para o log do worker. O relatório bruto fica em `~/.rpda/emu_report.json`.
- **Comportamentos suspeitos** (heurísticos, com evidência): processo elevado, injeção, memória executável, download, persistência, criação de processo, rede, anti-debug, drop de arquivo, anti-VM, resolução dinâmica de API.
- **Cobertura incompleta**: uma falha do emulador (ex.: `invalid_read`) encerra a cobertura. O relatório diz onde parou e quantas chamadas viu antes; a falha costuma ser limitação do emulador, não bug da amostra.
- **Passada profunda**: depois de uma parada antecipada, funções suspeitas ou parecidas com `main` (do grafo de chamadas estático, até 6) são chamadas diretamente em emuladores novos, e o resultado é mesclado. `--dynamic-no-deep` desliga. Dados brutos em `~/.rpda/emu_deep.json`.
- **Estático × dinâmico**: por família de capacidade, APIs importadas × observadas, mais as APIs resolvidas por `GetProcAddress`. "Não observada" não é "ausente".

## Wine: execução real de PE (`--dynamic-wine`, `--dynamic-backend wine`)
Executa o PE de verdade, dentro do bwrap (raiz somente leitura, sem rede, `--unshare-all`, sem capabilities), sob `xvfb-run`, com um `WINEPREFIX`
descartável, unidade `Z:` removida e `WINEDEBUG=-all,+relay`. Só as chamadas cujo endereço de retorno está dentro da imagem do PE
são mantidas; o ruído de inicialização do Wine/CRT é descartado (o relatório mostra "total" × "emitidas pela amostra").
- Sai com código **124** quando o timeout encerra (normal em programas de GUI); aumente com `--dynamic-timeout`. Log bruto (20 MB iniciais) em `~/.rpda/wine_last.log`.
- Junto da emulação (`--dynamic-wine`) ou sozinho: se o emulador não estiver instalado, `--dynamic-wine` roda só o Wine.
- O relatório mostra `wine used: <caminho> (<versão>)`. `RPDA_WINE=/caminho/wine` escolhe o binário.
- **Verificação de saúde**: a saída da criação do prefixo (`wineboot`) é inspecionada; `import_dll`, `loader_init`, `Unimplemented function` ou `failed to start` significam que o Wine está quebrado (falta `wine32`/i386, instalações misturadas) e o relatório avisa em vez de mostrar resultados vazios. Processos Wine já abertos (`wineserver`, `winedevice.exe`) também são avisados: podem atrapalhar a execução (`pkill wineserver`).

### Modo interativo (`--dynamic-wine-gui`)
Para programas de GUI. O rpda abre um **Xephyr** (servidor X aninhado, aparece como uma janela na sua sessão) e coloca **somente o socket dele** dentro do sandbox:
a amostra não enxerga sua sessão real (nem teclas, nem janelas, nem área de transferência) e continua sem rede. Exige bwrap, Xephyr e uma sessão gráfica.
A execução dura no mínimo 300 s ou até você fechar a janela; o Xephyr é sempre encerrado no fim. O traço cobre só o que você acionou.

## Script embutido e tabela cruzada
Executáveis compilados em **AutoIt** têm o script extraído (`autoit-ripper`) e analisado estaticamente (`src/embedded.py`); em programas assim os imports descrevem o interpretador, não o programa.
A tabela **CROSS-REFERENCE** junta, por família de capacidade, imports estáticos × script × emulação × Wine (`-` = fonte que não rodou ou sem chamadas). `--show-all-data` remove os limites de exibição.

## Solução de problemas
| Sintoma | Causa provável | O que fazer |
|---|---|---|
| Wine sem chamadas / "WINE IS BROKEN" | instalação ou estado do Wine | `pkill wineserver`; um só Wine no `PATH` (ou `RPDA_WINE`); `wine32` instalado |
| "emulator not installed" | rodou fora do venv | `./rpda` ou `source .venv/bin/activate` |
| `Xephyr not installed` / sem sessão gráfica | modo interativo | `apt install xserver-xephyr`; rodar dentro da sessão gráfica |
| exit 124 no Wine | timeout (normal em GUI) | `--dynamic-timeout` maior ou `--dynamic-wine-gui` |

## Seção VULNERABILITY ASSESSMENT
Seção própria só de vulnerabilidades (relatório de texto, aba **VULNERABILITIES** da TUI e `OUTPUT`): quantidade estática,
**como foi verificado** (Valgrind, emulação, Wine ou não executado + motivo), sandbox/isolamento, cenários, base, contagem por tipo e
por resultado, tabela por achado (resultado, triagem, evidência, linha estática), erros não atribuídos e guia de leitura.


### .NET assemblies: choose a backend (`--dynamic-backend`)

Managed .NET cannot be emulated by Speakeasy, so `auto` reports UNSUPPORTED and lists the options:

| Backend | What it does | Needs |
|---|---|---|
| `mono` | Real run under the Mono runtime inside bwrap/firejail with `--trace=program` (method names), P/Invoke and assembly-load logging, behaviour rules (network, process start, reflection, file write, registry, crypto) | `mono`, `xvfb`, `xauth` (`RPDA_MONO` overrides the binary) |
| `wine` | Real run under Wine with wine-mono; only when chosen explicitly. Managed code is JIT-compiled outside the image, so few calls are attributed to the program | wine + `/usr/share/wine/mono/*.msi` |
| static | Always on (`dotnet.py`, needs `dnfile`) | python package `dnfile` |

The Mono backend is **experimental and not validated against real Mono output**; an empty trace is reported as such.
Malware gates are identical to Wine (`--dynamic-allow-malware`, sandbox required). Dynamic results never change the static score.
