# PRD: rustsec-scanner - Scanner de Alvos Vulneraveis a RUSTSEC-2026-0620

## 1. Visao Geral

### 1.1. Problema

Identificar projetos vulneraveis a RUSTSEC-2026-0620 manualmente e um processo lento e propenso a erros. Exige cruzar versao da crate `curve25519-dalek` com flags de compilacao, toolchain, e infraestrutura de runtime - tudo distribuido em arquivos diferentes dentro de cada repositorio. Fazer isso para centenas de projetos open-source em busca de alvos de bug bounty e inviavel sem automacao.

### 1.2. Solucao

Uma ferramenta CLI escrita em **Zig** que varre repositorios (via GitHub API ou localmente) e aplica um motor de regras deterministico para identificar, classificar e ranquear alvos potencialmente vulneraveis. O output e um relatorio estruturado (JSON + Markdown + terminal colorido) pronto para alimentar o processo de triagem manual descrito no checklist de bounty.

### 1.3. Por que Zig

| Criterio | Justificativa |
|:---|:---|
| **Binario unico estatico** | `zig build -Doptimize=ReleaseFast` gera um executavel sem dependencias de runtime, facil de distribuir |
| **HTTP client nativo** | `std.http.Client` suporta HTTPS sem depender de OpenSSL/libcurl |
| **Zero allocations onde possivel** | Parsing de TOML/YAML sobre slices `[]const u8` sem heap allocation desnecessaria |
| **Performance** | Comparavel a C, superior a Python/Ruby/Node para I/O intensivo |
| **Cross-compilation trivial** | `zig build -Dtarget=x86_64-linux-musl` gera binario estatico para qualquer target a partir de qualquer host |

---

## 2. Arquitetura

### 2.1. Diagrama de componentes

```
+------------------------------------------------------------------+
|                         CLI (main.zig)                           |
|  --github | --local <dir> | --repo <url> | --stdin              |
+---------------------------+--------------------------------------+
                            |
                     +------v------+
                     |   Router    |
                     +------+------+
                            |
              +-------------+-------------+
              |                           |
    +---------v---------+       +---------v---------+
    |  GitHub Fetcher   |       |   Local Scanner   |
    |  (github.zig)     |       |   (local.zig)     |
    |                   |       |                   |
    | - Search API      |       | - fs.walkDir      |
    | - Raw content API |       | - Read files      |
    | - Rate limiter    |       |                   |
    +---------+---------+       +---------+---------+
              |                           |
              +-------------+-------------+
                            |
                   +--------v--------+
                   |   File Parser   |
                   |  (parser.zig)   |
                   |                 |
                   | - Cargo.lock    |
                   | - Cargo.toml    |
                   | - TOML config   |
                   | - YAML (CI)     |
                   | - Dockerfile    |
                   | - Makefile      |
                   +--------+--------+
                            |
                   +--------v--------+
                   |  Rule Engine    |
                   | (rules.zig)     |
                   |                 |
                   | - Version check |
                   | - Backend check |
                   | - Surface check |
                   | - Score calc    |
                   +--------+--------+
                            |
                   +--------v--------+
                   |    Reporter     |
                   | (reporter.zig)  |
                   |                 |
                   | - Terminal/ANSI |
                   | - JSON export   |
                   | - Markdown      |
                   +--------+--------+
                            |
                      +-----v-----+
                      |  Output   |
                      | stdout +  |
                      | .json  +  |
                      | .md       |
                      +-----------+
```

### 2.2. Fluxo de execucao

```
Para cada repositorio:
  1. FETCH: obter Cargo.lock + arquivos de config (API ou disco)
  2. PARSE_VERSION: extrair versao de curve25519-dalek do Cargo.lock
     |-- versao < 1.1.0 ou >= 5.1.0 --> SKIP (imune)
     |-- versao nao encontrada        --> SKIP (nao usa a crate)
     +-- versao em [1.1.0, 5.0.0]     --> continuar
  3. CLASSIFY_RANGE: determinar faixa de versao e regras aplicaveis
  4. PARSE_CONFIG: extrair flags de build de todos os arquivos de config
  5. CHECK_BACKEND: avaliar se backend AVX-512 esta ativavel
     |-- nenhuma evidencia           --> score base (versao vulneravel apenas)
     |-- evidencia parcial           --> score medio (potencial)
     +-- evidencia forte             --> score alto (confirmado)
  6. CHECK_SURFACE: buscar indicadores de superficie de ataque
     |-- nenhum uso de tipos afetados --> score nao muda
     +-- uso de EdwardsPoint/etc      --> multiplicador de score
  7. SCORE: calcular score final e classificar
  8. REPORT: emitir resultado
```

---

## 3. Especificacao Funcional

### 3.1. Modos de operacao

#### 3.1.1. Modo GitHub API (`--github`)

Consulta a GitHub Search API para encontrar repositorios contendo `Cargo.lock` com `curve25519-dalek`. Usa um `GITHUB_TOKEN` (variavel de ambiente) para autenticacao.

**Fluxo:**
1. Executar queries de busca predefinidas (secao 3.6) contra `api.github.com/search/code`
2. Para cada resultado, obter conteudo raw dos arquivos criticos via `api.github.com/repos/{owner}/{repo}/contents/{path}`
3. Respeitar rate limits: ler header `X-RateLimit-Remaining`, pausar com backoff exponencial quando < 5
4. Agrupar resultados por repositorio (mesma query pode retornar multiplos arquivos do mesmo repo)

**Arquivos buscados por repositorio:**
- `Cargo.lock` (obrigatorio - sem ele, skip)
- `Cargo.toml` (raiz)
- `rust-toolchain.toml` ou `rust-toolchain`
- `.cargo/config.toml` ou `.cargo/config`
- `Dockerfile`, `docker-compose.yml`
- `.github/workflows/*.yml` (listar diretorio primeiro, depois buscar cada arquivo)
- `Makefile`, `Justfile`
- `build.rs`

**Rate limiting:**
- GitHub Search API: 30 requests/minuto (autenticado)
- GitHub Contents API: 5000 requests/hora (autenticado)
- Implementar: leitura de `X-RateLimit-Remaining` e `X-RateLimit-Reset`, backoff exponencial com jitter (base 2s, max 120s), log de rate limit events

#### 3.1.2. Modo local (`--local <diretorio>`)

Varre recursivamente um diretorio local contendo repositorios clonados.

**Fluxo:**
1. `fs.walkDir` a partir do diretorio raiz
2. Detectar raiz de repositorio por presenca de `Cargo.lock`
3. Para cada repositorio encontrado, ler os mesmos arquivos do modo GitHub
4. Usar thread pool (`std.Thread.Pool`) para processar multiplos repos em paralelo
5. Nao descer em subdiretorios apos encontrar `Cargo.lock` (evitar repos aninhados em `target/`)

**Heuristica de deteccao de repo:**
```
Se encontrou Cargo.lock:
  - Se existe Cargo.toml no mesmo diretorio: raiz de repo Rust, processar
  - Se esta dentro de um diretorio `target/` ou `.cargo/registry/`: ignorar
  - Nao descer em subdiretorios deste ponto
```

#### 3.1.3. Modo repositorio unico (`--repo <url>`)

Clona um repositorio especifico (shallow clone, depth=1) em diretorio temporario e aplica as regras.

```bash
rustsec-scanner --repo https://github.com/example/project
```

#### 3.1.4. Modo stdin (`--stdin`)

Le uma lista de URLs de repositorios (uma por linha) da stdin e processa cada um.

```bash
cat repos.txt | rustsec-scanner --stdin
```

### 3.2. Motor de regras (Rule Engine)

#### 3.2.1. Regra A: Versao vulneravel (obrigatoria, eliminatoria)

**Input:** conteudo do `Cargo.lock`

**Logica:**
1. Parsear blocos `[[package]]` do Cargo.lock
2. Para cada bloco, verificar se `name` e um dos nomes conhecidos:
   - `curve25519-dalek` (crate principal)
   - `curve25519-dalek-ng` (fork)
   - `curve25519-dalek-ml` (fork ML)
   - `curve25519-dalek-fiat` (fork fiat backend)
3. Extrair campo `version` e parsear como SemVer
4. Verificar: `version >= 1.1.0 AND version <= 5.0.0`
5. Incluir pre-releases: `5.0.0-rc.1`, `5.0.0-pre.1`, etc. sao vulneraveis
6. Registrar dependencia reversa: quem depende de `curve25519-dalek` (campo `dependencies` nao existe no Cargo.lock, mas pode inferir por presenca de `ed25519-dalek`, `bulletproofs`, etc.)

**Output:** `VersionResult { crate_name, version, vulnerable: bool, range: VersionRange }`

#### 3.2.2. Regra B: Ativacao do backend AVX-512 (obrigatoria, scoring)

**Input:** versao encontrada + conteudo dos arquivos de config

**Logica por faixa de versao:**

**Faixa 1.1.0 - 3.2.1:**
```
score += 0
SE Cargo.toml contem feature "simd_backend" ativada:
  score += 30
  SE algum arquivo contem "nightly":
    score += 20
    SE algum arquivo contem "avx512ifma" OU "target-cpu=native":
      score += 50  // Confirmado
```

**Faixa 4.0.0 - 4.1.3 (auto-detect - mais perigosa):**
```
score += 10  // base: auto-detect e perigoso
SE algum arquivo contem "nightly":
  score += 40  // Muito provavelmente vulneravel
  SE NAO existe override para serial/simd/fiat:
    score += 30  // Confirmado: nightly sem override = AVX-512 auto
  SE existe override para serial/simd/fiat:
    score -= 60  // Override explicito, provavelmente seguro
```

**Faixa 4.2.0 - 5.0.0-rc.1:**
```
score += 0
SE algum arquivo contem "nightly":
  score += 15
  SE algum arquivo contem "unstable_avx512" OU "curve25519_dalek_backend":
    score += 50  // Confirmado
```

**Faixa 5.0.0:**
```
score += 0
SE algum arquivo contem "curve25519_dalek_backend" E "avx512":
  score += 50  // Confirmado via cfg
SE algum arquivo contem "avx512ifma" OU "avx512vl":
  score += 40  // Confirmado via target feature
SE algum arquivo contem "target-cpu=native":
  score += 25  // Possivel (depende da CPU de build)
```

**Patterns de busca nos arquivos:**

| Pattern | Onde buscar | Significado |
|:---|:---|:---|
| `channel = "nightly"` | `rust-toolchain.toml` | Toolchain nightly |
| `nightly` (como substring) | `rust-toolchain`, `Dockerfile`, CI YAML | Toolchain nightly |
| `curve25519_dalek_backend` | `.cargo/config.toml`, `RUSTFLAGS`, CI YAML, `Makefile` | Backend override |
| `unstable_avx512` | qualquer | Backend AVX-512 (4.2.0-5.0.0-rc.1) |
| `avx512` (sem prefixo "unstable_") | qualquer | Backend AVX-512 (5.0.0) |
| `avx512ifma` | qualquer | Target feature AVX-512 |
| `avx512vl` | qualquer | Target feature AVX-512 |
| `target-cpu=native` | qualquer | Build para CPU local (pode ser AVX-512) |
| `simd_backend` | `Cargo.toml` | Feature SIMD (1.1.0-3.2.1) |
| `RUSTFLAGS` | qualquer | Container de flags (buscar conteudo) |

**Patterns de negacao (override para backend seguro):**

| Pattern | Significado |
|:---|:---|
| `curve25519_dalek_backend="serial"` | Backend serial (imune) |
| `curve25519_dalek_backend="simd"` | Backend AVX2 (imune) |
| `curve25519_dalek_backend="fiat"` | Backend fiat (imune) |
| `default-features = false` em curve25519-dalek no Cargo.toml | Pode desabilitar auto-detect |

#### 3.2.3. Regra C: Superficie de ataque (multiplicador de score)

**Input:** `Cargo.lock` + opcionalmente source code

**Logica:**
```
multiplicador = 1.0

// Presenca de crates que expoe operacoes vulneraveis
SE Cargo.lock contem "ed25519-dalek":
  multiplicador += 0.5  // Verificacao de assinatura
SE Cargo.lock contem "bulletproofs":
  multiplicador += 0.5  // Range proofs
SE Cargo.lock contem "schnorrkel" OU "sr25519":
  multiplicador += 0.4  // Substrate/Polkadot
SE Cargo.lock contem "ristretto255":
  multiplicador += 0.3  // Uso direto de Ristretto
SE Cargo.lock contem "zkp":
  multiplicador += 0.3  // Zero-knowledge proofs

// Indicadores de projeto de alto valor (nome do repo/org)
SE repo pertence a org conhecida de blockchain/crypto:
  multiplicador += 0.5

score_final = score_base * multiplicador
```

#### 3.2.4. Calculo de score final e classificacao

```
score_final = (score_versao + score_backend) * multiplicador_superficie

Classificacao:
  score >= 80  --> CRITICO   (vermelho) - AVX-512 confirmado + superficie exposta
  score >= 50  --> ALTO      (amarelo)  - AVX-512 provavel + superficie exposta
  score >= 30  --> MEDIO     (cyan)     - AVX-512 possivel, investigar manualmente
  score >= 10  --> BAIXO     (branco)   - Versao vulneravel mas sem evidencia de AVX-512
  score < 10   --> INFO      (cinza)    - Apenas informativo
```

### 3.3. Parser de arquivos

#### 3.3.1. Cargo.lock (TOML subset)

Nao precisamos de um parser TOML completo. O Cargo.lock usa um subset previsivel:

```toml
[[package]]
name = "curve25519-dalek"
version = "4.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "..."
dependencies = [...]
```

**Parser minimo:**
1. Iterar linhas, detectar `[[package]]`
2. Dentro de um bloco, extrair `name = "..."` e `version = "..."`
3. Comparar name contra lista de crates alvo
4. Parsear version como SemVer

#### 3.3.2. Cargo.toml (features e dependencies)

Buscar:
- `[features]` section: presenca de `simd_backend`
- `[dependencies.curve25519-dalek]` ou `curve25519-dalek = { ... features = [...] }`
- `default-features = false`

#### 3.3.3. rust-toolchain.toml

```toml
[toolchain]
channel = "nightly-2024-01-15"
```

Buscar: `channel = "nightly"` ou qualquer string contendo "nightly".

#### 3.3.4. .cargo/config.toml

```toml
[target.x86_64-unknown-linux-gnu]
rustflags = ["--cfg", "curve25519_dalek_backend=\"avx512\""]

[build]
rustflags = ["-C", "target-cpu=native"]
```

Buscar: patterns de RUSTFLAGS da tabela de regras.

#### 3.3.5. Dockerfile / docker-compose.yml

Buscar em linhas `ENV`, `ARG`, `RUN`:
- `RUSTFLAGS`
- `rustup default nightly`
- `target-cpu=native`
- `avx512`

#### 3.3.6. CI YAML (.github/workflows/*.yml)

Buscar em qualquer linha:
- `toolchain: nightly`
- `RUSTFLAGS`
- `avx512`
- `target-cpu=native`

Nao precisamos parsear YAML completo. Line-by-line grep e suficiente.

### 3.4. Estruturas de dados

```zig
const SemVer = struct {
    major: u16,
    minor: u16,
    patch: u16,
    pre: ?[]const u8, // "rc.1", "pre.1", etc.

    pub fn gte(self: SemVer, other: SemVer) bool { ... }
    pub fn lte(self: SemVer, other: SemVer) bool { ... }
    pub fn inRange(self: SemVer, min: SemVer, max: SemVer) bool { ... }
};

const VersionRange = enum {
    legacy,         // 1.1.0 - 3.2.1
    auto_detect,    // 4.0.0 - 4.1.3
    unstable,       // 4.2.0 - 5.0.0-rc.1
    stable_v5,      // 5.0.0
    immune,         // < 1.1.0 ou >= 5.1.0
};

const BackendEvidence = struct {
    has_nightly: bool,
    has_avx512_flag: bool,
    has_target_cpu_native: bool,
    has_simd_feature: bool,
    has_safe_override: bool,
    evidence_files: std.ArrayList(EvidenceEntry),
};

const EvidenceEntry = struct {
    file_path: []const u8,
    line_number: u32,
    line_content: []const u8,
    pattern_matched: []const u8,
};

const SurfaceIndicators = struct {
    has_ed25519_dalek: bool,
    has_bulletproofs: bool,
    has_schnorrkel: bool,
    has_ristretto255: bool,
    has_zkp: bool,
    dependent_crates: std.ArrayList([]const u8),
};

const ScanResult = struct {
    repo_name: []const u8,
    repo_url: ?[]const u8,
    crate_name: []const u8,
    version: SemVer,
    version_range: VersionRange,
    backend_evidence: BackendEvidence,
    surface: SurfaceIndicators,
    score: u16,
    classification: Classification,
    evidences: std.ArrayList(EvidenceEntry),
};

const Classification = enum {
    critical,
    high,
    medium,
    low,
    info,
};
```

### 3.5. Output

#### 3.5.1. Terminal (stdout)

Formato ANSI colorido com tabela resumo e detalhes:

```
[SCAN] Varrendo 342 repositorios...

[CRIT] solana-labs/solana
       curve25519-dalek 4.1.1 (auto-detect range)
       Score: 92 | Backend: nightly sem override | Surface: ed25519-dalek, schnorrkel
       Evidence:
         rust-toolchain.toml:2  channel = "nightly-2024-06-01"
         .cargo/config.toml     (nenhum override de backend encontrado)

[HIGH] example/crypto-bridge
       curve25519-dalek 5.0.0
       Score: 65 | Backend: target-cpu=native | Surface: ed25519-dalek
       Evidence:
         Dockerfile:14          ENV RUSTFLAGS="-C target-cpu=native"

[MED]  another/zk-prover
       curve25519-dalek 4.1.3 (auto-detect range)
       Score: 35 | Backend: nightly (com override simd em CI) | Surface: bulletproofs
       Evidence:
         rust-toolchain.toml:2  channel = "nightly"
         .github/workflows/ci.yml:28  RUSTFLAGS: '--cfg curve25519_dalek_backend="simd"'

==============================================================================
RESUMO: 342 repos varridos | 12 CRIT | 28 HIGH | 45 MED | 89 LOW | 168 SKIP
==============================================================================
```

#### 3.5.2. JSON (`-o json` ou `--output-json <path>`)

```json
{
  "scan_metadata": {
    "timestamp": "2026-11-29T12:00:00Z",
    "mode": "github",
    "total_repos": 342,
    "scanner_version": "0.1.0"
  },
  "summary": {
    "critical": 12,
    "high": 28,
    "medium": 45,
    "low": 89,
    "info": 0,
    "skipped": 168
  },
  "results": [
    {
      "repo_name": "solana-labs/solana",
      "repo_url": "https://github.com/solana-labs/solana",
      "crate_name": "curve25519-dalek",
      "version": "4.1.1",
      "version_range": "auto_detect",
      "score": 92,
      "classification": "critical",
      "backend_evidence": {
        "has_nightly": true,
        "has_avx512_flag": false,
        "has_target_cpu_native": false,
        "has_simd_feature": false,
        "has_safe_override": false
      },
      "surface_indicators": {
        "has_ed25519_dalek": true,
        "has_bulletproofs": false,
        "has_schnorrkel": true,
        "has_ristretto255": false,
        "has_zkp": false
      },
      "evidences": [
        {
          "file": "rust-toolchain.toml",
          "line": 2,
          "content": "channel = \"nightly-2024-06-01\"",
          "pattern": "nightly"
        }
      ]
    }
  ]
}
```

#### 3.5.3. Markdown (`-o md` ou `--output-md <path>`)

Gera relatorio formatado para inclusao em documentacao ou reports, seguindo a mesma estrutura do JSON mas em tabelas Markdown legiveis.

### 3.6. Queries predefinidas (GitHub Dorks)

O scanner deve incluir as seguintes queries para alimentar o modo `--github`:

```
// Fase 1: Busca ampla por Cargo.lock
"curve25519-dalek" filename:Cargo.lock

// Fase 2: Versoes especificas de alto risco
"curve25519-dalek" "4.1.3" filename:Cargo.lock
"curve25519-dalek" "4.1.2" filename:Cargo.lock
"curve25519-dalek" "4.1.1" filename:Cargo.lock
"curve25519-dalek" "4.1.0" filename:Cargo.lock
"curve25519-dalek" "4.0.0" filename:Cargo.lock
"curve25519-dalek" "5.0.0" filename:Cargo.lock

// Fase 3: Flags explicitas de AVX-512
"curve25519_dalek_backend" "avx512"
"unstable_avx512" "curve25519"
"avx512ifma" filename:Cargo.toml OR filename:config.toml
"avx512ifma" filename:Dockerfile
"target-cpu=native" "nightly" filename:Dockerfile
"target-cpu=native" "curve25519" filename:config.toml

// Fase 4: Ecossistema (dependencias transitivas)
"ed25519-dalek" "4." filename:Cargo.lock
"bulletproofs" filename:Cargo.lock
"schnorrkel" filename:Cargo.lock
```

### 3.7. Lista de organizacoes/repos de alto valor

Hardcoded no scanner como multiplicador de score:

```
// Blockchain L1/L2
solana-labs, paritytech, nickel-org, AstarNetwork, polkadot-fellows,
parity-bridges, comit-network, penumbra-zone, anoma, namada,
sui-foundation, MystenLabs, aptos-labs, near, starkware-libs,
scroll-tech, matter-labs, zcash, zcash-hackworks, mimblewimble

// Crypto / Privacy
AgoraCyber, AgoraCom, monero-project, grin-community, beam-mw,
iron-fish, oasisprotocol, nymtech, nym-connect, signal (libsignal)

// Infra / Wallets
ledger-dev, tangem, blockstream, fireblocks, dfns, fordefi
```

---

## 4. Interface CLI

### 4.1. Uso

```
rustsec-scanner [OPTIONS] <MODE>

Modos:
  --github                   Varrer via GitHub API (requer GITHUB_TOKEN)
  --local <DIR>              Varrer diretorio local com repos clonados
  --repo <URL>               Varrer repositorio unico (clona shallow)
  --stdin                    Ler URLs de repos da stdin (uma por linha)

Opcoes de output:
  -o, --output <FORMAT>      Formato de saida: terminal (padrao), json, md, all
  --output-json <PATH>       Caminho para arquivo JSON de saida
  --output-md <PATH>         Caminho para arquivo Markdown de saida
  --no-color                 Desabilitar cores ANSI no terminal

Opcoes de filtro:
  --min-score <N>            Score minimo para incluir no output (padrao: 10)
  --classification <LEVEL>   Filtrar por classificacao: critical, high, medium, low
  --version-range <RANGE>    Filtrar por faixa: legacy, auto_detect, unstable, stable_v5

Opcoes de GitHub:
  --token <TOKEN>            GitHub token (padrao: env GITHUB_TOKEN)
  --max-repos <N>            Maximo de repos a processar (padrao: 500)
  --queries <FILE>           Arquivo com queries customizadas (uma por linha)
  --include-forks            Incluir forks nos resultados (excluidos por padrao)

Opcoes gerais:
  --threads <N>              Numero de threads para processamento paralelo (padrao: num CPUs)
  --verbose                  Output detalhado de debug
  --version                  Mostrar versao
  --help                     Mostrar ajuda
```

### 4.2. Exemplos de uso

```bash
# Varredura via GitHub API
export GITHUB_TOKEN="ghp_..."
rustsec-scanner --github -o all --output-json results.json --output-md report.md

# Varredura local
rustsec-scanner --local ~/repos/rust-projects --min-score 50

# Repositorio unico
rustsec-scanner --repo https://github.com/solana-labs/solana

# Pipeline
cat high-value-repos.txt | rustsec-scanner --stdin -o json > scan.json

# Apenas criticos
rustsec-scanner --github --classification critical --min-score 80
```

---

## 5. Detalhes de Implementacao

### 5.1. Estrutura do projeto Zig

```
rustsec-scanner/
  build.zig
  build.zig.zon
  src/
    main.zig          # CLI parsing, router, orquestracao
    github.zig         # GitHub API client, rate limiter, fetcher
    local.zig          # Scanner de diretorio local
    parser.zig         # Parsers de arquivos (Cargo.lock, TOML, YAML, Dockerfile)
    semver.zig         # Comparador de SemVer
    rules.zig          # Motor de regras e calculo de score
    reporter.zig       # Output: terminal ANSI, JSON, Markdown
    types.zig          # Estruturas de dados compartilhadas
    patterns.zig       # Patterns de busca e listas de org/repos conhecidos
  test/
    test_parser.zig    # Testes do parser com fixtures
    test_semver.zig    # Testes do comparador SemVer
    test_rules.zig     # Testes do motor de regras
    fixtures/
      cargo_lock_vulnerable.toml
      cargo_lock_immune.toml
      cargo_config_avx512.toml
      rust_toolchain_nightly.toml
      dockerfile_native.txt
```

### 5.2. Concorrencia

- **Modo local:** `std.Thread.Pool` com `num_cpus` threads. Cada thread processa um repositorio completo (fetch arquivos + parse + regras + score). Resultados agregados em `std.ArrayList` protegida por `std.Thread.Mutex`.

- **Modo GitHub:** Pool de conexoes HTTP limitado pelo rate limit da API. Um thread dedicado ao rate limiter que controla o semaforo de requests. Workers pegam repos da fila e processam.

### 5.3. Gestao de memoria

- **Arena allocator** por repositorio: cada repo processado aloca em uma arena que e liberada inteira apos o resultado ser emitido. Zero fragmentacao.
- **Page allocator** para buffers grandes (conteudo de arquivos baixados da API).
- Parsers operam sobre slices do buffer original, sem copias desnecessarias.

### 5.4. Tratamento de erros

- **HTTP 403/429 (Rate limit):** backoff exponencial com jitter, retry ate 5x, log warning
- **HTTP 404 (Arquivo nao existe):** skip silencioso (esperado - nem todo repo tem todos os arquivos)
- **HTTP 5xx (Erro do servidor):** retry 3x com backoff, skip com warning apos falha
- **Timeout de conexao:** 30s por request, skip com warning
- **Parse error (TOML/YAML malformado):** skip do arquivo com warning, continuar com outros
- **Disco cheio / permissao negada (modo local):** skip com error, continuar

---

## 6. Criterios de Aceite

### 6.1. Funcionais

- [ ] Compilar em binario unico estatico com `zig build -Doptimize=ReleaseFast` sem dependencias de runtime
- [ ] Modo `--local` varre diretorio recursivamente e detecta repos Rust por presenca de `Cargo.lock`
- [ ] Modo `--github` consulta GitHub API, respeita rate limits, e busca arquivos de config por repo
- [ ] Parser de Cargo.lock extrai versao correta de curve25519-dalek e variantes (ng, ml, fiat)
- [ ] Comparador SemVer classifica corretamente todas as faixas de versao incluindo pre-releases
- [ ] Motor de regras cruza versao com flags de build e calcula score correto
- [ ] Zero falsos positivos em versao: nunca classifica `>= 5.1.0` ou `< 1.1.0` como vulneravel
- [ ] Override para backend seguro (serial/simd/fiat) reduz score corretamente
- [ ] Output JSON e valido e parseavel
- [ ] Output terminal usa cores ANSI corretamente e respeita `--no-color`
- [ ] Evidencias incluem arquivo e linha exatos onde o pattern foi encontrado
- [ ] Multiplos modos de operacao (github, local, repo, stdin) funcionam independentemente

### 6.2. Nao-funcionais

- [ ] Processar 100 repos locais em < 5 segundos (I/O bound, nao CPU bound)
- [ ] Consumo de memoria < 100MB para 1000 repos
- [ ] Cross-compile para linux-x86_64, linux-aarch64, macos-x86_64, macos-aarch64
- [ ] Sem panic em inputs malformados (TOML invalido, UTF-8 invalido, arquivos binarios)
- [ ] Graceful shutdown em SIGINT (Ctrl+C)

### 6.3. Testes

- [ ] Unit tests para parser de Cargo.lock com fixtures de versoes vulneraveis e imunes
- [ ] Unit tests para SemVer: comparacao, range check, pre-releases
- [ ] Unit tests para motor de regras: cada faixa de versao com cada combinacao de flags
- [ ] Integration test: diretorio fixture com repos mock, executar scanner e validar output JSON
