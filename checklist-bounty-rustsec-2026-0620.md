# RUSTSEC-2026-0620 - Checklist Completo de Triagem, Validacao e Submissao para Bug Bounty

## 0. TL;DR Operacional

A vulnerabilidade RUSTSEC-2026-0620 e um **erro aritmetico na multiplicacao escalar** dentro do backend **AVX-512 IFMA** da crate `curve25519-dalek`. Quando o backend AVX-512 esta ativo, operacoes sobre pontos Edwards e Ristretto produzem resultados **matematicamente incorretos** para determinados escalares, quebrando a premissa fundamental de que `k * P` sempre retorna o ponto correto na curva.

**Impacto pratico:** verificacoes de assinatura Ed25519 e operacoes Ristretto podem rejeitar entradas validas ou aceitar entradas invalidas, dependendo do escalar envolvido. Isso afeta consenso de blockchain, provas ZK, MPC e qualquer sistema que dependa de aritmetica correta sobre Curve25519.

**Condicao de exploracao:** o alvo precisa estar rodando um binario compilado com o backend AVX-512 ativo em uma CPU que suporte as extensoes AVX-512 IFMA + VL. Sem essas duas condicoes simultaneas, a vulnerabilidade nao e alcancavel.

---

## 1. Ficha Tecnica da Vulnerabilidade

| Campo | Valor |
|:---|:---|
| **Advisory ID** | RUSTSEC-2026-0620 |
| **CVE** | Pendente / verificar RustSec DB |
| **Crate primaria** | `curve25519-dalek` |
| **Versoes vulneraveis** | `>= 1.1.0, <= 5.0.0` (inclusive release candidates) |
| **Versao corrigida** | `>= 5.1.0` |
| **Classe de falha** | Arithmetic Error / Incorrect Computation (CWE-682) |
| **Componente afetado** | Backend AVX-512 IFMA (`avx512` / `unstable_avx512`) |
| **Arquitetura** | `x86_64` exclusivamente |
| **Extensoes CPU requeridas** | `avx512ifma` + `avx512vl` |
| **Backends imunes** | `serial`, `fiat_u32`, `fiat_u64`, `simd` (AVX2 puro) |
| **Operacoes imunes** | `x25519-dalek` (Montgomery / x-only - nao usa pontos Edwards internamente na multiplicacao afetada) |
| **Issue upstream** | `dalek-cryptography/curve25519-dalek#934` |
| **Funcao bugada** | `F51x4Unreduced::negate_lazy` (backend AVX-512) |
| **Root cause** | `bias` = `16p` (limbs < `2^55`) insuficiente; inputs podem ter limbs > `2^55`, causando underflow |
| **Fix** | `bias` = `32p` (limbs ~ `2^56`) |
| **Credito** | `tcp-raw` (reporter original) |
| **Severidade estimada** | Critical (em contextos de consenso/financeiro) a High (em contextos de autenticacao) |
| **Nota do maintainer** | "Nao esta claro se o bug e alcancavel a partir da interface ed25519-dalek" - pior caso: assinatura valida rejeitada |

---

## 2. Anatomia Tecnica da Falha

### 2.1. O que esta quebrado

A funcao `F51x4Unreduced::negate_lazy` no backend AVX-512 nega um vetor de field elements limb-a-limb, calculando `bias[limb] - v[i][limb]`, onde `bias` e um multiplo de `p`. O `bias` precisa ser grande o suficiente para que nenhum limb do input exceda o limb correspondente do bias - caso contrario, a subtracao causa **underflow**, corrompendo o limb e o resultado.

**O bug:** o `bias` era `16p`, cujos limbs ficam logo abaixo de `2^55`. Porem, existem casos especificos onde um limb de input para `negate_lazy` pode ser **ligeiramente acima de `2^55`** (ex: `2^55 + 8`). Produtos de multiplicacao podem ter limbs levemente acima de `2^55` e bem abaixo de `2^56`. Quando isso acontece, a subtracao `bias[limb] - v[i][limb]` causa underflow, corrompendo o field element.

**O fix:** trocar `bias` de `16p` para `32p` (limbs ~`2^56`), que e grande o suficiente para cobrir todos os inputs possiveis sem causar overflow em operacoes subsequentes (pois `negate_lazy` e usado pouco antes de uma reducao, com apenas algumas adicoes intermediarias). Mesmo `17p` seria suficiente (limbs ~`2^55 + 2^51`).

### 2.2. Operacoes afetadas

As seguintes operacoes produzem resultados errados **apenas quando executadas no backend AVX-512 com um escalar que acione o bug**:

| Operacao | Tipo | Impacto |
|:---|:---|:---|
| `EdwardsPoint::mul(scalar)` | Multiplicacao escalar Edwards | Ponto resultante incorreto |
| `RistrettoPoint::mul(scalar)` | Multiplicacao escalar Ristretto | Ponto resultante incorreto |
| `EdwardsBasepointTable::mul(scalar)` | Multiplicacao por basepoint pre-computado | Ponto resultante incorreto |
| `RistrettoBasepointTable::mul(scalar)` | Multiplicacao por basepoint pre-computado Ristretto | Ponto resultante incorreto |
| `VartimeEdwardsPrecomputation::vartime_multiscalar_mul` | Multiscalar vartime | Resultado parcial ou total incorreto |
| `ed25519-dalek::verify()` / `verify_strict()` | Verificacao de assinatura Ed25519 | Rejeicao de assinatura valida |
| `bulletproofs` range proof verify | Verificacao de range proof | Prova valida rejeitada |

### 2.3. Operacoes NAO afetadas

- `x25519-dalek`: usa multiplicacao x-only (Montgomery ladder), que nao e afetada. Os backends vetoriais (AVX2/AVX-512) so sao usados por operacoes de scalar-mul sobre pontos Edwards/Ristretto.
- Operacoes puramente sobre `Scalar` (adicao, multiplicacao, inversao de escalares): nao envolvem pontos da curva.
- `CompressedEdwardsY::decompress()` / `CompressedRistretto::decompress()`: descompressao de pontos usa apenas operacoes de campo, nao multiplicacao escalar.
- Qualquer computacao sobre pontos que nao envolva multiplicacao escalar (ex: adicao de pontos).

### 2.4. Modelo de ameaca

O atacante **escolhe o ponto** (Edwards ou Ristretto) sobre o qual a multiplicacao escalar sera realizada. O vetor de ataque e:

1. O atacante envia um **ponto escolhido** (chave publica Ed25519, compromisso Ristretto, ponto em prova ZK) que, quando multiplicado por certos escalares, produz limbs intermediarios ligeiramente acima de `2^55` durante `negate_lazy`.
2. O no vulneravel (CPU AVX-512 + backend ativo) realiza a multiplicacao escalar sobre o ponto escolhido.
3. Se a multiplicacao produzir um produto `x` com `x[limb] > 2^55` (ex: `x[4] = 2^55 + 8`), `negate_lazy` causa underflow, corrompendo o resultado.
4. No pior caso para `ed25519-dalek`: **assinaturas validas sob a chave publica do atacante sao interpretadas como invalidas**. Para Ristretto/ZKPs: **provas validas sao interpretadas como invalidas**.

**Nota do advisory oficial:** o maintainer indica que "nao esta claro se o bug e alcancavel a partir da interface ed25519-dalek". O pior caso confirmado e rejeicao de entrada valida, nao aceitacao de entrada invalida.

**Vetor de teste concreto** (da issue #934 / regression test):
```
Pontos que acionam o bug em vartime_multiscalar_mul:
  P0 = 9fcf3efa6d9a76544361721c251451d40f9b8ddfb6e5fa7f2f259511cb593cdf
  P1 = bf3f1a1b1eeffe7b314612bc48d227fe6b4af13d7ee2e4abe3466ecda70ba0d0
  P2 = 35d9a062e4f3baf9f2c050e43bd9acf67781133c5ce256e7f5abdc29419164de

Resultado esperado (correto):
  R  = 3467c6aa0cee2f61068fdcbd788b52ca056af230f04c5c3ba057f2eaaeb96b97

No backend AVX-512 bugado, vartime_multiscalar_mul([1, 1, 1], [P0, P1, P2])
produz um ponto incorreto (possivelmente off-curve).
```

---

## 3. Matriz de Versoes e Condicoes de Ativacao do Backend

Esta e a parte mais critica da triagem. O backend AVX-512 e ativado de formas **diferentes** dependendo da versao da crate. O scanner e a triagem manual devem cruzar versao + configuracao.

### 3.1. Tabela completa de ativacao

| Faixa de versao | Backend vulneravel | Como e ativado | Arquivos para inspecionar |
|:---|:---|:---|:---|
| `1.1.0` - `3.2.1` | `simd_backend` (incluia AVX-512) | Feature `simd_backend` no `Cargo.toml` **+** toolchain `nightly` **+** `RUSTFLAGS` com `+avx512ifma` ou `target-cpu=native` em CPU AVX-512 | `Cargo.toml` (features), `rust-toolchain.toml`, `Dockerfile`, CI workflows |
| `4.0.0` - `4.1.3` | `avx512` (auto-detect) | Compilar com toolchain `nightly` era **suficiente** - o build script detectava AVX-512 automaticamente via `is_x86_feature_detected!` em runtime se compilado em nightly sem override explicito para `serial` ou `simd` | `rust-toolchain.toml`, `Dockerfile`, `.cargo/config.toml` (ausencia de override) |
| `4.2.0` - `5.0.0-rc.1` | `unstable_avx512` | `--cfg curve25519_dalek_backend="unstable_avx512"` em `RUSTFLAGS` ou `.cargo/config.toml` **+** toolchain `nightly` | `.cargo/config.toml`, `RUSTFLAGS` em CI/Docker, `Makefile` |
| `5.0.0` | `avx512` (estabilizado) | Qualquer uma: (a) `--cfg curve25519_dalek_backend="avx512"` ou (b) `target-feature=+avx512ifma,+avx512vl` ou (c) `-C target-cpu=native` em CPU AVX-512 com `rustc >= 1.89` ou nightly | `.cargo/config.toml`, `RUSTFLAGS`, `Dockerfile`, CI workflows, `build.rs` |

### 3.2. Caso especial: versoes 4.0.0 - 4.1.3

Estas versoes sao as mais perigosas do ponto de vista de triagem porque **nao exigem nenhuma flag explicita para AVX-512**. Basta:
1. Compilar em `nightly`
2. Rodar em CPU com AVX-512

O build script da crate detectava automaticamente as features da CPU e selecionava o backend mais rapido disponivel. Muitos projetos blockchain usavam `nightly` por outras razoes (features instáveis do Rust como `generic_const_exprs`, `asm_const`, etc.) e ativavam AVX-512 sem saber.

### 3.3. Caso especial: deteccao em runtime vs compile-time

- **Versoes 4.0.0-4.1.3:** Selecao de backend em **runtime** via `is_x86_feature_detected!`. O binario contem **todos** os backends e escolhe em runtime. Mesmo que o binario tenha sido compilado em uma maquina sem AVX-512, se rodar em uma CPU AVX-512, usa o backend vulneravel.
- **Versoes 4.2.0+:** Selecao em **compile-time** via cfg. O backend AVX-512 so esta presente no binario se foi explicitamente habilitado na compilacao.

Isso significa que para 4.0.0-4.1.3, a condicao de exploracao depende **apenas do runtime**, nao do build host.

---

## 4. Pre-requisitos Obrigatorios (Gate de Triagem)

Para que um alvo seja reportavel em um programa de Bug Bounty, **TODOS** os gates abaixo devem ser satisfeitos. Se qualquer um falhar, descarte o alvo.

### Gate 1: Dependencia presente e versao vulneravel
- [ ] O projeto depende de `curve25519-dalek` (diretamente ou transitivamente) em versao `>= 1.1.0, <= 5.0.0`
- [ ] Verificar dependencia transitiva via: `ed25519-dalek`, `x25519-dalek` (x25519 e imune, mas indica uso do ecossistema), `ristretto255`, `bulletproofs`, `zkp`, `merlin`, `schnorrkel`, `sr25519`, `vrf`, `aeonflux`
- [ ] Confirmar versao exata no `Cargo.lock` (nao no `Cargo.toml`, que pode ter range)

### Gate 2: Backend AVX-512 ativavel
- [ ] Evidencia de compilacao com backend AVX-512 ativo conforme tabela da secao 3.1
- [ ] Para versoes 4.0.0-4.1.3: basta evidencia de uso de `nightly` (sem override para `serial`/`simd`)
- [ ] Para outras versoes: flags explicitas encontradas em arquivos de build

### Gate 3: Ambiente de producao com CPU AVX-512
- [ ] Evidencia de que o alvo roda (ou pode rodar) em infraestrutura com CPUs AVX-512 IFMA + VL
- [ ] CPUs comuns com AVX-512 IFMA: Intel Ice Lake (10th gen), Tiger Lake, Sapphire Rapids, Emerald Rapids; AMD Zen 4 (Ryzen 7000+, EPYC 9004 "Genoa")
- [ ] Cloud providers: instancias com Ice Lake+ (AWS `m6i`/`c6i`/`r6i`+, GCP `n2`/`c3`+, Azure `Dv5`/`Ev5`+)
- [ ] Se o projeto usa Docker sem `--platform` fixo ou roda em Kubernetes sem node affinity, assume que pode rodar em qualquer CPU do pool

### Gate 4: Superficie de ataque com input externo
- [ ] A aplicacao recebe pontos Edwards ou Ristretto de fontes externas (rede, API, P2P, usuario)
- [ ] Operacoes de multiplicacao escalar sao executadas sobre esses pontos (verificacao de assinatura, verificacao de prova, derivacao de chave)
- [ ] O atacante pode influenciar quais transacoes/mensagens sao processadas (nao precisa controlar o escalar, apenas o momento/volume)

### Gate 5: Programa de bounty aceita a classe de vulnerabilidade
- [ ] O programa cobre dependencias de terceiros (muitos excluem explicitamente)
- [ ] O programa cobre a severidade do impacto demonstrado
- [ ] O alvo nao esta em periodo de freeze ou exclusao temporaria

---

## 5. Mapa de Impactos por Vertical

### 5.1. Blockchain e Consenso (Severidade: Critical)

| Cenario | Mecanismo | Consequencia |
|:---|:---|:---|
| **Chain split** | Nos com AVX-512 rejeitam bloco com assinatura Ed25519 valida; nos sem AVX-512 aceitam | Rede se bifurca em duas visoes incompativeis |
| **Censura seletiva** | Atacante envia transacoes cujos escalares de verificacao acionam o bug em nos AVX-512 | Transacoes validas sao descartadas por um subconjunto da rede |
| **Double spend** | Em redes com finalidade probabilistica, o fork causado pelo bug permite reorganizacao | Transacoes confirmadas em um fork sao revertidas no outro |
| **Stall de finalidade** | Validadores AVX-512 discordam do bloco, impedindo quorum de finalidade (BFT) | Rede para de finalizar blocos |

**Alvos prioritarios:** Solana (validators), Substrate/Polkadot (parachain validators), redes baseadas em Tendermint/CometBFT com modulos Rust, Sui, Aptos (se usam ed25519-dalek).

### 5.2. Zero-Knowledge Proofs (Severidade: Critical a High)

| Cenario | Mecanismo | Consequencia |
|:---|:---|:---|
| **Rejeicao de prova valida** | Verificador em CPU AVX-512 calcula ponto incorreto durante verificacao de range proof | Usuario com saldo valido nao consegue transacionar |
| **Aceitacao de prova invalida** | Resultado incorreto da multiplicacao escalar coincide com valor esperado | Criacao de valor do nada (inflacao, bypass de restricoes) |
| **Divergencia de verificacao em rollup** | Prover e verifier em CPUs diferentes produzem resultados diferentes | Estado do rollup diverge, bridge congela fundos |

**Alvos prioritarios:** Bulletproofs (Monero, Grin, Beam), protocolos usando Ristretto para Pedersen commitments, zkSNARK/zkSTARK pipelines com componentes Rust que usam curve25519.

### 5.3. MPC, Custódia e Wallets (Severidade: High)

| Cenario | Mecanismo | Consequencia |
|:---|:---|:---|
| **Falha de threshold signing** | Participante AVX-512 gera share incorreto | Assinatura agregada invalida, transacao bloqueada |
| **Key derivation incorreta** | ECDH/X25519 imune, mas protocolos que usam EdwardsPoint para DH customizado sao afetados | Chaves derivadas divergentes entre participantes |
| **Auditoria de reservas falha** | Prova de reservas usando Bulletproofs/Ristretto retorna resultado incorreto em AVX-512 | Exchange nao consegue provar solvencia |

### 5.4. Mensageria e E2EE (Severidade: Medium a High)

| Cenario | Mecanismo | Consequencia |
|:---|:---|:---|
| **Rejeicao de identidade** | Verificacao de identity key Ed25519 falha em servidor AVX-512 | Usuario nao consegue autenticar |
| **Quebra de ratchet** | Se o protocolo usa EdwardsPoint (nao x25519) em algum passo do ratchet | Sessao de criptografia dessincroniza |

---

## 6. Roteiro Detalhado de Triagem (Passo a Passo)

### Passo 1: Identificar dependencia e versao

```bash
# No repositorio do alvo
# Opcao A: cargo tree (se Rust toolchain disponivel)
cargo tree -i curve25519-dalek --depth 0

# Opcao B: grep direto no Cargo.lock
grep -A2 'name = "curve25519-dalek"' Cargo.lock

# Opcao C: buscar forks e variantes
grep -E 'name = "(curve25519-dalek|curve25519-dalek-ng|curve25519-dalek-ml|curve25519-dalek-fiat)"' Cargo.lock
```

**Criterio de corte:** Se a versao e `>= 5.1.0` ou `< 1.1.0`, **pare aqui**. Alvo imune.

### Passo 2: Determinar faixa de versao e regra de ativacao aplicavel

Consulte a tabela da secao 3.1. Anote qual faixa se aplica e quais evidencias precisa buscar.

### Passo 3: Auditar configuracao de build

```bash
# Buscar nightly
grep -r "nightly" rust-toolchain.toml rust-toolchain .cargo/config.toml \
  Dockerfile docker-compose.yml Makefile .github/workflows/ 2>/dev/null

# Buscar flags AVX-512 explicitas
grep -rE "(avx512|avx512ifma|avx512vl|unstable_avx512|target-cpu=native|curve25519_dalek_backend)" \
  .cargo/ Dockerfile docker-compose.yml Makefile build.rs \
  .github/workflows/ .gitlab-ci.yml .circleci/ Justfile 2>/dev/null

# Buscar override para backend seguro (descarta AVX-512)
grep -rE 'curve25519_dalek_backend.*(serial|simd|fiat)' \
  .cargo/ Dockerfile Makefile .github/workflows/ 2>/dev/null
```

**Se encontrou override para `serial`/`simd`/`fiat`:** o backend AVX-512 esta explicitamente desabilitado. **Pare aqui** a menos que o override so se aplique a CI e nao a producao.

### Passo 4: Avaliar infraestrutura de runtime

Buscar evidencias de CPU AVX-512 no ambiente de producao:

```bash
# Em Dockerfiles / CI
grep -rE "(sapphire|icelake|genoa|epyc.*9|skylake-avx512|target-cpu)" \
  Dockerfile docker-compose.yml .github/workflows/ 2>/dev/null

# Cloud instance types
grep -rE "(m6i|c6i|r6i|m7i|c7i|c7g|n2-|c3-|Dv5|Ev5|Standard_D|Standard_E)" \
  Dockerfile docker-compose.yml terraform/ pulumi/ .github/workflows/ \
  docs/ README.md 2>/dev/null
```

**Nota:** Muitos projetos nao documentam a infra. Se nao encontrar evidencia contra (ex: "rodamos em ARM"), e razoavel assumir que deployments em cloud podem usar CPUs AVX-512.

### Passo 5: Mapear superficie de ataque

```bash
# Buscar uso de tipos afetados em codigo publico
grep -rE "(EdwardsPoint|RistrettoPoint|EdwardsBasepointTable|RistrettoBasepointTable)" \
  src/ lib/ crates/ 2>/dev/null

# Buscar verificacao de assinatura
grep -rE "(verify|verify_strict|verify_batch|verify_prehashed)" \
  src/ lib/ crates/ 2>/dev/null | grep -i ed25519

# Buscar uso de bulletproofs
grep -rE "(RangeProof|r1cs|BulletproofGens|PedersenGens)" \
  src/ lib/ crates/ 2>/dev/null
```

### Passo 6: Construir PoC de divergencia

**NUNCA submeta um report baseado apenas em `cargo audit`.** O report deve demonstrar impacto concreto.

#### PoC minima: divergencia de calculo usando vetor de teste oficial

```rust
// poc_divergence.rs
// Compilar em nightly com backend AVX-512:
//   RUSTFLAGS='--cfg curve25519_dalek_backend="avx512"' cargo +nightly run
//
// Ou para versoes 4.0.0-4.1.3, basta nightly em CPU AVX-512:
//   cargo +nightly run

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use hex_literal::hex;

fn main() {
    // Pontos do regression test oficial (issue #934)
    let points = [
        hex!("9fcf3efa6d9a76544361721c251451d40f9b8ddfb6e5fa7f2f259511cb593cdf"),
        hex!("bf3f1a1b1eeffe7b314612bc48d227fe6b4af13d7ee2e4abe3466ecda70ba0d0"),
        hex!("35d9a062e4f3baf9f2c050e43bd9acf67781133c5ce256e7f5abdc29419164de"),
    ]
    .map(|bytes| CompressedEdwardsY(bytes).decompress().unwrap());

    let expected = CompressedEdwardsY(hex!(
        "3467c6aa0cee2f61068fdcbd788b52ca056af230f04c5c3ba057f2eaaeb96b97"
    ));

    // Teste 1: adicao simples (nao usa scalar-mul, deve funcionar)
    let sum = points[0] + points[1] + points[2];
    println!("Adicao direta: {:?}", sum.compress().as_bytes());
    assert_eq!(sum.compress(), expected, "Adicao direta falhou - bug mais grave que esperado");

    // Teste 2: vartime_multiscalar_mul (usa scalar-mul, aciona negate_lazy)
    let result = EdwardsPoint::vartime_multiscalar_mul(
        [Scalar::ONE, Scalar::ONE, Scalar::ONE],
        &points,
    );

    println!("multiscalar_mul: {:?}", result.compress().as_bytes());

    if result.compress() == expected {
        println!("[OK] Resultado correto - backend nao afetado ou versao corrigida");
    } else {
        println!("[BUG] DIVERGENCIA DETECTADA!");
        println!("  Esperado: {:?}", expected.as_bytes());
        println!("  Obtido:   {:?}", result.compress().as_bytes());
        println!("  Ponto valido: {}", result.is_valid());

        if !result.is_valid() {
            println!("  [CRITICO] vartime_multiscalar_mul produziu ponto OFF-CURVE!");
        }
    }
}
```

**Cargo.toml para o PoC:**
```toml
[package]
name = "poc-rustsec-2026-0620"
version = "0.1.0"
edition = "2021"

[dependencies]
curve25519-dalek = "4.1.3"  # ou a versao do alvo
hex-literal = "0.4"
```

#### PoC de impacto: demonstrar consequencia no alvo

Apos confirmar a divergencia com o PoC basico, adapte para o contexto do alvo:

- **Se o alvo usa ed25519-dalek:** construa uma assinatura valida e mostre que `verify()` falha no backend AVX-512
- **Se o alvo usa bulletproofs:** construa uma range proof valida e mostre que a verificacao falha
- **Se o alvo e um validador blockchain:** mostre que dois nos (um AVX-512, outro serial) divergem na validacao do mesmo bloco

### Passo 7: Mapear impacto no negocio do alvo

Para cada alvo, documente:

1. **Qual funcionalidade e afetada** (ex: "verificacao de assinaturas de bloco no modulo consensus/src/verify.rs:142")
2. **Quem pode acionar** (ex: "qualquer usuario que submeta uma transacao")
3. **Qual a consequencia** (ex: "nos validadores em CPUs Ice Lake rejeitam blocos validos, causando fork")
4. **Qual a probabilidade** (ex: "cada transacao tem ~1/2^32 chance de acionar o bug por verificacao")
5. **Qual o volume** (ex: "rede processa 50k tx/s, esperando ~1 acionamento a cada ~86 segundos")

---

## 7. Templates de Report

### 7.1. Template para Bug Bounty (foco no PRODUTO)

```markdown
# [CRITICAL] [NOME DO PRODUTO]: [Impacto especifico] via arithmetic bug
# em dependencia criptografica

## Resumo
[NOME DO PRODUTO] versoes [X.Y.Z] a [A.B.C] sao vulneraveis a [IMPACTO]
quando executados em CPUs x86_64 com suporte AVX-512 IFMA. O componente
[COMPONENTE ESPECIFICO - ex: "modulo de verificacao de blocos",
"autenticacao de peers", "engine de assinatura MPC"] realiza verificacao
de [assinaturas Ed25519 / provas Ristretto / compromissos Bulletproofs]
usando curve25519-dalek [VERSAO], cujo backend AVX-512 contem um erro
aritmetico (RUSTSEC-2026-0620) que produz resultados incorretos para
determinados inputs.

## Componente afetado no produto
- Arquivo: [ex: consensus/src/block_verifier.rs:142]
- Funcao: [ex: verify_block_signatures()]
- Como e alcancavel: [ex: "qualquer peer pode submeter um bloco com
  assinaturas que acionem o bug durante verificacao"]

## Versoes do produto afetadas
- [PRODUTO] v1.2.0 a v1.5.3 (incluem curve25519-dalek [VERSAO])
- Backend AVX-512 ativado por: [EVIDENCIA - arquivo:linha]
- Versao corrigida: nenhuma (curve25519-dalek nao foi atualizado)
  OU: v1.5.4+ (atualiza curve25519-dalek para 5.1.0)

## Reproducao (no contexto do produto)
1. Instalar [PRODUTO] v[VERSAO]: [COMANDO]
2. Configurar ambiente: [CPU AVX-512 ou Intel SDE]
3. Iniciar o produto: [COMANDO DE START]
4. Enviar input malicioso PELA INTERFACE DO PRODUTO:
   [ex: "submeter transacao com assinatura que aciona o bug"]
   [COMANDO/SCRIPT/REQUEST EXATO]
5. Observar: [O QUE ACONTECE - ex: "bloco rejeitado", "conexao recusada",
   "assinatura invalida"]
6. Comparar: [RODAR MESMO TESTE em CPU sem AVX-512 - resultado correto]

## Impacto no produto
[DESCRICAO DETALHADA - ex:]
- Validadores do [PRODUTO] em CPUs Ice Lake+ rejeitam blocos validos
- Validadores em CPUs sem AVX-512 aceitam os mesmos blocos
- Resultado: fork da rede entre validadores AVX-512 e nao-AVX-512
- Atacante pode causar chain split enviando transacoes escolhidas
- Severidade: Critical
- CVSS 3.1 estimado: [SCORE] ([VETOR])

## Remediacao sugerida
Atualizar dependencia curve25519-dalek para >= 5.1.0 no Cargo.toml
do [PRODUTO], OU forcar backend serial/simd com:
  RUSTFLAGS='--cfg curve25519_dalek_backend="simd"'

## Root cause
RUSTSEC-2026-0620: underflow em F51x4Unreduced::negate_lazy no backend
AVX-512 de curve25519-dalek. Bias insuficiente (16p vs 32p necessario)
causa corrupcao de field elements durante multiplicacao escalar.
Ref: dalek-cryptography/curve25519-dalek#934
```

### 7.2. Template para CVE Request ao MITRE (campo Description)

```
[PRODUCT NAME] versions [RANGE] contain a cryptographic verification flaw
when running on x86_64 processors with AVX-512 IFMA extensions. The
[specific component] of [PRODUCT NAME] uses curve25519-dalek [VERSION]
for [Ed25519 signature verification / Ristretto point operations / etc.].
Due to an arithmetic error in the AVX-512 backend of this dependency
(RUSTSEC-2026-0620), [specific operation in the product] may produce
incorrect results, allowing a remote attacker to [cause consensus
divergence / bypass authentication / trigger denial of service] by
sending specially crafted [transactions / connections / requests] to the
[product's interface]. This issue affects [PRODUCT] [VERSION RANGE] and
is fixed in [PRODUCT] [FIXED VERSION].
```

**Nota:** O titulo do CVE deve ser sobre o PRODUTO, nao sobre curve25519-dalek. Ex: "CVE-20XX-YYYYY: [Product Name] consensus divergence on AVX-512 hosts"

---

## 8. Estrategia de CVE para Produto Downstream

### 8.1. O que voce esta buscando

Voce **NAO** quer um CVE para curve25519-dalek (ja existe: RUSTSEC-2026-0620). Voce quer um CVE **para o produto especifico** que e afetado. Exemplos:

| Produto encontrado | CVE que voce solicita | Descricao |
|:---|:---|:---|
| Solana Validator v1.18.x | CVE-20XX-YYYYY no Solana | "Solana validator nodes running on AVX-512 IFMA CPUs reject valid blocks due to incorrect scalar multiplication in bundled curve25519-dalek 4.1.3, causing consensus divergence" |
| WireGuard-rs VPN server | CVE-20XX-YYYYY no WireGuard-rs | "WireGuard-rs server compiled with nightly Rust on AVX-512 hosts fails to verify valid Ed25519 peer identities, causing denial of service" |
| CoolWallet MPC signer | CVE-20XX-YYYYY no CoolWallet | "CoolWallet MPC signing service produces incorrect threshold signatures on AVX-512 infrastructure due to arithmetic bug in curve25519-dalek dependency" |

### 8.2. Criterios para um CVE downstream ser aceito

O MITRE/CNA aceita um CVE para produto downstream quando:

1. **O produto e um software identificavel e distribuido** (tem versao, releases, usuarios)
2. **O impacto e especifico ao produto** - nao basta dizer "usa lib vulneravel"; voce precisa demonstrar o que acontece NAQUELE produto
3. **O vetor de ataque passa pela interface do produto** - o atacante interage com o produto (nao com a lib diretamente)
4. **O vendor nao corrigiu** - o produto ainda distribui a versao vulneravel, ou nao emitiu advisory
5. **O impacto e distinto do advisory da lib** - "auth bypass no produto X" e diferente de "arithmetic bug na lib Y"

### 8.3. Fluxo completo: do scanner ao CVE

```
1. SCANNER encontra produto P com curve25519-dalek vulneravel
                |
2. TRIAGEM manual confirma:
   - P e um PRODUTO (nao uma lib)
   - P compila com backend AVX-512 ativo
   - P tem interface que processa pontos Edwards/Ristretto de input externo
                |
3. REPRODUCAO: montar ambiente igual ao de producao de P
   - Clonar versao exata de P
   - Compilar com mesmo toolchain e flags
   - Rodar em CPU AVX-512 (ou emulador com SDE)
                |
4. PoC ESPECIFICA DO PRODUTO:
   - Demonstrar o bug ATRAVES DA INTERFACE de P
   - Ex: enviar transacao para o validador, conexao para o VPN, request para a API
   - Capturar: input que causa a falha, output errado, comparacao com output correto
                |
5. WRITEUP com impacto no produto:
   - "No produto P v1.2.3, quando um usuario envia [X], o servidor [falha/rejeita/diverge]"
   - Nao mencionar "curve25519-dalek bug" como titulo - o titulo e sobre o PRODUTO
                |
6. DISCLOSURE:
   - Opcao A: Reportar ao vendor (email de seguranca, bounty program)
     e pedir que ELES solicitem o CVE (vendor e o CNA preferido)
   - Opcao B: Reportar ao vendor + solicitar CVE voce mesmo via MITRE
   - Opcao C: Se o vendor tem CNA proprio (ex: grandes empresas), eles emitem
                |
7. CVE REQUEST via MITRE (se o vendor nao fizer):
   - https://cveform.mitre.org/
   - Preencher como "researcher" com todos os detalhes do produto
   - O CVE sai no SEU nome como reporter/discoverer
```

### 8.4. Como solicitar o CVE via MITRE

**URL:** https://cveform.mitre.org/

**Campos criticos:**

| Campo | O que preencher |
|:---|:---|
| **Request type** | "Report Vulnerability/Request CVE ID" |
| **Vulnerability type** | "Incorrect Calculation" (CWE-682) ou "Improper Verification of Cryptographic Signature" (CWE-347) |
| **Vendor** | Nome do vendor do produto (ex: "Solana Labs", "WireGuard Project") |
| **Product** | Nome do produto (ex: "Solana Validator", "wireguard-rs") |
| **Version** | Versao(oes) afetada(s) do PRODUTO |
| **Attack type** | "Remote" (se o input vem da rede) ou "Local" (se requer acesso a maquina) |
| **Impact** | O impacto NO PRODUTO: "Denial of Service", "Consensus Failure", "Authentication Bypass" |
| **Description** | Descricao focada no PRODUTO, mencionando curve25519-dalek como root cause |
| **References** | Link para RUSTSEC-2026-0620, link para o repo do produto, sua PoC |
| **Discoverer** | SEU NOME - isso e o que vai no CVE |

**Exemplo de description:**

```
[Product Name] versions [X.Y.Z] through [A.B.C] are vulnerable to [consensus
divergence / authentication bypass / denial of service] when running on x86_64
CPUs with AVX-512 IFMA support. The product bundles curve25519-dalek [version]
which contains an arithmetic error in the AVX-512 backend (RUSTSEC-2026-0620).
When the product's [specific component] performs Ed25519 signature verification
on attacker-supplied [transactions / connections / requests], the AVX-512
backend may produce incorrect results, causing [specific impact on the product].
This allows a remote attacker to [specific attack scenario]. The issue is fixed
in [product] version [X.Y.Z+1] which updates curve25519-dalek to >= 5.1.0.
```

### 8.5. Timing e coordinated disclosure

| Fase | Acao | Timeline tipico |
|:---|:---|:---|
| Dia 0 | Descoberta + PoC funcionando | - |
| Dia 1-3 | Contato inicial com vendor (email de seguranca, HackerOne, Immunefi) | - |
| Dia 3-7 | Vendor confirma recepcao | Se nao responder, tentar outro canal |
| Dia 7-14 | Vendor tenta reproduzir | Oferecer assistencia tecnica |
| Dia 14-30 | Vendor prepara fix | Negociar disclosure date |
| Dia 30-45 | Vendor lanca fix + advisory | Voce solicita CVE se vendor nao o fez |
| Dia 45-90 | Disclosure publica | Blog post, CVE publicado, credito no seu nome |
| **Dia 90 (hard deadline)** | Disclosure mesmo sem fix | Padrao da industria (Google Project Zero) |

### 8.6. Onde maximizar o retorno

| Tipo de produto | Probabilidade de CVE | Bounty potencial | Dificuldade da PoC |
|:---|:---|:---|:---|
| **Validador blockchain L1** (Solana, Polkadot, Sui) | Alta | $10k-$100k+ (Immunefi) | Media - precisa demonstrar chain split |
| **Carteira/MPC signer** (Fireblocks, Ledger) | Alta | $5k-$50k | Alta - precisa demonstrar falha de assinatura |
| **VPN/Tunnel** (WireGuard-rs, Mullvad) | Media | $1k-$10k | Baixa - demonstrar conexao rejeitada |
| **Mensageiro E2EE** (Signal libsignal) | Media | $1k-$5k (Signal bounty) | Media - demonstrar falha de identidade |
| **Servidor de autenticacao** | Media | Varia | Baixa - demonstrar login rejeitado |
| **Lib criptografica wrapper** | Baixa | Raro ter bounty | N/A - nao e produto, skip |

### 8.7. Diferenca entre report de bounty e CVE request

| Aspecto | Bug Bounty Report | CVE Request |
|:---|:---|:---|
| **Para quem** | Vendor do produto (HackerOne, Immunefi) | MITRE ou CNA do vendor |
| **O que voce ganha** | Dinheiro + Hall of Fame | CVE-ID no seu nome + credibilidade |
| **Requisitos** | PoC + impacto no produto | Produto identificavel + versoes + impacto + fix |
| **Timing** | Pode ser simultaneo | Geralmente apos vendor confirmar |
| **Podem ser feitos juntos?** | **Sim** - reporte bounty ao vendor, peca CVE ao MITRE | Sim |

**Fluxo ideal:** Report bounty ao vendor -> vendor confirma e faz fix -> voce pede CVE ao MITRE com referencia ao fix -> CVE sai no seu nome -> bounty pago -> blog post.

---

## 9. Red Flags - Quando NAO Reportar (e NAO solicitar CVE)

### 9.1. Red flags tecnicas (alvo nao e vulneravel)
- [ ] O alvo ja esta em `>= 5.1.0` (verificar `Cargo.lock`, nao `Cargo.toml`)
- [ ] O alvo usa apenas `x25519-dalek` sem nenhum uso de EdwardsPoint/RistrettoPoint
- [ ] O alvo compila explicitamente com `curve25519_dalek_backend="serial"` ou `"simd"` ou `"fiat"`
- [ ] O alvo roda exclusivamente em ARM (aarch64) - AVX-512 nao existe em ARM
- [ ] O alvo roda em CPUs anteriores a Ice Lake (Haswell, Broadwell, Skylake sem -SP) - nao tem AVX-512 IFMA
- [ ] A versao no `Cargo.lock` nao corresponde ao que esta em producao (ex: branch de dev vs release)

### 9.2. Red flags estrategicas (CVE nao vai ser aceito)
- [ ] O alvo e uma **biblioteca**, nao um produto - CVE downstream so funciona para software que usuarios instalam/rodam
- [ ] Voce nao consegue demonstrar impacto **atraves da interface do produto** (apenas "se alguem chamar a funcao X diretamente...")
- [ ] O "impacto" e apenas "usa versao desatualizada" sem consequencia demonstravel
- [ ] O produto ja emitiu advisory proprio para RUSTSEC-2026-0620 (voce estaria duplicando)
- [ ] O vendor ja atualizou em main/release mas voce esta olhando uma tag velha
- [ ] O programa de bounty exclui dependencias de terceiros e voce nao tem PoC product-specific
- [ ] O alvo ja tem um report aberto para a mesma falha (duplicata)

### 9.3. O teste definitivo
Antes de reportar, responda: **"Um usuario deste produto pode ser atacado POR CAUSA desta falha, e o ataque passa pela interface normal do produto?"** Se a resposta e "nao" ou "talvez, mas nao consigo demonstrar", nao reporte.

---

## 10. CPUs de Referencia - Suporte a AVX-512 IFMA

### Intel
| Familia | Microarquitetura | AVX-512 IFMA | Lancamento |
|:---|:---|:---|:---|
| Core 10th gen | Ice Lake | Sim | 2019 |
| Core 11th gen | Tiger Lake / Rocket Lake | Sim / Parcial | 2020-2021 |
| Core 12th gen | Alder Lake | Sim (P-cores apenas, desabilitado por padrao) | 2021 |
| Core 13th/14th gen | Raptor Lake | Sim (P-cores apenas, desabilitado por padrao) | 2022-2023 |
| Xeon 3rd gen | Ice Lake-SP | Sim | 2021 |
| Xeon 4th gen | Sapphire Rapids | Sim | 2023 |
| Xeon 5th gen | Emerald Rapids | Sim | 2023 |
| Xeon 6th gen | Granite Rapids | Sim | 2024 |

### AMD
| Familia | Microarquitetura | AVX-512 IFMA | Lancamento |
|:---|:---|:---|:---|
| Ryzen 7000+ | Zen 4 | Sim | 2022 |
| EPYC 9004 "Genoa" | Zen 4 | Sim | 2022 |
| Ryzen 9000+ | Zen 5 | Sim | 2024 |
| EPYC 9005 "Turin" | Zen 5 | Sim | 2024 |

### Cloud Instances (AWS como referencia)
| Familia | CPU | AVX-512 IFMA |
|:---|:---|:---|
| m5/c5/r5 | Skylake/Cascade Lake | **Nao** (AVX-512 sim, IFMA nao) |
| m6i/c6i/r6i | Ice Lake | **Sim** |
| m7i/c7i/r7i | Sapphire Rapids | **Sim** |
| m7a/c7a/r7a | Zen 4 (Genoa) | **Sim** |
| m6g/c6g/r6g/t4g | Graviton (ARM) | **Nao** (ARM) |

---

## 11. Glossario Rapido

| Termo | Definicao |
|:---|:---|
| **Backend** | Implementacao da aritmetica de campo (field arithmetic) da curva. `serial` usa operacoes escalares; `simd` usa AVX2; `avx512` usa AVX-512 IFMA |
| **Escalar** | Inteiro de 256 bits usado como multiplicador na multiplicacao escalar `k * P` |
| **Multiplicacao escalar** | Operacao fundamental: dado um ponto P na curva e um escalar k, calcular k * P |
| **Field element** | Elemento do campo primo GF(2^255 - 19) sobre o qual a curva esta definida |
| **Carry propagation** | Processo de propagar bits excedentes entre limbs durante aritmetica multi-precisao |
| **EdwardsPoint** | Ponto na curva Edwards estendida (coordenadas X, Y, Z, T) |
| **RistrettoPoint** | Ponto no grupo Ristretto255 (abstrai detalhes da curva para uso seguro) |
| **Basepoint** | Ponto gerador da curva, constante fixa usada em operacoes como geracao de chave |
| **Chain split** | Bifurcacao da blockchain em duas versoes incompativeis do historico |
