# Synthetic Blockchain & Web3 Speed Lab

Blockchain sintética em **Zig (0.17.0)** para comparar o desempenho de diferentes arquiteturas de execução paralela e persistência, acompanhada de uma **Carteira Web3 em JavaScript** para testes práticos de velocidade de transações no navegador.

---

## Visão Geral da Arquitetura

O projeto modela e compara, sobre uma mesma carga de trabalho determinística, cinco abordagens de execução garantindo que todas produzam exatamente o mesmo `stateRoot` (via Merkle Patricia Trie com Keccak-256):

1. **`sequential`** — Execução sequencial clássica (baseline), transação por transação.
2. **`batch_wal`** — Processamento em lote inspirado no **TigerBeetle**:
   - **WAL em Ring Buffer** com checksum CRC32.
   - **LSM MemTable** com coalescência de deltas líquidos (*netting* de saldos antes do flush).
   - **Superblock duplo (A/B)** atualizado apenas no commit do lote, com rotação de manifestos e *garbage collection* de blocos inalcançáveis.
3. **`prefetch_pipeline`** — Separação em estágios: *prefetch* do conjunto de contas para memória contígua, verificação/computação paralela em threads e commit em lote.
4. **`sealevel_parallel`** — Modelo inspirado na runtime **Sealevel (Solana)** + **EIP-7928 (BALs)**:
   - Tabela ordenada por `tx_hash` (busca binária $O(\log N)$) apontando para arrays de IDs `u32` de leitura (`R`) e escrita (`W`).
   - Operações em armazenamento transiente (`TLOAD`/`TSTORE`) são ignoradas no grafo de dependências persistentes.
   - Particionamento em ondas livres de conflito executadas em paralelo e geração de *Block-Level Access List* (BAL).
5. **`monad_async`** — Modelo inspirado na **Monad Asynchronous Execution**:
   - Ordenação/WAL antecipada, execução especulativa paralela sem barreiras de ondas e resolução determinística de conflitos na ordem linear.

---

## Estrutura de Arquivos

- `src/types.zig` — Endereços, hashes `Keccak-256`, `Transaction` (`storage_slot` e `transient_slot`), `Account` e `ExecutionStats`.
- `src/mpt.zig` — `MerklePatriciaTrie` hexária para cálculo determinístico de `stateRoot` e `txRoot`.
- `src/storage.zig` — `WalRingBuffer`, `Superblock` A/B, `Manifest` + GC e `LsmMemTable`.
- `src/dependency.zig` — `DependencyTable` (busca binária por `tx_hash`), `ParallelSchedule` (ondas) e `BlockAccessList` (EIP-7928).
- `src/engine.zig` — Implementação dos 5 motores de execução, gerador de carga com contenção configurável (`0%–100%`) e cálculo da Lei de Amdahl.
- `src/server.zig` — Servidor HTTP + JSON-RPC 2.0 (`/rpc`) e entrega dos arquivos estáticos da carteira.
- `src/main.zig` — CLI com os comandos `bench` e `serve`.
- `wallet/` — Carteira Web3 em JavaScript puro (`index.html`, `style.css`, `crypto.js`, `app.js`).

---

## Pré-requisitos

- **Zig 0.17.0** (para compilar, testar e rodar o nó/benchmark).
- Navegador moderno (para a Carteira Web3; sem dependências `npm` ou etapa de build JS).

---

## Como Usar

### 1. Rodar os testes unitários
```bash
zig build test
```
Valida a Merkle Patricia Trie, WAL/Superblock A/B + GC, tabela de dependências R/W (com exclusão de `TLOAD`/`TSTORE`) e a equivalência de `stateRoot` entre os 5 modos.

### 2. Rodar o benchmark comparativo no terminal
```bash
zig build -Doptimize=ReleaseFast run -- bench
```
Executa cenários de baixa (`0%`), média (`35%`) e alta (`85%`) contenção, além dos cenários L2 (assinaturas Ed25519 e journal durável com `fsync`), exibindo tempo (ms), TPS, *speedup*, ondas paralelas, conflitos, operações coalescidas (LSM) e o limite teórico pela **Lei de Amdahl**.

### 3. Iniciar o nó e abrir a Carteira Web3 no navegador
```bash
zig build -Doptimize=ReleaseFast run -- serve --port 8545
```
Acesse **`http://127.0.0.1:8545/`** no navegador para:
- Criar/alternar carteiras Web3 (chaves e `Keccak-256` em JS puro) e solicitar tokens no **Faucet**.
- Enviar transações individuais configurando `storageSlot` e `TLOAD`/`TSTORE`.
- Executar **testes práticos de velocidade em lote** (assinando centenas/milhares de transações no navegador e medindo *Engine TPS* e *Round-Trip TPS*).
- Rodar o **comparativo completo das 5 abordagens** variando número de transações, contas, contenção, uso de `TLOAD`/`TSTORE`, threads e carga de trabalho por transação.
- Inspecionar em tempo real a telemetria do **Superblock A/B**, **Manifests/GC**, **WAL Ring Buffer** e **`stateRoot`**.

---

## Endpoints JSON-RPC (`/rpc`)

O servidor em `POST /rpc` aceita chamadas JSON-RPC 2.0 padrão e estendidas:
- `eth_chainId`, `eth_blockNumber`, `eth_getBalance`, `eth_getTransactionCount`
- `synth_faucet` — Credita saldo em um endereço.
- `synth_sendTransaction` — Executa uma transação unitária no modo selecionado.
- `synth_sendBatch` — Executa um lote de transações no modo selecionado e retorna métricas detalhadas.
- `synth_benchmark` — Executa o comparativo completo entre os 5 modos e retorna o relatório com cálculo da Lei de Amdahl.
- `synth_status` — Retorna o estado atual do bloco, Superblock ativo e WAL.

---

## Notas de medição (modelo L2)

- **Estágio de ingresso compartilhado:** antes de journal/execução, todo modo verifica as assinaturas (`sequential` em 1 thread, os demais em `threads`) e **descarta txs inválidas**. Assim a verificação não é mais um diferencial entre modos, e nada inválido é persistido.
- **Assinaturas reais:** com `real_signatures`, a verificação é Ed25519; caso contrário, o custo simulado de `work_rounds` Keccaks.
- **Journal durável:** `DurableLog` grava em arquivo com `fsync`, **antes** da execução (write-ahead). `per_tx_sync=true`: o sequencial faz fsync por tx (baseline ingênuo); `false`: todos fazem um fsync por lote (cenário justo para comparar arquiteturas).
- **`batch_wal`:** group commit (um CRC por lote), prefetch com índice denso `u32`, execução em arrays com deltas (netting no estilo LSM) e uma escrita por conta. A `LsmMemTable` em `storage.zig` é a referência conceitual; o modo usa arrays densos equivalentes.
- **`monad_async`:** execução especulativa paralela sobre o snapshot; o commit linear invalida a especulação se a conta `from` foi escrita antes no lote e **reexecuta** só essas txs. "Conflitos" = reexecuções reais.
- **`sealevel_parallel`:** a verificação ocorre antes do agendamento; ondas pequenas (< 512 txs) rodam inline, sem barreira.
- **Lei de Amdahl:** `P` é **medido** (fração do tempo do sequencial gasta na verificação sem estado). Trabalho dependente de estado conta como serial. Batching e group commit não são paralelismo e não entram no modelo.
- **Tempo reportado:** `Exec (ms)` exclui a busca de nonce do PoW (`Pub`), que é uma loteria por bloco. Cada modo roda com 1 execução de aquecimento descartada e a mediana das demais.
- **Contenção 0%:** os cenários usam contas todas distintas (2048/4096), então "0%" realmente não tem conflito.
