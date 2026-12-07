import {
  addressFromIndex,
  createRandomWallet,
  signTransaction,
  Web3SyntheticProvider,
} from './crypto.js';

const provider = new Web3SyntheticProvider('/rpc');

// Pre-seeded deterministic test wallets matching node genesis accounts 1..3 + random
const wallets = [
  { address: addressFromIndex(1), privateKey: '0x' + '01'.repeat(32), label: 'Genesis #1 (Faucet)' },
  { address: addressFromIndex(2), privateKey: '0x' + '02'.repeat(32), label: 'Genesis #2' },
  { address: addressFromIndex(3), privateKey: '0x' + '03'.repeat(32), label: 'Genesis #3' },
];

let activeWalletIdx = 0;

const $ = (id) => document.getElementById(id);

function logMsg(msg) {
  const box = $('txLog');
  const time = new Date().toLocaleTimeString();
  box.textContent = `[${time}] ${msg}\n` + box.textContent;
}

function renderWalletList() {
  const sel = $('walletSelect');
  sel.innerHTML = '';
  wallets.forEach((w, idx) => {
    const opt = document.createElement('option');
    opt.value = String(idx);
    opt.textContent = `${w.label} (${w.address.slice(0, 8)}...${w.address.slice(-4)})`;
    if (idx === activeWalletIdx) opt.selected = true;
    sel.appendChild(opt);
  });
  $('walletAddress').textContent = wallets[activeWalletIdx].address;
  if (!$('txTo').value) {
    $('txTo').value = wallets[1]?.address || addressFromIndex(2);
  }
}

async function refreshWalletState() {
  const w = wallets[activeWalletIdx];
  try {
    const [balHex, nonceHex, status] = await Promise.all([
      provider.call('eth_getBalance', [w.address]),
      provider.call('eth_getTransactionCount', [w.address]),
      provider.call('synth_status', []),
    ]);

    $('walletBalance').textContent = BigInt(balHex).toLocaleString('pt-BR');
    $('walletNonce').textContent = Number(BigInt(nonceHex)).toString();

    $('nodeStatusText').textContent = `Nó Online • Bloco #${status.blockNumber}`;
    $('telBlock').textContent = status.blockNumber;
    $('telSuperblock').textContent = `Slot ${status.superblock.slot} / Seq #${status.superblock.sequence}`;
    $('telManifest').textContent = `#${status.superblock.activeManifestId} / ${status.superblock.freeBlocks} livres`;
    $('telGc').textContent = status.superblock.gcReclaimedBlocks;
    $('telWal').textContent = `${status.wal.count}/${status.wal.capacity} (${status.wal.totalWritten} total)`;
    $('telAccounts').textContent = status.accountsCount;
    $('telStateRoot').textContent = status.superblock.stateRoot;
    $('telChainHashes').textContent = `Block #${status.blockNumber} (${status.tipHash}) ← Parent (${status.parentHash}) | Diff ${status.difficultyBits} bits, Nonce ${status.blockNonce}`;

    const sbBadge = $('sbVerifiedBadge');
    sbBadge.textContent = status.superblock.verified ? 'Checksum OK' : 'Checksum Inválido';
    sbBadge.style.color = status.superblock.verified ? '#22c55e' : '#ef4444';
  } catch (err) {
    $('nodeStatusText').textContent = `Offline (${err.message})`;
  }
}

$('walletSelect').addEventListener('change', (e) => {
  activeWalletIdx = Number(e.target.value);
  $('walletAddress').textContent = wallets[activeWalletIdx].address;
  refreshWalletState();
});

$('newWalletBtn').addEventListener('click', () => {
  const nw = createRandomWallet();
  wallets.push(nw);
  activeWalletIdx = wallets.length - 1;
  renderWalletList();
  refreshWalletState();
  logMsg(`Nova carteira Web3 criada: ${nw.address}`);
});

$('refreshWalletBtn').addEventListener('click', refreshWalletState);

$('faucetBtn').addEventListener('click', async () => {
  const w = wallets[activeWalletIdx];
  try {
    const res = await provider.call('synth_faucet', [w.address, 1000000]);
    logMsg(`Faucet +1.000.000 SYN para ${w.address.slice(0, 10)}... (saldo: ${res.balance})`);
    await refreshWalletState();
  } catch (err) {
    logMsg(`Erro no Faucet: ${err.message}`);
  }
});

$('sendTxBtn').addEventListener('click', async () => {
  const w = wallets[activeWalletIdx];
  const to = $('txTo').value.trim();
  const amount = Number($('txAmount').value);
  const mode = $('txMode').value;
  const sSlotRaw = $('txStorageSlot').value.trim();
  const tSlotRaw = $('txTransientSlot').value.trim();

  try {
    const nonceHex = await provider.call('eth_getTransactionCount', [w.address]);
    const nonce = Number(BigInt(nonceHex));

    const signed = signTransaction(w, {
      from: w.address,
      to,
      amount,
      nonce,
      storageSlot: sSlotRaw ? Number(sSlotRaw) : null,
      transientSlot: tSlotRaw ? Number(tSlotRaw) : null,
      mode,
    });

    const t0 = performance.now();
    const res = await provider.call('synth_sendTransaction', [signed]);
    const rttMs = (performance.now() - t0).toFixed(2);

    logMsg(
      `Tx ${res.txHash.slice(0, 12)}... [${mode}] Bloco #${res.blockNumber} | OK=${res.succeeded} | RTT=${rttMs}ms | Engine=${(res.elapsedNs / 1e6).toFixed(3)}ms`
    );
    await refreshWalletState();
  } catch (err) {
    logMsg(`Erro ao enviar Tx: ${err.message}`);
  }
});

$('runBatchBtn').addEventListener('click', async () => {
  const count = Number($('batchCount').value);
  const contentionPct = Number($('batchContention').value);
  const mode = $('batchMode').value;
  const threads = Number($('batchThreads').value);

  const btn = $('runBatchBtn');
  btn.disabled = true;
  btn.textContent = `Assinando ${count} txs em JS...`;

  try {
    // Ensure genesis sender accounts have plenty of funds & fetch current nonces
    const numSenders = 32;
    const senderAddrs = Array.from({ length: numSenders }, (_, i) => addressFromIndex(i + 1));
    await Promise.all(senderAddrs.map((a) => provider.call('synth_faucet', [a, 10000000])));
    const noncesHex = await Promise.all(
      senderAddrs.map((a) => provider.call('eth_getTransactionCount', [a]))
    );
    const nonces = noncesHex.map((h) => Number(BigInt(h)));

    const txs = [];
    for (let i = 0; i < count; i++) {
      const isContended = (i * 97) % 100 < contentionPct;
      const sIdx = isContended ? 0 : 2 + (i % ((numSenders - 2) / 2)) * 2;
      const rIdx = isContended ? 1 : Math.min(sIdx + 1, numSenders - 1);

      const nonce = nonces[sIdx]++;
      txs.push(
        signTransaction(wallets[0], {
          from: senderAddrs[sIdx],
          to: senderAddrs[rIdx],
          amount: (i % 25) + 1,
          nonce,
          storageSlot: isContended ? 1 : null,
          transientSlot: i % 3 === 0 ? (i % 8) + 1 : null,
        })
      );
    }

    btn.textContent = `Executando lote (${mode})...`;
    const t0 = performance.now();
    const res = await provider.call('synth_sendBatch', [{ mode, threads, transactions: txs }]);
    const rttMs = performance.now() - t0;
    const rttTps = (count * 1000) / rttMs;

    $('batchEngineTps').textContent = `${Math.round(res.tps).toLocaleString('pt-BR')} tx/s`;
    $('batchRttTps').textContent = `${Math.round(rttTps).toLocaleString('pt-BR')} tx/s`;
    $('batchTimes').textContent = `${res.elapsedMs.toFixed(2)} ms / ${rttMs.toFixed(1)} ms`;
    $('batchMeta').textContent = `${res.parallelWaves} waves / ${res.conflictsDetected} confl. / ${res.nettedOps} net`;

    logMsg(
      `Lote ${count} txs [${mode}]: Engine=${Math.round(res.tps)} TPS (${res.elapsedMs.toFixed(2)}ms) | RTT=${Math.round(rttTps)} TPS | Succeeded=${res.succeeded}/${res.txCount}`
    );
    await refreshWalletState();
  } catch (err) {
    logMsg(`Erro no lote: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Assinar em JS & Enviar Lote';
  }
});

$('runBenchBtn').addEventListener('click', async () => {
  const btn = $('runBenchBtn');
  btn.disabled = true;
  btn.textContent = 'Executando benchmark nas 5 abordagens...';

  try {
    const params = {
      txCount: Number($('benchTxCount').value),
      accountCount: Number($('benchAccounts').value),
      contentionPct: Number($('benchContention').value),
      transientPct: Number($('benchTransient').value),
      threads: Number($('benchThreads').value),
      workRounds: Number($('benchRounds').value),
      difficultyBits: Number($('benchDifficulty').value),
    };

    const report = await provider.call('synth_benchmark', [params]);

    $('amdahlP').textContent = `${(report.amdahlParallelFraction * 100).toFixed(1)}%`;
    $('amdahlMax').textContent = `${report.amdahlMaxSpeedup.toFixed(2)}x`;
    const maxSpeedup = Math.max(...report.results.map((r) => r.speedup));
    $('bestSpeedup').textContent = `${maxSpeedup.toFixed(2)}x`;
    $('rootsMatchVal').textContent = report.rootsMatch ? '100% Idênticos' : 'DIVERGENTE';

    const badge = $('rootsMatchBadge');
    badge.textContent = report.rootsMatch
      ? 'MPT StateRoot Verificado (5/5 iguais)'
      : 'ERRO: StateRoots divergentes';
    badge.style.color = report.rootsMatch ? '#22c55e' : '#ef4444';

    const maxTps = Math.max(...report.results.map((r) => r.tps));
    const barsEl = $('benchBars');
    barsEl.innerHTML = '';

    const tbody = $('benchTableBody');
    tbody.innerHTML = '';

    report.results.forEach((r) => {
      const pct = maxTps > 0 ? (r.tps / maxTps) * 100 : 0;
      const barRow = document.createElement('div');
      barRow.className = 'bar-row';
      barRow.innerHTML = `
        <div class="bar-header">
          <span><strong>${r.label}</strong></span>
          <span class="mono">${Math.round(r.tps).toLocaleString('pt-BR')} TPS (${r.speedup.toFixed(2)}x)</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill" style="width:${pct.toFixed(1)}%"></div>
        </div>
      `;
      barsEl.appendChild(barRow);

      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong>${r.label}</strong></td>
        <td class="num">${r.elapsedMs.toFixed(3)}</td>
        <td class="num">${Math.round(r.tps).toLocaleString('pt-BR')}</td>
        <td class="num">${r.speedup.toFixed(2)}x</td>
        <td class="num">${r.parallelWaves}</td>
        <td class="num">${r.conflictsDetected}</td>
        <td class="num">${r.nettedOps}</td>
        <td class="num">${r.balEntries}</td>
        <td class="num">${r.transientOpsIgnored}</td>
      `;
      tbody.appendChild(tr);
    });

    logMsg(
      `Benchmark (${params.txCount} txs, ${params.contentionPct}% contenção, ${params.threads} threads): Melhor=${maxSpeedup.toFixed(2)}x | Amdahl Teórico=${report.amdahlMaxSpeedup.toFixed(2)}x | RootsMatch=${report.rootsMatch}`
    );
  } catch (err) {
    logMsg(`Erro no benchmark: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Executar Benchmark Comparativo (5 Abordagens)';
  }
});

// Init
renderWalletList();
refreshWalletState();
