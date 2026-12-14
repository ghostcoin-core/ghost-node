'use strict';
// The Ghost public test network faucet, beside this computer's Ghost node.
// POST {"address": "0x…"} and the node's mining account sends 10 test GHOST
// there, at most once a minute per address and 30 times a minute in all. It
// answers once the transfer is in a block: {"transactionHash": "0x…"}, or
// {"error": "…"} with 400, 404, 405, 413, 429, 502 or 503.
//
// It runs only on the public test network (chain 6777972): it checks the
// node's and the signer's chain id at start and before every transfer, and
// refuses to send on any other chain. It listens on 127.0.0.1 only; Tailscale
// Funnel publishes it at https://<host>/ghost-faucet. The public node keeps no
// unlocked account: each transfer is signed (Ghost's quantum-safe signature)
// by a separate signer geth that has no peers, no HTTP and no chain, and
// answers only on its own IPC socket (ghost-faucet-signer.service), then sent
// raw to the node.
//
//   node faucet.js   # env: GHOST_NODE_DIR (~/.ghost-node), FAUCET_SIGNER_IPC, FAUCET_PORT (8548)

const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');

const TEST_NETWORK_CHAIN_ID = 6777972n;
const FAUCET_WEI = 10n * 10n ** 18n;
const ONCE_EVERY_MS = 60_000;
const MAX_PER_MINUTE = 30;
const MAX_PER_IP_PER_MINUTE = 3;
// Transfers queued or waiting for a receipt at once; more are turned away.
const MAX_OUTSTANDING = 10;
const MAX_BODY_BYTES = 1024;
const HEADERS_TIMEOUT_MS = 5_000;
const BODY_TIMEOUT_MS = 10_000;
const KEEP_ALIVE_TIMEOUT_MS = 5_000;
const CONNECTIONS_CHECKING_INTERVAL_MS = 1_000;
const NONCE_RESERVE_MS = 30_000;
const RECEIPT_TRIES = 180;
const TRANSFER_GAS = 150_000;

// Expand an IPv6 address string to 8 lowercase 4-hex-digit groups, or null.
function expandIPv6(addr) {
  const zoneIdx = addr.indexOf('%');
  const clean = (zoneIdx === -1 ? addr : addr.slice(0, zoneIdx)).toLowerCase();
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const parsePart = (part) => {
    if (!part) return [];
    const pieces = part.split(':');
    const out = [];
    for (let i = 0; i < pieces.length; i++) {
      const p = pieces[i];
      if (i === pieces.length - 1 && p.includes('.')) {
        const octets = p.split('.');
        if (octets.length !== 4) return null;
        const nums = octets.map((o) => (/^\d+$/.test(o) ? Number(o) : -1));
        if (nums.some((n) => n < 0 || n > 255)) return null;
        out.push(((nums[0] << 8) | nums[1]).toString(16).padStart(4, '0'));
        out.push(((nums[2] << 8) | nums[3]).toString(16).padStart(4, '0'));
      } else if (/^[0-9a-f]{1,4}$/.test(p)) {
        out.push(p.padStart(4, '0'));
      } else {
        return null;
      }
    }
    return out;
  };
  const left = parsePart(halves[0]);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parsePart(halves[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array(missing).fill('0000'), ...right];
}

// Normalize a client IP for per-network rate limiting: IPv4 whole (unmapping
// ::ffff:a.b.c.d), IPv6 collapsed to its /64 prefix.
function normalizeClientIp(raw) {
  if (typeof raw !== 'string') return '';
  let host = raw.trim();
  if (!host) return '';
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end !== -1) host = host.slice(1, end);
  } else if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(host)) {
    host = host.slice(0, host.lastIndexOf(':'));
  }
  const v4mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(host);
  if (v4mapped) host = v4mapped[1];
  if (net.isIPv4(host)) return host;
  if (net.isIPv6(host.split('%')[0])) {
    const groups = expandIPv6(host);
    if (groups) {
      // Check IPv4-mapped form written in hex (0000:0000:0000:0000:0000:ffff:xxxx:yyyy)
      if (groups.slice(0, 5).every((g) => g === '0000') && groups[5] === 'ffff') {
        const hi = parseInt(groups[6], 16);
        const lo = parseInt(groups[7], 16);
        return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
      }
      return `${groups.slice(0, 4).join(':')}::/64`;
    }
  }
  return host;
}

function isLoopbackIp(raw) {
  if (typeof raw !== 'string') return false;
  let host = raw.trim();
  if (host.startsWith('[') && host.includes(']')) host = host.slice(1, host.indexOf(']'));
  const norm = normalizeClientIp(host);
  if (net.isIPv4(norm) && norm.startsWith('127.')) return true;
  if (net.isIPv6(host.split('%')[0])) {
    const groups = expandIPv6(host);
    if (groups && groups.slice(0, 7).every((g) => g === '0000') && groups[7] === '0001') return true;
  }
  return false;
}

// Extract the caller's network key from an HTTP request. Only trust the last
// X-Forwarded-For entry when the TCP peer is loopback (e.g. Tailscale Funnel).
function extractClientIp(request) {
  const remote = request && request.socket ? request.socket.remoteAddress || '' : '';
  const normRemote = normalizeClientIp(remote);
  if (isLoopbackIp(remote)) {
    const xff = request && request.headers ? request.headers['x-forwarded-for'] : '';
    const rawXff = Array.isArray(xff) ? xff.join(',') : String(xff || '');
    if (rawXff.trim()) {
      const parts = rawXff.split(',').map((s) => s.trim()).filter(Boolean);
      if (parts.length > 0) {
        const fwd = normalizeClientIp(parts[parts.length - 1]);
        if (fwd) return fwd;
      }
    }
  }
  return normRemote || 'unknown';
}

// One JSON-RPC call to the node over HTTP.
function nodeRpc(url) {
  let id = 0;
  return async (method, params) => {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) throw new Error(`the node answered HTTP ${response.status}`);
    const answer = await response.json();
    if (answer.error) throw new Error(String(answer.error.message || 'the node refused the call'));
    return answer.result;
  };
}

// One JSON-RPC call over a geth IPC socket.
function ipcRpc(socketPath) {
  let id = 0;
  return (method, params) =>
    new Promise((resolve, reject) => {
      const socket = net.createConnection(socketPath);
      let text = '';
      const timer = setTimeout(() => socket.destroy(new Error('the signer did not answer')), 15_000);
      socket.setEncoding('utf8');
      socket.on('connect', () => socket.write(JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params })));
      socket.on('data', (chunk) => {
        text += chunk;
        let answer;
        try {
          answer = JSON.parse(text);
        } catch {
          return;
        }
        clearTimeout(timer);
        socket.end();
        if (answer.error) reject(new Error(String(answer.error.message || 'the signer refused the call')));
        else resolve(answer.result);
      });
      socket.on('error', (error) => {
        clearTimeout(timer);
        reject(new Error(`the signer is not reachable: ${error.message}`));
      });
    });
}

async function checkTestNetwork(rpc) {
  const chainId = BigInt(await rpc('eth_chainId', []));
  if (chainId !== TEST_NETWORK_CHAIN_ID) {
    throw new Error(`the node is on chain ${chainId}, not the public test network`);
  }
}

// `signer.signTransaction(tx)` returns the raw signed transfer from
// `signer.address`; `rpc` is the node's JSON-RPC.
function createFaucet({ signer, rpc, now = Date.now, sleep = (ms) => new Promise((done) => setTimeout(done, ms)) }) {
  const lastSent = new Map();
  // Per-IP (IPv4 or IPv6 /64) timestamps in the current rolling minute.
  const ipRecent = new Map();
  // Addresses with a transfer queued or in flight: one at a time per address.
  const pending = new Set();
  let recent = [];
  // Transfers queued to be sent or waiting for their receipt.
  let outstanding = 0;
  let submitting = Promise.resolve();
  // Active in-flight nonces (nonce BigInt -> submission timestamp) so concurrent
  // async SendTx submissions never collide on a stale pending count, while
  // dropped/unmined transfers release their nonce cleanly to avoid permanent gaps.
  const inflightNonces = new Map();

  // Signs and sends one transfer and returns its { hash, nonce }. Only this
  // runs one at a time, choosing the lowest nonce >= pending not already in flight.
  async function submit(to) {
    await checkTestNetwork(rpc);
    const [chainNonceHex, gasPrice] = await Promise.all([
      rpc('eth_getTransactionCount', [signer.address, 'pending']),
      rpc('eth_gasPrice', []),
    ]);
    const chainNonce = BigInt(chainNonceHex);
    const ts = now();
    for (const [n, sentAt] of inflightNonces) {
      if (n < chainNonce || ts - sentAt >= NONCE_RESERVE_MS) {
        inflightNonces.delete(n);
      }
    }
    let useNonce = chainNonce;
    while (inflightNonces.has(useNonce)) {
      useNonce += 1n;
    }
    const raw = await signer.signTransaction({
      from: signer.address,
      to,
      value: '0x' + FAUCET_WEI.toString(16),
      nonce: '0x' + useNonce.toString(16),
      // Ghost's quantum-safe signature adds tens of thousands of intrinsic gas
      // (83,744 in all for this account) that eth_estimateGas leaves out;
      // unused gas is refunded, so the limit is set with room to spare.
      gas: '0x' + TRANSFER_GAS.toString(16),
      gasPrice: '0x' + ((BigInt(gasPrice) * 12n) / 10n).toString(16),
    });
    const hash = await rpc('eth_sendRawTransaction', [raw]);
    inflightNonces.set(useNonce, now());
    return { hash, nonce: useNonce };
  }

  // The receipt once the transfer is in a block, or null when it is not in one
  // after RECEIPT_TRIES tries. Several transfers may wait at once.
  async function inBlock(hash) {
    for (let tries = 0; tries < RECEIPT_TRIES; tries++) {
      const receipt = await rpc('eth_getTransactionReceipt', [hash]);
      if (receipt && receipt.blockNumber) return receipt;
      await sleep(1000);
    }
    return null;
  }

  async function handle(method, url, text, clientIp = '') {
    const pathname = String(url || '/').split('?')[0];
    if (pathname !== '/' && pathname !== '/faucet') return { status: 404, json: { error: 'not found' } };
    if (method !== 'POST') return { status: 405, json: { error: 'POST an address to get 10 test GHOST' } };
    let address;
    try {
      address = JSON.parse(text).address;
    } catch {
      address = undefined;
    }
    if (typeof address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
      return { status: 400, json: { error: 'that is not a Ghost address' } };
    }
    const key = address.toLowerCase();
    const ipKey = normalizeClientIp(clientIp);
    const at = now();
    const last = lastSent.get(key);
    if (pending.has(key) || (last !== undefined && at - last < ONCE_EVERY_MS)) {
      return { status: 429, json: { error: 'test GHOST goes to each address at most once a minute' } };
    }
    if (ipKey) {
      for (const [ip, times] of ipRecent) {
        const fresh = times.filter((t) => at - t < ONCE_EVERY_MS);
        if (fresh.length === 0) ipRecent.delete(ip);
        else ipRecent.set(ip, fresh);
      }
      const hits = ipRecent.get(ipKey) || [];
      if (hits.length >= MAX_PER_IP_PER_MINUTE) {
        return { status: 429, json: { error: 'too many faucet requests from this network; try again in a minute' } };
      }
    }
    // A busy faucet turns the request away before it counts against the
    // address's minute or the minute's total.
    if (outstanding >= MAX_OUTSTANDING) {
      return { status: 503, json: { error: 'the faucet is busy; try again in a minute' } };
    }
    recent = recent.filter((t) => at - t < ONCE_EVERY_MS);
    if (recent.length >= MAX_PER_MINUTE) {
      return { status: 503, json: { error: 'the faucet is busy; try again in a minute' } };
    }
    for (const [k, t] of lastSent) if (at - t >= ONCE_EVERY_MS) lastSent.delete(k);
    lastSent.set(key, at);
    if (ipKey) {
      const hits = ipRecent.get(ipKey) || [];
      hits.push(at);
      ipRecent.set(ipKey, hits);
    }
    recent.push(at);
    pending.add(key);
    outstanding++;
    try {
      // The minute starts again when the transfer is sent, not when it was queued.
      const submitted = submitting.then(() => {
        lastSent.set(key, now());
        return submit(key);
      });
      submitting = submitted.catch(() => {});
      let transactionHash;
      let sentNonce = null;
      try {
        const res = await submitted;
        transactionHash = res.hash;
        sentNonce = res.nonce;
      } catch (error) {
        // Nothing was sent: the address may ask again at once.
        lastSent.delete(key);
        return { status: 502, json: { error: error.message } };
      }
      // From here the transfer may land, so the address keeps its minute
      // unless its block shows it moved nothing.
      let receipt;
      try {
        receipt = await inBlock(transactionHash);
      } catch (error) {
        inflightNonces.delete(sentNonce);
        return { status: 502, json: { error: error.message } };
      }
      inflightNonces.delete(sentNonce);
      if (!receipt) return { status: 502, json: { error: 'the transfer is not in a block yet' } };
      if (BigInt(receipt.status) !== 1n) {
        lastSent.delete(key);
        return { status: 502, json: { error: 'the transfer failed in its block' } };
      }
      return { status: 200, json: { transactionHash } };
    } finally {
      outstanding--;
      pending.delete(key);
    }
  }

  return { handle };
}

module.exports = {
  TEST_NETWORK_CHAIN_ID,
  FAUCET_WEI,
  ONCE_EVERY_MS,
  MAX_PER_MINUTE,
  MAX_PER_IP_PER_MINUTE,
  MAX_OUTSTANDING,
  HEADERS_TIMEOUT_MS,
  BODY_TIMEOUT_MS,
  CONNECTIONS_CHECKING_INTERVAL_MS,
  normalizeClientIp,
  extractClientIp,
  createFaucet,
  checkTestNetwork,
};

async function main() {
  const nodeDir = process.env.GHOST_NODE_DIR || path.join(os.homedir(), '.ghost-node');
  const port = Number(process.env.FAUCET_PORT || 8548);
  const signerIpc = process.env.FAUCET_SIGNER_IPC || path.join(__dirname, 'signer', 'signer.ipc');
  const config = fs.readFileSync(path.join(nodeDir, 'config.toml'), 'utf8');
  const httpPort = /HTTPPort\s*=\s*(\d+)/.exec(config);
  const rpc = nodeRpc(`http://127.0.0.1:${httpPort ? httpPort[1] : 8545}`);
  await checkTestNetwork(rpc);
  const signerRpc = ipcRpc(signerIpc);
  // The signer signs for its own chain id, so it must be on the test network too.
  await checkTestNetwork(signerRpc);
  let from;
  if (process.env.FAUCET_ADDRESS) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(process.env.FAUCET_ADDRESS)) {
      throw new Error('FAUCET_ADDRESS is not a valid Ghost address');
    }
    from = process.env.FAUCET_ADDRESS.toLowerCase();
  } else {
    const etherbase = /Etherbase\s*=\s*"(0x[0-9a-fA-F]{40})"/.exec(config);
    if (!etherbase) throw new Error('no FAUCET_ADDRESS set and no Etherbase in the node config');
    from = etherbase[1].toLowerCase();
    process.stderr.write('ghost-faucet: warning: sending from node Etherbase; set FAUCET_ADDRESS to isolate faucet funds\n');
  }
  const accounts = (await signerRpc('eth_accounts', [])).map((a) => a.toLowerCase());
  if (!accounts.includes(from)) throw new Error('the signer does not hold the faucet account key');
  const signer = {
    address: from,
    async signTransaction(tx) {
      const signed = await signerRpc('eth_signTransaction', [tx]);
      if (!signed || !signed.tx || BigInt(signed.tx.chainId) !== TEST_NETWORK_CHAIN_ID) {
        throw new Error('the signer did not sign for the public test network');
      }
      return signed.raw;
    },
  };
  const faucet = createFaucet({ signer, rpc });
  const server = http.createServer({ connectionsCheckingInterval: CONNECTIONS_CHECKING_INTERVAL_MS }, (request, response) => {
    let text = '';
    let finished = false;
    const bodyTimer = setTimeout(() => {
      if (finished) return;
      finished = true;
      if (!response.headersSent) {
        response.writeHead(408, { 'Content-Type': 'application/json' });
        response.end(JSON.stringify({ error: 'request body timeout' }));
      }
      request.destroy();
    }, BODY_TIMEOUT_MS);
    const clearTimer = () => clearTimeout(bodyTimer);
    request.setEncoding('utf8');
    request.on('error', () => {
      finished = true;
      clearTimer();
    });
    request.on('data', (chunk) => {
      if (finished) return;
      text += chunk;
      if (text.length > MAX_BODY_BYTES) {
        finished = true;
        clearTimer();
        response.writeHead(413, { 'Content-Type': 'application/json' });
        response.end(JSON.stringify({ error: 'too large' }));
        request.destroy();
      }
    });
    request.on('end', () => {
      clearTimer();
      if (finished) return;
      finished = true;
      const clientIp = extractClientIp(request);
      faucet
        .handle(request.method, request.url, text, clientIp)
        .then(({ status, json }) => {
          process.stderr.write(`ghost-faucet: ${status} ${json.transactionHash || json.error}\n`);
          if (!response.writableEnded) {
            response.writeHead(status, { 'Content-Type': 'application/json' });
            response.end(JSON.stringify(json));
          }
        })
        .catch((error) => {
          process.stderr.write(`ghost-faucet: 500 ${error && error.message ? error.message : String(error)}\n`);
          if (!response.writableEnded) {
            response.writeHead(500, { 'Content-Type': 'application/json' });
            response.end(JSON.stringify({ error: 'internal faucet error' }));
          }
        });
    });
  });
  server.headersTimeout = HEADERS_TIMEOUT_MS;
  server.requestTimeout = BODY_TIMEOUT_MS;
  server.keepAliveTimeout = KEEP_ALIVE_TIMEOUT_MS;
  server.listen(port, '127.0.0.1', () => process.stderr.write(`ghost-faucet: sending from ${from} on 127.0.0.1:${port}\n`));
}

if (require.main === module) {
  main().catch((error) => {
    process.stderr.write(`ghost-faucet: ${error.message}\n`);
    process.exit(1);
  });
}
