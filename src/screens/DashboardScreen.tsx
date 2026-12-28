import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useWallet } from '../hooks';
import { Button, Card, Input, LogPanel, Modal, Toast, ToastMessage } from '../components/ui';
import { MPC_CONTRACT, formatEthBalance } from '../lib';
import { RPC_URL } from '../lib/nep667.js';
import { Scanner } from '@yudiel/react-qr-scanner';
// @ts-ignore
import { schnorr } from '@noble/curves/secp256k1.js';
// @ts-ignore
import { sha256 as sha256Hash } from '@noble/hashes/sha2.js';
// @ts-ignore
import { getPublicKey as nostrPubkey } from 'nostr-tools/pure';
import { npubEncode } from 'nostr-tools/nip19';
import { uiLog, uiLogSnapshot, UILOG_EVENT, type UiLogLine } from '../lib/uilog';
import {
  Wallet,
  Send,
  KeyRound,
  Settings,
  Shield,
  RefreshCw,
  ScanLine,
  QrCode,
  Copy,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  Plus,
  XCircle,
  ArrowUpRight,
  StopCircle,
  Play,
} from 'lucide-react';

// ─── Helpers ──────────────────────────────────────────────────

function shorten(addr: string, head = 8, tail = 6): string {
  if (!addr || addr.length <= head + tail + 3) return addr;
  return `${addr.slice(0, head)}...${addr.slice(-tail)}`;
}

// ─── Agent Access (bunker allowlist) ─────────────────────────
const ALLOWLIST_KEY = 'bunker-agent-allowlist';
const RESTRICT_KEY = 'bunker-restrict-agents';

function AgentAccessPanel() {
  const [allowed, setAllowed] = useState<string[]>(() => {
    try { return JSON.parse(localStorage.getItem(ALLOWLIST_KEY) || '[]'); } catch { return []; }
  });
  const [restrict, setRestrict] = useState(() => localStorage.getItem(RESTRICT_KEY) === 'true');
  const [input, setInput] = useState('');

  const save = (list: string[], res: boolean) => {
    setAllowed(list); setRestrict(res);
    localStorage.setItem(ALLOWLIST_KEY, JSON.stringify(list));
    localStorage.setItem(RESTRICT_KEY, String(res));
  };

  const addAgent = () => {
    const v = input.trim();
    if (!v) return;
    let hex = v;
    if (v.startsWith('npub1')) {
      import('nostr-tools/nip19').then((mod) => {
        try {
          hex = (mod as any).nip19 ? (mod as any).nip19.decode(v).data : (mod as any).decode(v).data;
          save(Array.from(new Set([...allowed, hex])), restrict);
          setInput('');
        } catch { setInput('invalid npub'); }
      });
    } else if (/^[0-9a-f]{64}$/.test(v)) {
      save(Array.from(new Set([...allowed, hex])), restrict);
      setInput('');
    } else {
      setInput('must be npub1… or 64-char hex');
    }
  };

  return (
    <div style={{ marginTop: 10, paddingTop: 8, borderTop: '1px solid rgba(245,158,11,0.3)' }}>
      <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: '#fff', cursor: 'pointer' }}>
        <input
          type="checkbox"
          checked={restrict}
          onChange={(e) => save(allowed, e.target.checked)}
          style={{ accentColor: '#f59e0b', width: 16, height: 16 }}
        />
        Only allowlisted agents
      </label>
      <div style={{ display: 'flex', gap: 6, marginTop: 8 }}>
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="agent npub or hex"
          style={{ flex: 1, fontSize: 11, padding: '6px 8px', background: '#1f1f1f', border: '1px solid #333', borderRadius: 8, color: '#fff', outline: 'none' }}
        />
        <Button variant="secondary" style={{ whiteSpace: 'nowrap' }} onClick={addAgent}>Add</Button>
      </div>
      {allowed.length > 0 && (
        <div style={{ marginTop: 6 }}>
          {allowed.map((hex) => (
            <div key={hex} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 11, color: '#9ca3af', padding: '3px 0' }}>
              <span className="font-mono">{hex.slice(0, 16)}…{hex.slice(-6)}</span>
              <button onClick={() => save(allowed.filter((x) => x !== hex), restrict)} style={{ background: 'none', border: 'none', color: '#f87171', cursor: 'pointer', fontSize: 14 }}>×</button>
            </div>
          ))}
        </div>
      )}
      <div style={{ fontSize: 10, color: '#6b7280', marginTop: 4 }}>
        Takes effect on bunker restart{restrict && allowed.length === 0 ? ' — ⚠ restrict is ON with an empty list: every agent is denied' : ''}
      </div>
    </div>
  );
}

// ─── Cloud Bunker (DO twin) ──────────────────────────────────
const DO_BASE = 'https://bunker-do.kj95hgdgnn.workers.dev';

function summarizeActions(actions: any[]): string[] {
  return (actions ?? []).map((a: any) => {
    const dep = a.deposit && a.deposit !== '0' ? ` · attach ${a.deposit}` : '';
    if (a.action === 'transfer' || a.amount) return `transfer ${a.amount ?? a.deposit ?? '?'} yocto → ${a.receiver_id ?? '?'}`;
    return `${a.action}:${a.function_name ?? '?'}(${(a.args ?? '{}').slice(0, 50)}) → ${a.receiver_id ?? '?'}${dep}`;
  });
}

function hexToB58(bytes: number[]): string {
  const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let n = 0n; for (const b of bytes) n = n * 256n + BigInt(b);
  let s = ''; while (n > 0n) { s = A[Number(n % 58n)] + s; n /= 58n }
  for (const b of bytes) { if (b === 0) s = '1' + s; else break }
  return s;
}

function CloudBunkerPanel({ wallet, bunkerRunning }: { wallet: any; bunkerRunning: boolean }) {
  const [pending, setPending] = useState<any[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [gasAddress, setGasAddress] = useState<string | null>(null);
  const execPub = localStorage.getItem('cloud_exec_pub');
  // Verified against the CONTRACT, not localStorage — a stale flag used to
  // hide the register button while the registration tx had silently failed.
  const [registered, setRegistered] = useState<boolean | null>(null);

  // wallet here is the CONTEXT — the account id lives at wallet.wallet.nearAccountId
  const nearAccountId: string | undefined = wallet.wallet?.nearAccountId ?? wallet.nearAccountId;
  const verifyRegistered = async () => {
    if (!execPub || !nearAccountId) return;
    try {
      const r = await fetch(RPC_URL, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'x', method: 'query', params: { request_type: 'call_function', account_id: nearAccountId, method_name: 'w_session_key', args_base64: btoa('{"session_key_id":"cloud-do"}'), finality: 'final' } }),
      });
      const j = await r.json();
      const res = j?.result?.result ? JSON.parse(new TextDecoder().decode(new Uint8Array(j.result.result))) : null;
      setRegistered(!!res && res.public_key === 'ed25519:' + hexToB58(JSON.parse('[' + execPub + ']')));
    } catch { setRegistered(false); }
  };

  useEffect(() => { verifyRegistered(); /* eslint-disable-line */ }, [execPub, nearAccountId, bunkerRunning]);

  useEffect(() => {
    const saved = localStorage.getItem('cloud_gas_address');
    if (saved) setGasAddress(saved);
  }, []);

  useEffect(() => {
    if (!bunkerRunning) return;
    let stop = false;
    const poll = async () => {
      try {
        const r = await fetch(DO_BASE + '/pending');
        const j = await r.json();
        // Only show the queue to the wallet whose bunker session this is:
        // a different logged-in account must not see (or touch) these pends.
        const mine = !!j?.exec_pub_hex && execPub === j.exec_pub_hex;
        if (!stop) setPending(mine ? (j.pends ?? []) : []);
      } catch { /* offline ok */ }
    };
    poll();
    const t = setInterval(poll, 5000);
    return () => { stop = true; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bunkerRunning, execPub]);

  const registerCloudKey = async () => {
    if (!execPub) return;
    setBusy('register');
    try {
      // Idempotent: clear any previous cloud-do session (duplicate id = contract panic)
      try { await wallet.revokeSessionKey('cloud-do'); } catch { /* first time — ignore */ }
      const pub = 'ed25519:' + hexToB58(JSON.parse('[' + execPub + ']'));
      await wallet.registerExternalSessionKey('cloud-do', pub);
      localStorage.setItem('cloud_exec_registered_pub', execPub);
      await verifyRegistered();
    } catch (e: any) {
      alert(`register failed: ${e.message}`);
    } finally { setBusy(null); }
  };

  // Auto-register: the moment the bunker panel is live and the key isn't on
  // chain yet — FaceID sheet IS the confirmation. Button stays as fallback.
  const autoTried = useRef(false);
  useEffect(() => {
    if (!bunkerRunning || !execPub || registered !== false || busy === 'register' || autoTried.current) return;
    autoTried.current = true;
    registerCloudKey().finally(() => { setTimeout(verifyRegistered, 1500); });
    /* eslint-disable-line */
  }, [bunkerRunning, execPub, registered, busy]);

  // ── Pair a new agent: one-time code, signed by this device's session key ──
  const [pairLabel, setPairLabel] = useState('');
  const [pairCode, setPairCode] = useState<string | null>(null);
  const [pairErr, setPairErr] = useState<string | null>(null);
  const [rosterInfo, setRosterInfo] = useState<{ listeners: { npub: string; canonical: boolean }[]; mine: string | null } | null>(null);
  const [tgStatus, setTgStatus] = useState<{ connected: boolean; bot_username: string | null; chat_bound: boolean; rostered?: boolean } | null>(null);
  const [tgToken, setTgToken] = useState('');
  const [tgMsg, setTgMsg] = useState<string | null>(null);
  const [actErr, setActErr] = useState<string | null>(null);
  const [staleBuild, setStaleBuild] = useState(false);

  // ── Renew the cloud DO's on-chain session (24h cap) ──
  const [renewBusy, setRenewBusy] = useState(false);
  const renewCloudKey = async () => {
    setRenewBusy(true);
    try {
      uiLog('renewing cloud session (24h)…');
      const pend = await (await fetch(DO_BASE + '/pending')).json();
      const bytes = String(pend.exec_pub_hex ?? '').split(',').map(Number).filter((n: number) => !isNaN(n));
      if (bytes.length !== 32) throw new Error('cloud exec key unavailable — is the DO awake?');
      const { base58Encode } = await import('../lib');
      const pk = 'ed25519:' + base58Encode(new Uint8Array(bytes));
      // scan hsf_5ec995b9: make the FaceID-signed grant non-opaque — state the
      // exact key, session id and TTL before the prompt, and flag a key swap
      // since the last renewal (the DO could return a different key).
      const prevReg = localStorage.getItem('cloud_exec_registered_pub');
      if (prevReg && prevReg !== pk) uiLog('⚠ cloud exec key CHANGED since last renewal — verify before approving');
      uiLog(`granting on-chain session "cloud-do" ttl=86400s key=${pk}`);
      // revoke only if the key still exists on-chain — revoking a deleted
      // key panics SessionKeyNotFound and reverts the whole tx
      const { getSessionKey } = await import('../lib');
      let existing: any = null;
      try { existing = await getSessionKey(nearAccountId!, 'cloud-do'); } catch { /* view fail → try create-only */ }
      const ops: any[] = existing
        ? [
            { op: 'revoke_session', session_key_id: 'cloud-do' },
            { op: 'create_session', session_key_id: 'cloud-do', public_key: pk, ttl_secs: 86400 },
          ]
        : [{ op: 'create_session', session_key_id: 'cloud-do', public_key: pk, ttl_secs: 86400 }];
      const out = await wallet.cloudExecuteOps(ops);
      localStorage.setItem('cloud_exec_registered_pub', pk);
      uiLog(`✅ cloud key renewed (24h): ${String(out.tx_hash).slice(0, 14)}…`);
    } catch (e: any) {
      uiLog(`❌ renew failed: ${String(e?.message ?? e).slice(0, 140)}`);
    } finally {
      setRenewBusy(false);
    }
  };
  useEffect(() => {
    // Stale-tab detector: a tab kept alive by Safari bfcache runs old code
    // while production serves the fix — signs with ghost keys and gaslights
    // everyone. Compare the asset this tab booted with the live-served one.
    const check = async () => {
      try {
        const loaded = (document.querySelector('script[src*="/assets/index-"]') as HTMLScriptElement | null)?.src;
        if (!loaded) return;
        const res = await fetch('/', { cache: 'no-store' });
        const html = await res.text();
        const live = html.match(/assets\/index-[a-zA-Z0-9_-]+\.js/)?.[0];
        if (live && !loaded.includes(live)) {
          setStaleBuild(true);
          uiLog('⚠ STALE TAB: this tab runs an old build — close it and reload the app');
        }
      } catch { /* offline — skip */ }
    };
    check();
    const iv = setInterval(check, 60_000);
    return () => clearInterval(iv);
  }, []);
  const [uiLines, setUiLines] = useState<UiLogLine[]>(uiLogSnapshot());
  useEffect(() => {
    const h = () => setUiLines(uiLogSnapshot());
    window.addEventListener(UILOG_EVENT, h);
    (window as any).__bunkerKeyDebug = async (info: any) => {
      // scan hsf_31b25ca4: raw key bytes must never reach the on-screen log —
      // log a sha256 fingerprint (first 8 hex) instead of the bytes themselves.
      let fp = 'n/a';
      try {
        const src = info.sk_hex ?? info.sk_head ?? '';
        const bytes = typeof src === 'string' && src.includes(',')
          ? Uint8Array.from(src.split(',').map(Number))
          : new TextEncoder().encode(String(src));
        const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
        fp = Array.from(d.slice(0, 4)).map((b: number) => b.toString(16).padStart(2, '0')).join('');
      } catch { /* keep n/a */ }
      uiLog(`signer holds sk[${info.sk_len}] fingerprint:${fp}`);
    };
    window.addEventListener(UILOG_EVENT, h);
    return () => window.removeEventListener(UILOG_EVENT, h);
  }, []);
  useEffect(() => {
    (async () => {
      try {
        const stored = (() => { try { return JSON.parse(localStorage.getItem('nostr_session_key') || 'null'); } catch { return null; } })();
        const sk = stored?.secretKey ? new Uint8Array(stored.secretKey) : null;
        if (!sk) { setTgStatus({ connected: false, rostered: false, bot_username: null, chat_bound: false } as any); return; }
        const r = await fetch(DO_BASE + '/tg-status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ secret: Array.from(sk).join(',') }) });
        setTgStatus(await r.json());
      } catch { /* leave null */ }
    })();
  }, []);
  const connectTg = async () => {
    setTgMsg(null);
    const stored = (() => { try { return JSON.parse(localStorage.getItem('nostr_session_key') || 'null'); } catch { return null; } })();
    const sk = stored?.secretKey ? new Uint8Array(stored.secretKey) : null;
    if (!sk || sk.length !== 32) { setTgMsg('no session key — Mint an agent code first (that registers this device)'); return; }
    const token = tgToken.trim();
    if (!token) { setTgMsg('paste the bot token from @BotFather first'); return; }
    setTgMsg('connecting your bot…');
    const r = await fetch(DO_BASE + '/tg-connect', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token, secret: Array.from(sk).join(',') }) });
    const j: any = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) { setTgMsg(`connect failed: ${j.error ?? r.status}`); return; }
    setTgMsg(`bot @${j.bot_username} connected — now tap START on it once so it can DM you`);
    window.open(j.start_url, '_blank');
    // poll until the user taps /start
    const iv = setInterval(async () => {
      const stored2 = (() => { try { return JSON.parse(localStorage.getItem('nostr_session_key') || 'null'); } catch { return null; } })();
      const sk2 = stored2?.secretKey ? new Uint8Array(stored2.secretKey) : null;
      const st = await (await fetch(DO_BASE + '/tg-status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ secret: sk2 ? Array.from(sk2).join(',') : '' }) })).json();
      setTgStatus(st);
      if (st.chat_bound) { clearInterval(iv); setTgMsg(`✅ approvals will arrive in your Telegram via @${st.bot_username}`); }
    }, 3000);
    setTimeout(() => clearInterval(iv), 120000);
  };
  const mintPairCode = async () => {
    setPairErr(null); setPairCode(null);
    const label = pairLabel.trim().slice(0, 40) || 'paired-agent';
    try {
      // Prefer the live bunker signer; fall back to the stored session key —
      // minting a code only needs a SIGNATURE, not a running bunker.
      // INVERSE trust: the DO mints for anyone proving a REGISTERED listener
      // secret. The roster is public — show it, mark this device, no dead ends.
      const roster = await (await fetch(DO_BASE + '/listeners')).json();
      const stored = (() => { try { return JSON.parse(localStorage.getItem('nostr_session_key') || 'null'); } catch { return null; } })();
      const sk = stored?.secretKey ? new Uint8Array(stored.secretKey) : null;
      let devicePub: string | null = null;
      if (sk && sk.length === 32) {
        devicePub = Array.from<number>(nostrPubkey(sk) as unknown as Uint8Array).map(x => x.toString(16).padStart(2, '0')).join('');
      }
      const mine = roster.listeners?.find((l: any) => l.npub === (devicePub ? npubEncode(devicePub) : null));
      setRosterInfo({ listeners: roster.listeners ?? [], mine: mine?.npub ?? null });
      let secret: string | null = mine && sk ? Array.from(sk).join(',') : null;
      if (!secret) {
        // Device not registered yet: derive from the passkey ONCE (FaceID),
        // which syncs this device's npub into the roster — then mint directly.
        setPairErr('adding this npub — approve the FaceID prompt…');
        await wallet.startBunker?.();
        const fresh = (() => { try { return JSON.parse(localStorage.getItem('nostr_session_key') || 'null'); } catch { return null; } })();
        const fsk = fresh?.secretKey ? new Uint8Array(fresh.secretKey) : null;
        if (!fsk || fsk.length !== 32) throw new Error('passkey derivation was cancelled — tap Mint again to retry');
        // Sync DIRECTLY here — never depend on the hook's background sync.
        const fsecret = Array.from(fsk).join(',');
        const fpub = Array.from<number>(nostrPubkey(fsk) as unknown as Uint8Array).map(x => x.toString(16).padStart(2, '0')).join('');
        const syncRes = await fetch(DO_BASE + '/sync', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ secret: fsecret, wallet_account_id: nearAccountId ?? 'unknown' }),
        });
        if (!syncRes.ok) {
          const t = await syncRes.text();
          throw new Error(`sync failed (${syncRes.status}): ${t.slice(0, 80)}`);
        }
        const freshRoster = await (await fetch(DO_BASE + '/listeners')).json();
        setRosterInfo({ listeners: freshRoster.listeners ?? [], mine: npubEncode(fpub) });
        secret = fsecret;
      }
      const ts = Date.now();
      const r = await fetch(DO_BASE + '/pair-start', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label, ts, secret }),
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || !j?.ok) throw new Error(j?.error ?? `pair-start ${r.status}`);
      setPairCode(j.code);
    } catch (e: any) { setPairErr(e.message); }
  };

  const resolve = async (p: any, approve: boolean) => {
    setBusy(p.id); setActErr(null);
    uiLog(`${approve ? '✅ approve' : '🚫 deny'} tapped for ${p.id}`);
    try {
      // ATOMIC claim first: first channel to claim executes; the other gets
      // 'already resolved'. Kills the webapp-vs-Telegram double-execution race.
      const claimMsg = `claim:${p.id}:${approve}`;
      uiLog('signing claim with this tab\u2019s bunker key…');
      const claimAuth = wallet.cloudSignResolve?.(claimMsg);
      if (!claimAuth) { uiLog('❌ no signer — bunker not started in this tab'); throw new Error('bunker not started — cannot sign claim'); }
      uiLog(`signed as ${claimAuth.pub_hex.slice(0, 12)}…`);
      // Roster pre-check: a stale tab holding an old/corrupt key gets named NOW.
      const rosterNow = await (await fetch(DO_BASE + '/listeners')).json();
      if (!rosterNow.listeners?.some((l: any) => l.npub === npubEncode(claimAuth.pub_hex))) {
        uiLog(`❌ key ${claimAuth.pub_hex.slice(0, 12)}… NOT in roster [${rosterNow.listeners.map((l: any) => l.npub.slice(6, 14)).join(', ')}]`);
        throw new Error(`this TAB's bunker key (${claimAuth.pub_hex.slice(0, 12)}…) isn't registered — reload the page and Start once to re-derive`);
      }
      uiLog(`key ${claimAuth.pub_hex.slice(0, 12)}… is registered ✓`);
      const claimRes = await (await fetch(DO_BASE + '/resolve-claim', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pend_id: p.id, approve, pub_hex: claimAuth.pub_hex, sig_hex: claimAuth.sig_hex }),
      }));
      uiLog(`claim → ${claimRes.status}`);
      const claimOut = await claimRes.json().catch(() => ({}));
      if (claimOut?.needs_passkey) {
        uiLog('value action — passkey signature required (Face ID)…');
        // The passkey ladder: build msg for the pend's actions, sign via
        // passkey PRF, submit through the DO pocket (w_execute_signed).
        try {
          const out = await wallet.cloudExecuteNear(p.actions);
          uiLog(`✅ executed via passkey: ${out?.tx_hash ?? 'no hash?'}`);
          const doneMsg = `complete:${p.id}:${out?.tx_hash ?? ''}:`;
          const doneAuth = wallet.cloudSignResolve?.(doneMsg);
          if (doneAuth) {
            await fetch(DO_BASE + '/resolve-complete', {
              method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ pend_id: p.id, tx_hash: out?.tx_hash, success_value: out?.success_value, pub_hex: doneAuth.pub_hex, sig_hex: doneAuth.sig_hex }),
            });
          }
        } catch (e: any) {
          uiLog(`❌ passkey execution failed: ${String(e?.message ?? e).slice(0, 160)}`);
          throw e;
        }
        return;
      }
      if (claimOut?.tx_hash) {
        uiLog(`✅ executed by bunker: ${claimOut.tx_hash}`);
        if (claimOut.success_value) uiLog(`success_value: ${String(claimOut.success_value).slice(0, 120)}`);
        // resolve-complete so the agent gets its answer
        const doneMsg = `complete:${p.id}:${claimOut.tx_hash}:`;
        const doneAuth = wallet.cloudSignResolve?.(doneMsg);
        if (doneAuth) {
          await fetch(DO_BASE + '/resolve-complete', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pend_id: p.id, tx_hash: claimOut.tx_hash, success_value: claimOut.success_value, pub_hex: doneAuth.pub_hex, sig_hex: doneAuth.sig_hex }),
          });
        }
        return;
      }
      if (!claimRes.ok) {
        const why = await claimRes.text().catch(() => claimRes.statusText);
        uiLog(`❌ claim denied: ${why.slice(0, 140)}`);
        throw new Error(claimRes.status === 403
          ? `this device's session key doesn't match the cloud bunker (${why}) — Stop→Start the bunker on the wallet's device to re-sync`
          : `claim rejected: ${why}`);
      }
      // v55+: the DO executes on claim — the webapp never submits agent pendings itself.
      const completeMsg = `complete:${p.id}::`; // legacy branch: no txHash in scope
      // txHash/err unavailable in this legacy branch — empty completes resolve
      const completeAuth = wallet.cloudSignResolve?.(completeMsg);
      if (!completeAuth) return;
      await fetch(DO_BASE + '/resolve-complete', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pend_id: p.id, pub_hex: completeAuth.pub_hex, sig_hex: completeAuth.sig_hex }), // legacy branch: no tx to report
      });
      
    } catch (e: any) {
      setActErr(`❌ ${e?.message ?? String(e)}`);
    } finally { setBusy(null); }
  };

  return (
    <div style={{ marginTop: 8, fontSize: 11 }}>
      {staleBuild && (
        <div style={{ background: '#7f1d1d', color: '#fecaca', borderRadius: 8, padding: '8px 10px', marginBottom: 8, fontWeight: 700 }} onClick={() => location.reload()}>
          ⚠ THIS TAB IS RUNNING AN OLD BUILD — tap here to reload
        </div>
      )}
      <button
        onClick={renewCloudKey}
        disabled={renewBusy}
        style={{ background: renewBusy ? '#333' : '#1e3a5f', color: '#93c5fd', border: '1px solid #2d4a6b', borderRadius: 8, padding: '8px 12px', marginBottom: 8, fontSize: 12, fontWeight: 600, minHeight: 44, width: '100%' }}
      >
        {renewBusy ? 'renewing…' : '🔑 Renew cloud key (24h)'}
      </button>
      <div style={{ color: '#9ca3af', marginBottom: 6 }}>☁ Cloud bunker (24/7) <span style={{ color: '#4b5563', fontFamily: 'monospace' }}>ui-#{__BUILD_STAMP__}</span></div>
      <div style={{ background: '#0a0a0a', border: '1px solid #333', borderRadius: 8, padding: '8px 10px', marginBottom: 8, fontFamily: 'monospace', fontSize: 10, lineHeight: 1.5, minHeight: 60 }}>
        {uiLines.length === 0 && <div style={{ color: '#4b5563' }}>activity log — taps and results appear here</div>}
        {uiLines.map((l, i) => (
          <div key={i} style={{ color: l.msg.startsWith('❌') || l.msg.startsWith('⚠️') ? '#f87171' : l.msg.startsWith('✅') ? '#4ade80' : '#a3e635', wordBreak: 'break-all' }}>
            <span style={{ color: '#4b5563' }}>{l.t}</span> {l.msg}
          </div>
        ))}
      </div>
      {execPub ? (
        registered === null ? (
          <div style={{ color: '#9ca3af', marginBottom: 6 }}>checking cloud key on chain…</div>
        ) : registered ? (
          <div style={{ color: '#4ade80', marginBottom: 6 }}>✓ cloud session key registered — tier-1 auto-run live</div>
        ) : (
          <Button variant="secondary" fullWidth loading={busy === 'register'} onClick={registerCloudKey} style={{ marginBottom: 6 }}>
            Register cloud session key (one FaceID)
          </Button>
        )
      ) : (
        <div style={{ color: '#6b7280', marginBottom: 6 }}>restart bunker to sync the cloud key</div>
      )}
      {gasAddress && (
        <div style={{ color: '#9ca3af', marginBottom: 6, wordBreak: 'break-all' }}>
          ⛽ gas pocket (fund once, 0.5 N): <span style={{ fontFamily: 'monospace', color: '#e5e7eb' }}>{gasAddress}</span>
        </div>
      )}
      {pending.map((p) => (
        <div key={p.id} style={{ marginTop: 8, padding: 10, border: '1px solid #f59e0b', borderRadius: 8, background: 'rgba(245,158,11,0.08)' }}>
          <div style={{ fontWeight: 700, color: '#f59e0b', marginBottom: 6 }}>☁ queued value request</div>
          {summarizeActions(p.actions).map((line, i) => (
            <div key={i} style={{ color: '#d1d5db', marginBottom: 4, wordBreak: 'break-all', fontFamily: 'monospace' }}>{line}</div>
          ))}
          <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
            <Button variant="primary" fullWidth disabled={busy === p.id} onClick={() => resolve(p, true)}>Approve</Button>
            <Button variant="danger" fullWidth disabled={busy === p.id} onClick={() => resolve(p, false)}>Deny</Button>
          </div>
        </div>
      ))}

      {/* ── Pair a new agent ── */}
      <div style={{ marginTop: 10, paddingTop: 8, borderTop: '1px solid rgba(148,163,184,0.25)' }}>
        <div style={{ color: '#9ca3af', marginBottom: 6 }}>🤝 Pair a new agent</div>
        {rosterInfo && rosterInfo.listeners.length > 0 && (
          <div style={{ marginBottom: 6 }}>
            {rosterInfo.listeners.map((l) => (
              <div key={l.npub} style={{ fontFamily: 'monospace', fontSize: 10, color: l.npub === rosterInfo.mine ? '#4ade80' : '#6b7280', wordBreak: 'break-all' }}>
                {l.npub.slice(0, 24)}… {l.npub === rosterInfo.mine ? '← this device ✓' : l.canonical ? '(canonical)' : ''}
              </div>
            ))}
          </div>
        )}
        <div style={{ display: 'flex', gap: 6 }}>
          <input
            value={pairLabel}
            onChange={(e) => setPairLabel(e.target.value)}
            placeholder="agent label (e.g. trading-bot)"
            style={{ flex: 1, fontSize: 11, padding: '8px 10px', background: '#1f1f1f', border: '1px solid #333', borderRadius: 8, color: '#fff', outline: 'none', minHeight: 40 }}
          />
          <Button variant="secondary" style={{ whiteSpace: 'nowrap' }} onClick={mintPairCode}>Mint code</Button>
        </div>
        {pairErr && <div style={{ color: '#f87171', marginTop: 6 }}>{pairErr}</div>}
        {pairCode && (
          <div style={{ marginTop: 8, padding: 10, border: '1px solid #4ade80', borderRadius: 8, background: 'rgba(74,222,128,0.08)' }}>
            <div style={{ color: '#4ade80', fontFamily: 'monospace', fontSize: 14, letterSpacing: 2 }}>{pairCode}</div>
            <div style={{ color: '#9ca3af', marginTop: 4 }}>one-time · expires in 10 min. On the agent:</div>
            <div style={{ fontFamily: 'monospace', color: '#e5e7eb', marginTop: 4, wordBreak: 'break-all' }}>
              bunker-cli pair &lt;listener-npub&gt; {pairCode}
            </div>
          </div>
        )}
      </div>

      {/* ── Connect Telegram (BYO bot) — hidden from non-rostered visitors ── */}
      {tgStatus && tgStatus.rostered !== false && (
      <div style={{ marginTop: 10, paddingTop: 8, borderTop: '1px solid rgba(148,163,184,0.25)' }}>
        <div style={{ color: '#9ca3af', marginBottom: 6 }}>📨 Telegram approvals — your own bot</div>
        {tgStatus?.connected ? (
          <div style={{ marginBottom: 6 }}>
            <div style={{ color: tgStatus.chat_bound ? '#4ade80' : '#fbbf24', fontSize: 11 }}>
              {tgStatus.chat_bound
                ? `✅ live via @${tgStatus.bot_username} — approvals land in your chat`
                : `@${tgStatus.bot_username} connected — open it and tap START to bind your chat`}
            </div>
            <Button variant="secondary" style={{ marginTop: 6 }} onClick={async () => {
              const stored = (() => { try { return JSON.parse(localStorage.getItem('nostr_session_key') || 'null'); } catch { return null; } })();
              const sk = stored?.secretKey ? new Uint8Array(stored.secretKey) : null;
              if (!sk) { setTgMsg('no session key'); return; }
              await fetch(DO_BASE + '/tg-disconnect', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ secret: Array.from(sk).join(',') }) });
              setTgStatus({ connected: false, bot_username: null, chat_bound: false });
              setTgMsg('disconnected — revoke the token in @BotFather to kill our access for good');
            }}>Disconnect</Button>
          </div>
        ) : (
          <>
            <div style={{ color: '#6b7280', fontSize: 10, marginBottom: 6 }}>
              1. message @BotFather → /newbot → copy the token<br />
              2. paste it here. The token lets the app send YOUR approvals as YOUR bot — revoke anytime in @BotFather.
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              <input value={tgToken} onChange={(e) => setTgToken(e.target.value)} placeholder="123456789:AAF…token"
                style={{ flex: 1, fontSize: 11, padding: '8px 10px', background: '#1f1f1f', border: '1px solid #333', borderRadius: 8, color: '#fff', outline: 'none', minHeight: 40, fontFamily: 'monospace' }} />
              <Button variant="secondary" style={{ whiteSpace: 'nowrap' }} onClick={connectTg}>Connect</Button>
            </div>
          </>
        )}
        {tgMsg && <div style={{ color: '#9ca3af', marginTop: 6, fontSize: 11 }}>{tgMsg}</div>}
      </div>
      )}
    </div>
  );
}

function formatNear(yocto: bigint): string {
  const near = Number(yocto) / 1e24;
  return near >= 1 ? near.toFixed(2) : near.toPrecision(3);
}

function parsePasskeyUri(uri: string) {
  try {
    const url = new URL(uri);
    if (url.protocol !== 'passkey:' || url.pathname !== '/send') return null;
    const params = url.searchParams;
    const to = params.get('to');
    const amount = params.get('amount');
    if (!to || !amount) return null;
    return { to, amount, chain: params.get('chain') || 'eth', label: params.get('label'), redirect: params.get('redirect') };
  } catch { return null; }
}

// ─── Tab Types ────────────────────────────────────────────────

type Tab = 'wallet' | 'send' | 'nostr' | 'settings';

const TABS: { id: Tab; icon: React.ReactNode; label: string }[] = [
  { id: 'wallet', icon: <Wallet size={22} />, label: 'Wallet' },
  { id: 'send', icon: <Send size={22} />, label: 'Send' },
  { id: 'nostr', icon: <KeyRound size={22} />, label: 'Keys' },
  { id: 'settings', icon: <Settings size={22} />, label: 'More' },
];

// ─── Dashboard ────────────────────────────────────────────────

export const DashboardScreen: React.FC = () => {
  const wallet = useWallet();
  const [tab, setTab] = useState<Tab>('wallet');

  // Form state
  const [sendTo, setSendTo] = useState('');
  const [sendAmount, setSendAmount] = useState('');
  const [sendChain, setSendChain] = useState<'near' | 'eth' | 'sol'>('near');
  const [solSendTo, setSolSendTo] = useState('');
  const [solSendAmount, setSolSendAmount] = useState('');
  const [nearSendTo, setNearSendTo] = useState('');
  const [nearSendAmount, setNearSendAmount] = useState('');
  const [bunkerRunning, setBunkerRunning] = useState(false);
  const [sessionLoading, setSessionLoading] = useState(false);
  const [backupKey, setBackupKey] = useState<string | null>(null);
  const [backupLoading, setBackupLoading] = useState(false);
  const [pendingTx, setPendingTx] = useState<{ to: string; amount: string; chain: string; label?: string | null; redirect?: string | null } | null>(null);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [showLogs, setShowLogs] = useState(false);
  const [showQrScanner, setShowQrScanner] = useState(false);

  const addToast = useCallback((type: 'success' | 'error' | 'info', message: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    setToasts(prev => [...prev, { id, type, message }]);
  }, []);
  const dismissToast = useCallback((id: string) => setToasts(prev => prev.filter(t => t.id !== id)), []);

  const w = wallet.wallet;
  const ethBalance = wallet.ethBalance;

  // URL params
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const uri = params.get('uri');
    if (uri) {
      const tx = parsePasskeyUri(decodeURIComponent(uri));
      if (tx) {
        setPendingTx(tx);
        wallet.addLog(`Pending TX from URL: ${tx.amount} ${tx.chain.toUpperCase()} to ${tx.to}`);
      }
    }
  }, []);

  // Handlers
  const handleRefreshBalance = () => wallet.refreshBalance();

  const handleSendEth = () => {
    if (!sendTo || !sendAmount) return;
    wallet.sendEth(sendTo, sendAmount);
  };

  const handleSendNear = () => {
    if (!nearSendTo || !nearSendAmount) return;
    // Parse decimal string to yoctoNEAR without floating point.
    // Strict grammar (scan hsf_2c288d1c): BigInt('1e5') throws (sci-notation
    // crash) and BigInt('-1') silently forwards a negative amount.
    const amt = nearSendAmount.trim();
    if (!/^\d+(\.\d{1,24})?$/.test(amt)) {
      wallet.addLog(`invalid NEAR amount "${amt.slice(0, 24)}" — use plain decimals, no sign/exponent`);
      return;
    }
    const parts = amt.split('.');
    const whole = parts[0] || '0';
    const frac = (parts[1] || '').padEnd(24, '0').slice(0, 24);
    const yocto = (BigInt(whole) * (10n ** 24n) + BigInt(frac)).toString();
    wallet.sendNear(nearSendTo, yocto);
  };

  const handleLoadSol = async () => {
    try { await wallet.deriveSolAddress(); } catch (err: any) { wallet.addLog(`SOL error: ${err.message}`); }
  };

  const handleSendSol = () => {
    if (!solSendTo || !solSendAmount || !wallet.solAddress) return;
    wallet.sendSol(solSendTo, solSendAmount);
  };

  const handleDeriveNostr = async () => {
    try { await wallet.deriveNostr(); } catch (err: any) { wallet.addLog(`Nostr error: ${err.message}`); }
  };

  const handleStartBunker = () => { setBunkerRunning(true); wallet.startBunker?.(); };
  const handleStopBunker = () => { setBunkerRunning(false); wallet.stopBunker?.(); };

  const handleLoadSessionKeys = async () => {
    setSessionLoading(true);
    try { await wallet.getSessionKeys(); } catch (err: any) { wallet.addLog(`Session keys error: ${err.message}`); }
    finally { setSessionLoading(false); }
  };

  const handleCreateSession = async () => {
    setSessionLoading(true);
    try { await wallet.createSessionKey(); await handleLoadSessionKeys(); }
    catch (err: any) { wallet.addLog(`Create session error: ${err.message}`); }
    finally { setSessionLoading(false); }
  };

  const handleRevokeSession = async (id: string) => {
    setSessionLoading(true);
    try { await wallet.revokeSessionKey(id); await handleLoadSessionKeys(); }
    catch (err: any) { wallet.addLog(`Revoke error: ${err.message}`); }
    finally { setSessionLoading(false); }
  };

  const handleLoadBackup = async () => {
    setBackupLoading(true);
    try { await wallet.getBackupKey(); } catch (err: any) { wallet.addLog(`Backup error: ${err.message}`); }
    finally { setBackupLoading(false); }
  };

  const handleAddBackup = async () => {
    setBackupLoading(true);
    try { await wallet.addBackupKey(); await handleLoadBackup(); addToast('success', 'Backup passkey registered'); }
    catch (err: any) { addToast('error', `Failed: ${err.message}`); }
    finally { setBackupLoading(false); }
  };

  const handleTestBackup = async () => {
    setBackupLoading(true);
    try { await wallet.testBackupKey(); addToast('success', 'Backup verified!'); }
    catch (err: any) { addToast('error', `Test failed: ${err.message}`); }
    finally { setBackupLoading(false); }
  };

  const handleRemoveBackup = async () => {
    if (!confirm('Remove backup passkey?')) return;
    setBackupLoading(true);
    try { await wallet.removeBackupKey(); setBackupKey(null); addToast('info', 'Backup removed'); }
    catch (err: any) { wallet.addLog(`Remove backup error: ${err.message}`); }
    finally { setBackupLoading(false); }
  };

  const handleFillPending = () => {
    if (!pendingTx) return;
    if (pendingTx.chain === 'sol') { setSolSendTo(pendingTx.to); setSolSendAmount(pendingTx.amount); setSendChain('sol'); }
    else { setSendTo(pendingTx.to); setSendAmount(pendingTx.amount); setSendChain('eth'); }
    setPendingTx(null);
    setTab('send');
  };

  // ─── QR Scanner Handler ─────────────────────────────────
  const handleQrScan = useCallback((detectedCodes: { rawValue: string }[]) => {
    const uri = detectedCodes[0]?.rawValue;
    if (!uri) return;

    wallet.addLog(`QR scanned: ${uri.slice(0, 60)}...`);

    // nostrconnect:// URI (NIP-46 pairing)
    if (uri.startsWith('nostrconnect://')) {
      wallet.addLog('NostrConnect pairing detected — starting bunker...');
      setShowQrScanner(false);
      wallet.startBunker?.();
      addToast('info', 'NostrConnect pairing started');
      return;
    }

    // nearpasskey://connect URI (dApp scan-to-connect)
    if (uri.startsWith('nearpasskey://connect')) {
      try {
        const url = new URL(uri.replace('nearpasskey://', 'https://'));
        const relay = url.searchParams.get('relay');
        const session = url.searchParams.get('session');
        if (relay && session) {
          setShowQrScanner(false);
          wallet.setConnectParams({ relay, session });
          wallet.navigate('connect');
          wallet.addLog(`Connect request from relay: ${relay}`);
          return;
        }
      } catch {}
      addToast('error', 'Invalid connect QR');
      return;
    }

    // passkey://pay URI (POS payment)
    if (uri.startsWith('passkey://pay')) {
      try {
        const url = new URL(uri);
        const params = url.searchParams;
        const to = params.get('to') || params.get('depositAddress');
        const amount = params.get('amount');
        const chain = params.get('chain') || params.get('currency') || 'eth';
        const label = params.get('label') || params.get('merchant');
        if (to && amount) {
          setPendingTx({ to, amount, chain: chain.toLowerCase().replace('ethereum', 'eth').replace('solana', 'sol'), label, redirect: params.get('redirect') });
          setShowQrScanner(false);
          wallet.addLog(`Payment: ${amount} ${chain} → ${to.slice(0, 12)}...`);
          return;
        }
      } catch {}
      wallet.addLog('Failed to parse passkey://pay QR');
    }

    // Legacy passkey://send URI
    const tx = parsePasskeyUri(uri);
    if (tx) {
      setPendingTx(tx);
      setShowQrScanner(false);
      wallet.addLog(`Pending: ${tx.amount} ${tx.chain.toUpperCase()} → ${tx.to.slice(0, 12)}...`);
      return;
    }

    // Plain ETH/SOL address
    if (uri.startsWith('0x') && uri.length === 42) {
      setSendTo(uri);
      setSendChain('eth');
      setShowQrScanner(false);
      setTab('send');
      addToast('success', 'ETH address scanned');
      return;
    }
    if (uri.match(/^[1-9A-HJ-NP-Za-km-z]{32,44}$/)) {
      setSolSendTo(uri);
      setSendChain('sol');
      setShowQrScanner(false);
      setTab('send');
      addToast('success', 'SOL address scanned');
      return;
    }

    addToast('error', 'Unrecognized QR code');
  }, [wallet, addToast]);

  const handleQrError = useCallback((error: { message?: string }) => {
    wallet.addLog(`QR error: ${error?.message || 'camera error'}`);
    setShowQrScanner(false);
    addToast('error', 'Camera error');
  }, [wallet, addToast]);

  // ─── Inline styles ─────────────────────────────────────
  const s = {
    card: { padding: 14 } as React.CSSProperties,
    sectionTitle: { fontSize: 13, fontWeight: 600, color: 'var(--color-text-secondary)', textTransform: 'uppercase' as const, letterSpacing: '0.05em', marginBottom: 10 } as React.CSSProperties,
    mono: { fontFamily: '"SF Mono", "Fira Code", monospace', fontSize: 12, color: 'var(--color-text-secondary)' } as React.CSSProperties,
    badge: (color: string, bg: string) => ({ padding: '3px 8px', borderRadius: 6, background: bg, color, fontSize: 11, fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: 4 }) as React.CSSProperties,
  };

  // ─── Render Tab Content ────────────────────────────────

  return (
    <div className="app-shell">
      {/* ─── Header ──────────────────────────────────────── */}
      <div className="app-header">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Shield size={18} style={{ color: 'var(--color-accent)' }} />
            <span style={{ fontSize: 15, fontWeight: 600 }}>{w?.nearAccountId?.split('.')[0]}</span>
          </div>
          <button
            onClick={() => {
              if (w?.ethAddress) { navigator.clipboard?.writeText(w.ethAddress); addToast('success', 'Address copied'); }
            }}
            style={{ ...s.mono, background: 'var(--color-surface)', border: 'none', borderRadius: 8, padding: '4px 10px', cursor: 'pointer', display: 'flex', alignItems: 'center', gap: 4 }}
          >
            <Copy size={12} />
            {w?.ethAddress ? shorten(w.ethAddress, 6, 4) : '—'}
          </button>
        </div>
      </div>

      {/* ─── Scrollable Content ──────────────────────────── */}
      <div className="app-content">

        {/* Pending TX banner */}
        {pendingTx && (
          <Card style={{ borderLeft: '3px solid var(--color-accent)', padding: 12, marginBottom: 12 }}>
            <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 6 }}>{pendingTx.label || 'Payment Request'}</div>
            <div style={{ fontSize: 13, color: 'var(--color-text-secondary)', marginBottom: 10 }}>
              {pendingTx.amount} {pendingTx.chain.toUpperCase()} → <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{pendingTx.to}</code>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <Button onClick={handleFillPending} style={{ flex: 1 }}>Pay</Button>
              <Button variant="secondary" onClick={() => setPendingTx(null)} style={{ flex: 1 }}>Dismiss</Button>
            </div>
          </Card>
        )}

        {/* ─── WALLET TAB ────────────────────────────────── */}
        {tab === 'wallet' && (
          <div className="animate-fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Big Balance Card */}
            <Card style={{ textAlign: 'center', padding: '20px 16px' }}>
              <div style={{ fontSize: 13, color: 'var(--color-text-secondary)', marginBottom: 4 }}>Total Balance</div>
              <div style={{ fontSize: 36, fontWeight: 700, fontFamily: 'var(--font-display)', letterSpacing: '-0.02em' }}>
                {ethBalance !== null ? formatEthBalance(ethBalance) : '...'}
              </div>
              <div style={{ fontSize: 15, color: 'var(--color-text-secondary)', marginTop: 2 }}>ETH</div>
              <div style={{ display: 'flex', gap: 6, justifyContent: 'center', marginTop: 12 }}>
                <span style={s.badge('#627eea', 'rgba(98,126,234,0.15)')}>
                  <svg width="10" height="14" viewBox="0 0 10 14"><path d="M5 0l5 7.5L5 11 0 7.5z" fill="#627eea"/><path d="M5 11l5-3.5L5 14 0 7.5z" fill="#627eea" opacity=".6"/></svg>
                  ETH
                </span>
                <span style={s.badge('#a578ff', 'rgba(165,120,255,0.12)')}>SOL</span>
              </div>
              <Button variant="secondary" fullWidth onClick={handleRefreshBalance} disabled={wallet.loading} style={{ marginTop: 14, fontSize: 13, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                <RefreshCw size={14} />
                Refresh
              </Button>
            </Card>

            {/* Quick Actions */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <Card style={{ padding: 14, cursor: 'pointer', textAlign: 'center' }} onClick={() => setTab('send')}>
                <Send size={22} style={{ marginBottom: 4, color: 'var(--color-accent)' }} />
                <div style={{ fontSize: 13, fontWeight: 500 }}>Send</div>
              </Card>
              <Card style={{ padding: 14, cursor: 'pointer', textAlign: 'center' }} onClick={() => setShowQrScanner(true)}>
                <QrCode size={22} style={{ marginBottom: 4, color: 'var(--color-accent)' }} />
                <div style={{ fontSize: 13, fontWeight: 500 }}>Scan QR</div>
              </Card>
            </div>

            {/* NEAR Balance */}
            <Card style={s.card}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <div style={{ width: 32, height: 32, borderRadius: '50%', background: 'linear-gradient(135deg, #00c08b, #009688)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                  <span style={{ color: 'white', fontSize: 14, fontWeight: 700, fontFamily: 'var(--font-display)' }}>N</span>
                </div>
                <div style={{ flex: 1 }}>
                  <div style={{ fontSize: 14, fontWeight: 600 }}>NEAR</div>
                  <div style={{ ...s.mono, fontSize: 11 }}>
                    {w?.nearAccountId || '—'}
                  </div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: 16, fontWeight: 600 }}>
                    {wallet.nearBalance !== null ? formatNear(wallet.nearBalance) : '—'}
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>NEAR</div>
                </div>
              </div>
            </Card>

            {/* SOL Balance (compact) */}
            <Card style={s.card}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <div style={{ width: 32, height: 32, borderRadius: '50%', background: 'linear-gradient(135deg, #a578ff, #6b3fa0)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                  <svg width="14" height="14" viewBox="0 0 32 32"><path d="M4 22h18l4-4H8zm24-8H10l-4 4h18z" fill="white"/></svg>
                </div>
                <div style={{ flex: 1 }}>
                  <div style={{ fontSize: 14, fontWeight: 600 }}>Solana</div>
                  <div style={{ ...s.mono, fontSize: 11 }}>
                    {wallet.solAddress ? shorten(wallet.solAddress, 6, 6) : 'Not loaded'}
                  </div>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <div style={{ fontSize: 16, fontWeight: 600 }}>
                    {wallet.solBalance !== null ? (Number(wallet.solBalance) / 1e9).toFixed(4) : '—'}
                  </div>
                  <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)' }}>SOL</div>
                </div>
              </div>
              {!wallet.solAddress && (
                <Button variant="secondary" fullWidth onClick={handleLoadSol} disabled={wallet.loading} style={{ marginTop: 10, fontSize: 12 }}>
                  Load SOL
                </Button>
              )}
            </Card>
          </div>
        )}

        {/* ─── SEND TAB ──────────────────────────────────── */}
        {tab === 'send' && (
          <div className="animate-fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Chain selector */}
            <div style={{ display: 'flex', gap: 0, borderRadius: 10, overflow: 'hidden', border: '1px solid var(--color-border)' }}>
              {(['near', 'eth', 'sol'] as const).map(chain => (
                <button
                  key={chain}
                  onClick={() => setSendChain(chain)}
                  style={{
                    flex: 1, padding: '10px 0', border: 'none', cursor: 'pointer',
                    fontFamily: 'var(--font-display)', fontSize: 14, fontWeight: 600,
                    display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6,
                    background: sendChain === chain ? 'var(--color-accent)' : 'transparent',
                    color: sendChain === chain ? '#000' : 'var(--color-text-secondary)',
                    transition: 'all var(--transition-fast)',
                  }}
                >
                  {chain === 'near' ? 'Ⓝ NEAR' : chain === 'eth' ? (
                    <><svg width="12" height="16" viewBox="0 0 10 14"><path d="M5 0l5 7.5L5 11 0 7.5z" fill="currentColor"/><path d="M5 11l5-3.5L5 14 0 7.5z" fill="currentColor" opacity=".6"/></svg> ETH</>
                  ) : (
                    <><svg width="12" height="12" viewBox="0 0 32 32"><path d="M4 22h18l4-4H8zm24-8H10l-4 4h18z" fill="currentColor"/></svg> SOL</>
                  )}
                </button>
              ))}
            </div>

            {sendChain === 'near' ? (
              <Card style={s.card}>
                <div style={{ ...s.sectionTitle, marginBottom: 12 }}>Send NEAR</div>
                <div style={{ fontSize: 28, fontWeight: 700, marginBottom: 12, textAlign: 'center' }}>
                  {wallet.nearBalance !== null && wallet.nearBalance !== undefined ? (Number(wallet.nearBalance) / 1e24).toFixed(4) : '...'} <span style={{ fontSize: 14, color: 'var(--color-text-secondary)' }}>NEAR</span>
                </div>
                <Input placeholder="Recipient (.testnet / .near)" value={nearSendTo} onChange={(e) => setNearSendTo(e.target.value)} style={{ marginBottom: 8 }} />
                <Input placeholder="Amount (NEAR)" value={nearSendAmount} onChange={(e) => setNearSendAmount(e.target.value)} type="number" step="0.001" style={{ marginBottom: 12 }} />
                <Button fullWidth loading={wallet.loading} disabled={wallet.loading || !nearSendTo || !nearSendAmount} onClick={handleSendNear} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                  <ArrowUpRight size={16} />
                  Send NEAR
                </Button>
              </Card>
            ) : sendChain === 'eth' ? (
              <Card style={s.card}>
                <div style={{ ...s.sectionTitle, marginBottom: 12 }}>Send Ethereum</div>
                <div style={{ fontSize: 28, fontWeight: 700, marginBottom: 12, textAlign: 'center' }}>
                  {ethBalance !== null ? formatEthBalance(ethBalance) : '...'} <span style={{ fontSize: 14, color: 'var(--color-text-secondary)' }}>ETH</span>
                </div>
                <Input placeholder="Recipient (0x...)" value={sendTo} onChange={(e) => setSendTo(e.target.value)} style={{ marginBottom: 8 }} />
                <Input placeholder="Amount (ETH)" value={sendAmount} onChange={(e) => setSendAmount(e.target.value)} type="number" step="0.0001" style={{ marginBottom: 12 }} />
                <Button fullWidth loading={wallet.loading} disabled={wallet.loading || !sendTo || !sendAmount} onClick={handleSendEth} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                  <ArrowUpRight size={16} />
                  Send with FaceID
                </Button>
              </Card>
            ) : (
              <Card style={s.card}>
                <div style={{ ...s.sectionTitle, marginBottom: 12 }}>Send Solana</div>
                {wallet.solAddress ? (
                  <>
                    <div style={{ fontSize: 28, fontWeight: 700, marginBottom: 12, textAlign: 'center' }}>
                      {wallet.solBalance !== null ? (Number(wallet.solBalance) / 1e9).toFixed(4) : '...'} <span style={{ fontSize: 14, color: 'var(--color-text-secondary)' }}>SOL</span>
                    </div>
                    <Input placeholder="Recipient (Solana address)" value={solSendTo} onChange={(e) => setSolSendTo(e.target.value)} style={{ marginBottom: 8 }} />
                    <Input placeholder="Amount (SOL)" value={solSendAmount} onChange={(e) => setSolSendAmount(e.target.value)} type="number" step="0.001" style={{ marginBottom: 12 }} />
                    <Button fullWidth loading={wallet.loading} disabled={wallet.loading || !solSendTo || !solSendAmount} onClick={handleSendSol} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                      <ArrowUpRight size={16} />
                      Send SOL
                    </Button>
                  </>
                ) : (
                  <div style={{ textAlign: 'center' }}>
                    <p style={{ fontSize: 13, color: 'var(--color-text-secondary)', marginBottom: 12 }}>Load your SOL address first</p>
                    <Button variant="secondary" fullWidth onClick={handleLoadSol} loading={wallet.loading}>Load SOL Address</Button>
                  </div>
                )}
              </Card>
            )}
          </div>
        )}

        {/* ─── KEYS TAB (Nostr + Session Keys) ───────────── */}
        {tab === 'nostr' && (
          <div className="animate-fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* Nostr Identity */}
            <Card style={s.card}>
              <div style={{ ...s.sectionTitle, display: 'flex', alignItems: 'center', gap: 6 }}>
                <KeyRound size={14} />
                Nostr Identity
              </div>
              {wallet.npub ? (
                <>
                  <div style={{ ...s.mono, wordBreak: 'break-all', marginBottom: 10, padding: '6px 10px', background: 'rgba(0,0,0,0.3)', borderRadius: 8, fontSize: 11 }}>
                    {wallet.npub}
                  </div>
      {bunkerRunning ? (
                    <Button variant="danger" fullWidth onClick={handleStopBunker} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                      <StopCircle size={14} />
                      Stop Bunker
                    </Button>
                  ) : (
                    <Button variant="secondary" fullWidth onClick={handleStartBunker} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                      <Play size={14} />
                      Start Bunker
                    </Button>
                  )}
                  {bunkerRunning && wallet.npub && (
                    <div style={{ marginTop: 10, fontSize: 11, color: '#f59e0b' }}>
                      ⚡ Bunker listening — agents send requests to THIS npub:
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, margin: '6px 0' }}>
                        <div style={{ ...s.mono, wordBreak: 'break-all', flex: 1, padding: '6px 10px', background: 'rgba(245,158,11,0.1)', borderRadius: 8 }}>
                          {wallet.npub}
                        </div>
                        <Button variant="secondary" style={{ whiteSpace: 'nowrap' }} onClick={() => navigator.clipboard.writeText(wallet.npub || '')}>
                          Copy
                        </Button>
                      </div>
                      <AgentAccessPanel />
                      <CloudBunkerPanel wallet={wallet} bunkerRunning={bunkerRunning} />
                    </div>
                  )}
                  {wallet.bunkerPending.map((p: any) => (
                    <div key={p.id} style={{ marginTop: 10, padding: 10, border: '1px solid #f59e0b', borderRadius: 8, background: 'rgba(245,158,11,0.08)' }}>
                      <div style={{ fontSize: 11, fontWeight: 700, color: '#f59e0b', marginBottom: 6 }}>⚡ {p.method} — agent request</div>
                      {(p.summary ?? []).map((line: string, i: number) => (
                        <div key={i} style={{ ...s.mono, fontSize: 11, marginBottom: 4, wordBreak: 'break-all' }}>{line}</div>
                      ))}
                      <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                        <Button variant="primary" fullWidth onClick={() => wallet.bunkerApprove(p.id)}>
                          Approve
                        </Button>
                        <Button variant="danger" fullWidth onClick={() => wallet.bunkerDeny(p.id)}>
                          Deny
                        </Button>
                      </div>
                    </div>
                  ))}
                </>
              ) : (
                <Button fullWidth onClick={handleDeriveNostr} loading={wallet.loading} style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                  <KeyRound size={14} />
                  Derive Nostr Key
                </Button>
              )}
            </Card>

            {/* Session Keys */}
            <Card style={s.card}>
              <div style={{ ...s.sectionTitle, display: 'flex', alignItems: 'center', gap: 6 }}>
                <Shield size={14} />
                Session Keys
              </div>
              <p style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 10 }}>Skip FaceID for faster signing</p>

              {wallet.sessionKeys && Object.keys(wallet.sessionKeys).length > 0 && (
                <div style={{ marginBottom: 10 }}>
                  {Object.entries(wallet.sessionKeys).map(([id, key]: [string, any]) => {
                    const expiresAt = Number(key.expires_at) / 1e6;
                    const isExpired = Date.now() > expiresAt;
                    return (
                      <div key={id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid var(--color-border)' }}>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ fontSize: 12, fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{id}</div>
                          <div style={{ fontSize: 10, color: isExpired ? 'var(--color-danger)' : 'var(--color-text-tertiary)', marginTop: 2 }}>
                            {isExpired ? 'Expired' : `Exp. ${new Date(expiresAt).toLocaleDateString()}`}
                          </div>
                        </div>
                        <button onClick={() => handleRevokeSession(id)} disabled={sessionLoading} style={{ background: 'var(--color-danger-muted)', border: 'none', borderRadius: 6, padding: '4px 10px', color: 'var(--color-danger)', fontSize: 11, cursor: 'pointer', fontFamily: 'var(--font-display)', display: 'flex', alignItems: 'center', gap: 4 }}>
                          <XCircle size={12} />
                          Revoke
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}

              {wallet.sessionKeys && Object.keys(wallet.sessionKeys).length === 0 && (
                <p style={{ fontSize: 12, color: 'var(--color-text-tertiary)', marginBottom: 10 }}>No active session keys</p>
              )}

              <div style={{ display: 'flex', gap: 8 }}>
                <Button variant="secondary" onClick={handleLoadSessionKeys} disabled={sessionLoading} style={{ flex: 1, fontSize: 12, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 4 }}>
                  <RefreshCw size={12} />
                  {wallet.sessionKeys ? 'Refresh' : 'Load'}
                </Button>
                <Button onClick={handleCreateSession} disabled={sessionLoading} loading={sessionLoading} style={{ flex: 1, fontSize: 12, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 4 }}>
                  <Plus size={12} />
                  Create
                </Button>
              </div>

              {wallet.sessionKeys && Object.keys(wallet.sessionKeys).length > 0 && (
                <Button variant="danger" fullWidth style={{ marginTop: 8, fontSize: 12 }} disabled={sessionLoading}
                  onClick={async () => {
                    if (!wallet.sessionKeys || !confirm(`Revoke all ${Object.keys(wallet.sessionKeys!).length} keys?`)) return;
                    setSessionLoading(true);
                    try { await wallet.revokeAllSessionKeys(); await handleLoadSessionKeys(); }
                    catch (err: any) { wallet.addLog(`Revoke all error: ${err.message}`); }
                    finally { setSessionLoading(false); }
                  }}>
                  Revoke All
                </Button>
              )}
            </Card>

            {/* Backup Passkey */}
            <Card style={s.card}>
              <div style={{ ...s.sectionTitle, display: 'flex', alignItems: 'center', gap: 6 }}>
                <Shield size={14} />
                Backup Passkey
              </div>
              {backupKey ? (
                <>
                  <div style={{ padding: '6px 10px', background: 'rgba(16,185,129,0.1)', border: '1px solid var(--color-accent)', borderRadius: 8, fontSize: 12, color: 'var(--color-accent)', marginBottom: 10, display: 'flex', alignItems: 'center', gap: 6 }}>
                    <CheckCircle2 size={14} />
                    Backup registered
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <Button variant="secondary" onClick={handleTestBackup} disabled={backupLoading} loading={backupLoading} style={{ flex: 1, fontSize: 12 }}>Test</Button>
                    <Button variant="danger" onClick={handleRemoveBackup} disabled={backupLoading} style={{ flex: 1, fontSize: 12 }}>Remove</Button>
                  </div>
                </>
              ) : (
                <Button fullWidth onClick={handleAddBackup} loading={backupLoading} disabled={backupLoading} style={{ fontSize: 13, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                  <Plus size={14} />
                  Add Backup Passkey
                </Button>
              )}
            </Card>
          </div>
        )}

        {/* ─── SETTINGS TAB ──────────────────────────────── */}
        {tab === 'settings' && (
          <div className="animate-fade-in" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <Card style={s.card}>
              <div style={{ ...s.sectionTitle, display: 'flex', alignItems: 'center', gap: 6 }}>
                <Wallet size={14} />
                Wallet Info
              </div>
              <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', lineHeight: 2 }}>
                <div><span style={{ opacity: 0.5 }}>Account</span> {w?.nearAccountId}</div>
                <div><span style={{ opacity: 0.5 }}>ETH</span> <span style={s.mono}>{w?.ethAddress ? shorten(w.ethAddress, 12, 8) : '—'}</span></div>
                <div><span style={{ opacity: 0.5 }}>SOL</span> <span style={s.mono}>{wallet.solAddress ? shorten(wallet.solAddress, 8, 8) : '—'}</span></div>
                <div><span style={{ opacity: 0.5 }}>Passkey</span> <span style={s.mono}>{w?.credentialId?.slice(0, 16)}...</span></div>
                <div><span style={{ opacity: 0.5 }}>Path</span> {w?.path}</div>
                <div><span style={{ opacity: 0.5 }}>MPC</span> <span style={s.mono}>{MPC_CONTRACT}</span></div>
              </div>
            </Card>

            <Card style={s.card}>
              <div style={s.sectionTitle}>Actions</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <Button variant="secondary" fullWidth onClick={() => setShowQrScanner(true)} style={{ fontSize: 13, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6 }}>
                  <ScanLine size={14} />
                  Scan QR to Pay
                </Button>
                <Button variant="danger" fullWidth onClick={wallet.logout} style={{ fontSize: 13 }}>
                  Logout
                </Button>
              </div>
            </Card>

            {/* Logs (collapsible) */}
            <Card style={{ ...s.card, cursor: 'pointer' }} onClick={() => setShowLogs(!showLogs)}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ ...s.sectionTitle, marginBottom: 0, display: 'flex', alignItems: 'center', gap: 6 }}>
                  Logs ({wallet.log.length})
                </span>
                {showLogs ? <ChevronUp size={16} style={{ color: 'var(--color-text-tertiary)' }} /> : <ChevronDown size={16} style={{ color: 'var(--color-text-tertiary)' }} />}
              </div>
            </Card>
            {showLogs && <LogPanel logs={wallet.log} />}
          </div>
        )}
      </div>

      {/* ─── Bottom Tab Bar ──────────────────────────────── */}
      <div className="app-tabbar">
        {TABS.map(t => (
          <button key={t.id} className={`tab-item ${tab === t.id ? 'active' : ''}`} onClick={() => setTab(t.id)}>
            <span className="tab-icon">{t.icon}</span>
            <span>{t.label}</span>
          </button>
        ))}
      </div>

      {/* ─── QR Scanner Modal ────────────────────────────── */}
      <Modal open={showQrScanner} onClose={() => setShowQrScanner(false)} title="Scan QR Code">
        <Scanner
          onScan={handleQrScan}
          onError={handleQrError}
          styles={{ container: { width: '100%', maxWidth: 400, borderRadius: 12, overflow: 'hidden' } }}
        />
        <p style={{ marginTop: 14, fontSize: 13, color: 'var(--color-text-secondary)', textAlign: 'center', lineHeight: 1.5 }}>
          Point camera at a <code style={{ fontSize: 12, color: 'var(--color-accent)' }}>nearpasskey://</code>, <code style={{ fontSize: 12, color: 'var(--color-accent)' }}>passkey://</code>, or <code style={{ fontSize: 12, color: 'var(--color-accent)' }}>nostrconnect://</code> QR code, or a plain ETH/SOL address
        </p>
      </Modal>

      {/* Toast */}
      <Toast toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
};
