import React, { createContext, useContext, useState, useCallback, useEffect, useRef } from 'react';
import { uiLog } from '../lib/uilog';
import type { WalletState, Screen } from '../lib/types';
import {
  type Request as Nep667Request,
  encodeRequest, deriveWalletIdFromRawId,
  compressSec1, requestChallenge, ownerPayload, sendExternalCall,
  assertExecuted, nextNonce, expiryHeight, accountBalance, provisionWallet, viewJson,
  lispSpendIntent, lispChallenge, lispSpendArgs, lispNonce,
  lispExternalIntent, lispExternalSpendArgs, submitLispExternalSpend,
  lispUniversalProfile, walletInstallState, submitUniversalLispSpend, fromBase64, toBase64,
  RpcRefusal,
  Role, NETWORK, WALLET_CODE_HASH, ACCOUNT_SUFFIX,
} from '../lib/nep667.js';
import {
  createPasskey,
  signWithPasskey,
  borshRequestMessageWithDAG,
  borshRequestMessageWithOps,
  computeChallenge,
  buildProof,
  checkAccountAvailable,
  getEthNonce,
  getEthGasPrice,
  buildEthTx,
  assembleSignedEthTx,
  broadcastEthTx,
  buildMpcSignArgs,
  buildMpcSignArgsEdDSA,
  deriveSolAddress,
  getSolRecentBlockhash,
  buildSolTransferMessage,
  assembleSignedSolTx,
  broadcastSolTx,
  generateSessionKeyPair,
  getSessionKeys as fetchSessionKeys,
  saveSessionKey,
  loadSessionKey,
  saveWalletState,
  loadWalletState,
  clearWalletState,
  saveCredentialMapping,
  lookupCredential,
  submitViaRelay,
  buildExecuteSignedArgs,
  buildSessionOpArgs,
  base64ToUint8,
  uint8ToBase64,
  CHAIN_ID,
  generateSecureNonce,
} from '../lib';

// ─── Context Type ────────────────────────────────────────────

interface WalletContextValue {
  wallet: WalletState | null;
  screen: Screen;
  navigate: (s: Screen) => void;
  loading: boolean;
  log: string[];
  addLog: (msg: string) => void;
  ethBalance: bigint | null;
  nearBalance: bigint | null;
  needAccountId: boolean;
  needProvisionToken: boolean;
  setNeedProvisionToken: (v: boolean) => void;
  login: () => Promise<void>;
  restoreFromAssertion: (assertion: PublicKeyCredential) => Promise<void>;
  completeLoginWithAccountId: (accountId: string) => Promise<void>;
  createWallet: (name: string, accountType: 'root' | 'sub' | 'universal') => Promise<void>;
  sendEth: (to: string, amount: string) => Promise<void>;
  sendSol: (to: string, amount: string) => Promise<void>;
  sendNear: (receiverId: string, amountYocto: string) => Promise<void>;
  sendNearTransaction: (receiverId: string, actions: any[]) => Promise<{ tx_hash: string }>;
  deriveSolAddress: () => Promise<void>;
  deriveNostr: () => Promise<void>;
  checkAccountAvailable: (name: string) => Promise<boolean | null>;
  refreshBalance: () => Promise<void>;
  createSessionKey: () => Promise<void>;
  registerExternalSessionKey: (sessionKeyId: string, publicKey: string) => Promise<any>;
  cloudExecuteNear: (actions: any[]) => Promise<{ tx_hash: string }>;
  cloudSignResolve: (msg: string) => { pub_hex: string; sig_hex: string } | null;
  cloudExecuteOps: (ops: any[]) => Promise<{ tx_hash: string }>;
  revokeSessionKey: (id: string) => Promise<void>;
  revokeAllSessionKeys: () => Promise<void>;
  getSessionKeys: () => Promise<void>;
  addBackupKey: () => Promise<void>;
  removeBackupKey: () => Promise<void>;
  testBackupKey: () => Promise<void>;
  getBackupKey: () => Promise<void>;
  solAddress: string | null;
  solBalance: bigint | null;
  npub: string | null;
  sessionKeys: Record<string, any> | null;
  connectParams: { relay: string; session: string } | null;
  setConnectParams: (p: { relay: string; session: string } | null) => void;
  startBunker: (relays?: string[]) => Promise<void>;
  stopBunker: () => void;
  bunkerPending: any[];
  bunkerRunning: boolean;
  bunkerApprove: (pendingId: string) => void;
  bunkerDeny: (pendingId: string) => void;
  logout: () => void;
  // Exposed for ConnectScreen session key registration
  buildSessionOpArgs: typeof buildSessionOpArgs;
  borshRequestMessageWithOps: typeof borshRequestMessageWithOps;
  computeChallenge: typeof computeChallenge;
  signWithPasskey: typeof signWithPasskey;
  buildProof: typeof buildProof;
  submitViaRelay: typeof submitViaRelay;
}

const WalletContext = createContext<WalletContextValue | null>(null);

export function useWallet(): WalletContextValue {
  const ctx = useContext(WalletContext);
  if (!ctx) throw new Error('useWallet must be used within WalletProvider');
  return ctx;
}

// ─── Helpers ─────────────────────────────────────────────────

// ─── Provider ────────────────────────────────────────────────

export function WalletProvider({ children }: { children: React.ReactNode }) {
  const [wallet, setWallet] = useState<WalletState | null>(null);
  const [screen, setScreen] = useState<Screen>('welcome');
  const [loading, setLoading] = useState(false);
  const [log, setLog] = useState<string[]>([]);
  const [ethBalance, setEthBalance] = useState<bigint | null>(null);
  const [nearBalance, setNearBalance] = useState<bigint | null>(null);
  const [needAccountId, setNeedAccountId] = useState(false);
  const [needProvisionToken, setNeedProvisionToken] = useState(false);
  const [solAddress, _setSolAddress] = useState<string | null>(null);
  const [_solBalance, _setSolBalance] = useState<bigint | null>(null);
  const [sessionKeys, _setSessionKeys] = useState<Record<string, any> | null>(null);
  const [backupKey, _setBackupKey] = useState<string | null>(null);
  const [npub, _setNpub] = useState<string | null>(null);
  const [connectParams, setConnectParams] = useState<{ relay: string; session: string } | null>(null);

  // Pending credential for login flow
  const pendingCred = useRef<{ id: string; rawIdBase64: string } | null>(null);

  const addLog = useCallback((msg: string) => {
    const ts = new Date().toLocaleTimeString();
    setLog(prev => [...prev.slice(-80), `[${ts}] ${msg}`]);
  }, []);

  const navigate = useCallback((s: Screen) => setScreen(s), []);

  // ─── Restore on mount ──
  useEffect(() => {
    const saved = loadWalletState();
    // Only NEP-667 wallets restore a session — every send lane here targets a
    // NEP-667 contract, and an MPC-era saved state would land on a dashboard
    // that cannot send.
    if (saved?.nearAccountId?.startsWith('0u')) {
      setWallet(saved);
      setScreen('dashboard');
      // Refresh balance
      accountBalance(saved.nearAccountId)
        .then(b => setNearBalance(b))
        .catch(() => {});
      // Check for pending deep-link connect (mobile: user had to login first)
      try {
        const pending = sessionStorage.getItem('pending_connect');
        if (pending) {
          sessionStorage.removeItem('pending_connect');
          const { relay, session } = JSON.parse(pending);
          setConnectParams({ relay, session });
          setScreen('connect');
          addLog(`Resumed pending connect to ${relay}`);
        }
      } catch {}
    }
    // Check URL params for passkey:// URI
    const params = new URLSearchParams(window.location.search);
    const uri = params.get('uri');
    if (uri) {
      addLog(`Found URI param: ${uri.slice(0, 40)}...`);
    }
  }, [addLog]);

  // ─── Refresh Balances ──
  const refreshBalance = useCallback(async () => {
    const accountId = wallet?.nearAccountId;
    if (accountId) {
      await accountBalance(accountId)
        .then(b => setNearBalance(b))
        .catch((err: any) => addLog(`NEAR balance failed: ${err.message}`));
    }
  }, [wallet?.nearAccountId, addLog]);

  // ─── Create Wallet (passkey owner + browser agent key; NEP-655 universal or
  //     NEP-667 named lane) ──
  const handleCreateWallet = useCallback(async (walletName: string, accountType: 'root' | 'sub' | 'universal') => {
    if (!walletName || walletName.length < 2) return;
    setScreen('creating');
    setLoading(true);
    addLog('Creating NEP-667 passkey wallet...');

    try {
      // Step 1: FaceID ceremony — P-256 credential on this origin
      addLog('Requesting FaceID / fingerprint...');
      const passkey = await createPasskey(walletName);
      addLog(`Passkey created! ID: ${passkey.id.slice(0, 16)}...`);

      // Step 2: browser agent key — NON-EXTRACTABLE ed25519, lives in IndexedDB
      addLog('Generating session agent key...');
      const agentKp = await generateSessionKeyPair();
      addLog(`Agent key: ${agentKp.publicKey.slice(0, 24)}...`);

      // Step 3: owner key + wallet id.
      const ownerSec1 = compressSec1(passkey.publicKey.raw);
      const rpId = window.location.hostname;

      // NEP-655 UNIVERSAL lane — server-free creation. The wallet id is
      // derived from the passkey itself (state init → sha3_256), so nobody has
      // to mint anything: the wallet "exists" deterministically the moment the
      // passkey does, and the FIRST SEND installs it on-chain. The smart
      // contract effectively creates the wallet — no provision service at all.
      if (accountType === 'universal') {
        const { stateInit, accountId } = lispUniversalProfile(ownerSec1);
        addLog(`Wallet id: ${accountId}`);
        addLog('Deterministic wallet — derived from your passkey, no server, no mint.');

        await saveSessionKey('agent', agentKp, accountId);
        const walletState: WalletState = {
          nearAccountId: accountId,
          ethAddress: '',
          credentialId: passkey.id,
          credentialRawId: uint8ToBase64(passkey.rawId),
          credentialRawIdUint8: passkey.rawId,
          derivedKey: '',
          path: 'nep667',
          universalStateInit: toBase64(stateInit),
        };
        setWallet(walletState);
        saveWalletState(walletState);
        saveCredentialMapping(passkey.id, accountId, uint8ToBase64(passkey.rawId));
        addLog('Wallet saved! Send 0.05 N to it from anywhere to activate — your first send installs it automatically.');
        setScreen('dashboard');
        return;
      }

      // NAMED lane: "<name>.testnet", minted faucet-free via the registrar
      // contract by the funded pocket. The name rides the credential's
      // userHandle (createPasskey embeds it), so login recovers it on any
      // device — no storage, no typed-id prompt.
      const fullId = `${walletName}.${ACCOUNT_SUFFIX}`;
      addLog(`Wallet id: ${fullId}`);

      // Step 4: provision on-chain via the funded pocket
      addLog('Provisioning wallet on-chain (create + fund)...');
      const prov = await provisionWallet(fullId, {
        rawId: passkey.rawId,
        rpId,
        ownerSec1,
        codeHash: WALLET_CODE_HASH,
        name: walletName,
      });
      addLog(`Provisioned! fund tx: ${String(prov.fund_tx).slice(0, 18)}...`);

      // Step 5: persist agent key under the wallet id
      await saveSessionKey('agent', agentKp, fullId);

      const walletState: WalletState = {
        nearAccountId: fullId,
        ethAddress: '',
        credentialId: passkey.id,
        credentialRawId: uint8ToBase64(passkey.rawId),
        credentialRawIdUint8: passkey.rawId,
        derivedKey: '',
        path: 'nep667',
      };
      setWallet(walletState);
      saveWalletState(walletState);
      saveCredentialMapping(passkey.id, fullId, uint8ToBase64(passkey.rawId));
      addLog('Wallet saved!');

      // Fresh fetch with the new id — refreshBalance still closes over the
      // pre-setWallet render here and would fetch nothing.
      await accountBalance(fullId)
        .then(b => setNearBalance(b))
        .catch((err: any) => addLog(`NEAR balance failed: ${err.message}`));
      addLog('Wallet ready!');
      setScreen('dashboard');
    } catch (err: any) {
      addLog(`ERROR: ${err.message}`);
      if (/unauthorized/i.test(String(err.message))) {
        setNeedProvisionToken(true);
        addLog('Provision token required — paste it below and create again.');
      }
      console.error(err);
      setScreen('naming');
    } finally {
      setLoading(false);
    }
  }, [addLog]);

  // ─── Restore a wallet from a passkey assertion (modal or conditional UI) ──
  // Wallet-id resolution order, cheapest and most stateless first:
  //   1. userHandle — backup credentials embed the full "0u…" id
  //   2. rawId derivation — "0v…" wallets recompute the id from the assertion
  //   3. credential map / saved state — device-local (same-device legacy)
  //   4. typed-id prompt — last resort for legacy wallets on new devices
  const restoreFromAssertion = useCallback(async (pkAssertion: PublicKeyCredential) => {
    const credentialId = pkAssertion.id as string;
    const credentialRawId = new Uint8Array(pkAssertion.rawId);
    addLog(`Passkey authenticated: ${credentialId.slice(0, 16)}...`);

    // Switch to login screen so user sees progress
    setScreen('login');

    let accountId: string | null = null;
    const resp = pkAssertion.response as AuthenticatorAssertionResponse;
    if (resp.userHandle && resp.userHandle.byteLength > 0) {
      accountId = new TextDecoder().decode(resp.userHandle);
      // Accept ANY plausible account id: '0u…' (legacy backups) or a named
      // '<name>.testnet' wallet (current). Hash-derivation fallback covers
      // legacy 0v wallets whose handle wasn't the id.
      if (!accountId.startsWith('0u') && !/^[a-z0-9_-]{2,32}\.(testnet|near)$/.test(accountId)) accountId = null;
    }

    // Fallback: rawId derivation — new wallets ("0v…") are stateless.
    // Chain account = "<derived>.<suffix>" (bare id is not registrable on testnet).
    if (!accountId) {
      const derived = deriveWalletIdFromRawId(credentialRawId, window.location.hostname);
      try {
        // Full chain id already (bare + creator NS) — do NOT append ACCOUNT_SUFFIX.
        const fullId = derived;
        await accountBalance(fullId);
        accountId = fullId;
        addLog('RawId-derived wallet id — stateless login.');
      } catch { /* not a 0v wallet — fall through */ }
    }

    // Fallback: credential mapping
    if (!accountId) {
      const mapped = lookupCredential(credentialId);
      if (mapped) {
        accountId = mapped.accountId;
        addLog(`Restored from credential map: ${accountId}`);
      }
    }

    // Fallback: saved wallet state
    if (!accountId) {
      const saved = loadWalletState();
      if (saved?.nearAccountId?.startsWith('0u') || saved?.nearAccountId?.startsWith('0v')) {
        accountId = saved.nearAccountId;
      }
    }

    if (!accountId) {
      addLog('New passkey detected. Enter your wallet id.');
      setNeedAccountId(true);
      setScreen('welcome');
      pendingCred.current = { id: credentialId, rawIdBase64: uint8ToBase64(credentialRawId) };
      setLoading(false);
      return;
    }

    addLog(`Wallet: ${accountId}`);

      // Verify the wallet exists on-chain and take the balance from the same
      // call — the old code checked existence, then fetched the balance again.
      let balance: bigint;
      try {
        balance = await accountBalance(accountId);
      } catch (e) {
        // A rate-limited RPC is NOT a missing wallet — saying so sent a real
        // 0.15 N wallet's owner chasing a phantom (2026-12-29, 0vjgt4gck…).
        if (e instanceof RpcRefusal) throw new Error(`RPC rate-limited — couldn't check ${accountId}. Wait a minute and retry; the wallet is probably fine.`);
        throw new Error(`No wallet found at ${accountId}`);
      }

      const walletState: WalletState = {
        nearAccountId: accountId,
        ethAddress: '',
        credentialId,
        credentialRawId: uint8ToBase64(credentialRawId),
        credentialRawIdUint8: credentialRawId,
        derivedKey: '',
        path: 'nep667',
      };
      setWallet(walletState);
      saveWalletState(walletState);
      addLog('Wallet restored!');

      // Agent key check — non-fatal if lost (owner lane still works)
      const agentKey = await loadSessionKey('agent', accountId);
      if (agentKey?.privateKey && !agentKey.needsMigration) {
        addLog('Session agent key available — fast lane enabled.');
      } else {
        addLog('⚠ agent key missing on this device — owner lane (Face ID) only.');
      }

      setNearBalance(balance);
      setScreen('dashboard');
  }, [addLog]);

  // ─── Login (NEP-667: passkey presence → restore deterministic wallet) ──
  const handleLogin = useCallback(async () => {
    setLoading(true);
    setNeedAccountId(false);
    addLog('Looking up passkeys...');

    try {
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          userVerification: 'required',
          timeout: 60000,
        },
      });

      if (!assertion) throw new Error('No credential returned');
      await restoreFromAssertion(assertion as PublicKeyCredential);
    } catch (err: any) {
      addLog(`Login ERROR: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [restoreFromAssertion, addLog]);

  // ─── Complete Login with Account ID (typed wallet id for an unknown passkey) ──
  const handleCompleteLogin = useCallback(async (loginAccountId: string) => {
    if (!loginAccountId || loginAccountId.length < 3) return;
    // Accept bare 0u…/0v… ids — chain account is "<id>.<suffix>".
    let typed = loginAccountId.trim();
    if ((typed.startsWith('0u') || typed.startsWith('0v')) && !typed.includes('.')) {
      typed = `${typed}.${ACCOUNT_SUFFIX}`;
    }
    if (!typed.startsWith('0u') && !typed.startsWith('0v')) {
      addLog('Not a NEP-667 wallet id (starts 0u… or 0v…) — this app cannot manage that account.');
      return;
    }
    setNeedAccountId(false);
    setLoading(true);
    setScreen('login');
    addLog(`Connecting to ${typed}...`);
    try {
      await accountBalance(typed);
      addLog('Wallet verified on-chain');

      // Save credential mapping
      if (pendingCred.current) {
        saveCredentialMapping(pendingCred.current.id, typed, pendingCred.current.rawIdBase64);
        addLog('Credential mapped — next login will be instant.');
      }

      const walletState: WalletState = {
        nearAccountId: typed,
        ethAddress: '',
        credentialId: pendingCred.current?.id || '',
        credentialRawId: pendingCred.current?.rawIdBase64 || '',
        credentialRawIdUint8: pendingCred.current?.rawIdBase64 ? base64ToUint8(pendingCred.current.rawIdBase64) : new Uint8Array(0),
        derivedKey: '',
        path: 'nep667',
      };
      setWallet(walletState);
      saveWalletState(walletState);
      // Fresh balance with the new id in hand — refreshBalance still closes over
      // the old wallet state here and would fetch nothing.
      await accountBalance(typed)
        .then(b => setNearBalance(b))
        .catch((err: any) => addLog(`NEAR balance failed: ${err.message}`));
      setScreen('dashboard');
    } catch (err: any) {
      addLog(`ERROR: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [addLog]);

  // ─── Send ETH ──
  const handleSendEth = useCallback(async (to: string, amount: string) => {
    if (!to || !amount || !wallet) return;
    // Refuse before any screen or loading state flips: this handler's try only
    // covers the send itself, and a late throw would stick the spinner on.
    if (!wallet.ethAddress) {
      addLog('ETH sends need the old MPC wallet — not supported on NEP-667 wallets yet');
      return;
    }
    setScreen('sending');
    setLoading(true);
    const accountId = wallet.nearAccountId;

    try {
      // Step 1: Get nonce + gas
      addLog('Fetching ETH nonce + gas prices...');
      const [nonce, gasData] = await Promise.all([
        getEthNonce(wallet.ethAddress),
        getEthGasPrice(),
      ]);
      addLog(`Nonce: ${nonce}, maxFee: ${Number(gasData.maxFeePerGas / 10n**9n)} gwei`);

      // Step 2: Build unsigned tx
      addLog('Building unsigned ETH transaction...');
      const valueWei = BigInt(Math.floor(parseFloat(amount) * 1e18));
      const { unsignedTxHex, txPayloadHash } = buildEthTx({
        nonce,
        maxFeePerGas: gasData.maxFeePerGas,
        maxPriorityFeePerGas: gasData.maxPriorityFeePerGas,
        to,
        valueWei,
        from: wallet.ethAddress,
      });

      // Step 3: Build MPC sign args
      const signArgsJson = buildMpcSignArgs(txPayloadHash, wallet.path || 'ethereum,1');
      const signArgsB64 = btoa(signArgsJson);

      // Step 4: Build w_execute_signed args
      const now = Math.floor(Date.now() / 1000);
      const createdAtTs = now - 30;
      const executeArgs = buildExecuteSignedArgs({
        accountId,
        signArgsB64,
        path: wallet.path || 'ethereum,1',
        created_at_ts: createdAtTs,
      });

      let mpcSig: any;

      // ─── Always use passkey + relay for ETH (MPC sign requires return_value parsing) ───
      {
        addLog('Computing challenge hash...');
        const borshBytes = borshRequestMessageWithDAG({
          signer_id: accountId,
          nonce: executeArgs.msg.nonce as number,
          created_at_ts: now - 30,
          signArgsJson,
        });
        const challenge = computeChallenge(borshBytes);

        addLog('Requesting passkey signature (FaceID)...');
        const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
        const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);

        addLog('Submitting to wallet contract via relay...');
        (executeArgs as any).proof = proof;
        const result = await submitViaRelay(JSON.stringify(executeArgs), accountId);

        if (result.status === 'Failure') {
          throw new Error(`Transaction failed: ${JSON.stringify(result).slice(0, 200)}`);
        }

        if (!(result as any).return_value?.big_r) {
          throw new Error('No MPC signature in response');
        }
        mpcSig = (result as any).return_value;
      }

      // Assemble signed tx
      addLog('Assembling signed ETH transaction...');
      const signedTxHex = assembleSignedEthTx(unsignedTxHex, mpcSig, wallet.ethAddress);

      // Broadcast
      addLog('Broadcasting to Ethereum...');
      const txHash = await broadcastEthTx(signedTxHex);
      addLog(`ETH tx broadcast! Hash: ${txHash}`);

      await refreshBalance();
      addLog('Send complete!');
    } catch (err: any) {
      addLog(`ERROR: ${err.message}`);
      console.error(err);
    } finally {
      setLoading(false);
      setScreen('dashboard');
    }
  }, [wallet, addLog, refreshBalance]);

  // ─── Send SOL ──
  const handleSendSol = useCallback(async (to: string, amount: string) => {
    if (!to || !amount || !wallet) return;
    // Same order as ETH: refuse before any screen or loading state flips. The
    // old guard sat after setLoading, behind this very check — unreachable.
    if (!solAddress) {
      addLog('SOL sends need the old MPC wallet — not supported on NEP-667 wallets yet');
      return;
    }
    setScreen('sending');
    setLoading(true);
    const accountId = wallet.nearAccountId;

    try {
      addLog('Fetching SOL blockhash...');
      const { blockhash } = await getSolRecentBlockhash();

      addLog('Building SOL transfer...');
      const lamports = BigInt(Math.floor(parseFloat(amount) * 1e9));
      const message = buildSolTransferMessage({ from: solAddress, to, lamports, recentBlockhash: blockhash });

      // Sign via MPC (EdDSA)
      addLog('Signing via MPC...');
      const signArgsJson = buildMpcSignArgsEdDSA(message, 'solana');
      const signArgsB64 = btoa(signArgsJson);

      const now = Math.floor(Date.now() / 1000);
      const createdAtTs = now - 30;
      const executeArgs = buildExecuteSignedArgs({
        accountId,
        signArgsB64,
        path: 'solana',
        created_at_ts: createdAtTs,
      });

      let returnValue: any;

      // ─── Always use passkey + relay for SOL (MPC sign requires return_value parsing) ───
      {
        addLog('Computing challenge hash...');
        const borshBytes = borshRequestMessageWithDAG({
          signer_id: accountId,
          nonce: executeArgs.msg.nonce as number,
          created_at_ts: now - 30,
          signArgsJson,
        });
        const challenge = computeChallenge(borshBytes);

        addLog('Requesting passkey signature...');
        const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
        const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);

        addLog('Submitting to MPC...');
        (executeArgs as any).proof = proof;
        const result = await submitViaRelay(JSON.stringify(executeArgs), accountId);

        if (result.status === 'Failure') {
          throw new Error(`MPC call failed: ${JSON.stringify(result).slice(0, 200)}`);
        }
        returnValue = (result as any).return_value;
      }

      if (!returnValue || returnValue.scheme !== 'Ed25519') {
        throw new Error(`Invalid MPC response: ${returnValue?.scheme || 'no return value'}`);
      }

      const sigHex = returnValue.signature;
      if (!sigHex) throw new Error('No signature in MPC response');

      const sigBytes = new Uint8Array(sigHex.length / 2 - 1);
      for (let i = 2; i < sigHex.length; i += 2) {
        sigBytes[(i - 2) / 2] = parseInt(sigHex.substr(i, 2), 16);
      }

      addLog('Assembling signed SOL transaction...');
      const signedTx = assembleSignedSolTx(message, sigBytes);

      addLog('Broadcasting to Solana...');
      const txSig = await broadcastSolTx(signedTx);
      addLog(`SOL tx sent: ${txSig.slice(0, 16)}...`);
    } catch (err: any) {
      addLog(`ERROR: ${err.message}`);
      console.error(err);
    } finally {
      setLoading(false);
      setScreen('dashboard');
    }
  }, [wallet, solAddress, addLog]);

  // ─── Send NEAR (simple transfer via session key) ───
  const handleSendNear = useCallback(async (receiverId: string, amountYocto: string) => {
    if (!wallet) return;
    setLoading(true);
    try {
      addLog(`Sending ${amountYocto} yoctoNEAR to ${receiverId}...`);
      await handleSendNearTransaction(receiverId, [
        { type: 'Transfer', params: { amount: amountYocto } },
      ]);
      addLog('NEAR transfer sent!');
      await refreshBalance();
    } catch (err: any) {
      addLog(`Send NEAR error: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet, addLog]);

  // ─── Send NEAR (npw-lisp owner lane: passkey signs the intent, pocket submits) ──
  const handleSendNearTransaction = useCallback(async (receiverId: string, actions: any[]): Promise<{ tx_hash: string }> => {
    if (!wallet) throw new Error('No wallet');
    const accountId = wallet.nearAccountId;
    if (wallet.path !== 'nep667') {
      throw new Error('NEAR sends work on passkey wallets only — this session is not one');
    }
    // The lisp contract v7 executes native transfers only (no action DAG) —
    // exactly one Transfer per call.
    const transfer = (actions || []).find((a: any) => a.type === 'Transfer' || a.action === 'transfer');
    if (!transfer) {
      throw new Error(`lisp wallet supports transfers only, got: ${JSON.stringify(actions).slice(0, 80)}`);
    }
    const amt = String(transfer.params?.amount || transfer.amount || transfer.deposit || '0');

    // Replay guard: the contract demands exactly stored nonce + 1. Universal
    // wallets (NEP-655) that are not yet installed have NO contract — their
    // nonce is the state-init default 0, so the first spend uses nonce 1 and
    // the same receipt installs the wallet (code + keys) before running it.
    const universalStateInit = wallet.universalStateInit
      ? fromBase64(wallet.universalStateInit)
      : null;
    const install = universalStateInit
      ? await walletInstallState(accountId)
      : ({ kind: 'initialized' } as const);
    const nonce = install.kind === 'uninitialized' ? 1n : (await lispNonce(accountId)) + 1n;
    // e-lane intent binds the WALLET's own account id (cross-wallet replay impossible).
    const intent = lispExternalIntent(nonce, receiverId, amt, accountId);
    const challenge = lispChallenge(intent);

    uiLog('signing with your passkey (Face ID)…');
    let passkeySig: Awaited<ReturnType<typeof signWithPasskey>>;
    try {
      passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
    } catch (e: any) {
      uiLog(`❌ Face ID prompt failed: ${String(e?.name ?? '')} ${String(e?.message ?? e).slice(0, 120)}`);
      throw e;
    }

    // NEP-667 external call: straight to an RPC node — no gas pocket, no
    // relayer. The wallet contract verifies the passkey and pays its own gas;
    // a refused call (bad sig/nonce/challenge) charges it nothing.
    addLog('Submitting as a NEP-667 external call — no relayer…');
    let txHash: string;
    try {
      if (install.kind === 'uninitialized' && universalStateInit) {
        // First send on an uninitialized universal wallet: the same external
        // call installs the wallet (state init) AND runs the verified spend.
        // ContractNotFound on the plain form proves nothing executed — safe
        // to resubmit with the install attached (no double-spend).
        addLog('First send — installing the wallet on-chain (state init)…');
        txHash = await submitUniversalLispSpend(accountId, lispExternalSpendArgs(accountId, nonce, receiverId, amt, passkeySig), universalStateInit);
      } else {
        txHash = await submitLispExternalSpend(accountId, lispExternalSpendArgs(accountId, nonce, receiverId, amt, passkeySig));
      }
    } catch (e) {
      const msg = String(e);
      if (universalStateInit && /no contract|ContractNotFound|MethodNotFound|has no contract/i.test(msg)) {
        // Probed 'unknown' (rate-limited) but the wallet is really uninstalled —
        // the failed call charged nothing and changed nothing, so install + spend now.
        addLog('Wallet not installed yet — retrying with state init…');
        txHash = await submitUniversalLispSpend(accountId, lispExternalSpendArgs(accountId, nonce, receiverId, amt, passkeySig), universalStateInit);
      } else {
      // Wallets still pinned to the v7 global contract have no __external_call.
      // Fall back to the pocket lane with the v2 (unbound) intent packaging.
      addLog(`external call refused (${String(e).slice(0, 90)}) — falling back to pocket submission…`);
      const fallbackIntent = lispSpendIntent(nonce, receiverId, amt);
      const fallbackChallenge = lispChallenge(fallbackIntent);
      const fallbackSig = await signWithPasskey(wallet.credentialRawIdUint8, fallbackChallenge);
      const result = await submitViaRelay(JSON.stringify(lispSpendArgs(accountId, nonce, receiverId, amt, fallbackSig)), accountId, 'w_execute_signed_wa');
      txHash = result.tx_hash;
      }
    }
    addLog(`Transaction executed: ${txHash.slice(0, 18)}...`);
    return { tx_hash: txHash };
  }, [wallet, addLog]);

  // ─── Derive Solana Address ──
  const handleDeriveSol = useCallback(async () => {
    if (!wallet?.nearAccountId) return;
    addLog('SOL addresses need the old MPC wallet — not supported on NEP-667 wallets yet');
  }, [wallet?.nearAccountId, addLog]);

  // ─── Derive Nostr Key ──
  const handleDeriveNostr = useCallback(async () => {
    if (!wallet?.nearAccountId) {
      addLog('No wallet loaded');
      return;
    }
    setLoading(true);
    addLog('Deriving Nostr pubkey...');
    if (wallet?.path === 'nep667') {
      addLog('Nostr derivation needs the old MPC wallet — not supported on NEP-667 wallets yet');
      setLoading(false);
      return;
    }
    try {
      const result = await deriveSolAddress(wallet.nearAccountId, 'nostr,1');
      _setNpub(result.solAddress);
      addLog(`Nostr npub: ${result.solAddress.slice(0, 16)}...`);
    } catch (err: any) {
      addLog(`Nostr derivation failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet?.nearAccountId, addLog]);

  // ─── Check Account Available ──
  const handleCheckAccount = useCallback(async (name: string): Promise<boolean | null> => {
    try {
      return await checkAccountAvailable(name);
    } catch {
      return null;
    }
  }, []);

  // ─── Session Keys ──
  const handleGetSessionKeys = useCallback(async () => {
    if (!wallet?.nearAccountId) return;
    try {
      const keys = await fetchSessionKeys(wallet.nearAccountId);
      _setSessionKeys(keys);
    } catch (err: any) {
      addLog(`Session keys fetch failed: ${err.message}`);
    }
  }, [wallet?.nearAccountId, addLog]);

  const handleCreateSessionKey = useCallback(async () => {
    if (!wallet) return;
    addLog('NEP-667 wallets have one enrollment-time agent key — no extra session keys to create');
  }, [wallet, addLog]);

  /** Register an external (dApp-generated) public key as a session key on-chain */
  const handleRegisterExternalSessionKey = useCallback(async (sessionKeyId: string, publicKey: string) => {
    void sessionKeyId; void publicKey;
    throw new Error('NEP-667 wallets do not register dApp session keys');
  }, []);

  const handleRevokeSessionKey = useCallback(async (sessionKeyId: string) => {
    void sessionKeyId;
    if (!wallet) return;
    addLog('NEP-667 wallets have one enrollment-time agent key — nothing to revoke');
  }, [wallet, addLog]);

  const handleRevokeAllSessionKeys = useCallback(async () => {
    if (!wallet) return;
    addLog('NEP-667 wallets have one enrollment-time agent key — nothing to revoke');
  }, [wallet, addLog]);

  // ─── Backup Credentials (NEP-667 credential lifecycle: tags 3/4) ──
  const handleGetBackupKey = useCallback(async () => {
    if (!wallet?.nearAccountId) return;
    try {
      const creds = JSON.parse(await viewJson(wallet.nearAccountId, 'get_credentials')) as string[];
      if (creds.length > 1) {
        _setBackupKey(creds[creds.length - 1]);
        addLog(`${creds.length} credentials enrolled — backup present`);
      } else {
        _setBackupKey(null);
        addLog('No backup credential enrolled');
      }
    } catch (err: any) {
      addLog(`Credentials query error: ${err.message}`);
    }
  }, [wallet?.nearAccountId, addLog]);

  const handleAddBackupKey = useCallback(async () => {
    if (!wallet) return;
    setLoading(true);
    addLog('Starting backup passkey registration...');
    try {
      const accountId = wallet.nearAccountId;
      // Step 1: create the backup passkey on this origin (userHandle = wallet id
      // so login restores even without the local credential map)
      const backup = await createPasskey(accountId);
      const sec1 = compressSec1(backup.publicKey.raw);
      addLog(`Backup passkey created: ${backup.id.slice(0, 20)}...`);

      // Step 2: enroll it owner-lane (add_credential)
      const nonce = await nextNonce(accountId);
      const req: Nep667Request = {
        role: Role.Owner, chainId: NETWORK, contractId: accountId, nonce,
        expiryHeight: expiryHeight(nonce), receiverId: accountId,
        actions: [{ kind: 'add_credential', receiver: accountId, sec1 }],
      };
      const signed = encodeRequest(req);
      const challenge = requestChallenge(signed);
      addLog('Signing with your primary passkey (Face ID)...');
      const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
      const { payload } = ownerPayload(req, passkeySig);
      const outcome = await sendExternalCall(accountId, payload);
      const hash = assertExecuted(outcome);
      addLog(`Backup credential enrolled on-chain: ${hash.slice(0, 18)}...`);

      // Step 3: persist mapping for cross-device recovery
      saveCredentialMapping(backup.id, accountId, uint8ToBase64(backup.rawId));
      addLog('Backup passkey registered!');
    } catch (err: any) {
      addLog(`Add backup key failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet, addLog]);

  const handleRemoveBackupKey = useCallback(async () => {
    if (!wallet || !backupKey) return;
    setLoading(true);
    addLog('Removing backup credential (owner lane)...');
    try {
      const accountId = wallet.nearAccountId;
      const sec1 = new Uint8Array(backupKey.replace(/^0x/, '').match(/.{2}/g)!.map((b) => parseInt(b, 16)));
      const nonce = await nextNonce(accountId);
      const req: Nep667Request = {
        role: Role.Owner, chainId: NETWORK, contractId: accountId, nonce,
        expiryHeight: expiryHeight(nonce), receiverId: accountId,
        actions: [{ kind: 'remove_credential', receiver: accountId, sec1 }],
      };
      const signed = encodeRequest(req);
      const challenge = requestChallenge(signed);
      const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
      const { payload } = ownerPayload(req, passkeySig);
      const outcome = await sendExternalCall(accountId, payload);
      assertExecuted(outcome);
      _setBackupKey(null);
      addLog('Backup credential removed');
    } catch (err: any) {
      addLog(`Remove backup key failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet, backupKey, addLog]);

  const handleTestBackupKey = useCallback(async () => {
    if (!wallet || !backupKey) return;
    setLoading(true);
    addLog('Testing backup passkey... Please authenticate with your backup device.');
    try {
      const assertion = await navigator.credentials.get({
        publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), userVerification: 'required', timeout: 60000 },
      });
      if (!assertion) throw new Error('No credential returned');
      const pkAssertion = assertion as PublicKeyCredential;
      const usedId = pkAssertion.id;
      if (usedId === wallet.credentialId) {
        addLog('⚠️ You used your PRIMARY passkey. Try again with backup device.');
      } else {
        addLog('✓ Backup passkey detected and functional!');
      }
    } catch (err: any) {
      addLog(`Backup test failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet, backupKey, addLog]);

  // ─── Bunker (NIP-46) ──
  const bunkerRef = useRef<any>(null);
  const walletRef = useRef<WalletState | null>(null);
  walletRef.current = wallet; // executeNearTx must never read a stale snapshot
  const [bunkerPending, setBunkerPending] = useState<any[]>([]);
  const [bunkerRunning, setBunkerRunning] = useState(false);

  const handleStartBunker = useCallback(async (relays?: string[]) => {
    addLog('Starting NIP-46 bunker...');
    if (!wallet?.credentialRawIdUint8) {
      addLog('Login first — the bunker key derives from your passkey');
      return;
    }
    try {
      // Dynamic import to avoid loading nostr deps until needed
      const { getOrCreateSessionKeypairAsync, Nip46Bunker } = await import('../nostr');
      const { getPrfSecret } = await import('../lib/passkey');
      const bunkerRelays = relays || ['wss://relay.primal.net', 'wss://nos.lol'];

      addLog('Deriving bunker key from passkey (one FaceID)...');
      const prfSeed = await getPrfSecret(
        wallet.credentialRawIdUint8,
        new TextEncoder().encode('near-bunker-nostr-v1'),
      );
      addLog(prfSeed
        ? '✓ bunker key derived from passkey — same npub on every device'
        : 'PRF not supported by this passkey — falling back to random key');

      if (!prfSeed) {
        throw new Error('passkey PRF unavailable on this device — refusing to derive a random key (it would replace the cloud bunker identity). Use the wallet\'s home device, or enable passkey sync for this credential.');
      }
      const { secretKey, pubkey } = await getOrCreateSessionKeypairAsync(prfSeed);

      const newBunker = new Nip46Bunker({
        relays: bunkerRelays,
        pubkey,
        npub: pubkey, // Will be converted by bunker
        sessionSecretKey: secretKey,
        accountId: wallet?.nearAccountId,
        executeNearTx: async (req: any) => {
          const w = walletRef.current;
          if (!w?.nearAccountId) {
            throw new Error('Login first — the wallet must be connected to execute');
          }
          addLog(`Executing NEAR tx for agent: ${req.actions?.length ?? 0} action(s)`);
          // Convert contract-shape actions → near-connect actions and reuse the
          // wallet's own execution ladder: session key if present (tier-1, no
          // FaceID), else passkey + relay (tier-2 — FaceID chains off the
          // Approve tap's user activation).
          const toConnectActions = (acts: any[]) => acts.map((a: any) => {
            if (a.action === 'transfer') {
              return { type: 'Transfer', params: { amount: a.amount ?? a.deposit ?? '0' } };
            }
            if (a.action === 'function_call') {
              // deposits flow through: the DAG builder encodes them and the
              // contract (owner-signed) pays them from the wallet's balance
              const dep = a.deposit ?? '0';
              let argsObj: any = {};
              try { argsObj = JSON.parse(atob(a.args || 'e30=')); } catch { argsObj = {}; }
              return { type: 'FunctionCall', params: { methodName: a.function_name ?? a.method_name ?? '', args: argsObj, gas: Number(a.min_gas) || 30000000000000, deposit: dep } };
            }
            throw new Error(`Unsupported action: ${a.action}`);
          });
          const receivers = [...new Set<string>(req.actions.map((a: any) => a.receiver_id || w.nearAccountId))];
          let last = { tx_hash: 'unknown' };
          for (const rid of receivers) {
            const acts = toConnectActions(req.actions.filter((a: any) => (a.receiver_id || w.nearAccountId) === rid));
            addLog(`→ ${rid}: ${acts.length} action(s)`);
            last = await handleSendNearTransaction(rid, acts);
          }
          return last;
        },
        onRequest: (request: any) => {
          addLog(`Bunker request: ${request.method} — needs approval`);
          setBunkerPending(prev => [...prev, request]);
        },
        onLog: (line: string) => addLog(line),
        allowlist: (() => { try { return JSON.parse(localStorage.getItem('bunker-agent-allowlist') || '[]') } catch { return [] } })(),
        restrictAgents: localStorage.getItem('bunker-restrict-agents') === 'true',
      });

      await newBunker.start();
      bunkerRef.current = newBunker;
      setBunkerRunning(true);
      // BUGFIX: the bunker listens on the SESSION keypair (random, localStorage),
      // not the MPC-derived npub. Display the key agents must actually target.
      const { nip19 } = await import('nostr-tools')
      _setNpub(nip19.npubEncode(pubkey))
      addLog('✓ Bunker listening on relays')

      // ── Cloud twin sync (silent best-effort) ──
      // If PRF gave us a deterministic seed, push it to the always-on Durable
      // Object so agents reach the same npub 24/7 even when this tab is closed.
      if (prfSeed) {
        try {
          const DO_URL = 'https://bunker-do.kj95hgdgnn.workers.dev/sync';
          const currentSk = (() => { try { return JSON.parse(localStorage.getItem('nostr_session_key') || 'null') } catch { return null } })();
          const res = await fetch(DO_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ secret: Array.from(secretKey).join(','), current: currentSk ? Array.from(currentSk.secretKey ?? []).join(',') : undefined, wallet_account_id: walletRef.current?.nearAccountId }),
          });
          let out: any = await res.json();
          // Account may still be restoring on a fresh page — retry once.
          if (!out.ok && String(out.error || '').includes('wallet_account_id')) {
            addLog('cloud sync raced account restore — retrying in 3s…');
            await new Promise(r => setTimeout(r, 3000));
            const retry = await fetch(DO_URL, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ secret: Array.from(secretKey).join(','), current: currentSk ? Array.from(currentSk.secretKey ?? []).join(',') : undefined, wallet_account_id: walletRef.current?.nearAccountId }),
            });
            out = await retry.json();
          }
          if (out.ok && out.exec_pub_hex) {
            localStorage.setItem('cloud_exec_pub', out.exec_pub_hex);
            if (localStorage.getItem('cloud_exec_registered_pub') !== out.exec_pub_hex) {
              localStorage.removeItem('cloud_exec_registered');
            }
            if (out.gas_address) {
              localStorage.setItem('cloud_gas_address', out.gas_address);
              addLog(`☁ gas pocket ${out.gas_address.slice(0, 12)}… — fund it once (0.5 N) to enable direct execution`);
            }
            addLog(`☁ cloud bunker synced — same npub answers 24/7`);
            addLog(`☁ cloud exec key ready — register it in Session Keys to enable tier-1`);
          } else {
            addLog(out.ok ? `☁ cloud bunker synced — same npub answers 24/7` : `☁ cloud sync skipped: ${out.error}`);
          }
        } catch (e: any) {
          addLog(`☁ cloud sync failed (tab bunker still works): ${e.message}`);
        }
      };
    } catch (err: any) {
      addLog(`Bunker start error: ${err.message}`);
    }
  }, [addLog, wallet]);

  const handleStopBunker = useCallback(() => {
    if (bunkerRef.current) {
      bunkerRef.current.stop();
      bunkerRef.current = null;
      setBunkerRunning(false);
      setBunkerPending([]);
      addLog('Bunker stopped');
    }
  }, [addLog]);

  const handleBunkerApprove = useCallback((pendingId: string) => {
    bunkerRef.current?.approveRequest(pendingId);
    setBunkerPending(prev => prev.filter(p => p.id !== pendingId));
  }, []);

  const handleBunkerDeny = useCallback((pendingId: string) => {
    bunkerRef.current?.denyRequest(pendingId);
    setBunkerPending(prev => prev.filter(p => p.id !== pendingId));
  }, []);

  // ─── Logout ──
  const handleLogout = useCallback(() => {
    if (bunkerRef.current) {
      bunkerRef.current.stop();
      bunkerRef.current = null;
    }
    clearWalletState();
    setWallet(null);
    setEthBalance(null);
    setNearBalance(null);
    setConnectParams(null);
    _setSessionKeys(null);
    _setBackupKey(null);
    _setSolAddress(null);
    _setSolBalance(null);
    _setNpub(null);
    setScreen('welcome');
    setLog([]);
  }, []);

  // ─── Context Value ──
  const value: WalletContextValue = {
    wallet,
    screen,
    navigate,
    loading,
    log,
    addLog,
    ethBalance,
    nearBalance,
    needAccountId,
    needProvisionToken,
    setNeedProvisionToken,
    login: handleLogin,
    restoreFromAssertion,
    completeLoginWithAccountId: handleCompleteLogin,
    createWallet: handleCreateWallet,
    sendEth: handleSendEth,
    sendSol: handleSendSol,
    sendNear: handleSendNear,
    sendNearTransaction: handleSendNearTransaction,
    deriveSolAddress: handleDeriveSol,
    deriveNostr: handleDeriveNostr,
    checkAccountAvailable: handleCheckAccount,
    refreshBalance,
    createSessionKey: handleCreateSessionKey,
    registerExternalSessionKey: handleRegisterExternalSessionKey,
    cloudExecuteNear: async (actions: any[]) => {
      const b = bunkerRef.current;
      if (!b?.executeNearTx) throw new Error('bunker not started — start it to execute cloud-queued requests');
      return b.executeNearTx({ actions });
    },
    cloudSignResolve: (msg: string) => {
      const b = bunkerRef.current;
      return b?.signResolveMessage ? b.signResolveMessage(msg) : null;
    },
    cloudExecuteOps: async (ops: any[]) => {
      const acct = walletRef.current?.nearAccountId;
      if (!acct) throw new Error('login first');
      const now = Math.floor(Date.now() / 1000);
      const nonce = generateSecureNonce();
      const createdAtTs = now - 30;
      const created = new Date(createdAtTs * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
      const msgJson = { chain_id: CHAIN_ID, signer_id: acct, nonce, created_at: created, timeout_secs: 600, request: { ops, out: { after: [], then: [] } } };
      const borshBytes = borshRequestMessageWithOps({ chain_id: CHAIN_ID, signer_id: acct, nonce, created_at: createdAtTs, timeout: 600, ops });
      const challenge = computeChallenge(borshBytes);
      uiLog(`signing ops [${ops.map((o: any) => o.op).join(', ')}] with passkey…`);
      const sig = await signWithPasskey(walletRef.current!.credentialRawIdUint8, challenge);
      const proof = buildProof(sig.authenticatorData, sig.clientDataJSON, sig.signature);
      return submitViaRelay(JSON.stringify({ msg: msgJson, proof }), acct);
    },
    revokeSessionKey: handleRevokeSessionKey,
    revokeAllSessionKeys: handleRevokeAllSessionKeys,
    getSessionKeys: handleGetSessionKeys,
    addBackupKey: handleAddBackupKey,
    removeBackupKey: handleRemoveBackupKey,
    testBackupKey: handleTestBackupKey,
    getBackupKey: handleGetBackupKey,
    solAddress,
    solBalance: _solBalance,
    npub,
    sessionKeys,
    connectParams,
    setConnectParams,
    startBunker: handleStartBunker,
    stopBunker: handleStopBunker,
    bunkerPending,
    bunkerRunning,
    bunkerApprove: handleBunkerApprove,
    bunkerDeny: handleBunkerDeny,
    logout: handleLogout,
    // Expose for ConnectScreen session key registration
    buildSessionOpArgs,
    borshRequestMessageWithOps,
    computeChallenge,
    signWithPasskey,
    buildProof,
    submitViaRelay,
  };

  return (
    <WalletContext.Provider value={value}>
      {children}
    </WalletContext.Provider>
  );
}
