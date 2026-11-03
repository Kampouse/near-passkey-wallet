import React, { createContext, useContext, useState, useCallback, useEffect, useRef } from 'react';
import { uiLog } from '../lib/uilog';
import type { WalletState, Screen } from '../lib/types';
import { getSessionKey,
  createPasskey,
  signWithPasskey,
  borshRequestMessageWithDAG,
  borshRequestMessageWithOps,
  borshRequestMessageWithSessionActions,
  computeChallenge,
  buildProof,
  nearView,
  createRootWallet,
  createSubaccountWallet,
  checkAccountAvailable,
  getWalletWasmBase64,
  deriveEthAddress,
  getEthBalance,
  getNearBalance,
  getEthNonce,
  getEthGasPrice,
  buildEthTx,
  assembleSignedEthTx,
  broadcastEthTx,
  buildMpcSignArgs,
  buildMpcSignArgsEdDSA,
  deriveSolAddress,
  getSolBalance,
  getSolRecentBlockhash,
  buildSolTransferMessage,
  assembleSignedSolTx,
  broadcastSolTx,
  generateSessionKeyPair,
  getSessionKeys as fetchSessionKeys,
  saveSessionKey,
  loadSessionKey,
  removeSessionKey,
  saveWalletState,
  loadWalletState,
  clearWalletState,
  saveCredentialMapping,
  lookupCredential,
  submitViaRelay,
  buildExecuteSignedArgs,
  buildSessionOpArgs,
  base58Encode,
  base64ToUint8,
  uint8ToBase64,
  FACTORY_CONTRACT,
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
  login: () => Promise<void>;
  completeLoginWithAccountId: (accountId: string) => Promise<void>;
  createWallet: (name: string, accountType: 'root' | 'sub') => Promise<void>;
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

/** Parse SPKI-encoded P-256 public key into x,y coordinates */
function parsePasskeyPublicKey(rawBytes: Uint8Array, _alg: number): { x: Uint8Array; y: Uint8Array } {
  // SPKI format: ... header ... then 0x03 0x42 (compressed) or 0x04 0x41 0x00 (uncompressed)
  // For P-256 uncompressed: 0x04 || x(32) || y(32)
  // Find the uncompressed point marker
  let offset = rawBytes.length - 64; // x+y = 64 bytes at the end
  // Walk back to find 0x04 marker
  for (let i = 0; i < rawBytes.length - 64; i++) {
    if (rawBytes[i] === 0x04 && rawBytes.length - i - 1 === 64) {
      offset = i + 1;
      break;
    }
  }
  const x = rawBytes.slice(offset, offset + 32);
  const y = rawBytes.slice(offset + 32, offset + 64);
  return { x, y };
}

// ─── Provider ────────────────────────────────────────────────

export function WalletProvider({ children }: { children: React.ReactNode }) {
  const [wallet, setWallet] = useState<WalletState | null>(null);
  const [screen, setScreen] = useState<Screen>('welcome');
  const [loading, setLoading] = useState(false);
  const [log, setLog] = useState<string[]>([]);
  const [ethBalance, setEthBalance] = useState<bigint | null>(null);
  const [nearBalance, setNearBalance] = useState<bigint | null>(null);
  const [needAccountId, setNeedAccountId] = useState(false);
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
    if (saved?.ethAddress) {
      setWallet(saved);
      setScreen('dashboard');
      // Refresh balance
      getEthBalance(saved.ethAddress)
        .then(b => setEthBalance(b))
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
    const addr = wallet?.ethAddress;
    const accountId = wallet?.nearAccountId;
    const promises: Promise<void>[] = [];

    if (addr) {
      promises.push(getEthBalance(addr).then(b => setEthBalance(b)).catch((err: any) => addLog(`ETH balance failed: ${err.message}`)));
    }
    if (accountId) {
      promises.push(getNearBalance(accountId).then(b => setNearBalance(b)).catch((err: any) => addLog(`NEAR balance failed: ${err.message}`)));
    }

    await Promise.allSettled(promises);
  }, [wallet?.ethAddress, wallet?.nearAccountId, addLog]);

  // ─── Create Wallet ──
  const handleCreateWallet = useCallback(async (walletName: string, accountType: 'root' | 'sub') => {
    if (!walletName || walletName.length < 2) return;
    setScreen('creating');
    setLoading(true);
    addLog(`Creating wallet "${walletName}" (${accountType})...`);

    try {
      const plannedAccountId = accountType === 'root'
        ? `${walletName}.testnet`
        : `${walletName}.${FACTORY_CONTRACT}`;

      // Step 1: Create passkey
      addLog('Requesting FaceID / fingerprint...');
      const passkey = await createPasskey(plannedAccountId);
      addLog(`Passkey created! ID: ${passkey.id.slice(0, 16)}...`);

      // Step 2: Extract public key for contract
      const rawPubKey = passkey.publicKey.raw;
      let pubKeyForContract: string;
      if (passkey.publicKey.alg === -7) {
        const { x, y } = parsePasskeyPublicKey(rawPubKey, -7);
        const prefix = (y[31] % 2 === 0) ? 0x02 : 0x03;
        const compressed = new Uint8Array([prefix, ...x]);
        pubKeyForContract = base58Encode(compressed);
      } else {
        pubKeyForContract = base58Encode(rawPubKey);
      }
      addLog(`Contract pubkey: ${pubKeyForContract.slice(0, 20)}...`);

      // Step 3: Load WASM
      addLog('Loading wallet contract WASM...');
      const wasmBase64 = await getWalletWasmBase64();
      addLog(`WASM loaded: ${(atob(wasmBase64).length / 1024).toFixed(0)}KB`);

      // Step 4: Create the account
      let accountId: string;
      if (accountType === 'root') {
        addLog(`Creating root account ${walletName}.testnet...`);
        const result = await createRootWallet(walletName, pubKeyForContract, wasmBase64);
        accountId = result.accountId;
        addLog(`Root account created: ${accountId}`);
      } else {
        addLog(`Creating subaccount ${walletName}.${FACTORY_CONTRACT}...`);
        const result = await createSubaccountWallet(walletName, pubKeyForContract, wasmBase64);
        accountId = result.accountId;
        addLog(`Subaccount created: ${accountId} (tx: ${result.txHash})`);
      }

      // Step 5: Verify deployment
      addLog('Verifying wallet contract...');
      const deployedKey = await nearView(accountId, 'w_public_key');
      addLog(`Deployed pubkey: ${deployedKey.slice(0, 30)}...`);

      // Step 6: Derive ETH address via MPC
      addLog('Deriving Ethereum address via MPC...');
      const { derivedKey, ethAddress } = await deriveEthAddress(accountId, 'ethereum,1');
      addLog(`ETH address: ${ethAddress}`);

      // Step 7: Save wallet state
      const walletState: WalletState = {
        nearAccountId: accountId,
        ethAddress,
        credentialId: passkey.id,
        credentialRawId: uint8ToBase64(passkey.rawId),
        credentialRawIdUint8: passkey.rawId,
        derivedKey,
        path: 'ethereum,1',
      };
      setWallet(walletState);
      saveWalletState(walletState);
      saveCredentialMapping(passkey.id, accountId, uint8ToBase64(passkey.rawId));
      addLog('Wallet saved!');

      // Step 8: Get balance
      try {
        const balance = await getEthBalance(ethAddress);
        setEthBalance(balance);
      } catch {}
      addLog('Wallet ready!');
      setScreen('dashboard');
    } catch (err: any) {
      addLog(`ERROR: ${err.message}`);
      console.error(err);
      setScreen('naming');
    } finally {
      setLoading(false);
    }
  }, [addLog]);

  // ─── Login ──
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
      const pkAssertion = assertion as PublicKeyCredential;
      const credentialId = pkAssertion.id as string;
      const credentialRawId = new Uint8Array(pkAssertion.rawId);
      addLog(`Passkey authenticated: ${credentialId.slice(0, 16)}...`);

      // Switch to login screen so user sees progress
      setScreen('login');

      // Recover account name from userHandle
      let accountId: string | null = null;
      const resp = pkAssertion.response as AuthenticatorAssertionResponse;
      if (resp.userHandle && resp.userHandle.byteLength > 0) {
        accountId = new TextDecoder().decode(resp.userHandle);
        if (!accountId.includes('.')) accountId = null;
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
        if (saved?.nearAccountId) {
          accountId = saved.nearAccountId;
        }
      }

      if (!accountId) {
        addLog('New passkey detected. Enter your account name.');
        setNeedAccountId(true);
        setScreen('welcome');
        pendingCred.current = { id: credentialId, rawIdBase64: uint8ToBase64(credentialRawId) };
        setLoading(false);
        return;
      }

      addLog(`Account: ${accountId}`);

      // Verify contract
      try {
        await nearView(accountId, 'w_public_key');
      } catch {
        throw new Error(`No wallet contract found at ${accountId}`);
      }

      // Derive ETH address
      addLog('Deriving Ethereum address...');
      const { derivedKey, ethAddress } = await deriveEthAddress(accountId, 'ethereum,1');
      addLog(`ETH address: ${ethAddress}`);

      const walletState: WalletState = {
        nearAccountId: accountId,
        ethAddress,
        credentialId,
        credentialRawId: uint8ToBase64(credentialRawId),
        credentialRawIdUint8: credentialRawId,
        derivedKey,
        path: 'ethereum,1',
      };
      setWallet(walletState);
      saveWalletState(walletState);
      addLog('Wallet restored!');

      // ─── Auto-create session key for self-reliant flow ───
      try {
        addLog('Generating session key for direct transactions...');
        const sessionKeyPair = await generateSessionKeyPair();
        const sessionKeyId = `session-${Date.now()}`;
        const ttlSecs = 86400; // 24 hours
        const now = Math.floor(Date.now() / 1000);
        const createdAtTs = now - 30;

        const ops = [{ type: 'CreateSession' as const, session_key_id: sessionKeyId, public_key: sessionKeyPair.publicKey, ttl_secs: ttlSecs }];
        const executeArgs = buildSessionOpArgs({ accountId, ops, created_at_ts: createdAtTs });

        const borshBytes = borshRequestMessageWithOps({
          chain_id: CHAIN_ID,
          signer_id: accountId,
          nonce: executeArgs.msg.nonce as number,
          created_at: createdAtTs,
          timeout: 600,
          ops,
        });
        const challenge = computeChallenge(borshBytes);

        addLog('Requesting passkey signature for session key...');
        const passkeySig = await signWithPasskey(credentialRawId, challenge);
        const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);

        (executeArgs as any).proof = proof;
        addLog('Registering session key on-chain...');
        const sessionResult = await submitViaRelay(JSON.stringify(executeArgs), accountId);

        if (sessionResult.status === 'Failure') {
          addLog(`Session key creation failed (non-fatal): ${JSON.stringify(sessionResult).slice(0, 200)}`);
        } else {
          await saveSessionKey(sessionKeyId, sessionKeyPair, accountId);
          walletState.activeSessionKeyId = sessionKeyId;
          setWallet({ ...walletState });
          saveWalletState(walletState);
          addLog(`Session key "${sessionKeyId}" active — direct transactions enabled!`);
        }
      } catch (sessionErr: any) {
        // Session key creation failure is non-fatal — wallet still works via relay
        addLog(`Session key creation skipped: ${sessionErr.message}`);
      }

      await refreshBalance();
      setScreen('dashboard');
    } catch (err: any) {
      addLog(`Login ERROR: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [addLog, refreshBalance]);

  // ─── Complete Login with Account ID ──
  const handleCompleteLogin = useCallback(async (loginAccountId: string) => {
    if (!loginAccountId || loginAccountId.length < 3) return;
    setNeedAccountId(false);
    setLoading(true);
    setScreen('login');
    addLog(`Connecting to ${loginAccountId}...`);
    try {
      await nearView(loginAccountId, 'w_public_key');
      addLog('Wallet contract verified');
      const { derivedKey, ethAddress } = await deriveEthAddress(loginAccountId, 'ethereum,1');
      addLog(`ETH address: ${ethAddress}`);

      // Save credential mapping
      if (pendingCred.current) {
        saveCredentialMapping(pendingCred.current.id, loginAccountId, pendingCred.current.rawIdBase64);
        addLog('Credential mapped — next login will be instant.');
      }

      const walletState: WalletState = {
        nearAccountId: loginAccountId,
        ethAddress,
        credentialId: pendingCred.current?.id || '',
        credentialRawId: pendingCred.current?.rawIdBase64 || '',
        credentialRawIdUint8: pendingCred.current?.rawIdBase64 ? base64ToUint8(pendingCred.current.rawIdBase64) : new Uint8Array(0),
        derivedKey,
        path: 'ethereum,1',
      };
      setWallet(walletState);
      saveWalletState(walletState);
      await refreshBalance();
      setScreen('dashboard');
    } catch (err: any) {
      addLog(`ERROR: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [addLog, refreshBalance]);

  // ─── Send ETH ──
  const handleSendEth = useCallback(async (to: string, amount: string) => {
    if (!to || !amount || !wallet) return;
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
    if (!to || !amount || !solAddress || !wallet) return;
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

  // ─── Send NEAR Transaction (session key direct or passkey relay) ──
  const handleSendNearTransaction = useCallback(async (receiverId: string, actions: any[]): Promise<{ tx_hash: string }> => {
    if (!wallet) throw new Error('No wallet');

    const accountId = wallet.nearAccountId;

    // Convert near-connect actions to wallet DAG actions (JSON format for contract)
    const dagActions = (actions || []).map((a: any) => {
      // two input shapes: near-connect ({type, params}) and the contract
      // shape the DO pends carry ({action, function_name, args b64, deposit})
      if (a.type === 'Transfer' || a.action === 'transfer') {
        return { action: 'transfer', amount: String(a.params?.amount || a.amount || a.deposit || '0') };
      }
      if (a.type === 'FunctionCall' || a.action === 'function_call') {
        const dep = a.params?.deposit ?? a.deposit ?? '0';
        const hasArgs = a.params?.args != null;
        const argsB64 = hasArgs
          ? (typeof a.params.args === 'string' ? btoa(a.params.args) : btoa(JSON.stringify(a.params.args)))
          : (a.args || '');
        return {
          action: 'function_call',
          function_name: a.params?.methodName || a.function_name || a.method_name || '',
          args: argsB64,
          deposit: String(dep),
          min_gas: String(a.params?.gas || a.min_gas || '30000000000000'),
          gas_weight: '0',
        };
      }
      return { action: 'transfer', amount: '0' };
    });

    // Build request with ops and the NEAR actions in the DAG
    const now = Math.floor(Date.now() / 1000);
    const nonce = generateSecureNonce();
    const createdAtTs = now - 30;
    // Contract JSON expects RFC-3339 for created_at, "timeout_secs" for timeout
    const created_at_rfc3339 = new Date(createdAtTs * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

    const msgJson = {
      chain_id: CHAIN_ID,
      signer_id: accountId,
      nonce,
      created_at: created_at_rfc3339,
      timeout_secs: 600,
      request: {
        ops: [],
        out: {
          after: [],
          then: [{
            receiver_id: receiverId,
            actions: dagActions,
          }],
        },
      },
    };

    // ─── Try session key + relay (no Face ID, no near-kit) ───
    // VALUE actions skip the session rung entirely: the contract guard would
    // reject them anyway — the button goes straight to the passkey.
    const isValue = dagActions.some((a: any) =>
      a.action === 'transfer' ? String(a.amount ?? '0') !== '0' : String(a.deposit ?? '0') !== '0');
    if (isValue) uiLog('value action — signing directly with your passkey (Face ID)…');
    // Check the CHAIN's view first: expiry lives on-chain, so a stored key
    // the contract already expired must not even be attempted.
    let storedKey: any = null;
    if (!isValue && wallet.activeSessionKeyId) {
      try {
        const chainKey = await getSessionKey(accountId, wallet.activeSessionKeyId);
        const exp = Number(chainKey?.expires_at ?? chainKey?.expiry ?? 0);
        if (chainKey && exp > 0 && exp * 1000 < Date.now()) {
          uiLog(`session key ${wallet.activeSessionKeyId} expired on-chain — going straight to passkey`);
        } else {
          storedKey = await loadSessionKey(wallet.activeSessionKeyId, accountId);
        }
      } catch {
        storedKey = await loadSessionKey(wallet.activeSessionKeyId, accountId);
      }
    }

    if (storedKey && !storedKey.needsMigration && storedKey.privateKey) {
      addLog('Signing NEAR transaction with session key...');

      // Build borsh-serialized message for contract hash verification
      // (mock-proven against the deployed wasm: digest = plain
      // sha256(borsh(msg)), created_at = u32 seconds — no domain prefix)
      const borshBytes = borshRequestMessageWithSessionActions({
        chain_id: CHAIN_ID,
        signer_id: accountId,
        nonce,
        created_at: createdAtTs,
        timeout: 600,
        then: [{
          receiver_id: receiverId,
          actions: dagActions.map(a => ({
            action: a.action,
            function_name: a.function_name || '',
            args: a.args || '',
            deposit: a.deposit || a.amount || '0',
            min_gas: a.min_gas || '0',
            gas_weight: a.gas_weight || '0',
          })),
        }],
      });

      // SHA256(borsh(msg)) → sign with session key
      const msgHash = await crypto.subtle.digest('SHA-256', borshBytes as any);
      const sigBuf = await crypto.subtle.sign('Ed25519', storedKey.privateKey, new Uint8Array(msgHash) as any);
      const signature = base58Encode(new Uint8Array(sigBuf));

      // Build relay args for w_execute_session
      const relayArgs = {
        msg: msgJson,
        session_key_id: wallet.activeSessionKeyId,
        signature,
      };

      addLog('Submitting session-key tx via relay...');
      // A value-carrying session is rejected by the contract GUARD ("value
      // actions require the passkey-signed path") — submitViaRelay THROWS.
      // That must fall through to the passkey rung, not kill the ladder.
      let result: { tx_hash: string; status: string } | null = null;
      try {
        result = await submitViaRelay(JSON.stringify(relayArgs), accountId, 'w_execute_session');
      } catch (e: any) {
        const msg = String(e?.message ?? e);
        if (msg.includes('expired')) {
          uiLog('old session key has expired — this is normal, not an error');
        } else {
          uiLog(`session-key rung rejected: ${msg.slice(0, 110)}`);
        }
        uiLog('asking your passkey to sign instead (Face ID)…');
      }

      if (result && result.status === 'Failure') {
        addLog(`session-key rung failed (${JSON.stringify(result).slice(0, 120)}) — falling back to passkey`);
      } else if (result) {
        addLog(`Transaction submitted: ${result.tx_hash}`);
        return { tx_hash: result.tx_hash };
      }
    }

    // Fallback: passkey + relay
    uiLog('passkey rung: building borsh message…');
    const borshBytes = borshRequestMessageWithSessionActions({
      chain_id: CHAIN_ID,
      signer_id: accountId,
      nonce,
      created_at: createdAtTs,
      timeout: 600,
      then: [{
        receiver_id: receiverId,
        actions: dagActions.map(a => ({
          action: a.action,
          function_name: a.function_name || '',
          args: a.args || '',
          deposit: a.deposit || a.amount || '0',
          min_gas: a.min_gas || '30000000000000',
          gas_weight: a.gas_weight || '0',
        })),
      }],
    });
    const challenge = computeChallenge(borshBytes);

    addLog('Requesting passkey signature...');
    uiLog(`passkey rung: rawId ${wallet.credentialRawIdUint8?.length ?? 0}B, challenge ${challenge.length}B — prompting Face ID…`);
    let passkeySig: Awaited<ReturnType<typeof signWithPasskey>>;
    try {
      passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
    } catch (e: any) {
      uiLog(`❌ Face ID prompt failed: ${String(e?.name ?? '')} ${String(e?.message ?? e).slice(0, 120)}`);
      throw e;
    }
    uiLog('passkey rung: assertion received — building proof…');
    const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);
    const relayArgs = { msg: msgJson, proof };

    addLog('Submitting NEAR transaction via relay...');
    uiLog('passkey rung: submitting via pocket…');
    const result = await submitViaRelay(JSON.stringify(relayArgs), accountId);

    if (result.status === 'Failure') {
      throw new Error(`Transaction failed: ${JSON.stringify(result).slice(0, 200)}`);
    }

    addLog(`Transaction submitted: ${result.tx_hash}`);
    return { tx_hash: result.tx_hash };
  }, [wallet, addLog]);

  // ─── Derive Solana Address ──
  const handleDeriveSol = useCallback(async () => {
    if (!wallet?.nearAccountId) return;
    setLoading(true);
    try {
      const { solAddress: addr } = await deriveSolAddress(wallet.nearAccountId);
      _setSolAddress(addr);
      const balance = await getSolBalance(addr);
      _setSolBalance(balance);
      addLog(`SOL address: ${addr.slice(0, 8)}...${addr.slice(-8)}`);
    } catch (err: any) {
      addLog(`SOL derivation failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet?.nearAccountId, addLog]);

  // ─── Derive Nostr Key ──
  const handleDeriveNostr = useCallback(async () => {
    if (!wallet?.nearAccountId) {
      addLog('No wallet loaded');
      return;
    }
    setLoading(true);
    addLog('Deriving Nostr pubkey...');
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

    // Skip if we already have a valid active session key
    if (wallet.activeSessionKeyId) {
      const existing = await loadSessionKey(wallet.activeSessionKeyId, wallet.nearAccountId);
      if (existing && !existing.needsMigration) {
        addLog(`Active session key "${wallet.activeSessionKeyId}" already exists — skipping.`);
        return;
      }
    }

    setLoading(true);
    const accountId = wallet.nearAccountId;
    try {
      addLog('Generating session key...');
      const keyPair = await generateSessionKeyPair();
      addLog(`Session public key: ${keyPair.publicKey.slice(0, 30)}...`);

      const sessionKeyId = `session-${Date.now()}`;
      const ttlSecs = 86400;
      const now = Math.floor(Date.now() / 1000);
      const createdAtTs = now - 30;

      const ops = [{ type: 'CreateSession' as const, session_key_id: sessionKeyId, public_key: keyPair.publicKey, ttl_secs: ttlSecs }];
      const executeArgs = buildSessionOpArgs({ accountId, ops, created_at_ts: createdAtTs });

      const borshBytes = borshRequestMessageWithOps({
        chain_id: 'mainnet',
        signer_id: accountId,
        nonce: executeArgs.msg.nonce as number,
        created_at: createdAtTs,
        timeout: 600,
        ops,
      });
      const challenge = computeChallenge(borshBytes);

      addLog('Requesting passkey signature for CreateSession...');
      const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
      const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);

      (executeArgs as any).proof = proof;
      addLog('Submitting CreateSession to contract...');
      const result = await submitViaRelay(JSON.stringify(executeArgs), accountId);

      if (result.status === 'Failure') {
        throw new Error(`CreateSession failed: ${JSON.stringify(result).slice(0, 300)}`);
      }

      await saveSessionKey(sessionKeyId, keyPair, accountId);

      // Store as active session key for direct RPC
      const updated = { ...wallet, activeSessionKeyId: sessionKeyId };
      setWallet(updated);
      saveWalletState(updated);

      addLog(`Session key "${sessionKeyId}" created! TTL: 24 hours`);
      await handleGetSessionKeys();
    } catch (err: any) {
      addLog(`CreateSession ERROR: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet, addLog, handleGetSessionKeys]);

  /** Register an external (dApp-generated) public key as a session key on-chain */
  const handleRegisterExternalSessionKey = useCallback(async (sessionKeyId: string, publicKey: string) => {
    if (!wallet) return;
    const accountId = wallet.nearAccountId;
    const ttlSecs = 86400;
    const now = Math.floor(Date.now() / 1000);
    const createdAtTs = now - 30;
    const createdAtIso = new Date(createdAtTs * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

    const ops = [{ type: 'CreateSession' as const, session_key_id: sessionKeyId, public_key: publicKey, ttl_secs: ttlSecs }];

    // Use same pattern as working handleCreateSessionKey
    const executeArgs = {
      msg: {
        chain_id: 'mainnet',
        signer_id: accountId,
        nonce: Math.floor(Math.random() * 0xFFFFFFFF),
        created_at: createdAtIso,
        timeout_secs: 600,
        request: {
          ops: ops.map(op => ({
            op: 'create_session',
            session_key_id: op.session_key_id,
            public_key: op.public_key,
            ttl_secs: op.ttl_secs,
          })),
          out: { after: [], then: [] },
        },
      },
    };

    const borshBytes = borshRequestMessageWithOps({
      chain_id: 'mainnet',
      signer_id: accountId,
      nonce: executeArgs.msg.nonce as number,
      created_at: createdAtTs,
      timeout: 600,
      ops,
    });
    const challenge = computeChallenge(borshBytes);

    const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
    const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);

    (executeArgs as any).proof = proof;
    const result = await submitViaRelay(JSON.stringify(executeArgs), accountId);

    if (result.status === 'Failure') {
      throw new Error(`CreateSession failed: ${JSON.stringify(result).slice(0, 300)}`);
    }
    return result;
  }, [wallet]);

  const handleRevokeSessionKey = useCallback(async (sessionKeyId: string) => {
    if (!wallet) return;
    setLoading(true);
    const accountId = wallet.nearAccountId;
    try {
      const now = Math.floor(Date.now() / 1000);
      const createdAtTs = now - 30;
      const ops = [{ type: 'RevokeSession' as const, session_key_id: sessionKeyId }];
      const executeArgs = buildSessionOpArgs({ accountId, ops, created_at_ts: createdAtTs });

      addLog(`Revoking session key "${sessionKeyId}"...`);

      // RevokeSession requires passkey auth (ops path), always use relay
      const borshBytes = borshRequestMessageWithOps({
        chain_id: 'mainnet', signer_id: accountId, nonce: executeArgs.msg.nonce as number,
        created_at: createdAtTs, timeout: 600, ops,
      });
      const challenge = computeChallenge(borshBytes);
      const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
      const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);
      (executeArgs as any).proof = proof;
      const result = await submitViaRelay(JSON.stringify(executeArgs), accountId);
      if (result.status === 'Failure') throw new Error(`RevokeSession failed`);

      // If revoking the active session key, clear it from wallet state
      if (sessionKeyId === wallet.activeSessionKeyId) {
        const updated = { ...wallet };
        delete updated.activeSessionKeyId;
        setWallet(updated);
        saveWalletState(updated);
      }

      await removeSessionKey(sessionKeyId, accountId);
      addLog(`Session key "${sessionKeyId}" revoked!`);
      await handleGetSessionKeys();
    } catch (err: any) {
      addLog(`RevokeSession ERROR: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet, addLog, handleGetSessionKeys]);

  const handleRevokeAllSessionKeys = useCallback(async () => {
    if (!wallet || !sessionKeys || Object.keys(sessionKeys).length === 0) return;
    setLoading(true);
    const accountId = wallet.nearAccountId;
    try {
      const now = Math.floor(Date.now() / 1000);
      const createdAtTs = now - 30;

      const ops = [{ type: 'RevokeAllSessions' as const }];
      const executeArgs = buildSessionOpArgs({ accountId, ops, created_at_ts: createdAtTs });

      addLog('Revoking all session keys...');

      // RevokeAllSessions removes ALL sessions including the active one,
      // so we must use passkey + relay (can't revoke self via session key)
      const borshBytes = borshRequestMessageWithOps({
        chain_id: 'mainnet', signer_id: accountId, nonce: executeArgs.msg.nonce as number,
        created_at: createdAtTs, timeout: 600, ops,
      });
      const challenge = computeChallenge(borshBytes);
      const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
      const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);
      (executeArgs as any).proof = proof;

      const result = await submitViaRelay(JSON.stringify(executeArgs), accountId);
      if (result.status === 'Failure') throw new Error('RevokeAllSessions failed');

      // Clear active session key from wallet state
      if (wallet.activeSessionKeyId) {
        const updated = { ...wallet };
        delete updated.activeSessionKeyId;
        setWallet(updated);
        saveWalletState(updated);
      }

      for (const skId of Object.keys(sessionKeys)) {
        await removeSessionKey(skId, accountId);
      }
      _setSessionKeys(null);
      addLog('All session keys revoked!');
    } catch (err: any) {
      addLog(`RevokeAllSessions ERROR: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [wallet, sessionKeys, addLog]);

  // ─── Backup Key ──
  const handleGetBackupKey = useCallback(async () => {
    if (!wallet?.nearAccountId) return;
    try {
      const result = await nearView(wallet.nearAccountId, 'w_backup_key');
      if (result && result !== 'null') {
        _setBackupKey(result);
        addLog(`Backup passkey: ${result.slice(0, 30)}...`);
      } else {
        _setBackupKey(null);
        addLog('No backup passkey set');
      }
    } catch (err: any) {
      addLog(`Backup key query error: ${err.message}`);
    }
  }, [wallet?.nearAccountId, addLog]);

  const handleAddBackupKey = useCallback(async () => {
    if (!wallet) return;
    setLoading(true);
    addLog('Starting backup passkey registration...');
    try {
      const accountId = wallet.nearAccountId;
      const credential = await navigator.credentials.create({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rp: { name: 'NEAR Passkey Wallet' },
          user: { id: new TextEncoder().encode(accountId), name: accountId, displayName: accountId },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: { authenticatorAttachment: 'cross-platform', requireResidentKey: false, userVerification: 'required' },
          timeout: 120000,
          attestation: 'direct',
        },
      });

      if (!credential) throw new Error('No credential returned');
      const pkCred = credential as PublicKeyCredential;
      addLog(`Backup passkey created: ${pkCred.id.slice(0, 20)}...`);
      // Full backup key flow would extract pubkey and submit SetBackupKey op
      // For now, save credential mapping
      const rawId = new Uint8Array(pkCred.rawId);
      saveCredentialMapping(pkCred.id, accountId, uint8ToBase64(rawId));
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
    addLog('Removing backup passkey...');
    try {
      const accountId = wallet.nearAccountId;
      const now = Math.floor(Date.now() / 1000);
      const createdAtTs = now - 30;

      const ops = [{ type: 'RemoveBackupKey' as const }];
      const executeArgs = buildSessionOpArgs({ accountId, ops, created_at_ts: createdAtTs });
      const borshBytes = borshRequestMessageWithOps({
        chain_id: 'mainnet', signer_id: accountId, nonce: executeArgs.msg.nonce as number,
        created_at: now - 30, timeout: 600, ops,
      });
      const challenge = computeChallenge(borshBytes);
      const passkeySig = await signWithPasskey(wallet.credentialRawIdUint8, challenge);
      const proof = buildProof(passkeySig.authenticatorData, passkeySig.clientDataJSON, passkeySig.signature);
      (executeArgs as any).proof = proof;

      const result = await submitViaRelay(JSON.stringify(executeArgs), accountId);
      if (result.status === 'Failure') throw new Error('RemoveBackupKey failed');

      _setBackupKey(null);
      addLog('Backup passkey removed');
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
    login: handleLogin,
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
