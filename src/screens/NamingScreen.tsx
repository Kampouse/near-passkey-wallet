import React, { useState } from 'react';
import { useWallet } from '../hooks';
import { Button, Card, Input, Screen, LogPanel } from '../components/ui';

/**
 * One-tap wallet creation. The on-chain id is DERIVED from the passkey
 * credential (sha3-256 of rawId||rpId, crockford-b32) — nothing to type,
 * nothing to remember: the same passkey always resolves to the same wallet,
 * on this device or any other. The legacy typed-name flow is gone: the
 * registrar rule (only `testnet` mints top-level names) makes user-chosen
 * top-level ids impossible, and derived subaccount ids are the design.
 */
export const NamingScreen: React.FC = () => {
  const wallet = useWallet();
  const [tokenInput, setTokenInput] = useState('');

  const saveToken = () => {
    const t = tokenInput.trim();
    if (!t) return;
    localStorage.setItem('provision-token', t);
    wallet.setNeedProvisionToken(false);
    setTokenInput('');
  };

  return (
    <Screen centered animate>
      <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: 16 }}>
        {/* Header */}
        <div style={{ textAlign: 'center', marginBottom: 8 }}>
          <h1
            style={{
              margin: 0,
              fontSize: '28px',
              fontWeight: 700,
              fontFamily: 'var(--font-display)',
              color: 'var(--color-text)',
            }}
          >
            Create your wallet
          </h1>
          <p
            style={{
              margin: '8px 0 0',
              fontSize: '15px',
              color: 'var(--color-text-secondary)',
            }}
          >
            Your wallet id comes from your passkey — no name to pick, nothing to
            forget. Same Face ID, same wallet, on any device.
          </p>
        </div>

        {/* Provision token (only shown when the worker demanded one) */}
        {wallet.needProvisionToken && (
          <Card title="Provision token" style={{ borderLeft: '3px solid var(--color-warning, #e6a23c)' }}>
            <p style={{ margin: '0 0 12px', fontSize: '13px', color: 'var(--color-text-secondary)', lineHeight: 1.5 }}>
              Wallet creation needs the provision service token — saved on this device only, asked once.
            </p>
            <Input
              placeholder="paste provision token"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              type="password"
              autoFocus
              style={{ marginBottom: 12 }}
            />
            <Button variant="secondary" fullWidth onClick={saveToken}>Save token</Button>
          </Card>
        )}

        {/* Action Buttons */}
        <div style={{ display: 'flex', gap: 8 }}>
          <Button
            variant="ghost"
            onClick={() => wallet.navigate('welcome')}
            style={{ flex: 1 }}
          >
            Back
          </Button>
          <Button
            loading={wallet.loading}
            onClick={() => wallet.createWallet('', 'sub')}
            style={{ flex: 2 }}
          >
            Create with FaceID
          </Button>
        </div>

        {/* Log Panel */}
        <LogPanel logs={wallet.log} />
      </div>
    </Screen>
  );
};
