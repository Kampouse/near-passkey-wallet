import React, { useState, useEffect } from 'react';
import { useWallet } from '../hooks';
import { Button, Card, Input, Screen, LogPanel } from '../components/ui';
import { ACCOUNT_SUFFIX } from '../lib/nep667.js';
import { Check } from 'lucide-react';

/**
 * Named wallet creation — THE flow. The user picks <name>, the worker mints
 * <name>.testnet via the registrar contract (faucet-free; the 10h quota was
 * the faucet service, not the registrar — proven on-chain). The name rides
 * the credential's userHandle so login recovers it on any device. Same
 * passkey, same wallet, zero storage.
 */
export const NamingScreen: React.FC = () => {
  const wallet = useWallet();
  const [name, setName] = useState('');
  const [nameAvailable, setNameAvailable] = useState<boolean | null>(null);
  const [checkingName, setCheckingName] = useState(false);
  const [tokenInput, setTokenInput] = useState('');

  const saveToken = () => {
    const t = tokenInput.trim();
    if (!t) return;
    localStorage.setItem('provision-token', t);
    wallet.setNeedProvisionToken(false);
    setTokenInput('');
  };

  // Sanitize: lowercase, only the chars NEAR account names allow
  const sanitize = (val: string) => val.replace(/[^a-z0-9_-]/g, '').slice(0, 32);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setName(sanitize(e.target.value.toLowerCase()));
  };

  const previewId = name ? `${name}.${ACCOUNT_SUFFIX}` : '';

  // Debounced availability check (500ms)
  useEffect(() => {
    if (!/^[a-z0-9_-]{2,32}$/.test(name)) {
      setNameAvailable(null);
      return;
    }
    const timer = setTimeout(async () => {
      setCheckingName(true);
      try {
        setNameAvailable(await wallet.checkAccountAvailable(previewId));
      } catch {
        setNameAvailable(null);
      } finally {
        setCheckingName(false);
      }
    }, 500);
    return () => clearTimeout(timer);
  }, [name]);

  const canCreate = /^[a-z0-9_-]{2,32}$/.test(name) && nameAvailable === true;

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
            Name your wallet
          </h1>
          <p
            style={{
              margin: '8px 0 0',
              fontSize: '15px',
              color: 'var(--color-text-secondary)',
            }}
          >
            Pick your on-chain name — same Face ID logs you back in on any
            device. No seed phrase, nothing to store.
          </p>
        </div>

        {/* Name Input */}
        <Card>
          <Input
            label="Wallet Name"
            placeholder="your-name"
            value={name}
            onChange={handleChange}
            autoFocus
          />

          {/* Preview */}
          {previewId && (
            <div style={{ marginTop: 12, fontSize: '14px' }}>
              {checkingName ? (
                <span style={{ color: 'var(--color-text-secondary)' }}>Checking availability...</span>
              ) : nameAvailable === true ? (
                <span style={{ color: 'var(--color-accent)', display: 'flex', alignItems: 'center', gap: 4 }}><Check size={14} /> {previewId} is available</span>
              ) : nameAvailable === false ? (
                <span style={{ color: 'var(--color-danger)' }}>✗ {previewId} is taken</span>
              ) : null}
            </div>
          )}
        </Card>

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
            disabled={!canCreate}
            loading={wallet.loading}
            onClick={() => wallet.createWallet(name, 'sub')}
            style={{ flex: 2 }}
          >
            Create {previewId}
          </Button>
        </div>
        <Button
          variant="ghost"
          disabled={!canCreate}
          loading={wallet.loading}
          onClick={() => wallet.createWallet(name, 'universal')}
          fullWidth
        >
          Advanced: server-free wallet (hash id 0u…, no mint needed — NOT {previewId})
        </Button>

        {/* Log Panel */}
        <LogPanel logs={wallet.log} />
      </div>
    </Screen>
  );
};
