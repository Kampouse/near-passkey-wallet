import React from 'react';
import ReactDOM from 'react-dom/client';
import './styles/global.css';

// LAST-RESORT error surface: any rejected promise anywhere in the app becomes a
// visible toast. No more silent failures on mobile.
window.addEventListener('unhandledrejection', (e) => {
  const msg = String((e.reason as any)?.message ?? e.reason ?? 'unknown error');
  let host = document.getElementById('rejection-toast');
  if (!host) {
    host = document.createElement('div');
    host.id = 'rejection-toast';
    host.style.cssText = 'position:fixed;bottom:12px;left:12px;right:12px;z-index:99999;pointer-events:none';
    document.body.appendChild(host);
  }
  const t = document.createElement('div');
  t.style.cssText = 'margin-top:6px;padding:10px;border:1px solid #f87171;border-radius:8px;background:rgba(248,113,113,0.15);color:#fca5a5;font-size:11px;word-break:break-word;pointer-events:auto';
  t.textContent = '⚠️ ' + msg.slice(0, 300);
  import('./lib/uilog').then(m => m.uiLog('REJECTED: ' + msg.slice(0, 180)));
  t.onclick = () => t.remove();
  host.appendChild(t);
  setTimeout(() => t.remove(), 15000);
});
import App from './app/App';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
