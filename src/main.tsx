import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from '@/app/App';
import { initDomainScopeBrowserApi } from '@/sdk/domainscope-api';
import { applyTheme, getSavedTheme } from '@/utils/theme';
import '@/index.css';

applyTheme(getSavedTheme());
initDomainScopeBrowserApi();

if (typeof window !== 'undefined' && 'serviceWorker' in navigator && import.meta.env.PROD) {
  window.addEventListener('load', () => {
    const swUrl = `${import.meta.env.BASE_URL}sw.js`;
    navigator.serviceWorker.register(swUrl).catch(() => undefined);
  });
}

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root mount element #root was not found.');
}

createRoot(rootEl).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
