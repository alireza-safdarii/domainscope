import { Download, ExternalLink, Menu, Radar, ShieldCheck, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { cn } from '@/lib/utils';

const GITHUB_URL = import.meta.env.VITE_GITHUB_URL || 'https://github.com/';

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

export function Header() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [installPrompt, setInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const location = useLocation();
  const isHome = location.pathname === '/';

  useEffect(() => {
    const onBeforeInstall = (e: Event) => {
      e.preventDefault();
      setInstallPrompt(e as BeforeInstallPromptEvent);
    };
    const onInstalled = () => setInstallPrompt(null);
    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, []);

  const handleInstallApp = async () => {
    if (!installPrompt) return;
    await installPrompt.prompt();
    const res = await installPrompt.userChoice.catch(() => ({ outcome: 'dismissed' }));
    if (res.outcome === 'accepted') {
      setInstallPrompt(null);
    }
  };

  const navItems = [
    { label: 'Home', to: '/', hash: '' },
    { label: 'Domain Health', to: '/#domain-health', hash: '#domain-health' },
    { label: 'Domain OSINT', to: '/#domain-osint', hash: '#domain-osint' },
    { label: 'Compare', to: '/compare', hash: '' },
    { label: 'API', to: '/api', hash: '' },
    { label: 'Documentation', to: '/#data-sources', hash: '#data-sources' },
  ];

  const handleNavClick = (hash: string) => {
    setMobileOpen(false);
    if (isHome) {
      if (!hash) {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      } else {
        document.getElementById(hash.slice(1))?.scrollIntoView({ behavior: 'smooth' });
      }
    }
  };

  return (
    <header className="sticky top-0 z-40 border-b border-border bg-background/95 backdrop-blur">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <Link
          to="/"
          onClick={() => handleNavClick('')}
          className="flex items-center gap-2.5 text-foreground hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent rounded-md"
        >
          <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-card text-accent">
            <Radar className="h-5 w-5" aria-hidden="true" />
          </span>
          <span className="flex flex-col">
            <span className="text-base font-semibold tracking-tight leading-none">DomainScope</span>
            <span className="text-[11px] text-muted-foreground leading-tight mt-0.5">
              Serverless Intelligence
            </span>
          </span>
        </Link>

        <nav className="hidden md:flex items-center gap-5" aria-label="Primary Navigation">
          {navItems.map((item) => (
            <Link
              key={item.label}
              to={item.to}
              onClick={() => handleNavClick(item.hash)}
              className={cn(
                'text-sm font-medium transition-colors hover:text-foreground',
                location.pathname === item.to || (isHome && item.label === 'Home')
                  ? 'text-foreground'
                  : 'text-muted-foreground',
              )}
            >
              {item.label}
            </Link>
          ))}
          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 text-sm font-medium text-muted-foreground hover:text-foreground transition-colors"
          >
            GitHub
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
          </a>
          {installPrompt && (
            <button
              type="button"
              onClick={() => void handleInstallApp()}
              className="inline-flex items-center gap-1.5 rounded-md border border-accent/40 bg-accent/10 px-2.5 py-1 text-xs font-medium text-accent hover:bg-accent/20 transition-colors"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Install App
            </button>
          )}
          <span className="hidden lg:inline-flex items-center gap-1.5 rounded-full border border-border bg-surface px-2.5 py-1 text-xs text-muted-foreground">
            <ShieldCheck className="h-3.5 w-3.5 text-success" aria-hidden="true" />
            Browser-Only
          </span>
        </nav>

        <button
          type="button"
          className="md:hidden inline-flex items-center justify-center rounded-lg border border-border bg-surface p-2 text-foreground"
          onClick={() => setMobileOpen((prev) => !prev)}
          aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
          aria-expanded={mobileOpen}
        >
          {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {mobileOpen && (
        <div className="border-t border-border bg-surface px-4 py-4 md:hidden">
          <nav className="flex flex-col gap-3" aria-label="Mobile Navigation">
            {navItems.map((item) => (
              <Link
                key={item.label}
                to={item.to}
                onClick={() => handleNavClick(item.hash)}
                className="text-sm font-medium text-muted-foreground hover:text-foreground py-1"
              >
                {item.label}
              </Link>
            ))}
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-sm font-medium text-muted-foreground hover:text-foreground py-1"
            >
              GitHub
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
            {installPrompt && (
              <button
                type="button"
                onClick={() => {
                  setMobileOpen(false);
                  void handleInstallApp();
                }}
                className="inline-flex w-fit items-center gap-1.5 rounded-md border border-accent/40 bg-accent/10 px-3 py-1.5 text-xs font-medium text-accent"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Install App
              </button>
            )}
          </nav>
        </div>
      )}
    </header>
  );
}
