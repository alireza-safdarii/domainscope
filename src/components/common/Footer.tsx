import { Shield } from 'lucide-react';
import { Link, useLocation } from 'react-router-dom';

export function Footer() {
  const location = useLocation();
  const isHome = location.pathname === '/';

  const scrollOnSamePage = (id?: string) => {
    if (!isHome) return;
    if (!id) {
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <footer className="border-t border-border bg-surface/60">
      <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3">
            <Shield className="h-5 w-5 text-accent mt-0.5 shrink-0" aria-hidden="true" />
            <div>
              <p className="text-sm font-semibold text-foreground">
                DomainScope — Serverless Domain Health &amp; OSINT Intelligence
              </p>
              <p className="text-xs text-muted-foreground mt-1 max-w-xl">
                All lookups execute directly in your browser using keyless, CORS-enabled public
                intelligence endpoints. No backend server, no telemetry tracking, and no private API
                keys are embedded.
              </p>
            </div>
          </div>

          <nav
            className="flex flex-wrap items-center gap-5 text-xs text-muted-foreground"
            aria-label="Footer Navigation"
          >
            <Link to="/" onClick={() => scrollOnSamePage()} className="hover:text-foreground">
              Home
            </Link>
            <Link
              to="/#domain-health"
              onClick={() => scrollOnSamePage('domain-health')}
              className="hover:text-foreground"
            >
              Domain Health
            </Link>
            <Link
              to="/#domain-osint"
              onClick={() => scrollOnSamePage('domain-osint')}
              className="hover:text-foreground"
            >
              Domain OSINT
            </Link>
            <Link to="/compare" className="hover:text-foreground">
              Compare Targets
            </Link>
            <Link to="/api" className="hover:text-foreground">
              Browser API
            </Link>
            <Link
              to="/#data-sources"
              onClick={() => scrollOnSamePage('data-sources')}
              className="hover:text-foreground"
            >
              Data Sources
            </Link>
            <Link
              to="/#privacy-security"
              onClick={() => scrollOnSamePage('privacy-security')}
              className="hover:text-foreground"
            >
              Privacy &amp; Security
            </Link>
          </nav>
        </div>
      </div>
    </footer>
  );
}
