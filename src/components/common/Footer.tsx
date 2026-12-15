import { Shield } from 'lucide-react';
import { Link } from 'react-router-dom';

export function Footer() {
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

          <div className="flex flex-wrap items-center gap-5 text-xs text-muted-foreground">
            <Link to="/" className="hover:text-foreground">
              Home
            </Link>
            <a href="#domain-health" className="hover:text-foreground">
              Domain Health
            </a>
            <a href="#domain-osint" className="hover:text-foreground">
              Domain OSINT
            </a>
            <a href="#data-sources" className="hover:text-foreground">
              Data Sources
            </a>
            <a href="#privacy-security" className="hover:text-foreground">
              Privacy &amp; Security
            </a>
          </div>
        </div>
      </div>
    </footer>
  );
}
