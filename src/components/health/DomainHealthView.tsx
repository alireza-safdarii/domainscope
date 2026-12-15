import { Globe, Info, Lock, Mail, Server, ShieldAlert } from 'lucide-react';
import { StatusBadge } from '@/components/common/StatusBadge';
import { TermTooltip } from '@/components/common/TermTooltip';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import type { HealthIndicator } from '@/types/intelligence';

const INDICATOR_META: Record<HealthIndicator['id'], { icon: typeof Globe; tooltip: string }> = {
  domain_reputation: {
    icon: ShieldAlert,
    tooltip:
      'Checks public threat feeds for phishing, malware, and abuse reports referencing the domain name itself.',
  },
  ssl_certificate: {
    icon: Lock,
    tooltip:
      'Evaluates HTTPS availability and public SSL/TLS certificates via Certificate Transparency logs and MDN Observatory.',
  },
  ip_reputation: {
    icon: Server,
    tooltip:
      'Evaluates the resolved IP infrastructure for abuse reports, network ownership, and passive exposure indicators.',
  },
  email_reputation: {
    icon: Mail,
    tooltip:
      'Checks MX, SPF, DMARC, and common DKIM selectors. Valid DNS records do not by themselves guarantee inbox delivery.',
  },
};

export function DomainHealthView({ indicators }: { indicators: HealthIndicator[] }) {
  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-border bg-surface p-4 sm:p-5">
        <div className="flex items-start gap-3">
          <Info className="h-5 w-5 text-accent shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-1 text-sm">
            <h2 className="font-semibold text-foreground">
              Domain Health Assessment (Simplified View)
            </h2>
            <p className="text-muted-foreground">
              Designed for website owners and general users. Each of the four indicators uses an
              evidence-based status (<strong>Clean</strong>, <strong>Warning</strong>,{' '}
              <strong>Problem</strong>, or <strong>Unknown</strong>) with no arbitrary 0–100 score.
            </p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {indicators.map((indicator) => {
          const meta = INDICATOR_META[indicator.id];
          const Icon = meta.icon;
          return (
            <Card key={indicator.id} className="flex flex-col justify-between">
              <CardHeader className="pb-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-surface text-accent">
                      <Icon className="h-4 w-4" aria-hidden="true" />
                    </span>
                    <div>
                      <div className="flex items-center gap-1.5">
                        <CardTitle>{indicator.title}</CardTitle>
                        <TermTooltip term={indicator.title} explanation={meta.tooltip} />
                      </div>
                      <CardDescription className="text-xs mt-0.5">
                        Confidence: {indicator.confidence}
                      </CardDescription>
                    </div>
                  </div>
                  <StatusBadge status={indicator.status} />
                </div>
              </CardHeader>

              <CardContent className="space-y-4">
                <p className="text-sm text-foreground leading-relaxed">{indicator.summary}</p>

                {indicator.details.length > 0 && (
                  <ul className="space-y-1.5 rounded-lg border border-border bg-surface/70 p-3 text-xs text-muted-foreground">
                    {indicator.details.map((detail) => (
                      <li key={detail} className="break-words">
                        • {detail}
                      </li>
                    ))}
                  </ul>
                )}

                {indicator.distinctions.length > 0 && (
                  <div className="space-y-1 text-xs text-muted-foreground border-t border-border pt-3">
                    {indicator.distinctions.map((note) => (
                      <p key={note}>{note}</p>
                    ))}
                  </div>
                )}

                {indicator.sources.length > 0 && (
                  <p className="text-[11px] text-muted-foreground">
                    Sources: {indicator.sources.join(', ')}
                  </p>
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
