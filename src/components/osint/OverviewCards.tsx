import {
  Activity,
  Award,
  Globe,
  Lock,
  Mail,
  Network,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { StatusBadge } from '@/components/common/StatusBadge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';
import type { DomainScopeAnalysis } from '@/types/intelligence';

export function OverviewCards({
  analysis,
  email,
  onNavigateSection,
}: {
  analysis: DomainScopeAnalysis;
  email: EmailAnalysisResult | null;
  onNavigateSection: (section: string) => void;
}) {
  const healthById = new Map(analysis.healthIndicators.map((h) => [h.id, h]));
  const domainHealth = healthById.get('domain_reputation');
  const sslHealth = healthById.get('ssl_certificate');
  const ipHealth = healthById.get('ip_reputation');
  const emailHealth = healthById.get('email_reputation');

  const overallStatus = (() => {
    const statuses = analysis.healthIndicators.map((h) => h.status);
    if (statuses.includes('Problem')) return 'Problem' as const;
    if (statuses.includes('Warning')) return 'Warning' as const;
    if (statuses.every((s) => s === 'Clean')) return 'Clean' as const;
    if (statuses.some((s) => s === 'Clean')) return 'Clean' as const;
    return 'Unknown' as const;
  })();

  const ipCount = analysis.ips.value?.length ?? 0;
  const firstIp = analysis.ips.value?.[0];
  const subCount = analysis.subdomains.value?.length ?? 0;
  const certCount = analysis.certificates.value?.length ?? 0;
  const threatCount = analysis.threats.value?.length ?? 0;

  const cards = [
    {
      section: 'health',
      title: 'Domain Health',
      icon: ShieldCheck,
      value: <StatusBadge status={overallStatus} />,
      subtext:
        overallStatus === 'Unknown'
          ? 'Unknown — insufficient public telemetry'
          : 'Based on 4 non-scored health indicators',
    },
    {
      section: 'health',
      title: 'Reputation',
      icon: Activity,
      value: <StatusBadge status={domainHealth?.status ?? 'Unknown'} />,
      subtext: domainHealth?.summary ?? 'Unknown',
    },
    {
      section: 'certificates',
      title: 'SSL Status',
      icon: Lock,
      value: <StatusBadge status={sslHealth?.status ?? 'Unknown'} />,
      subtext: analysis.observatory.value?.grade
        ? `MDN Observatory Grade: ${analysis.observatory.value.grade}`
        : (sslHealth?.summary ?? 'Unknown'),
    },
    {
      section: 'ip',
      title: 'IP Infrastructure',
      icon: Network,
      value: (
        <span className="text-lg font-semibold text-foreground">
          {ipCount > 0 ? `${ipCount} IP(s)` : 'Unknown'}
        </span>
      ),
      subtext: firstIp
        ? `${firstIp.ip}${firstIp.asn ? ` • AS${firstIp.asn}` : ''} (${ipHealth?.status ?? 'Unknown'})`
        : 'No public IP records returned',
    },
    {
      section: 'email',
      title: 'Email Security',
      icon: Mail,
      value: <StatusBadge status={emailHealth?.status ?? 'Unknown'} />,
      subtext: email
        ? `MX: ${email.mxRecords.length} • SPF: ${email.spfRecord ? 'Yes' : 'No'} • DMARC: ${email.dmarcPolicy}`
        : 'Unknown',
    },
    {
      section: 'subdomains',
      title: 'Discovered Subdomains',
      icon: Globe,
      value: (
        <span className="text-lg font-semibold text-foreground">
          {analysis.target.kind === 'domain'
            ? analysis.subdomains.status === 'unavailable'
              ? 'Unknown'
              : subCount
            : 'N/A'}
        </span>
      ),
      subtext:
        analysis.target.kind === 'domain'
          ? 'Passive CT logs & OTX passive DNS'
          : 'Subdomains apply to domain targets',
    },
    {
      section: 'certificates',
      title: 'Associated Certificates',
      icon: Award,
      value: (
        <span className="text-lg font-semibold text-foreground">
          {analysis.target.kind === 'domain'
            ? analysis.certificates.value !== null
              ? certCount
              : 'Unknown'
            : 'N/A'}
        </span>
      ),
      subtext: analysis.certificates.source,
    },
    {
      section: 'threats',
      title: 'Threat Intelligence Findings',
      icon: ShieldAlert,
      value: (
        <span className="text-lg font-semibold text-foreground">
          {analysis.threats.value !== null ? threatCount : 'Unknown'}
        </span>
      ),
      subtext:
        threatCount > 0
          ? `${analysis.threats.value?.filter((t) => t.classification === 'confirmed').length ?? 0} confirmed, ${analysis.threats.value?.filter((t) => t.classification === 'indicator').length ?? 0} indicator(s)`
          : 'No findings in queried public feeds',
    },
  ];

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <button
            key={card.title}
            type="button"
            onClick={() => onNavigateSection(card.section)}
            className="text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent rounded-xl"
          >
            <Card className="h-full transition-colors hover:border-accent/60">
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-xs font-medium text-muted-foreground">
                  {card.title}
                </CardTitle>
                <Icon className="h-4 w-4 text-accent" aria-hidden="true" />
              </CardHeader>
              <CardContent className="space-y-1.5">
                <div>{card.value}</div>
                <p className="text-xs text-muted-foreground line-clamp-2">{card.subtext}</p>
              </CardContent>
            </Card>
          </button>
        );
      })}
    </div>
  );
}
