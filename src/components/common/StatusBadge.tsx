import { AlertTriangle, CheckCircle2, HelpCircle, XCircle } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import type { HealthStatus } from '@/types/intelligence';

export function StatusBadge({ status }: { status: HealthStatus }) {
  switch (status) {
    case 'Clean':
      return (
        <Badge variant="clean">
          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
          Clean
        </Badge>
      );
    case 'Warning':
      return (
        <Badge variant="warning">
          <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
          Warning
        </Badge>
      );
    case 'Problem':
      return (
        <Badge variant="problem">
          <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
          Problem
        </Badge>
      );
    default:
      return (
        <Badge variant="unknown">
          <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
          Unknown
        </Badge>
      );
  }
}
