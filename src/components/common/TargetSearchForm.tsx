import { AlertCircle, Search } from 'lucide-react';
import { useState, type SyntheticEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { consumeRateBudget } from '@/utils/security';
import { validateTarget } from '@/utils/validation';

interface TargetSearchFormProps {
  initialValue?: string;
  compact?: boolean;
  mode?: 'health' | 'osint';
  baseRoute?: '/analyze' | '/asm';
  onAnalyzed?: () => void;
}

export function TargetSearchForm({
  initialValue = '',
  compact = false,
  mode,
  baseRoute = '/analyze',
  onAnalyzed,
}: TargetSearchFormProps) {
  const [value, setValue] = useState(initialValue);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();

  const handleSubmit = (event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault();
    const budget = consumeRateBudget('ui-search', 20, 60_000);
    if (!budget.allowed) {
      setError(`Too many rapid lookups. Please wait ${budget.retryAfterSeconds}s.`);
      return;
    }
    const validation = validateTarget(value);
    if (!validation.ok || !validation.target) {
      setError(validation.error ?? 'Invalid domain or IP address.');
      return;
    }
    setError(null);
    onAnalyzed?.();
    const suffix = mode ? `?mode=${mode}` : '';
    void navigate(`${baseRoute}/${encodeURIComponent(validation.target.normalized)}${suffix}`);
  };

  return (
    <form onSubmit={handleSubmit} className="w-full" noValidate>
      <div className="flex flex-col gap-2.5 sm:flex-row">
        <div className="relative flex-1">
          <Search
            className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground"
            aria-hidden="true"
          />
          <Input
            type="text"
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              if (error) setError(null);
            }}
            placeholder="Enter a domain or IP address..."
            aria-label="Target domain or IP address"
            aria-invalid={Boolean(error)}
            className={compact ? 'h-10 pl-10 text-sm' : 'h-12 pl-10 text-base bg-card'}
          />
        </div>
        <Button type="submit" size={compact ? 'default' : 'lg'} className="shrink-0">
          Analyze
        </Button>
      </div>
      {error && (
        <p role="alert" className="mt-2 flex items-center gap-1.5 text-xs text-critical text-left">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </p>
      )}
    </form>
  );
}
