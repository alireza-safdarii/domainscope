import { useQuery } from '@tanstack/react-query';
import { runDomainScopeAnalysis, type FullAnalysisBundle } from '@/services/analyze-target';
import type { ValidatedTarget } from '@/types/intelligence';

export function useDomainAnalysis(target: ValidatedTarget | null) {
  return useQuery<FullAnalysisBundle>({
    queryKey: ['domainscope-analysis', target?.kind, target?.normalized],
    enabled: Boolean(target),
    staleTime: 5 * 60 * 1000,
    gcTime: 15 * 60 * 1000,
    retry: false,
    queryFn: ({ signal }) => {
      if (!target) {
        throw new Error('No validated target provided.');
      }
      return runDomainScopeAnalysis(target, signal);
    },
  });
}
