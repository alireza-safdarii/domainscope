import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import {
  createInitialSectionStatuses,
  runDomainScopeAnalysis,
  type FullAnalysisBundle,
  type SectionStatusMap,
} from '@/services/analyze-target';
import type { ValidatedTarget } from '@/types/intelligence';

export function useDomainAnalysis(target: ValidatedTarget | null) {
  const [liveProgress, setLiveProgress] = useState<{
    bundle: FullAnalysisBundle;
    sectionStatuses: SectionStatusMap;
  } | null>(null);

  useEffect(() => {
    setLiveProgress(null);
  }, [target?.kind, target?.normalized]);

  const query = useQuery<FullAnalysisBundle>({
    queryKey: ['domainscope-analysis', target?.kind, target?.normalized],
    enabled: Boolean(target),
    staleTime: 5 * 60 * 1000,
    gcTime: 15 * 60 * 1000,
    retry: false,
    queryFn: ({ signal }) => {
      if (!target) {
        throw new Error('No validated target provided.');
      }
      return runDomainScopeAnalysis(target, signal, (progress) => {
        if (!signal.aborted) {
          setLiveProgress(progress);
        }
      });
    },
  });

  const resolvedData = query.data ?? liveProgress?.bundle;
  const fallbackStatuses = createInitialSectionStatuses(target?.kind === 'domain');
  if (query.data && !liveProgress) {
    for (const key of Object.keys(fallbackStatuses) as Array<keyof SectionStatusMap>) {
      fallbackStatuses[key] = 'success';
    }
  }

  return {
    ...query,
    data: resolvedData,
    sectionStatuses: liveProgress?.sectionStatuses ?? fallbackStatuses,
  };
}
