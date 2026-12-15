import { buildNormalizedAsmAssets } from '@/modules/asm/asset-inventory';
import { discoverAttackPaths } from '@/modules/asm/attack-paths';
import { compareAsmSnapshots, createAsmSnapshot } from '@/modules/asm/diff-engine';
import { evaluateAsmFindingsAndRisk } from '@/modules/asm/risk-engine';
import type { EmailAnalysisResult } from '@/modules/osint/email-analysis';
import type {
  AsmAsset,
  AsmDiffResult,
  AsmFinding,
  AsmSnapshot,
  AttackPath,
  NormalizedImportedService,
  PostureScoreBreakdown,
  ScopeRuleConfig,
} from '@/types/asm';
import type { DomainScopeAnalysis } from '@/types/intelligence';
import type { AsmWorkerRequest, AsmWorkerResponse } from '@/workers/asm-worker';

export interface AsmCorrelationOutput {
  assets: AsmAsset[];
  findings: AsmFinding[];
  posture: PostureScoreBreakdown;
  attackPaths: AttackPath[];
  snapshot: AsmSnapshot;
}

function runInWorker<T>(request: AsmWorkerRequest): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const worker = new Worker(new URL('../../workers/asm-worker.ts', import.meta.url), {
      type: 'module',
    });
    const cleanup = () => worker.terminate();
    worker.onmessage = (ev: MessageEvent<AsmWorkerResponse>) => {
      cleanup();
      if (ev.data.ok) {
        resolve(ev.data.result as T);
      } else {
        reject(new Error(ev.data.error));
      }
    };
    worker.onerror = () => {
      cleanup();
      reject(new Error('Web Worker execution error.'));
    };
    worker.postMessage(request);
  });
}

export async function runAsmCorrelationOffThread(params: {
  analysis: DomainScopeAnalysis;
  email: EmailAnalysisResult | null;
  scope: ScopeRuleConfig;
  existingAssets: AsmAsset[];
  existingFindings: AsmFinding[];
  importedServices: NormalizedImportedService[];
}): Promise<AsmCorrelationOutput> {
  if (typeof Worker !== 'undefined') {
    try {
      return await runInWorker<AsmCorrelationOutput>({
        id: `cor-${Date.now()}`,
        action: 'correlate',
        payload: params,
      });
    } catch {
      // Fallback safely to main thread if worker creation is blocked
    }
  }

  const assets = buildNormalizedAsmAssets(params);
  const { findings, posture } = evaluateAsmFindingsAndRisk({
    analysis: params.analysis,
    email: params.email,
    assets,
    existingFindings: params.existingFindings,
    importedServices: params.importedServices,
  });
  const attackPaths = discoverAttackPaths({
    analysis: params.analysis,
    email: params.email,
    assets,
    findings,
    importedServices: params.importedServices,
  });
  const snapshot = createAsmSnapshot({
    analysis: params.analysis,
    assets,
    findings,
    posture,
    importedServices: params.importedServices,
  });
  return { assets, findings, posture, attackPaths, snapshot };
}

export async function runAsmDiffOffThread(
  baseline: AsmSnapshot,
  current: AsmSnapshot,
): Promise<AsmDiffResult> {
  if (typeof Worker !== 'undefined') {
    try {
      return await runInWorker<AsmDiffResult>({
        id: `diff-${Date.now()}`,
        action: 'diff',
        payload: { baseline, current },
      });
    } catch {
      // Fallback cleanly
    }
  }
  return compareAsmSnapshots(baseline, current);
}
