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

export type AsmWorkerRequest =
  | {
      id: string;
      action: 'correlate';
      payload: {
        analysis: DomainScopeAnalysis;
        email: EmailAnalysisResult | null;
        scope: ScopeRuleConfig;
        existingAssets: AsmAsset[];
        existingFindings: AsmFinding[];
        importedServices: NormalizedImportedService[];
      };
    }
  | {
      id: string;
      action: 'diff';
      payload: {
        baseline: AsmSnapshot;
        current: AsmSnapshot;
      };
    };

export type AsmWorkerResponse =
  | {
      id: string;
      ok: true;
      action: 'correlate';
      result: {
        assets: AsmAsset[];
        findings: AsmFinding[];
        posture: PostureScoreBreakdown;
        attackPaths: AttackPath[];
        snapshot: AsmSnapshot;
      };
    }
  | {
      id: string;
      ok: true;
      action: 'diff';
      result: AsmDiffResult;
    }
  | {
      id: string;
      ok: false;
      error: string;
    };

self.onmessage = (event: MessageEvent<AsmWorkerRequest>) => {
  const msg = event.data;
  try {
    if (msg.action === 'correlate') {
      const assets = buildNormalizedAsmAssets(msg.payload);
      const { findings, posture } = evaluateAsmFindingsAndRisk({
        analysis: msg.payload.analysis,
        email: msg.payload.email,
        assets,
        existingFindings: msg.payload.existingFindings,
        importedServices: msg.payload.importedServices,
      });
      const attackPaths = discoverAttackPaths({
        analysis: msg.payload.analysis,
        email: msg.payload.email,
        assets,
        findings,
        importedServices: msg.payload.importedServices,
      });
      const snapshot = createAsmSnapshot({
        analysis: msg.payload.analysis,
        assets,
        findings,
        posture,
        importedServices: msg.payload.importedServices,
      });
      const response: AsmWorkerResponse = {
        id: msg.id,
        ok: true,
        action: 'correlate',
        result: { assets, findings, posture, attackPaths, snapshot },
      };
      self.postMessage(response);
      return;
    }

    const diffResult = compareAsmSnapshots(msg.payload.baseline, msg.payload.current);
    const response: AsmWorkerResponse = {
      id: msg.id,
      ok: true,
      action: 'diff',
      result: diffResult,
    };
    self.postMessage(response);
  } catch (err) {
    const response: AsmWorkerResponse = {
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : 'ASM worker failure.',
    };
    self.postMessage(response);
  }
};
