import type { CandidateRecord, GraphFile, GraphNode, SignalKind } from '../models/site-data.models';
import { buildCandidateRecord } from './candidate-records';
import type { NetworkSighting } from '../models/network-model.models';

export function buildGraphNode(overrides: Partial<GraphNode> & Pick<GraphNode, 'id'>): GraphNode {
  return {
    kind: 'candidate',
    label: `${overrides.id}[.]example`,
    campaign_id: null,
    risk_level: null,
    signal_kind: null,
    size: 3,
    x: 0,
    y: 0,
    ...overrides,
  };
}

/** A graph.json with one signal per entry, linking the candidates listed with it. */
export function buildGraphFile(
  signals: readonly {
    readonly id: string;
    readonly kind: SignalKind;
    readonly label: string;
    readonly campaignId: string;
    readonly memberIds: readonly string[];
  }[],
): GraphFile {
  const nodes: GraphNode[] = [];
  const seen = new Set<string>();
  for (const signal of signals) {
    nodes.push(
      buildGraphNode({
        id: signal.id,
        kind: 'signal',
        label: signal.label,
        campaign_id: signal.campaignId,
        signal_kind: signal.kind,
      }),
    );
    for (const memberId of signal.memberIds) {
      if (!seen.has(memberId)) {
        seen.add(memberId);
        nodes.push(
          buildGraphNode({ id: memberId, campaign_id: signal.campaignId, risk_level: 'high' }),
        );
      }
    }
  }
  return {
    generated_at: '2026-12-09T05:00:00Z',
    nodes,
    edges: signals.flatMap((signal) =>
      signal.memberIds.map((memberId) => ({
        kind: signal.kind,
        source: memberId,
        target: signal.id,
      })),
    ),
  };
}

/** A live sighting as the map draws it, on a fictional brand and a reserved name. */
export function buildNetworkSighting(
  overrides: Partial<NetworkSighting> & Pick<NetworkSighting, 'id'>,
): NetworkSighting {
  return {
    label: `${overrides.id}-verify[.]test`,
    brandId: 'polarpay',
    brandName: 'PolarPay',
    matchKind: 'combo',
    seenAt: Date.parse('2026-12-09T05:10:00Z'),
    isFresh: false,
    ...overrides,
  };
}

/**
 * Two fictional brands: PolarPay with five candidates (three in one campaign, tied by an IP and a
 * certificate), and Maple Mutual with two (one of them in the same campaign).
 */
export function buildNetworkFixture(): {
  readonly candidates: readonly CandidateRecord[];
  readonly graph: GraphFile;
} {
  const campaignId = 'cmp-00000000000a';
  const candidate = (
    id: string,
    brand: 'polarpay' | 'maplemutual',
    score: number,
    firstSeenAt: string,
    isInCampaign: boolean,
  ): CandidateRecord =>
    buildCandidateRecord({
      candidate_id: id,
      display_domain_name: `${id}-login[.]example`,
      brand_id: brand,
      brand_display_name: brand === 'polarpay' ? 'PolarPay' : 'Maple Mutual',
      risk_score: score,
      risk_level: score >= 0.6 ? 'high' : score >= 0.3 ? 'medium' : 'low',
      first_seen_at: firstSeenAt,
      campaign_id: isInCampaign ? campaignId : null,
    });
  const candidates = [
    candidate('aaaaaaaaaaa1', 'polarpay', 0.9, '2026-12-01T00:00:00Z', true),
    candidate('aaaaaaaaaaa2', 'polarpay', 0.8, '2026-12-03T00:00:00Z', true),
    candidate('aaaaaaaaaaa3', 'polarpay', 0.2, '2026-12-05T00:00:00Z', false),
    candidate('aaaaaaaaaaa4', 'polarpay', 0.4, '2026-12-08T12:00:00Z', false),
    candidate('aaaaaaaaaaa5', 'polarpay', 0.7, '2026-12-09T04:00:00Z', false),
    candidate('bbbbbbbbbbb1', 'maplemutual', 0.65, '2026-12-02T00:00:00Z', true),
    candidate('bbbbbbbbbbb2', 'maplemutual', 0.1, '2026-12-06T00:00:00Z', false),
  ];
  const graph = buildGraphFile([
    {
      id: 'sig-ip',
      kind: 'ip',
      label: '203.0.113.7',
      campaignId,
      memberIds: ['aaaaaaaaaaa1', 'aaaaaaaaaaa2', 'bbbbbbbbbbb1'],
    },
    {
      id: 'sig-cert',
      kind: 'certificate',
      label: 'sha256:00ff',
      campaignId,
      memberIds: ['aaaaaaaaaaa1', 'aaaaaaaaaaa2'],
    },
    {
      id: 'sig-lonely',
      kind: 'page_title',
      label: 'Sign in',
      campaignId,
      memberIds: ['zzzzzzzzzzz9'],
    },
  ]);
  return { candidates, graph };
}

export function buildManyNames(): {
  readonly candidates: readonly CandidateRecord[];
  readonly graph: GraphFile;
} {
  const name = (
    prefix: string,
    number: number,
    brand: 'polarpay' | 'maplemutual',
    firstSeenAt: string,
    siteName: string | null = null,
  ): CandidateRecord => {
    const id = `${prefix}${number.toString().padStart(12 - prefix.length, '0')}`;
    return buildCandidateRecord({
      candidate_id: id,
      display_domain_name: `${id}[.]example`,
      registrable_domain_name: siteName ?? `${id}[.]example`,
      brand_id: brand,
      brand_display_name: brand === 'polarpay' ? 'PolarPay' : 'Maple Mutual',
      risk_score: 0.9,
      risk_level: 'high',
      first_seen_at: firstSeenAt,
      campaign_id: null,
    });
  };
  const range = (count: number): number[] => Array.from({ length: count }, (_, index) => index + 1);
  const candidates = [
    name('linked', 1, 'polarpay', '2026-12-06T00:00:00Z'),
    name('linked', 2, 'polarpay', '2026-12-07T00:00:00Z'),
    name('linked', 3, 'maplemutual', '2026-12-08T00:00:00Z'),
    name('site', 1, 'polarpay', '2026-12-07T00:00:00Z', 'shared[.]example'),
    name('site', 2, 'polarpay', '2026-12-08T00:00:00Z', 'shared[.]example'),
    name('fewold', 1, 'maplemutual', '2026-11-20T00:00:00Z'),
    name('fewold', 2, 'maplemutual', '2026-11-21T00:00:00Z'),
    ...range(150).map((number) => name('older', number, 'polarpay', '2026-11-25T00:00:00Z')),
    ...range(60).map((number) => name('recent', number, 'polarpay', '2026-12-08T12:00:00Z')),
  ];
  const graph = buildGraphFile([
    {
      id: 'sig-ip',
      kind: 'ip',
      label: '203.0.113.7',
      campaignId: 'cmp-00000000000b',
      memberIds: ['linked000001', 'linked000002', 'linked000003'],
    },
    {
      id: 'sig-title',
      kind: 'page_title',
      label: 'Sign in',
      campaignId: 'cmp-00000000000b',
      memberIds: ['linked000001', 'linked000002'],
    },
  ]);
  return { candidates, graph };
}
