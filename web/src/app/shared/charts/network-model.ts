import type { GraphFile } from '../models/site-data.models';
import type {
  NetworkSource,
  NetworkModel,
  NetworkLink,
  NetworkNode,
  NetworkSighting,
  PublishedCandidate,
  DrawnCandidate,
  HubMember,
} from '../models/network-model.models';
import { MAX_SIGNAL_SIGHTINGS, MAX_NETWORK_CANDIDATES } from '../constants/network-model.constants';

/** The id of a brand's hub node. */
export function brandHubId(brandId: string): string {
  return `brand:${brandId}`;
}

export function buildNetwork(source: NetworkSource): NetworkModel {
  const published = findPublishedCandidates(source);
  const inScope = published.filter((candidate) => isInScope(candidate, source));
  const drawn = capCandidates(inScope);
  const drawnIds = new Set(drawn.map((candidate) => candidate.id));
  const sightings = findDrawnSightings(source, new Set(published.map((candidate) => candidate.id)));
  const hubs = buildHubs(drawn, sightings);
  const { signals, signalLinks } = buildSignals(source.graph, drawnIds, drawn);
  const spokes: NetworkLink[] = drawn.flatMap((candidate) =>
    candidate.brandId === null
      ? []
      : [
          {
            key: `${candidate.id}|${brandHubId(candidate.brandId)}`,
            candidateId: candidate.id,
            targetId: brandHubId(candidate.brandId),
            kind: 'brand' as const,
          },
        ],
  );
  const candidateNodes = drawn.map((candidate): NetworkNode => ({
    id: candidate.id,
    kind: 'candidate',
    label: candidate.label,
    brandId: candidate.brandId,
    campaignId: candidate.campaignId,
    siteName: candidate.siteName,
    riskLevel: candidate.riskLevel,
    riskScore: candidate.riskScore,
    signalKind: null,
    revealAt: candidate.revealAt,
    memberCount: 1,
  }));
  const sightingNodes = sightings.map((sighting): NetworkNode => ({
    id: sighting.id,
    kind: 'sighting',
    label: sighting.label,
    brandId: sighting.brandId,
    campaignId: null,
    siteName: null,
    riskLevel: null,
    riskScore: null,
    signalKind: null,
    revealAt: sighting.seenAt,
    memberCount: 1,
  }));
  const sightingSpokes = sightings.map((sighting): NetworkLink => ({
    key: `${sighting.id}|${brandHubId(sighting.brandId)}`,
    candidateId: sighting.id,
    targetId: brandHubId(sighting.brandId),
    kind: 'brand',
  }));
  const times = [
    ...drawn.map((candidate) => candidate.revealAt),
    ...sightings.map((sighting) => sighting.seenAt),
  ];
  return {
    nodes: [...hubs, ...signals, ...candidateNodes, ...sightingNodes],
    links: [...spokes, ...sightingSpokes, ...signalLinks],
    candidateCount: drawn.length,
    publishedCount: published.length,
    omittedCount: inScope.length - drawn.length,
    brandCount: hubs.length,
    signalCount: signals.length,
    campaignCount: countCampaigns(drawn),
    sightings,
    firstSeenAt: times.length > 0 ? Math.min(...times) : 0,
    lastSeenAt: times.length > 0 ? Math.max(...times) : 0,
  };
}

function countCampaigns(candidates: readonly DrawnCandidate[]): number {
  return new Set(candidates.flatMap((candidate) => candidate.campaignId ?? [])).size;
}

function findDrawnSightings(
  source: NetworkSource,
  publishedIds: ReadonlySet<string>,
): NetworkSighting[] {
  const byId = new Map<string, NetworkSighting>();
  for (const sighting of source.sightings ?? []) {
    if (!publishedIds.has(sighting.id) && !byId.has(sighting.id)) {
      byId.set(sighting.id, sighting);
    }
  }
  const sightings = [...byId.values()].sort(
    (a, b) => a.seenAt - b.seenAt || a.id.localeCompare(b.id),
  );
  return source.scope === 'signal' ? sightings.slice(-MAX_SIGNAL_SIGHTINGS) : sightings;
}

function isInScope(candidate: PublishedCandidate, source: NetworkSource): boolean {
  switch (source.scope) {
    case 'signal':
      return candidate.hasPhishingSigns ?? candidate.campaignId !== null;
    case 'all':
      return true;
  }
}

function findPublishedCandidates(source: NetworkSource): PublishedCandidate[] {
  if (source.candidates !== null) {
    return source.candidates.map((candidate) => ({
      id: candidate.candidate_id,
      label: candidate.display_domain_name,
      brandId: candidate.brand_id,
      brandName: candidate.brand_display_name,
      campaignId: candidate.campaign_id,
      siteName: candidate.registrable_domain_name ?? null,
      riskLevel: candidate.risk_level,
      riskScore: candidate.risk_score,
      revealAt: Date.parse(candidate.first_seen_at),
      hasPhishingSigns: candidate.assessment.outcome === 'phishing_signs',
    }));
  }
  const seen = new Set<string>();
  return (source.graph?.nodes ?? []).flatMap((node) => {
    if (node.kind !== 'candidate' || seen.has(node.id)) {
      return [];
    }
    seen.add(node.id);
    return [
      {
        id: node.id,
        label: node.label,
        brandId: null,
        brandName: null,
        campaignId: node.campaign_id,
        siteName: null,
        riskLevel: node.risk_level,
        riskScore: null,
        revealAt: 0,
        hasPhishingSigns: null,
      },
    ];
  });
}

function capCandidates(candidates: readonly DrawnCandidate[]): DrawnCandidate[] {
  const kept =
    candidates.length <= MAX_NETWORK_CANDIDATES
      ? [...candidates]
      : [...candidates]
          .sort((a, b) => (b.riskScore ?? 0) - (a.riskScore ?? 0) || b.revealAt - a.revealAt)
          .slice(0, MAX_NETWORK_CANDIDATES);
  return kept.sort((a, b) => a.revealAt - b.revealAt || a.id.localeCompare(b.id));
}

function buildHubs(
  drawn: readonly DrawnCandidate[],
  sightings: readonly NetworkSighting[],
): NetworkNode[] {
  const membersByBrandId = new Map<string, HubMember[]>();
  const addMember = (brandId: string, member: HubMember): void => {
    const members = membersByBrandId.get(brandId) ?? [];
    members.push(member);
    membersByBrandId.set(brandId, members);
  };
  for (const candidate of drawn) {
    if (candidate.brandId !== null) {
      addMember(candidate.brandId, candidate);
    }
  }
  for (const sighting of sightings) {
    addMember(sighting.brandId, { brandName: sighting.brandName, revealAt: sighting.seenAt });
  }
  return [...membersByBrandId.entries()]
    .map(([brandId, members]): NetworkNode => ({
      id: brandHubId(brandId),
      kind: 'brand',
      label: members.find((member) => member.brandName !== null)?.brandName ?? brandId,
      brandId,
      campaignId: null,
      siteName: null,
      riskLevel: null,
      riskScore: null,
      signalKind: null,
      revealAt: Math.min(...members.map((member) => member.revealAt)),
      memberCount: members.length,
    }))
    .sort((a, b) => b.memberCount - a.memberCount || a.label.localeCompare(b.label));
}

function buildSignals(
  graph: GraphFile | null,
  drawnIds: ReadonlySet<string>,
  drawn: readonly DrawnCandidate[],
): { signals: NetworkNode[]; signalLinks: NetworkLink[] } {
  if (graph === null) {
    return { signals: [], signalLinks: [] };
  }
  const revealAtById = new Map(drawn.map((candidate) => [candidate.id, candidate.revealAt]));
  const signalNodeById = new Map(
    graph.nodes.filter((node) => node.kind === 'signal').map((node) => [node.id, node]),
  );
  const memberIdsBySignalId = new Map<string, Set<string>>();
  for (const edge of graph.edges) {
    const [signalId, candidateId] = signalNodeById.has(edge.target)
      ? [edge.target, edge.source]
      : [edge.source, edge.target];
    if (!signalNodeById.has(signalId) || !drawnIds.has(candidateId)) {
      continue;
    }
    const members = memberIdsBySignalId.get(signalId) ?? new Set<string>();
    members.add(candidateId);
    memberIdsBySignalId.set(signalId, members);
  }
  const signals: NetworkNode[] = [];
  const signalLinks: NetworkLink[] = [];
  for (const [signalId, memberIds] of memberIdsBySignalId) {
    const node = signalNodeById.get(signalId);
    if (node === undefined || memberIds.size < 2) {
      continue;
    }
    const memberTimes = [...memberIds].map((id) => revealAtById.get(id) ?? 0).sort((a, b) => a - b);
    signals.push({
      id: signalId,
      kind: 'signal',
      label: node.label,
      brandId: null,
      campaignId: node.campaign_id,
      siteName: null,
      riskLevel: null,
      riskScore: null,
      signalKind: node.signal_kind,
      revealAt: memberTimes[1] ?? memberTimes[0] ?? 0,
      memberCount: memberIds.size,
    });
    for (const candidateId of [...memberIds].sort()) {
      signalLinks.push({
        key: `${candidateId}|${signalId}`,
        candidateId,
        targetId: signalId,
        kind: 'signal',
      });
    }
  }
  signals.sort((a, b) => b.memberCount - a.memberCount || a.id.localeCompare(b.id));
  return { signals, signalLinks };
}

/** The ids of candidates in `next` that `previous` did not draw at all: newly published names. */
export function findArrivals(
  previous: NetworkModel | null,
  next: NetworkModel,
): ReadonlySet<string> {
  if (previous === null) {
    return new Set();
  }
  const known = new Set(
    previous.nodes
      .filter((node) => node.kind === 'candidate' || node.kind === 'sighting')
      .map((node) => node.id),
  );
  return new Set(
    next.nodes
      .filter((node) => node.kind === 'candidate' && !known.has(node.id))
      .map((node) => node.id),
  );
}

/**
 * The sightings in `next` that came in while the map was open and are not in `announced` yet,
 * newest first: names the stream flagged since the map last showed an arrival.
 */
export function findSightingArrivals(
  announced: ReadonlySet<string>,
  next: NetworkModel,
): readonly NetworkSighting[] {
  return next.sightings
    .filter((sighting) => sighting.isFresh && !announced.has(sighting.id))
    .sort((a, b) => b.seenAt - a.seenAt || a.id.localeCompare(b.id));
}
