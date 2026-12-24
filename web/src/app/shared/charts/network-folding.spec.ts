import { describe, expect, it } from 'vitest';
import type { NetworkModel } from '../models/network-model.models';
import { buildManyNames } from '../testing/network-records';
import {
  countRevealedMembers,
  describeBundle,
  findDrawnId,
  findOpenLitSet,
  foldNetwork,
  planFolds,
  seedPositions,
} from './network-folding';
import { brandHubId, buildNetwork } from './network-model';
import { buildNetworkIndex } from './network-view';

const NOW = Date.parse('2026-12-09T05:00:00Z');
const LINKED_ID = 'bundle:linked000001';
const SITE_ID = 'bundle:site00000001';
const OLDER_ID = 'bundle:older:polarpay';

const { candidates, graph } = buildManyNames();
const network = buildNetwork({ graph, candidates, scope: 'all' });
const plan = planFolds(network, NOW);

function countKinds(model: NetworkModel): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const node of model.nodes) {
    counts[node.kind] = (counts[node.kind] ?? 0) + 1;
  }
  return counts;
}

describe('planFolds', () => {
  it('groups names that share a signal, names on one site, and old names nothing ties', () => {
    expect([...plan.bundleById.keys()].sort()).toEqual([LINKED_ID, OLDER_ID, SITE_ID].sort());
    expect(plan.bundleById.get(LINKED_ID)?.members.map((member) => member.id)).toEqual([
      'linked000001',
      'linked000002',
      'linked000003',
    ]);
    expect(plan.bundleById.get(LINKED_ID)?.signalIds).toEqual(['sig-ip', 'sig-title']);
    expect(plan.bundleById.get(SITE_ID)?.kind).toBe('site');
    expect(plan.bundleById.get(OLDER_ID)?.members).toHaveLength(150);
  });

  it('leaves recent names nothing ties, and a brand with only two old names, as dots', () => {
    expect(plan.bundleIdByNodeId.has('recent000001')).toBe(false);
    expect(plan.bundleIdByNodeId.has('fewold000001')).toBe(false);
  });

  it('folds nothing on a small map', () => {
    const small = buildNetwork({ graph, candidates: candidates.slice(0, 199), scope: 'all' });
    const smallPlan = planFolds(small, NOW);
    expect(smallPlan.bundleById.size).toBe(0);
    expect(foldNetwork(small, smallPlan, null)).toBe(small);
  });
});

describe('foldNetwork', () => {
  it('draws each group as one node, tied to every brand its names copy', () => {
    const folded = foldNetwork(network, plan, null);
    expect(countKinds(folded)).toEqual({ brand: 2, candidate: 62, bundle: 3 });
    const linked = folded.nodes.find((node) => node.id === LINKED_ID);
    expect(linked).toMatchObject({ memberCount: 3, riskLevel: 'high', brandId: 'polarpay' });
    expect(
      folded.links.filter((link) => link.candidateId === LINKED_ID).map((link) => link.targetId),
    ).toEqual([brandHubId('polarpay'), brandHubId('maplemutual')]);
    const drawnIds = new Set(folded.nodes.map((node) => node.id));
    expect(
      folded.links.every((link) => drawnIds.has(link.candidateId) && drawnIds.has(link.targetId)),
    ).toBe(true);
  });

  it('keeps the counts of the whole network, and gives old names no risk color', () => {
    const folded = foldNetwork(network, plan, null);
    expect(folded.candidateCount).toBe(network.candidateCount);
    expect(folded.nodes.find((node) => node.id === brandHubId('polarpay'))?.memberCount).toBe(
      network.nodes.find((node) => node.id === brandHubId('polarpay'))?.memberCount,
    );
    expect(folded.nodes.find((node) => node.id === OLDER_ID)?.riskLevel).toBeNull();
  });

  it('draws the names and signals of the open group', () => {
    const opened = foldNetwork(network, plan, LINKED_ID);
    expect(countKinds(opened)).toEqual({ brand: 2, signal: 2, candidate: 65, bundle: 2 });
    expect(opened.links.filter((link) => link.kind === 'signal')).toHaveLength(5);
  });
});

describe('findDrawnId', () => {
  it('stands a folded name in for its group until the group opens', () => {
    expect(findDrawnId(plan, null, 'linked000002')).toBe(LINKED_ID);
    expect(findDrawnId(plan, null, 'sig-ip')).toBe(LINKED_ID);
    expect(findDrawnId(plan, LINKED_ID, 'linked000002')).toBe('linked000002');
    expect(findDrawnId(plan, null, 'recent000001')).toBe('recent000001');
  });
});

describe('findOpenLitSet', () => {
  it('lights the open group with its signals and its brands', () => {
    const bundle = plan.bundleById.get(LINKED_ID);
    if (bundle === undefined) {
      throw new Error('the linked group is missing');
    }
    const lit = findOpenLitSet(buildNetworkIndex(foldNetwork(network, plan, LINKED_ID)), bundle);
    expect([...lit.nodeIds].sort()).toEqual(
      [
        'linked000001',
        'linked000002',
        'linked000003',
        'sig-ip',
        'sig-title',
        brandHubId('polarpay'),
        brandHubId('maplemutual'),
      ].sort(),
    );
    expect(lit.linkKeys.has('linked000001|sig-ip')).toBe(true);
  });
});

describe('seedPositions', () => {
  it('spreads an opening group out from its circle, with no two names on one spot', () => {
    const opened = foldNetwork(network, plan, LINKED_ID);
    const seeded = seedPositions(opened, plan, new Map([[LINKED_ID, { x: 40, y: -20 }]]));
    const points = ['linked000001', 'linked000002', 'linked000003', 'sig-ip', 'sig-title'].map(
      (id) => seeded.get(id),
    );
    for (const point of points) {
      expect(Math.hypot((point?.x ?? 0) - 40, (point?.y ?? 0) + 20)).toBeLessThan(30);
    }
    expect(new Set(points.map((point) => `${point?.x} ${point?.y}`)).size).toBe(5);
  });

  it('puts a closing group in the middle of its names', () => {
    const folded = foldNetwork(network, plan, null);
    const seeded = seedPositions(
      folded,
      plan,
      new Map([
        ['linked000001', { x: 0, y: 0 }],
        ['linked000002', { x: 30, y: 0 }],
        ['linked000003', { x: 0, y: 60 }],
      ]),
    );
    expect(seeded.get(LINKED_ID)).toEqual({ x: 10, y: 20 });
  });
});

describe('countRevealedMembers', () => {
  it('counts the names a replay has reached', () => {
    const bundle = plan.bundleById.get(LINKED_ID);
    if (bundle === undefined) {
      throw new Error('the linked group is missing');
    }
    expect(countRevealedMembers(bundle, Number.POSITIVE_INFINITY)).toBe(3);
    expect(countRevealedMembers(bundle, bundle.members[0]?.revealAt ?? 0)).toBe(1);
  });
});

describe('describeBundle', () => {
  it('says what a group holds', () => {
    expect(describeBundle('linked', 14)).toBe('14 names linked together');
    expect(describeBundle('site', 2)).toBe('2 names on one site');
    expect(describeBundle('older', 1200)).toBe('1,200 names older than a week');
  });
});
