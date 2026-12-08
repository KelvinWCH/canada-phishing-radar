import { describe, expect, it } from 'vitest';
import { buildAssessment, buildCandidateRecord } from '../testing/candidate-records';
import { buildNetworkFixture, buildNetworkSighting } from '../testing/network-records';
import { brandHubId, buildNetwork, findArrivals, findSightingArrivals } from './network-model';
import { MAX_NETWORK_CANDIDATES, MAX_SIGNAL_SIGHTINGS } from '../constants/network-model.constants';

describe('buildNetwork', () => {
  const { candidates, graph } = buildNetworkFixture();

  it('hangs every candidate on a spoke from its brand hub, the busiest brand first', () => {
    const network = buildNetwork({ graph, candidates, scope: 'all' });
    const hubs = network.nodes.filter((node) => node.kind === 'brand');
    expect(hubs.map((hub) => [hub.id, hub.label, hub.memberCount])).toEqual([
      [brandHubId('polarpay'), 'PolarPay', 5],
      [brandHubId('maplemutual'), 'Maple Mutual', 2],
    ]);
    const spokes = network.links.filter((link) => link.kind === 'brand');
    expect(spokes).toHaveLength(7);
    expect(spokes).toContainEqual({
      key: `bbbbbbbbbbb2|${brandHubId('maplemutual')}`,
      candidateId: 'bbbbbbbbbbb2',
      targetId: brandHubId('maplemutual'),
      kind: 'brand',
    });
    expect(network.candidateCount).toBe(7);
    expect(network.brandCount).toBe(2);
    expect(network.campaignCount).toBe(1);
  });

  it('keeps only signals that tie two or more drawn candidates, the most shared first', () => {
    const network = buildNetwork({ graph, candidates, scope: 'all' });
    const signals = network.nodes.filter((node) => node.kind === 'signal');
    expect(signals.map((signal) => [signal.id, signal.memberCount])).toEqual([
      ['sig-ip', 3],
      ['sig-cert', 2],
    ]);
    expect(network.signalCount).toBe(2);
    expect(network.links.filter((link) => link.kind === 'signal')).toHaveLength(5);
  });

  it('reveals a signal when its second member is first seen', () => {
    const network = buildNetwork({ graph, candidates, scope: 'all' });
    const ip = network.nodes.find((node) => node.id === 'sig-ip');
    expect(ip?.revealAt).toBe(Date.parse('2026-12-02T00:00:00Z'));
    const hub = network.nodes.find((node) => node.id === brandHubId('polarpay'));
    expect(hub?.revealAt).toBe(Date.parse('2026-12-01T00:00:00Z'));
  });

  it('orders nodes hubs, then signals, then candidates oldest first', () => {
    const network = buildNetwork({ graph, candidates, scope: 'all' });
    const kinds = network.nodes.map((node) => node.kind);
    expect(kinds.indexOf('signal')).toBeGreaterThan(kinds.lastIndexOf('brand'));
    expect(kinds.indexOf('candidate')).toBeGreaterThan(kinds.lastIndexOf('signal'));
    const times = network.nodes
      .filter((node) => node.kind === 'candidate')
      .map((node) => node.revealAt);
    expect(times).toEqual([...times].sort((a, b) => a - b));
    expect(network.firstSeenAt).toBe(Date.parse('2026-12-01T00:00:00Z'));
    expect(network.lastSeenAt).toBe(Date.parse('2026-12-09T04:00:00Z'));
  });

  it("falls back to graph.json's campaign members, without brand hubs", () => {
    const network = buildNetwork({ graph, candidates: null, scope: 'all' });
    expect(network.nodes.filter((node) => node.kind === 'brand')).toEqual([]);
    expect(network.candidateCount).toBe(4);
    expect(network.signalCount).toBe(2);
  });

  it('holds only the names with signs of phishing in the signal scope, out of every one', () => {
    const withSigns = new Set(['aaaaaaaaaaa1', 'aaaaaaaaaaa2', 'aaaaaaaaaaa4']);
    const assessed = candidates.map((candidate) =>
      withSigns.has(candidate.candidate_id)
        ? { ...candidate, assessment: buildAssessment('phishing_signs') }
        : candidate,
    );
    const network = buildNetwork({
      graph,
      candidates: assessed,
      scope: 'signal',
    });
    expect(
      network.nodes.filter((node) => node.kind === 'candidate').map((node) => node.id),
    ).toEqual(['aaaaaaaaaaa1', 'aaaaaaaaaaa2', 'aaaaaaaaaaa4']);
    expect(network).toMatchObject({
      candidateCount: 3,
      publishedCount: 7,
      omittedCount: 0,
      brandCount: 1,
      campaignCount: 1,
    });
    expect(network.signalCount).toBe(2);
    expect(network.links.some((link) => link.candidateId === 'bbbbbbbbbbb1')).toBe(false);
  });

  it("falls back to graph.json's campaign members in the signal scope: it has no assessments", () => {
    const network = buildNetwork({ graph, candidates: null, scope: 'signal' });
    expect(network.candidateCount).toBe(4);
    expect(network.publishedCount).toBe(4);
  });

  it('keeps the highest scores when there are too many candidates to draw', () => {
    const many = Array.from({ length: MAX_NETWORK_CANDIDATES + 5 }, (_, index) =>
      buildCandidateRecord({
        candidate_id: index.toString(16).padStart(12, '0'),
        risk_score: index / (MAX_NETWORK_CANDIDATES + 5),
      }),
    );
    const network = buildNetwork({ graph: null, candidates: many, scope: 'all' });
    expect(network.candidateCount).toBe(MAX_NETWORK_CANDIDATES);
    expect(network.omittedCount).toBe(5);
    const scores = network.nodes.flatMap((node) => node.riskScore ?? []);
    expect(Math.min(...scores)).toBeGreaterThanOrEqual(5 / (MAX_NETWORK_CANDIDATES + 5));
  });
});

describe('findArrivals', () => {
  const { candidates, graph } = buildNetworkFixture();

  it('finds the candidates the newer network has that the older one lacked', () => {
    const before = buildNetwork({
      graph,
      candidates: candidates.slice(0, 5),
      scope: 'all',
    });
    const after = buildNetwork({ graph, candidates, scope: 'all' });
    expect([...findArrivals(before, after)].sort()).toEqual(['bbbbbbbbbbb1', 'bbbbbbbbbbb2']);
    expect(findArrivals(after, after).size).toBe(0);
  });

  it('counts nothing as arrived on the first load', () => {
    const network = buildNetwork({ graph, candidates, scope: 'all' });
    expect(findArrivals(null, network).size).toBe(0);
  });

  it('does not count a live sighting as new when a publish scores it', () => {
    const before = buildNetwork({
      graph,
      candidates: candidates.slice(0, 5),
      scope: 'all',
      sightings: [buildNetworkSighting({ id: 'bbbbbbbbbbb1', brandId: 'maplemutual' })],
    });
    const after = buildNetwork({ graph, candidates, scope: 'all' });
    expect([...findArrivals(before, after)]).toEqual(['bbbbbbbbbbb2']);
  });
});

describe('live sightings on the network', () => {
  const { candidates, graph } = buildNetworkFixture();
  const sightings = [
    buildNetworkSighting({ id: 'ccccccccccc2', seenAt: Date.parse('2026-12-09T05:11:00Z') }),
    buildNetworkSighting({ id: 'ccccccccccc1', seenAt: Date.parse('2026-12-09T05:09:00Z') }),
    buildNetworkSighting({ id: 'aaaaaaaaaaa5' }),
    buildNetworkSighting({
      id: 'ccccccccccc3',
      brandId: 'northwind',
      brandName: 'Northwind',
      seenAt: Date.parse('2026-12-09T05:11:30Z'),
    }),
  ];

  it('hangs the unpublished ones on their brand hub, oldest first, as their own kind', () => {
    const network = buildNetwork({ graph, candidates, scope: 'all', sightings });
    expect(network.sightings.map((sighting) => sighting.id)).toEqual([
      'ccccccccccc1',
      'ccccccccccc2',
      'ccccccccccc3',
    ]);
    expect(network.nodes.filter((node) => node.kind === 'sighting')).toHaveLength(3);
    expect(network.candidateCount).toBe(7);
    expect(network.links).toContainEqual({
      key: `ccccccccccc1|${brandHubId('polarpay')}`,
      candidateId: 'ccccccccccc1',
      targetId: brandHubId('polarpay'),
      kind: 'brand',
    });
    expect(network.lastSeenAt).toBe(Date.parse('2026-12-09T05:11:30Z'));
  });

  it("counts them in their hub's names, and gives a brand known only from the stream a hub", () => {
    const network = buildNetwork({ graph, candidates, scope: 'all', sightings });
    const hubs = network.nodes.filter((node) => node.kind === 'brand');
    expect(hubs.map((hub) => [hub.label, hub.memberCount])).toEqual([
      ['PolarPay', 7],
      ['Maple Mutual', 2],
      ['Northwind', 1],
    ]);
    expect(network.brandCount).toBe(3);
  });

  it('draws only the newest in the signal scope, and never a published name', () => {
    const many = Array.from({ length: MAX_SIGNAL_SIGHTINGS + 3 }, (_, index) =>
      buildNetworkSighting({
        id: `d${index.toString(16).padStart(11, '0')}`,
        seenAt: Date.parse('2026-12-09T05:00:00Z') + index * 1000,
      }),
    );
    const scored = buildNetworkSighting({
      id: 'aaaaaaaaaaa3',
      seenAt: Date.parse('2026-12-09T06:00:00Z'),
    });
    const network = buildNetwork({
      graph,
      candidates,
      scope: 'signal',
      sightings: [...many, scored],
    });
    expect(network.sightings.map((sighting) => sighting.id)).toEqual(
      many.slice(-MAX_SIGNAL_SIGHTINGS).map((sighting) => sighting.id),
    );
    expect(network.nodes.some((node) => node.id === 'aaaaaaaaaaa3')).toBe(false);
  });

  it('finds the fresh sightings not announced yet, newest first', () => {
    const network = buildNetwork({
      graph,
      candidates,
      scope: 'all',
      sightings: sightings.map((sighting) =>
        sighting.id === 'ccccccccccc1' ? sighting : { ...sighting, isFresh: true },
      ),
    });
    expect(findSightingArrivals(new Set(), network).map((sighting) => sighting.id)).toEqual([
      'ccccccccccc3',
      'ccccccccccc2',
    ]);
    expect(
      findSightingArrivals(new Set(['ccccccccccc3']), network).map((sighting) => sighting.id),
    ).toEqual(['ccccccccccc2']);
  });
});
