import { describe, expect, it } from 'vitest';
import type { CampaignRecord, CandidateRecord, GraphFile } from '../shared/models/site-data.models';
import { buildCandidateRecord } from '../shared/testing/candidate-records';
import { buildGraphFile } from '../shared/testing/network-records';
import {
  CONNECTIONS_STAGE_MAX_HEIGHT,
  CONNECTIONS_STAGE_MIN_HEIGHT,
  CONNECTIONS_STAGE_WIDTH,
  MAX_CONNECTED_NAMES,
} from './constants/connections-graph-view.constants';
import { arrangeClusters, buildConnectionsGraph } from './connections-graph-view';
import type { ConnectionsGraphView } from './models/connections-graph-view.models';

const REGISTRAR = {
  registered_on: '2026-12-01',
  registrar: 'Example Registrar, Inc.',
  age_days: 8,
};

function candidateId(index: number): string {
  return `c${index.toString(16).padStart(11, '0')}`;
}

function buildOther(index: number, overrides: Partial<CandidateRecord> = {}): CandidateRecord {
  const score = 0.05 + ((index * 37) % 90) / 100;
  return buildCandidateRecord({
    candidate_id: candidateId(index),
    display_domain_name: `polarpay-${index.toString()}[.]example`,
    risk_score: score,
    risk_level: score >= 0.6 ? 'high' : score >= 0.3 ? 'medium' : 'low',
    ...overrides,
  });
}

const subject = buildCandidateRecord({
  candidate_id: 'aaaaaaaaaaaa',
  risk_level: 'high',
  risk_score: 0.91,
  registration: REGISTRAR,
  hosting: { asn: 64500, asn_name: 'Example Hosting', country: 'CA' },
  page: null,
});

function build(
  candidates: readonly CandidateRecord[],
  campaign: CampaignRecord | null = null,
  graph: GraphFile | null = null,
): ConnectionsGraphView {
  const view = buildConnectionsGraph({
    candidate: subject,
    candidates: [subject, ...candidates],
    campaign,
    graph,
  });
  if (view === null) {
    throw new Error('expected a connections graph');
  }
  return view;
}

function buildCampaign(memberIds: readonly string[]): CampaignRecord {
  return {
    campaign_id: 'cmp-1',
    label: 'PolarPay · 3 domains',
    brand_ids: ['polarpay'],
    candidate_ids: ['aaaaaaaaaaaa', ...memberIds],
    candidate_count: memberIds.length + 1,
    first_seen_at: '2026-12-08T12:00:00Z',
    last_seen_at: '2026-12-08T18:00:00Z',
    max_risk_score: 0.91,
    risk_level: 'high',
    shared_signals: [{ kind: 'ip', value: '192[.]0[.]2[.]7', candidate_count: 2 }],
  };
}

function findOverlaps(view: ConnectionsGraphView): number {
  let overlaps = 0;
  view.names.forEach((first, index) => {
    for (const second of view.names.slice(index + 1)) {
      const distance = Math.hypot(
        first.position.x - second.position.x,
        first.position.y - second.position.y,
      );
      if (distance < first.radius + second.radius - 0.3) {
        overlaps += 1;
      }
    }
  });
  return overlaps;
}

describe('buildConnectionsGraph', () => {
  it('is null for a candidate that shares nothing with any other', () => {
    const loner = buildOther(1, { registration: { ...REGISTRAR, registrar: 'Another Registrar' } });
    expect(
      buildConnectionsGraph({
        candidate: subject,
        candidates: [subject, loner],
        campaign: null,
        graph: null,
      }),
    ).toBeNull();
  });

  it('puts the names sharing its registrar round one hub that links to the map', () => {
    const view = build([
      buildOther(1, { registration: REGISTRAR }),
      buildOther(2, { registration: { ...REGISTRAR, registrar: ' example registrar, inc. ' } }),
      buildOther(3, { registration: { ...REGISTRAR, registrar: 'Another Registrar' } }),
    ]);
    expect(view.title).toBe('Connected to 2 other names');
    expect(view.hubs).toHaveLength(1);
    const [hub] = view.hubs;
    expect(hub).toMatchObject({
      id: 'record:registrar',
      label: 'Same registrar',
      valueText: 'Example Registrar, Inc.',
      othersText: '2 others',
      stageLabel: 'Same registrar · 2',
      link: { path: '/', queryParams: { focus: 'aaaaaaaaaaaa' } },
    });
    expect(view.names.map((name) => name.candidateId).sort()).toEqual([
      candidateId(1),
      candidateId(2),
    ]);
    expect(view.names.every((name) => name.hubIds.join() === 'record:registrar')).toBe(true);
    expect(view.center.riskLevel).toBe('high');
    expect(view.crossTiePath).toBe('');
  });

  it('names the network by its name and number, and counts one other in the singular', () => {
    const view = build([buildOther(1, { hosting: subject.hosting })]);
    expect(view.title).toBe('Connected to 1 other name');
    expect(view.hubs[0]).toMatchObject({
      label: 'Same network',
      valueText: 'Example Hosting · AS64500',
      othersText: '1 other',
    });
  });

  it('draws its suspected campaign first, names the signals that tie it and opens the map', () => {
    const graph = buildGraphFile([
      {
        id: 'signal:certificate:1',
        kind: 'certificate',
        label: 'a5dd933695aa05444950832e74dc234b9ba86c7b96c3c1d68626cd1be83658b4',
        campaignId: 'cmp-1',
        memberIds: ['aaaaaaaaaaaa', candidateId(1)],
      },
      {
        id: 'signal:page_hash:1',
        kind: 'page_hash',
        label: 'html-sha256:0123abcd',
        campaignId: 'cmp-1',
        memberIds: ['aaaaaaaaaaaa', candidateId(2)],
      },
      {
        id: 'signal:ip:1',
        kind: 'ip',
        label: '192[.]0[.]2[.]7',
        campaignId: 'cmp-1',
        memberIds: [candidateId(1), candidateId(2)],
      },
    ]);
    const view = build(
      [buildOther(1), buildOther(2), buildOther(3, { registration: REGISTRAR })],
      buildCampaign([candidateId(1), candidateId(2), 'ffffffffffff']),
      graph,
    );
    expect(view.hubs.map((hub) => hub.id)).toEqual(['campaign', 'record:registrar']);
    expect(view.hubs[0]).toMatchObject({
      label: 'Same suspected campaign',
      valueText: 'Certificate and page fingerprint',
      otherCount: 2,
      stageLabel: 'Same campaign · 2',
      link: { path: '/', queryParams: { focus: 'aaaaaaaaaaaa' } },
    });
    expect(view.title).toBe('Connected to 3 other names');
    expect(view.names.map((name) => name.candidateId)).not.toContain('ffffffffffff');
    expect(view.hubs.map((hub) => hub.valueText).join()).not.toMatch(/[0-9a-f]{32}/);
  });

  it('names the campaign’s shared values when graph.json doesn’t hold its ties', () => {
    const view = build([buildOther(1)], buildCampaign([candidateId(1)]));
    expect(view.hubs[0]?.valueText).toBe('IP address');
  });

  it('seats a name that shares two things round the stronger, with a line to the other', () => {
    const view = build(
      [buildOther(1, { registration: REGISTRAR }), buildOther(2, { registration: REGISTRAR })],
      buildCampaign([candidateId(1)]),
    );
    const both = view.names.find((name) => name.candidateId === candidateId(1));
    expect(both?.hubIds).toEqual(['campaign', 'record:registrar']);
    expect(view.names.filter((name) => name.candidateId === candidateId(1))).toHaveLength(1);
    expect(view.crossTiePath.startsWith('M')).toBe(true);
    expect(view.hubs[1]?.otherCount).toBe(2);
  });

  it('quotes a shared page title and puts it before the network and the registrar', () => {
    const page: CandidateRecord['page'] = {
      title: 'Sign In',
      has_login_form: true,
      destination: null,
      form_targets: [],
      code: null,
      brand_match: null,
      screenshot: null,
      captured_at: null,
      urlscan_result_url: null,
    };
    const titled = { ...subject, page };
    const view = buildConnectionsGraph({
      candidate: titled,
      candidates: [
        titled,
        buildOther(1, { page: { ...page, title: ' sign in ' } }),
        buildOther(2, { registration: REGISTRAR, hosting: subject.hosting }),
      ],
      campaign: null,
      graph: null,
    });
    expect(view?.hubs.map((hub) => hub.id)).toEqual([
      'record:page_title',
      'record:asn',
      'record:registrar',
    ]);
    expect(view?.hubs[0]?.valueText).toBe('“Sign In”');
  });

  it('keeps every dot on the stage and apart from the others, highest scores in the middle', () => {
    const sharingRegistrar = Array.from({ length: 30 }, (_, index) =>
      buildOther(index + 1, { registration: REGISTRAR }),
    );
    const sharingNetwork = Array.from({ length: 12 }, (_, index) =>
      buildOther(index + 100, { hosting: subject.hosting }),
    );
    const view = build([...sharingRegistrar, ...sharingNetwork]);
    expect(view.stageWidth).toBe(CONNECTIONS_STAGE_WIDTH);
    expect(view.stageHeight).toBeGreaterThanOrEqual(CONNECTIONS_STAGE_MIN_HEIGHT);
    expect(view.stageHeight).toBeLessThanOrEqual(CONNECTIONS_STAGE_MAX_HEIGHT);
    for (const name of view.names) {
      expect(name.position.x - name.radius).toBeGreaterThanOrEqual(0);
      expect(name.position.x + name.radius).toBeLessThanOrEqual(view.stageWidth);
      expect(name.position.y - name.radius).toBeGreaterThanOrEqual(0);
      expect(name.position.y + name.radius).toBeLessThanOrEqual(view.stageHeight);
    }
    for (const hub of view.hubs) {
      expect(hub.labelLeftPercent).toBeGreaterThan(0);
      expect(hub.labelLeftPercent).toBeLessThan(100);
      expect(hub.labelTopPercent).toBeGreaterThan(0);
    }
    expect(findOverlaps(view)).toBe(0);

    const network = view.hubs.find((hub) => hub.id === 'record:asn');
    const members = view.names.filter((name) => name.hubIds[0] === 'record:asn');
    const distanceOf = (index: number): number => {
      const member = members[index];
      return member === undefined || network === undefined
        ? Number.NaN
        : Math.hypot(
            member.position.x - network.position.x,
            member.position.y - network.position.y,
          );
    };
    expect(distanceOf(0)).toBeLessThan(distanceOf(members.length - 1));
  });

  it('fits several hundred names sharing one registrar without overlapping', () => {
    const others = Array.from({ length: 320 }, (_, index) =>
      buildOther(index + 1, { registration: REGISTRAR }),
    );
    const view = build(others);
    expect(view.names).toHaveLength(320);
    expect(view.limitText).toBeNull();
    expect(findOverlaps(view)).toBe(0);
    for (const name of view.names) {
      expect(name.position.y + name.radius).toBeLessThanOrEqual(view.stageHeight);
    }
  });

  it('draws only the highest scores past the limit, and says so', () => {
    const others = Array.from({ length: MAX_CONNECTED_NAMES + 25 }, (_, index) =>
      buildOther(index + 1, { registration: REGISTRAR }),
    );
    const view = build(others);
    expect(view.names).toHaveLength(MAX_CONNECTED_NAMES);
    expect(view.title).toBe(`Connected to ${(MAX_CONNECTED_NAMES + 25).toString()} other names`);
    expect(view.limitText).toBe(
      `Showing the ${MAX_CONNECTED_NAMES.toString()} highest scores of ${(MAX_CONNECTED_NAMES + 25).toString()}`,
    );
    const lowestDrawn = Math.min(
      ...view.names.map(
        (name) => others.find((other) => other.candidate_id === name.candidateId)?.risk_score ?? 0,
      ),
    );
    const drawn = new Set(view.names.map((name) => name.candidateId));
    const highestLeftOut = Math.max(
      ...others.filter((other) => !drawn.has(other.candidate_id)).map((other) => other.risk_score),
    );
    expect(lowestDrawn).toBeGreaterThanOrEqual(highestLeftOut);
  });

  it('sums the levels up for screen readers and gives the same picture for the same data', () => {
    const others = [
      buildOther(1, { registration: REGISTRAR, risk_level: 'high', risk_score: 0.9 }),
      buildOther(2, { registration: REGISTRAR, risk_level: 'high', risk_score: 0.8 }),
      buildOther(3, { registration: REGISTRAR, risk_level: 'low', risk_score: 0.1 }),
    ];
    const view = build(others);
    expect(view.levelSummary).toBe('2 high, 1 low');
    expect(build(others)).toEqual(view);
  });
});

describe('arrangeClusters', () => {
  it('lays one cluster beside the candidate, on a stage no taller than it needs', () => {
    const arrangement = arrangeClusters([5]);
    const [cluster] = arrangement.clusterCenters;
    expect(cluster?.y).toBeCloseTo(arrangement.center.y, 0);
    expect(cluster?.x ?? 0).toBeGreaterThan(arrangement.center.x);
    expect(arrangement.stageHeight).toBe(CONNECTIONS_STAGE_MIN_HEIGHT);
  });

  it('sets two clusters either side of the candidate on a wide stage', () => {
    const arrangement = arrangeClusters([10, 10]);
    const [first, second] = arrangement.clusterCenters;
    expect(Math.sign((first?.x ?? 0) - arrangement.center.x)).toBe(
      -Math.sign((second?.x ?? 0) - arrangement.center.x),
    );
  });

  it('never lets two clusters overlap', () => {
    const sizes = [40, 3, 12, 0, 1, 25];
    const arrangement = arrangeClusters(sizes);
    arrangement.clusterCenters.forEach((first, index) => {
      arrangement.clusterCenters.slice(index + 1).forEach((second, offset) => {
        const distance = Math.hypot(first.x - second.x, first.y - second.y);
        const radii =
          (arrangement.clusterRadii[index] ?? 0) +
          (arrangement.clusterRadii[index + 1 + offset] ?? 0);
        expect(distance).toBeGreaterThanOrEqual(radii);
      });
    });
  });
});
