import { buildCandidateRecord } from '../shared/testing/candidate-records';
import { buildConnectionsGraph } from './connections-graph-view';
import { ConnectionsPhysics } from './connections-physics';
import type { ConnectionsGraphView } from './models/connections-graph-view.models';

const REGISTRATION = { registered_on: '2026-12-01', registrar: 'Example Registrar', age_days: 8 };
const HOSTING = { asn: 64500, asn_name: 'Example Hosting', country: 'CA' };

function buildView(): ConnectionsGraphView {
  const subject = buildCandidateRecord({
    candidate_id: 'aaaaaaaaaaaa',
    registration: REGISTRATION,
    hosting: HOSTING,
  });
  const others = Array.from({ length: 12 }, (_, index) =>
    buildCandidateRecord({
      candidate_id: `bbbbbbbbbb${index.toString().padStart(2, '0')}`,
      display_domain_name: `other-${index.toString()}[.]example`,
      registration: REGISTRATION,
      hosting: index % 3 === 0 ? HOSTING : null,
      risk_score: 0.2 + index / 20,
    }),
  );
  const view = buildConnectionsGraph({
    candidate: subject,
    candidates: [subject, ...others],
    campaign: null,
    graph: null,
  });
  if (view === null) {
    throw new Error('expected a connections graph');
  }
  return view;
}

function settle(physics: ConnectionsPhysics): number {
  for (let frame = 1; frame <= 2000; frame++) {
    if (!physics.step()) {
      return frame;
    }
  }
  throw new Error('the graph never came to rest');
}

function farthestFromRest(physics: ConnectionsPhysics, view: ConnectionsGraphView): number {
  return Math.max(
    ...view.names.map((name, index) =>
      Math.hypot(
        physics.x(physics.nameOffset + index) - name.position.x,
        physics.y(physics.nameOffset + index) - name.position.y,
      ),
    ),
  );
}

describe('ConnectionsPhysics', () => {
  it('starts every node where the layout put it', () => {
    const view = buildView();
    const physics = new ConnectionsPhysics(view);

    expect(physics.count).toBe(1 + view.hubs.length + view.names.length);
    expect([physics.x(0), physics.y(0)]).toEqual([view.center.x, view.center.y]);
    expect(farthestFromRest(physics, view)).toBe(0);
  });

  it('blooms out from the middle and comes to rest near its places', () => {
    const view = buildView();
    const physics = new ConnectionsPhysics(view);
    physics.bloom();
    expect(farthestFromRest(physics, view)).toBeGreaterThan(10);

    settle(physics);
    expect(farthestFromRest(physics, view)).toBeLessThan(3);
  });

  it('drags a hub with its names, holds while held, and settles back on release', () => {
    const view = buildView();
    const physics = new ConnectionsPhysics(view);
    const hubIndex =
      physics.hubOffset + view.hubs.findIndex((candidate) => candidate.id === 'record:registrar');
    const target = { x: view.stageWidth / 2, y: view.stageHeight / 2 };

    for (let frame = 0; frame < 120; frame++) {
      physics.drag(hubIndex, target);
      expect(physics.step()).toBe(true);
    }
    expect([physics.x(hubIndex), physics.y(hubIndex)]).toEqual([target.x, target.y]);
    expect(farthestFromRest(physics, view)).toBeGreaterThan(10);

    physics.release();
    settle(physics);
    expect(farthestFromRest(physics, view)).toBeLessThan(3);
  });

  it('keeps a dragged node inside the stage', () => {
    const view = buildView();
    const physics = new ConnectionsPhysics(view);
    physics.drag(0, { x: -50, y: view.stageHeight + 50 });

    expect(physics.x(0)).toBeGreaterThanOrEqual(0);
    expect(physics.y(0)).toBeLessThanOrEqual(view.stageHeight);
  });

  it('finds the node nearest the pointer, and none beyond the slack', () => {
    const view = buildView();
    const physics = new ConnectionsPhysics(view);
    const [first] = view.names;
    if (first === undefined) {
      throw new Error('expected a connected name');
    }

    expect(physics.nodeAt({ x: first.position.x + 0.5, y: first.position.y }, 2)).toBe(
      physics.nameOffset,
    );
    expect(physics.nodeAt({ x: view.center.x, y: view.center.y }, 2)).toBe(0);
    expect(physics.nodeAt({ x: -100, y: -100 }, 2)).toBe(-1);
  });
});
