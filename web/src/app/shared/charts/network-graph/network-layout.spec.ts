import { describe, expect, it } from 'vitest';
import { buildNetworkFixture } from '../../testing/network-records';
import { NetworkLayout, findNodeRadius, placeHubSlots, unitHash } from './network-layout';
import { brandHubId, buildNetwork } from '../network-model';

function distance(first: { x: number; y: number }, second: { x: number; y: number }): number {
  return Math.hypot(first.x - second.x, first.y - second.y);
}

describe('NetworkLayout', () => {
  const { candidates, graph } = buildNetworkFixture();
  const network = buildNetwork({ graph, candidates, scope: 'all' });

  function settle(): Map<string, { x: number; y: number }> {
    const layout = new NetworkLayout(network, { aspectRatio: 1.6 });
    layout.settle();
    return layout.readPositions();
  }

  it('settles the same data into the same picture every time', () => {
    expect(settle()).toEqual(settle());
  });

  it('keeps every candidate closer to its own brand hub than to the other one', () => {
    const positions = settle();
    const polarpay = positions.get(brandHubId('polarpay'));
    const maple = positions.get(brandHubId('maplemutual'));
    expect(polarpay && maple).toBeTruthy();
    for (const node of network.nodes.filter((each) => each.kind === 'candidate')) {
      const point = positions.get(node.id);
      if (!point || !polarpay || !maple) {
        continue;
      }
      const [own, other] = node.brandId === 'polarpay' ? [polarpay, maple] : [maple, polarpay];
      expect(distance(point, own)).toBeLessThan(distance(point, other) + 30);
    }
  });

  it('leaves no two nodes overlapping', () => {
    const layout = new NetworkLayout(network);
    layout.settle();
    const positions = layout.readPositions();
    const circles = network.nodes.map((node) => ({
      ...(positions.get(node.id) ?? { x: Number.NaN, y: Number.NaN }),
      radius: findNodeRadius(node),
    }));
    for (let first = 0; first < circles.length; first += 1) {
      for (let second = first + 1; second < circles.length; second += 1) {
        const a = circles[first];
        const b = circles[second];
        if (!a || !b) {
          continue;
        }
        expect(distance(a, b)).toBeGreaterThan((a.radius + b.radius) * 0.9);
      }
    }
  });

  it('keeps known nodes near where they were when it starts from earlier positions', () => {
    const before = settle();
    const layout = new NetworkLayout(network, { previous: before, aspectRatio: 1.6 });
    layout.settle();
    const after = layout.readPositions();
    for (const [id, point] of before) {
      const moved = after.get(id);
      expect(moved && distance(point, moved)).toBeLessThan(25);
    }
  });

  it('moves its nodes to the positions it is given', () => {
    const layout = new NetworkLayout(network);
    const id = brandHubId('polarpay');
    layout.moveTo(new Map([[id, { x: 120, y: -40 }]]));
    expect(layout.readPositions().get(id)).toEqual({ x: 120, y: -40 });
  });

  it('holds a node where it is put until it is let go', () => {
    const layout = new NetworkLayout(network);
    layout.settle();
    layout.hold('aaaaaaaaaaa1', { x: 400, y: -300 });
    layout.reheat(0.3);
    layout.step(40);
    expect(layout.readPositions().get('aaaaaaaaaaa1')).toEqual({ x: 400, y: -300 });
    expect(layout.isWarm).toBe(true);
    layout.letGo('aaaaaaaaaaa1');
    layout.settle();
    expect(layout.isWarm).toBe(false);
  });

  it('moves only the nodes it is limited to, as while a name is dragged, until the limit is lifted', () => {
    const layout = new NetworkLayout(network);
    layout.settle();
    const before = layout.readPositions();
    const mobile = new Set(['aaaaaaaaaaa1', 'aaaaaaaaaaa2', 'sig-cert']);
    layout.hold('aaaaaaaaaaa1', { x: 400, y: -300 });
    layout.limitMotionTo(mobile);
    layout.reheat(0.3);
    layout.step(40);
    const during = layout.readPositions();
    for (const [id, point] of before) {
      if (!mobile.has(id)) {
        expect(during.get(id)).toEqual(point);
      }
    }
    expect(during.get('aaaaaaaaaaa2')).not.toEqual(before.get('aaaaaaaaaaa2'));
    layout.letGo('aaaaaaaaaaa1');
    layout.limitMotionTo(null);
    layout.reheat(0.3);
    layout.step(40);
    expect(layout.readPositions().get('sig-ip')).not.toEqual(before.get('sig-ip'));
  });
});

describe('findNodeRadius', () => {
  it('draws higher scores larger and caps a crowded hub', () => {
    const low = findNodeRadius({ kind: 'candidate', riskScore: 0.1, memberCount: 1 });
    const high = findNodeRadius({ kind: 'candidate', riskScore: 0.9, memberCount: 1 });
    expect(high).toBeGreaterThan(low);
    const hub = findNodeRadius({ kind: 'brand', riskScore: null, memberCount: 25 });
    const hugeHub = findNodeRadius({ kind: 'brand', riskScore: null, memberCount: 100_000 });
    expect(hugeHub).toBeGreaterThan(hub);
    expect(hugeHub).toBe(10);
  });
});

describe('unitHash', () => {
  it('gives the same number in [0, 1) for the same id and salt', () => {
    expect(unitHash('aaaaaaaaaaa1', 1)).toBe(unitHash('aaaaaaaaaaa1', 1));
    expect(unitHash('aaaaaaaaaaa1', 1)).not.toBe(unitHash('aaaaaaaaaaa1', 2));
    for (const id of ['a', 'b', 'brand:polarpay', 'sig-ip']) {
      const value = unitHash(id, 3);
      expect(value).toBeGreaterThanOrEqual(0);
      expect(value).toBeLessThan(1);
    }
  });
});

describe('placeHubSlots', () => {
  const hubs = ['td', 'desjardins', 'scotiabank', 'rbc', 'interac', 'eq-bank', 'wealthsimple'].map(
    (brandId) => ({ id: brandHubId(brandId) }),
  );

  it('starts Wealthsimple just above the middle and leaves every other hub in its spiral slot', () => {
    const plain = placeHubSlots(hubs.filter((hub) => hub.id !== brandHubId('wealthsimple')));
    const slots = placeHubSlots(hubs);
    const featured = slots[6];
    if (featured === undefined) {
      throw new Error('no slot for the featured hub');
    }
    expect(Math.abs(featured.x)).toBeLessThan(50);
    expect(featured.y).toBeLessThan(0);
    expect(featured.y).toBeGreaterThan(-150);
    expect(slots.slice(0, 6)).toEqual(plain);
  });

  it('keeps the plain spiral when the featured brand is not on the map', () => {
    const slots = placeHubSlots(hubs.slice(0, 3));
    expect(slots[0]).toEqual({ x: 0, y: 0 });
    expect(slots[2]?.y).toBeLessThan(-150);
  });
});
