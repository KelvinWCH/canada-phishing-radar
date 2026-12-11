import { describe, expect, it } from 'vitest';
import { buildNetworkFixture, buildNetworkSighting } from '../testing/network-records';
import { placeOnStage } from './graph-camera';
import { brandHubId, buildNetwork } from './network-model';
import {
  buildBrandIndex,
  buildMapQueryParams,
  buildNetworkIndex,
  buildNetworkReadout,
  buildNewestRows,
  drawDiamond,
  findBrandMonogram,
  findBrandNameIn,
  findFlowLinks,
  findGridSpacing,
  findHubBadgeDiameter,
  findLitSet,
  findMapInset,
  findMonogramFontSize,
  findNewestCandidates,
  findNodeAt,
  findNodeScale,
  findSidewaysScroll,
  findTiePanelWidth,
  findWorldTransform,
  fitNetwork,
  formatSignalValue,
  placeHubLabels,
  searchNetwork,
  shouldWheelZoom,
  splitSignalValue,
  toLayoutPoint,
  toStagePoint,
} from './network-view';
import {
  HUB_BADGE_MAX_PX,
  HUB_BADGE_MIN_PX,
  MAP_EDGE_PX,
  MAP_GUIDE_HEIGHT_PX,
  MAP_PANEL_WIDTH_PX,
  MAP_SHEET_CLOSED_HEIGHT_PX,
  MAP_SHEET_GUIDE_HEIGHT_PX,
  MAP_SHEET_MAX_WIDTH_PX,
  MAP_TOOLBAR_HEIGHT_PX,
  POINTER_SLACK_PX,
  TIE_PANEL_WIDE_STAGE_MIN_PX,
  TIE_PANEL_WIDE_WIDTH_PX,
  TIE_PANEL_WIDTH_PX,
} from '../constants/network-view.constants';
import { MATCH_KIND_LABELS } from '../constants/contract-labels.constants';

const { candidates, graph } = buildNetworkFixture();
const network = buildNetwork({ graph, candidates, scope: 'all' });
const index = buildNetworkIndex(network);

describe('findLitSet', () => {
  it('lights a candidate, its hub, its signals and the names that share them', () => {
    const lit = findLitSet(index, 'aaaaaaaaaaa1');
    expect([...(lit?.nodeIds ?? [])].sort()).toEqual(
      [
        'aaaaaaaaaaa1',
        'aaaaaaaaaaa2',
        'bbbbbbbbbbb1',
        brandHubId('polarpay'),
        'sig-cert',
        'sig-ip',
      ].sort(),
    );
    expect(lit?.linkKeys.has(`aaaaaaaaaaa1|${brandHubId('polarpay')}`)).toBe(true);
    expect(lit?.linkKeys.has('bbbbbbbbbbb1|sig-ip')).toBe(true);
  });

  it("lights a hub's candidates, and a signal's members with their hubs", () => {
    expect(findLitSet(index, brandHubId('maplemutual'))?.nodeIds.size).toBe(3);
    const signal = findLitSet(index, 'sig-ip');
    expect(signal?.nodeIds.has(brandHubId('maplemutual'))).toBe(true);
    expect(signal?.nodeIds.has('aaaaaaaaaaa3')).toBe(false);
  });

  it('lights nothing for a node the network lacks', () => {
    expect(findLitSet(index, 'ffffffffffff')).toBeNull();
  });
});

describe('live sightings in the readout', () => {
  const live = buildNetwork({
    graph,
    candidates,
    scope: 'all',
    sightings: [
      buildNetworkSighting({
        id: 'ccccccccccc1',
        matchKind: 'homoglyph',
        seenAt: Date.parse('2026-12-09T05:11:20Z'),
      }),
      buildNetworkSighting({
        id: 'ccccccccccc2',
        seenAt: Date.parse('2026-12-09T05:11:50Z'),
        isFresh: true,
      }),
    ],
  });
  const liveIndex = buildNetworkIndex(live);

  it('lights a sighting with its hub only', () => {
    const lit = findLitSet(liveIndex, 'ccccccccccc1');
    expect(lit && [...lit.nodeIds].sort()).toEqual([brandHubId('polarpay'), 'ccccccccccc1']);
  });

  it('describes a sighting: its brand, how it matched and when the stream saw it', () => {
    expect(buildNetworkReadout(live, liveIndex, 'ccccccccccc1')).toEqual({
      kind: 'sighting',
      id: 'ccccccccccc1',
      label: 'ccccccccccc1-verify[.]test',
      brandId: 'polarpay',
      brandName: 'PolarPay',
      matchKind: 'homoglyph',
      seenAt: Date.parse('2026-12-09T05:11:20Z'),
    });
  });

  it("counts a brand's sightings apart from its scored candidates", () => {
    const readout = buildNetworkReadout(live, liveIndex, brandHubId('polarpay'));
    expect(readout).toMatchObject({ kind: 'brand', candidateCount: 5, sightingCount: 2 });
    expect(readout.kind === 'brand' && readout.members.map((member) => member.id)).not.toContain(
      'ccccccccccc1',
    );
  });

  it('counts sightings among the names of their brand on the map', () => {
    expect(buildBrandIndex(live).map((row) => [row.label, row.count])).toEqual([
      ['PolarPay', 7],
      ['Maple Mutual', 2],
    ]);
  });
});

describe('the map strip and brands list', () => {
  it('lists the newest published names first, with their brand and age', () => {
    expect(buildNewestRows(network, '2026-12-09T06:00:00Z', 2)).toEqual([
      {
        id: 'aaaaaaaaaaa5',
        label: 'aaaaaaaaaaa5-login[.]example',
        riskLevel: 'high',
        brandName: 'PolarPay',
        seenAgo: '2 h ago',
      },
      {
        id: 'aaaaaaaaaaa4',
        label: 'aaaaaaaaaaa4-login[.]example',
        riskLevel: 'medium',
        brandName: 'PolarPay',
        seenAgo: '18 h ago',
      },
    ]);
  });

  it('lists every brand, the most imitated first, with a share of the biggest for its bar', () => {
    expect(buildBrandIndex(network)).toEqual([
      {
        id: brandHubId('polarpay'),
        brandId: 'polarpay',
        monogram: 'P',
        label: 'PolarPay',
        count: 5,
        share: 1,
      },
      {
        id: brandHubId('maplemutual'),
        brandId: 'maplemutual',
        monogram: 'MM',
        label: 'Maple Mutual',
        count: 2,
        share: 0.4,
      },
    ]);
  });
});

describe('buildNetworkReadout', () => {
  it('sums the network up with its most shared signals when nothing is focused', () => {
    const readout = buildNetworkReadout(network, index, null);
    expect(readout).toMatchObject({
      kind: 'summary',
      candidateCount: 7,
      brandCount: 2,
      campaignCount: 1,
      signalCount: 2,
    });
    expect(readout.kind === 'summary' && readout.topSignals.map((signal) => signal.id)).toEqual([
      'sig-ip',
      'sig-cert',
    ]);
  });

  it('describes a candidate: its brand, its signals and the names linked to it', () => {
    const readout = buildNetworkReadout(network, index, 'aaaaaaaaaaa2');
    expect(readout).toMatchObject({
      kind: 'candidate',
      brandName: 'PolarPay',
      campaignId: 'cmp-00000000000a',
      linkedCount: 2,
    });
    expect(readout.kind === 'candidate' && readout.linked.map((member) => member.id)).toEqual([
      'aaaaaaaaaaa1',
      'bbbbbbbbbbb1',
    ]);
  });

  it('describes a brand with its highest scores, and a signal with its members', () => {
    const brand = buildNetworkReadout(network, index, brandHubId('polarpay'));
    expect(brand).toMatchObject({ kind: 'brand', candidateCount: 5, highCount: 3, linkedCount: 2 });
    expect(brand.kind === 'brand' && brand.members[0]?.id).toBe('aaaaaaaaaaa1');
    const signal = buildNetworkReadout(network, index, 'sig-ip');
    expect(signal).toMatchObject({ kind: 'signal', signalKind: 'ip', memberCount: 3 });
  });
});

describe('findNodeAt', () => {
  const drawn = [
    { id: 'hub', kind: 'brand' as const, point: { x: 100, y: 100 }, radius: 10 },
    { id: 'near', kind: 'candidate' as const, point: { x: 112, y: 100 }, radius: 3 },
    { id: 'far', kind: 'candidate' as const, point: { x: 300, y: 300 }, radius: 3 },
  ];

  it('finds the nearest node: a brand inside its badge, a candidate just outside it', () => {
    expect(findNodeAt(drawn, { x: 107, y: 100 })).toBe('hub');
    expect(findNodeAt(drawn, { x: 113, y: 100 })).toBe('near');
    expect(findNodeAt(drawn, { x: 96, y: 100 })).toBe('hub');
    expect(findNodeAt(drawn, { x: 300 + 3 + POINTER_SLACK_PX - 1, y: 300 })).toBe('far');
    expect(findNodeAt(drawn, { x: 200, y: 200 })).toBeNull();
  });
});

describe('searchNetwork', () => {
  it('matches every word, ignoring defanging, with brands first', () => {
    expect(searchNetwork(network, 'aaaaaaaaaaa1-login.example', 5).map((node) => node.id)).toEqual([
      'aaaaaaaaaaa1',
    ]);
    expect(searchNetwork(network, 'maple', 5)[0]?.id).toBe(brandHubId('maplemutual'));
    expect(searchNetwork(network, 'login bbbbbbbbbbb', 5)).toHaveLength(2);
    expect(searchNetwork(network, '   ', 5)).toEqual([]);
  });
});

describe('findNewestCandidates', () => {
  it('lists the newest names first', () => {
    expect(findNewestCandidates(network, 2).map((node) => node.id)).toEqual([
      'aaaaaaaaaaa5',
      'aaaaaaaaaaa4',
    ]);
  });
});

describe('the view', () => {
  const fit = { scale: 1.5, from: { x: 10, y: -20 }, to: { x: 300, y: 200 } };
  const stage = { width: 600, height: 400 };
  const camera = { zoom: 2, panX: 30, panY: -12 };

  it('maps layout points onto the stage as placeOnStage does, and back', () => {
    const transform = findWorldTransform(fit, camera, stage);
    const point = { x: 42, y: 17 };
    const onStage = toStagePoint(point, transform);
    const expected = placeOnStage(point, fit, camera, stage);
    expect(onStage.x).toBeCloseTo(expected.x, 6);
    expect(onStage.y).toBeCloseTo(expected.y, 6);
    const back = toLayoutPoint(onStage, transform);
    expect(back.x).toBeCloseTo(point.x, 6);
    expect(back.y).toBeCloseTo(point.y, 6);
  });

  it('fits the network to fill the stage around its middle', () => {
    const fitted = fitNetwork(
      [
        { x: -100, y: -50, radius: 0 },
        { x: 100, y: 50, radius: 0 },
      ],
      stage,
      20,
      5,
    );
    expect(fitted.scale).toBeCloseTo(Math.min(560 / 200, 360 / 100), 6);
    expect(fitted.from).toEqual({ x: 0, y: 0 });
    expect(fitted.to).toEqual({ x: 300, y: 200 });
    expect(fitNetwork([], stage, 20, 5).scale).toBe(1);
  });

  it('fits the network beside the map panel, into the part of the stage the inset leaves', () => {
    const circles = [
      { x: -100, y: -50, radius: 0 },
      { x: 100, y: 50, radius: 0 },
    ];
    const inset = { top: 80, right: 0, bottom: 0, left: 300 };
    const fitted = fitNetwork(circles, stage, 20, 5, inset);
    expect(fitted.scale).toBeCloseTo(Math.min(260 / 200, 280 / 100), 6);
    expect(fitted.to).toEqual({ x: 450, y: 240 });
    const covered = fitNetwork(circles, stage, 20, 5, { top: 0, right: 0, bottom: 0, left: 700 });
    expect(covered.scale).toBe(1);
  });

  it('keeps nodes a readable size, growing them with the root of the zoom', () => {
    expect(findNodeScale(1, 1)).toBeCloseTo(1, 6);
    expect(findNodeScale(0.4, 1) * 0.4).toBeCloseTo(0.8, 6);
    expect(findNodeScale(1, 4) * 4).toBeCloseTo(2, 6);
  });

  it('folds the dot grid so it never crowds or thins out', () => {
    expect(findGridSpacing(1, 24, 16)).toBe(24);
    expect(findGridSpacing(0.25, 24, 16)).toBe(24);
    expect(findGridSpacing(3, 24, 16)).toBe(18);
  });

  it('zooms on a plain scroll only where the wheel is free: the map, or a network pressed on', () => {
    expect(shouldWheelZoom({ ctrlKey: false, metaKey: false }, false)).toBe(false);
    expect(shouldWheelZoom({ ctrlKey: true, metaKey: false }, false)).toBe(true);
    expect(shouldWheelZoom({ ctrlKey: false, metaKey: true }, false)).toBe(true);
    expect(shouldWheelZoom({ ctrlKey: false, metaKey: false }, true)).toBe(true);
  });

  describe('a wheel turn over the band', () => {
    const row = { scrollLeft: 100, scrollWidth: 2000, clientWidth: 800 };
    const turn = { deltaX: 0, deltaY: 120, deltaMode: 0, ctrlKey: false };

    it('scrolls the names sideways as far as the wheel turned, either way', () => {
      expect(findSidewaysScroll(turn, row)).toBe(120);
      expect(findSidewaysScroll({ ...turn, deltaY: -60 }, row)).toBe(-60);
    });

    it('counts a turn in lines or pages in pixels', () => {
      expect(findSidewaysScroll({ ...turn, deltaY: 3, deltaMode: 1 }, row)).toBe(48);
      expect(findSidewaysScroll({ ...turn, deltaY: 1, deltaMode: 2 }, row)).toBe(800);
    });

    it('stops at either end of the row', () => {
      expect(findSidewaysScroll({ ...turn, deltaY: -500 }, row)).toBe(-100);
      expect(findSidewaysScroll({ ...turn, deltaY: 5000 }, row)).toBe(1100);
    });

    it('leaves the turn to the browser when there is nothing to scroll that way', () => {
      expect(findSidewaysScroll({ ...turn, deltaY: -60 }, { ...row, scrollLeft: 0 })).toBeNull();
      expect(findSidewaysScroll(turn, { ...row, scrollLeft: 1200 })).toBeNull();
      expect(findSidewaysScroll(turn, { ...row, scrollLeft: 0, scrollWidth: 800 })).toBeNull();
    });

    it('leaves sideways turns and pinches to the browser', () => {
      expect(findSidewaysScroll({ ...turn, deltaX: 200 }, row)).toBeNull();
      expect(findSidewaysScroll({ ...turn, ctrlKey: true }, row)).toBeNull();
      expect(findSidewaysScroll({ ...turn, deltaY: 0 }, row)).toBeNull();
    });
  });
});

describe('the map', () => {
  it('keeps the explorer, the banner and the view controls free on a wide stage, the closed sheet on a narrow one', () => {
    expect(findMapInset({ width: 1440, height: 900 })).toEqual({
      top: MAP_EDGE_PX + MAP_GUIDE_HEIGHT_PX,
      right: MAP_EDGE_PX,
      bottom: MAP_EDGE_PX + MAP_TOOLBAR_HEIGHT_PX,
      left: MAP_PANEL_WIDTH_PX + MAP_EDGE_PX,
    });
    expect(findMapInset({ width: 375, height: 812 })).toEqual({
      top: MAP_EDGE_PX,
      right: 0,
      bottom: MAP_SHEET_CLOSED_HEIGHT_PX + MAP_SHEET_GUIDE_HEIGHT_PX,
      left: 0,
    });
  });

  it('gives each brand a short monogram for its badge', () => {
    expect(findBrandMonogram('RBC Royal Bank')).toBe('RBC');
    expect(findBrandMonogram('TD Canada Trust')).toBe('TD');
    expect(findBrandMonogram('Canada Revenue Agency')).toBe('CRA');
    expect(findBrandMonogram('National Bank')).toBe('NB');
    expect(findBrandMonogram('Scotiabank')).toBe('S');
  });

  it('keeps a hub badge between its smallest and largest size', () => {
    expect(findHubBadgeDiameter(2)).toBe(HUB_BADGE_MIN_PX);
    expect(findHubBadgeDiameter(2, 18)).toBe(18);
    expect(findHubBadgeDiameter(100)).toBe(HUB_BADGE_MAX_PX);
    expect(findMonogramFontSize(18, 'KOHO')).toBe(0);
    expect(findMonogramFontSize(30, 'TD')).toBeCloseTo(12.6, 1);
  });

  it('widens the details panel on a wide stage, so its names wrap less', () => {
    expect(findTiePanelWidth(MAP_SHEET_MAX_WIDTH_PX + 1)).toBe(TIE_PANEL_WIDTH_PX);
    expect(findTiePanelWidth(TIE_PANEL_WIDE_STAGE_MIN_PX - 1)).toBe(TIE_PANEL_WIDTH_PX);
    expect(findTiePanelWidth(TIE_PANEL_WIDE_STAGE_MIN_PX)).toBe(TIE_PANEL_WIDE_WIDTH_PX);
    expect(findTiePanelWidth(1440)).toBe(TIE_PANEL_WIDE_WIDTH_PX);
  });

  it('opens the map on the selected candidate, by id', () => {
    expect(buildMapQueryParams('aaaaaaaaaaa1')).toEqual({ focus: 'aaaaaaaaaaa1' });
    expect(buildMapQueryParams(null)).toEqual({});
  });

  it('never names a brand, a shared signal or a domain name in the address', () => {
    expect(buildMapQueryParams(brandHubId('polarpay'))).toEqual({});
    expect(buildMapQueryParams('signal:login.example.test')).toEqual({});
    expect(buildMapQueryParams('login.example.test')).toEqual({});
  });
});

describe('placeHubLabels', () => {
  it('hides a label that would overlap a busier brand, or leave the stage', () => {
    const placed = placeHubLabels(
      [
        { id: 'a', text: 'PolarPay 5', point: { x: 100, y: 100 }, radius: 8 },
        { id: 'b', text: 'Maple 2', point: { x: 110, y: 104 }, radius: 8 },
        { id: 'c', text: 'Far 1', point: { x: 400, y: 100 }, radius: 8 },
        { id: 'd', text: 'Edge 1', point: { x: 5, y: 100 }, radius: 8 },
      ],
      { width: 600, height: 400 },
    );
    expect(placed.map((label) => label.isCrowded)).toEqual([false, true, false, true]);
    expect(placed[0]).toMatchObject({ x: 100, y: 112 });
  });
});

describe('labels and marks', () => {
  it('draws diamonds round a point', () => {
    expect(drawDiamond({ x: 10, y: 20 }, 4)).toBe('M10 15L15 20L10 25L5 20Z');
  });
});

describe('splitSignalValue', () => {
  const findBrandName = (brandId: string): string | null =>
    brandId === 'polarpay' ? 'PolarPay' : null;

  it("labels a registrar pattern's parts, naming the brand when the network knows it", () => {
    expect(
      splitSignalValue(
        'registrar_pattern',
        'example registrar, inc. · polarpay · combo · .test',
        findBrandName,
      ),
    ).toEqual([
      { label: 'Registrar', value: 'example registrar, inc.' },
      { label: 'Brand', value: 'PolarPay' },
      { label: 'Lookalike', value: MATCH_KIND_LABELS.combo },
      { label: 'Ending', value: '.test' },
    ]);
    expect(
      splitSignalValue(
        'registrar_pattern',
        'example registrar · maplemutual · typo · .xn--p1ai',
        findBrandName,
      )?.[1],
    ).toEqual({ label: 'Brand', value: 'maplemutual' });
  });

  it("labels a network + day's network and registration day", () => {
    expect(splitSignalValue('asn_day', 'AS64500 · 2026-12-01', findBrandName)).toEqual([
      { label: 'Network', value: 'AS64500' },
      { label: 'Registered', value: '2026-12-01' },
    ]);
  });

  it('shows a value whole when its kind has no parts, or it lacks the parts its kind has', () => {
    expect(splitSignalValue('ip', '203[.]0[.]113[.]7', findBrandName)).toBeNull();
    expect(splitSignalValue(null, 'AS64500 · 2026-12-01', findBrandName)).toBeNull();
    expect(
      splitSignalValue(
        'registrar_pattern',
        'a very long registrar name · polarpay · com',
        findBrandName,
      ),
    ).toBeNull();
    expect(
      splitSignalValue(
        'registrar_pattern',
        'example registrar · polarpay · combo · .test/x',
        findBrandName,
      ),
    ).toBeNull();
    expect(splitSignalValue('asn_day', 'AS64500 · soon', findBrandName)).toBeNull();
  });
});

describe('formatSignalValue', () => {
  it("joins a registrar pattern's parts with the brand's name, and defangs any other value", () => {
    const findBrandName = findBrandNameIn(index);
    expect(
      formatSignalValue(
        'registrar_pattern',
        'example registrar, inc. · polarpay · combo · .test',
        findBrandName,
      ),
    ).toBe(`example registrar, inc. · PolarPay · ${MATCH_KIND_LABELS.combo} · .test`);
    expect(formatSignalValue('page_title', 'login.example.test', findBrandName)).toBe(
      'login[.]example[.]test',
    );
    expect(findBrandName('maplemutual')).toBe('Maple Mutual');
    expect(findBrandName('unknown-brand')).toBeNull();
  });
});

describe('findFlowLinks', () => {
  const positions = new Map(
    network.nodes.map((node, position) => [node.id, { x: position * 10, y: position }] as const),
  );
  const describeLinks = (links: readonly { key: string; hop: number }[]): string[] =>
    links.map((link) => `${link.key} ${link.hop.toString()}`).sort();

  it("runs a name's dots to the signals it shares, then on to the names that share them", () => {
    expect(describeLinks(findFlowLinks(index, 'aaaaaaaaaaa1', positions))).toEqual(
      [
        'aaaaaaaaaaa1>sig-cert 0',
        'aaaaaaaaaaa1>sig-ip 0',
        'sig-cert>aaaaaaaaaaa2 1',
        'sig-ip>aaaaaaaaaaa2 1',
        'sig-ip>bbbbbbbbbbb1 1',
      ].sort(),
    );
    const link = findFlowLinks(index, 'aaaaaaaaaaa1', positions)[0];
    expect(link?.from).toEqual(positions.get('aaaaaaaaaaa1'));
  });

  it("runs a name with no signals to its brand only, not on to the brand's other names", () => {
    expect(describeLinks(findFlowLinks(index, 'aaaaaaaaaaa3', positions))).toEqual([
      `aaaaaaaaaaa3>${brandHubId('polarpay')} 0`,
    ]);
  });

  it("runs a signal's dots to its names, then on to their brands", () => {
    expect(describeLinks(findFlowLinks(index, 'sig-ip', positions))).toEqual(
      [
        'sig-ip>aaaaaaaaaaa1 0',
        'sig-ip>aaaaaaaaaaa2 0',
        'sig-ip>bbbbbbbbbbb1 0',
        `aaaaaaaaaaa1>${brandHubId('polarpay')} 1`,
        `aaaaaaaaaaa2>${brandHubId('polarpay')} 1`,
        `bbbbbbbbbbb1>${brandHubId('maplemutual')} 1`,
      ].sort(),
    );
  });

  it("runs a brand's dots to its names, the highest scores first", () => {
    const links = findFlowLinks(index, brandHubId('maplemutual'), positions);
    expect(links.map((link) => link.key)).toEqual([
      `${brandHubId('maplemutual')}>bbbbbbbbbbb1`,
      `${brandHubId('maplemutual')}>bbbbbbbbbbb2`,
    ]);
  });

  it('keeps to the limit, the first ring first, and skips nodes not placed', () => {
    const links = findFlowLinks(index, 'aaaaaaaaaaa1', positions, 2);
    expect(links.map((link) => link.hop)).toEqual([0, 0]);
    const unplaced = new Map(positions);
    unplaced.delete('sig-cert');
    expect(describeLinks(findFlowLinks(index, 'aaaaaaaaaaa1', unplaced))).toEqual(
      ['aaaaaaaaaaa1>sig-ip 0', 'sig-ip>aaaaaaaaaaa2 1', 'sig-ip>bbbbbbbbbbb1 1'].sort(),
    );
    expect(findFlowLinks(index, null, positions)).toEqual([]);
    expect(findFlowLinks(index, 'ffffffffffff', positions)).toEqual([]);
  });
});
