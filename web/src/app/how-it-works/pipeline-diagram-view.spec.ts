import {
  arrowHeadPath,
  chooseLayout,
  describeStepName,
  drawNodes,
  findKeyedStep,
  findLitEdges,
  findNeighbourhood,
  findTallPan,
  fitScale,
  placeTip,
  roundElbowPath,
  toStepIndex,
  touchesNode,
} from './pipeline-diagram-view';
import {
  PIPELINE_EDGES,
  PIPELINE_NODES,
  STEP_TRAILS,
  TALL_LAYOUT,
  WIDE_LAYOUT,
} from './constants/pipeline-diagram.constants';
import type { PipelineNodeId } from './models/pipeline-diagram.models';

const VERBS = ['Watch', 'Spot', 'Score', 'Check', 'Publish'];

const NO_CAPTIONS = Object.fromEntries(PIPELINE_NODES.map((node) => [node.id, null])) as Record<
  PipelineNodeId,
  string | null
>;

describe('roundElbowPath', () => {
  it('draws a straight connector as a line', () => {
    expect(
      roundElbowPath([
        [0, 0],
        [20, 0],
      ]),
    ).toBe('M0 0 L20 0');
  });

  it('rounds each corner by the radius', () => {
    expect(
      roundElbowPath([
        [0, 0],
        [20, 0],
        [20, 30],
      ]),
    ).toBe('M0 0 L13 0 Q20 0 20 7 L20 30');
  });

  it('rounds a corner by no more than half of its shorter side', () => {
    expect(
      roundElbowPath([
        [0, 0],
        [6, 0],
        [6, 30],
      ]),
    ).toBe('M0 0 L3 0 Q6 0 6 3 L6 30');
  });

  it('draws nothing for no corners', () => {
    expect(roundElbowPath([])).toBe('');
  });
});

describe('arrowHeadPath', () => {
  it('points along the last side, its tip a little past the end', () => {
    expect(
      arrowHeadPath([
        [0, 0],
        [20, 0],
      ]),
    ).toBe('M22 0 L12 5 L12 -5 Z');
    expect(
      arrowHeadPath([
        [40, 0],
        [0, 0],
        [0, 20],
      ]),
    ).toBe('M0 22 L-5 12 L5 12 Z');
  });

  it('draws nothing without a side to point along', () => {
    expect(arrowHeadPath([])).toBe('');
    expect(arrowHeadPath([[3, 4]])).toBe('');
  });
});

describe('chooseLayout and fitScale', () => {
  it('reads left to right with room for it, and top to bottom without', () => {
    expect(chooseLayout(1200).id).toBe('wide');
    expect(chooseLayout(1000).id).toBe('wide');
    expect(chooseLayout(999).id).toBe('tall');
    expect(chooseLayout(0).id).toBe('tall');
  });

  it('shrinks a layout to fit, never grows it, and leaves it alone unmeasured', () => {
    expect(fitScale(WIDE_LAYOUT, 1116)).toBeCloseTo(0.9);
    expect(fitScale(WIDE_LAYOUT, 2000)).toBe(1);
    expect(fitScale(TALL_LAYOUT, 0)).toBe(1);
  });
});

describe('findLitEdges', () => {
  it('lights nothing at the first step', () => {
    expect(findLitEdges(0)).toEqual([]);
  });

  it('keeps the earlier steps lit and fades in the step’s own connectors', () => {
    const lit = findLitEdges(2);

    expect(lit).toEqual([
      { edgeId: 'e1', delaySeconds: 0, isNew: false },
      { edgeId: 'e2', delaySeconds: 0, isNew: false },
      { edgeId: 'e3', delaySeconds: 0, isNew: false },
      { edgeId: 'e4', delaySeconds: 0, isNew: true },
    ]);
  });

  it('lights every connector at the last step, each once', () => {
    const ids = findLitEdges(4).map((edge) => edge.edgeId);

    expect(new Set(ids).size).toBe(ids.length);
    expect([...ids].sort()).toEqual(Object.keys(WIDE_LAYOUT.edges).sort());
    expect(STEP_TRAILS.flat()).toHaveLength(17);
  });
});

describe('drawNodes', () => {
  it('marks the step’s boxes current, the earlier ones passed and the later ones ahead', () => {
    const nodes = drawNodes({ layout: WIDE_LAYOUT, step: 1, captions: NO_CAPTIONS, verbs: VERBS });
    const stateOf = (id: PipelineNodeId): string | undefined =>
      nodes.find((node) => node.id === id)?.state;

    expect(stateOf('certificates')).toBe('passed');
    expect(stateOf('filter')).toBe('current');
    expect(stateOf('candidates')).toBe('current');
    expect(stateOf('score')).toBe('ahead');
    expect(nodes).toHaveLength(14);
  });

  it('labels a box with what it is, its count and its step, and places it', () => {
    const nodes = drawNodes({
      layout: TALL_LAYOUT,
      step: 0,
      captions: { ...NO_CAPTIONS, score: '3 high in 24 h' },
      verbs: VERBS,
    });
    const score = nodes.find((node) => node.id === 'score');

    expect(score?.label).toBe('Name score boosted trees 3 high in 24 h, Step 3, Score');
    expect(score?.caption).toBe('3 high in 24 h');
    expect([score?.x, score?.y, score?.width, score?.height]).toEqual([176, 276, 160, 62]);
  });
});

describe('findTallPan', () => {
  it('pans the step’s row into the middle of the window, held at both ends', () => {
    expect(findTallPan(TALL_LAYOUT, 0, 420)).toBe(0);
    expect(findTallPan(TALL_LAYOUT, 2, 420)).toBe(93);
    expect(findTallPan(TALL_LAYOUT, 4, 420)).toBe(540);
  });

  it('shows a row taller than the window from its top', () => {
    expect(findTallPan(TALL_LAYOUT, 3, 420)).toBe(350);
  });
});

describe('placeTip', () => {
  const spec = (id: PipelineNodeId): (typeof PIPELINE_NODES)[number] => {
    const found = PIPELINE_NODES.find((node) => node.id === id);
    if (found === undefined) {
      throw new Error(id);
    }
    return found;
  };

  it('puts a top box’s card under it, centred and kept inside the diagram', () => {
    const tip = placeTip({
      spec: spec('certificates'),
      placement: WIDE_LAYOUT.nodes.certificates,
      layout: WIDE_LAYOUT,
      scale: 1,
      panY: 0,
      windowHeight: WIDE_LAYOUT.height,
      verbs: VERBS,
      caption: '18.6M in 24 h',
      step: 0,
    });

    expect(tip).toEqual({
      id: 'certificates',
      title: 'Certificates',
      text: spec('certificates').tip,
      stepText: 'Step 1, Watch',
      captionText: '18.6M in 24 h',
      fromText: null,
      toText: 'Lookalike filter',
      tools: ['Certificate Transparency'],
      hintText: null,
      x: 0,
      y: 188,
      isAbove: false,
    });
  });

  it('names the boxes either side, in reading order, and what a click does', () => {
    const tip = placeTip({
      spec: spec('details'),
      placement: WIDE_LAYOUT.nodes.details,
      layout: WIDE_LAYOUT,
      scale: 1,
      panY: 0,
      windowHeight: WIDE_LAYOUT.height,
      verbs: VERBS,
      caption: null,
      step: 1,
    });

    expect(tip.fromText).toBe('Sandbox, Brand match, Lookups');
    expect(tip.toText).toBe('Second look, Campaign links');
    expect(tip.captionText).toBeNull();
    expect(tip.hintText).toBe('Click to open step 4');
  });

  it('puts a low box’s card over it, in the drawn pixels', () => {
    const tip = placeTip({
      spec: spec('site'),
      placement: WIDE_LAYOUT.nodes.site,
      layout: WIDE_LAYOUT,
      scale: 0.5,
      panY: 0,
      windowHeight: WIDE_LAYOUT.height,
      verbs: VERBS,
      caption: null,
      step: 4,
    });

    expect(tip.isAbove).toBe(true);
    expect(tip.y).toBe(128);
    expect(tip.x).toBe(332);
    expect(tip.toText).toBeNull();
  });

  it('measures from the window when the tall layout is panned', () => {
    const tip = placeTip({
      spec: spec('second_look'),
      placement: TALL_LAYOUT.nodes.second_look,
      layout: TALL_LAYOUT,
      scale: 1,
      panY: 350,
      windowHeight: 420,
      verbs: VERBS,
      caption: null,
      step: 3,
    });

    expect(tip.isAbove).toBe(true);
    expect(tip.y).toBe(342);
  });
});

describe('findNeighbourhood and touchesNode', () => {
  it('keeps a box with the boxes one connector away, either way', () => {
    expect([...findNeighbourhood('score')].sort()).toEqual(
      ['candidates', 'final_score', 'queue', 'score'].sort(),
    );
    expect([...findNeighbourhood('site')].sort()).toEqual(['final_score', 'site']);
  });

  it('gives every connector two ends that are boxes of the diagram', () => {
    const ids = new Set(PIPELINE_NODES.map((node) => node.id));
    for (const id of Object.keys(WIDE_LAYOUT.edges)) {
      const edge = PIPELINE_EDGES[id];
      expect(edge && ids.has(edge.from) && ids.has(edge.to)).toBe(true);
    }
    expect(Object.keys(PIPELINE_EDGES).sort()).toEqual(Object.keys(TALL_LAYOUT.edges).sort());
  });

  it('says whether a connector leaves or reaches a box', () => {
    expect(touchesNode(PIPELINE_EDGES['e7'], 'final_score')).toBe(true);
    expect(touchesNode(PIPELINE_EDGES['e7'], 'queue')).toBe(false);
    expect(touchesNode(undefined, 'queue')).toBe(false);
  });
});

describe('findKeyedStep, toStepIndex and describeStepName', () => {
  it('moves through the tabs with the arrow keys, wrapping, and jumps with Home and End', () => {
    expect(findKeyedStep('ArrowRight', 0)).toBe(1);
    expect(findKeyedStep('ArrowRight', 4)).toBe(0);
    expect(findKeyedStep('ArrowLeft', 0)).toBe(4);
    expect(findKeyedStep('ArrowDown', 2)).toBe(3);
    expect(findKeyedStep('ArrowUp', 2)).toBe(1);
    expect(findKeyedStep('Home', 3)).toBe(0);
    expect(findKeyedStep('End', 1)).toBe(4);
    expect(findKeyedStep('Enter', 1)).toBeNull();
  });

  it('holds a step index within the five steps', () => {
    expect(toStepIndex(-1)).toBe(0);
    expect(toStepIndex(7)).toBe(4);
    expect(toStepIndex(2)).toBe(2);
  });

  it('names a step', () => {
    expect(describeStepName(3, VERBS)).toBe('Step 4, Check');
  });
});
