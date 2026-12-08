import { easeOutCubic, findFlickVelocity, growScale, slowGlide } from './graph-motion';

describe('graph motion easing', () => {
  it('runs from nothing to all of the way', () => {
    expect(easeOutCubic(0)).toBe(0);
    expect(easeOutCubic(1)).toBe(1);
  });

  it('covers most of the way early, then slows', () => {
    expect(easeOutCubic(0.5)).toBe(0.875);
    const steps = [0.1, 0.3, 0.5, 0.7, 0.9].map(easeOutCubic);
    expect([...steps].sort((first, second) => first - second)).toEqual(steps);
  });

  it('holds still outside 0 to 1', () => {
    expect(easeOutCubic(-0.5)).toBe(0);
    expect(easeOutCubic(1.5)).toBe(1);
  });
});

describe('growing a node in', () => {
  it('starts small, grows a little past its size, and settles at its size', () => {
    expect(growScale(0)).toBeCloseTo(0.15, 9);
    expect(growScale(1)).toBe(1);
    const peak = Math.max(...[0.5, 0.6, 0.7, 0.8, 0.9].map(growScale));
    expect(peak).toBeGreaterThan(1);
    expect(peak).toBeLessThan(1.1);
  });

  it('holds still outside 0 to 1', () => {
    expect(growScale(-1)).toBe(growScale(0));
    expect(growScale(2)).toBe(1);
  });
});

describe('a flick of the map', () => {
  it('glides on at the speed of the drag’s last moments, in pixels a frame', () => {
    const samples = [
      { x: 0, y: 0, time: 0 },
      { x: 100, y: 0, time: 100 },
      { x: 130, y: -12, time: 140 },
      { x: 160, y: -24, time: 180 },
    ];
    const velocity = findFlickVelocity(samples, 185);
    expect(velocity?.x).toBeCloseTo((60 / 80) * (1000 / 60), 9);
    expect(velocity?.y).toBeCloseTo((-24 / 80) * (1000 / 60), 9);
  });

  it('does not glide after a slow drag, a pause before letting go, or a single sample', () => {
    const slow = [
      { x: 0, y: 0, time: 0 },
      { x: 4, y: 0, time: 60 },
    ];
    expect(findFlickVelocity(slow, 60)).toBeNull();
    const paused = [
      { x: 0, y: 0, time: 0 },
      { x: 80, y: 0, time: 40 },
    ];
    expect(findFlickVelocity(paused, 400)).toBeNull();
    expect(findFlickVelocity([{ x: 5, y: 5, time: 10 }], 10)).toBeNull();
    expect(findFlickVelocity([], 10)).toBeNull();
  });

  it('slows a little each frame, then stops', () => {
    let velocity = slowGlide({ x: 20, y: 0 });
    expect(velocity?.x).toBeCloseTo(18.4, 9);
    let frames = 1;
    while (velocity !== null) {
      velocity = slowGlide(velocity);
      frames += 1;
    }
    expect(frames).toBeGreaterThan(40);
    expect(frames).toBeLessThan(60);
  });
});
