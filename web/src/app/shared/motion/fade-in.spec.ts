import { fadeIn } from './fade-in';

describe('fadeIn', () => {
  it('fades the element in from a little lower, with opacity and translate only', () => {
    const element = document.createElement('div');
    const calls: { keyframes: Keyframe[]; options: KeyframeAnimationOptions }[] = [];
    element.animate = (keyframes: Keyframe[], options: KeyframeAnimationOptions) => {
      calls.push({ keyframes, options });
      return {} as Animation;
    };

    fadeIn(element, { risePx: 6, durationMs: 180 });

    expect(calls).toEqual([
      {
        keyframes: [
          { opacity: 0, translate: '0 6px' },
          { opacity: 1, translate: '0 0' },
        ],
        options: { duration: 180, easing: 'cubic-bezier(0.22, 1, 0.36, 1)' },
      },
    ]);
  });

  it('does nothing without an element or where the browser cannot animate', () => {
    const element = document.createElement('div');
    Object.defineProperty(element, 'animate', { value: undefined });

    expect(fadeIn(undefined)).toBeNull();
    expect(fadeIn(element)).toBeNull();
  });
});
