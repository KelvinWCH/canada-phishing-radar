import { describe, expect, it } from 'vitest';
import { buildStampText } from './about-view';

describe('buildStampText', () => {
  it('names the build and when it was made', () => {
    expect(buildStampText('4e9fae7', '2026-12-13T18:04:05Z')).toBe(
      'Build 4e9fae7, published Dec 13, 2026, 18:04 UTC',
    );
  });

  it('leaves out what the build did not record', () => {
    expect(buildStampText(null, '2026-12-13T18:04:05Z')).toBe('Published Dec 13, 2026, 18:04 UTC');
    expect(buildStampText('4e9fae7', null)).toBe('Build 4e9fae7');
    expect(buildStampText(null, null)).toBeNull();
  });
});
