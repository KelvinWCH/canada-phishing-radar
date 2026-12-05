import { describe, expect, it } from 'vitest';
import { describeDataStatus } from './data-status-view';

const PUBLISHED_AT = '2026-12-09T05:00:00Z';

describe('describeDataStatus', () => {
  it('says how long ago live data was published', () => {
    expect(
      describeDataStatus(
        { dataset_kind: 'live', generated_at: PUBLISHED_AT },
        '2026-12-09T05:12:00Z',
      ),
    ).toEqual({
      isPaused: false,
      text: 'Updated 12 min ago',
      title: expect.stringMatching(/^Published /) as unknown,
    });
  });

  it('calls live data paused once it is more than an hour old', () => {
    const atTheHour = describeDataStatus(
      { dataset_kind: 'live', generated_at: PUBLISHED_AT },
      '2026-12-09T06:00:00Z',
    );
    expect(atTheHour.isPaused).toBe(false);
    const later = describeDataStatus(
      { dataset_kind: 'live', generated_at: PUBLISHED_AT },
      '2026-12-09T08:30:00Z',
    );
    expect(later.isPaused).toBe(true);
    expect(later.text).toBe('Paused · updated 3 h ago');
    expect(later.title).toContain('Nothing new published since');
  });

  it('never calls the demo dataset paused', () => {
    const status = describeDataStatus(
      { dataset_kind: 'synthetic-demo', generated_at: PUBLISHED_AT },
      '2026-12-12T05:00:00Z',
    );
    expect(status.isPaused).toBe(false);
    expect(status.text).toBe('Updated 3 d ago');
  });
});
