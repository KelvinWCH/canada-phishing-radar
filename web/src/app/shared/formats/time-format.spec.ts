import {
  daysBetween,
  formatDateTime,
  formatDaysAgoInWords,
  formatSecondsAgo,
  formatTimeAgo,
  formatTimeAgoInWords,
  formatTimeOfDay,
  lastDays,
} from './time-format';

describe('time formats', () => {
  it('lists the days ending on the reference day, oldest first', () => {
    expect(lastDays('2026-12-09T05:00:00Z', 3)).toEqual(['2026-12-07', '2026-12-08', '2026-12-09']);
  });

  it('describes elapsed time briefly', () => {
    const reference = '2026-12-09T05:12:00Z';
    expect(formatTimeAgo('2026-12-09T05:11:30Z', reference)).toBe('just now');
    expect(formatTimeAgo('2026-12-09T05:00:00Z', reference)).toBe('12 min ago');
    expect(formatTimeAgo('2026-12-09T01:00:00Z', reference)).toBe('4 h ago');
    expect(formatTimeAgo('2026-12-04T05:00:00Z', reference)).toBe('5 d ago');
  });

  it('says how many days ago a day was, in words', () => {
    const reference = '2026-12-09T05:00:00Z';
    expect(formatDaysAgoInWords('2026-12-09', reference)).toBe('today');
    expect(formatDaysAgoInWords('2026-12-10', reference)).toBe('today');
    expect(formatDaysAgoInWords('2026-12-08', reference)).toBe('yesterday');
    expect(formatDaysAgoInWords('2026-11-30', reference)).toBe('9 days ago');
    expect(formatDaysAgoInWords('2026-08-01', reference)).toBe('4 months ago');
    expect(formatDaysAgoInWords('2018-08-04', reference)).toBe('8 years ago');
  });

  it('says how long ago a time was, in words', () => {
    const reference = '2026-12-09T05:00:00Z';
    expect(formatTimeAgoInWords('2026-12-09T04:59:30Z', reference)).toBe('just now');
    expect(formatTimeAgoInWords('2026-12-09T05:30:00Z', reference)).toBe('just now');
    expect(formatTimeAgoInWords('2026-12-09T04:59:00Z', reference)).toBe('1 minute ago');
    expect(formatTimeAgoInWords('2026-12-09T00:00:00Z', reference)).toBe('5 hours ago');
    expect(formatTimeAgoInWords('2026-12-08T01:00:00Z', reference)).toBe('1 day ago');
    expect(formatTimeAgoInWords('2026-12-07T05:00:00Z', reference)).toBe('2 days ago');
    expect(formatTimeAgoInWords('2025-10-01T00:00:00Z', reference)).toBe('14 months ago');
  });

  it('counts whole days and never goes negative', () => {
    expect(daysBetween('2026-12-01T00:00:00Z', '2026-12-09T05:00:00Z')).toBe(8);
    expect(daysBetween('2026-12-10T00:00:00Z', '2026-12-09T05:00:00Z')).toBe(0);
  });

  it('shows date times in UTC', () => {
    expect(formatDateTime('2026-12-09T05:00:00Z')).toContain('UTC');
  });

  it('counts seconds for live figures, then minutes and hours', () => {
    const reference = '2026-12-09T05:12:00Z';
    expect(formatSecondsAgo('2026-12-09T05:12:00Z', reference)).toBe('just now');
    expect(formatSecondsAgo('2026-12-09T05:11:59.400Z', reference)).toBe('just now');
    expect(formatSecondsAgo('2026-12-09T05:11:52Z', reference)).toBe('8 s ago');
    expect(formatSecondsAgo('2026-12-09T05:11:00.250Z', reference)).toBe('59 s ago');
    expect(formatSecondsAgo('2026-12-09T05:09:00Z', reference)).toBe('3 min ago');
    expect(formatSecondsAgo('2026-12-09T03:12:00Z', reference)).toBe('2 h ago');
  });

  it('shows the time of day in UTC on a 24-hour clock', () => {
    expect(formatTimeOfDay('2026-12-09T05:11:00Z')).toBe('05:11');
    expect(formatTimeOfDay('2026-12-09T21:58:30.5Z')).toBe('21:58');
  });
});
