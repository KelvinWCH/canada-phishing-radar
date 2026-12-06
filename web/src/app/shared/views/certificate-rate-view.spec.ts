import { describe, expect, it } from 'vitest';
import { buildLiveActivityFile } from '../testing/live-activity-files';
import { measureCertificateRate } from './certificate-rate-view';

describe('measureCertificateRate', () => {
  it('averages the finished minutes, leaving the current one out', () => {
    const latest = buildLiveActivityFile({ certificatesPerMinute: 9_000, currentCertificates: 12 });
    expect(measureCertificateRate(latest)).toBe(9_000);
  });

  it('has no rate before a minute has finished', () => {
    expect(measureCertificateRate(buildLiveActivityFile({ finishedMinuteCount: 0 }))).toBeNull();
  });
});
