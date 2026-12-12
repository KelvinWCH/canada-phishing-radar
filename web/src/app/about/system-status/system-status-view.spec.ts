import type { JobStatus } from '../../shared/models/site-data.models';
import {
  describeJobName,
  describeJobs,
  describeLastUpdate,
  describeMemory,
  describeStream,
  sortJobs,
} from './system-status-view';

function job(name: string, state: JobStatus['state']): JobStatus {
  return {
    name,
    state,
    last_started_at: null,
    last_finished_at: null,
    duration_seconds: null,
    items: null,
    message: null,
  };
}

const PUBLISHED_AT = '2026-12-13T09:38:00Z';
const MINUTE = 60_000;

describe('system view', () => {
  it('turns job names into words', () => {
    expect(describeJobName('collect-regulator-warnings')).toBe('Collect regulator warnings');
    expect(describeJobName('publish_site_data')).toBe('Publish site data');
  });

  it('puts failed jobs first', () => {
    const jobs = sortJobs([
      job('publish', 'ok'),
      job('collect-feeds', 'failed'),
      job('score', 'running'),
    ]);
    expect(jobs.map((entry) => entry.name)).toEqual(['collect-feeds', 'score', 'publish']);
  });

  it('says whether the certificate stream is connected', () => {
    const stream = {
      connected: true,
      certificates_per_minute: 13021,
      bandwidth_mbps: 2.66,
      last_certificate_at: null,
    };
    expect(describeStream(stream)).toMatchObject({ label: 'Connected', tone: 'good' });
    expect(describeStream({ ...stream, connected: false })).toMatchObject({
      label: 'Disconnected',
      tone: 'critical',
    });
  });

  it('calls data on time until it is an hour old, then late', () => {
    const published = Date.parse(PUBLISHED_AT);
    const at = (minutes: number): string => new Date(published + minutes * MINUTE).toISOString();
    expect(describeLastUpdate(PUBLISHED_AT, at(18))).toMatchObject({
      label: 'On time',
      tone: 'good',
    });
    expect(describeLastUpdate(PUBLISHED_AT, at(61))).toMatchObject({
      label: 'Late',
      tone: 'warning',
    });
  });

  it('sums the jobs up, failures first', () => {
    expect(describeJobs([job('a', 'ok'), job('b', 'running')])).toEqual({
      status: { label: '2 of 2 OK', tone: 'good', icon: 'pi pi-check-circle' },
      sentence: 'All 2 jobs healthy.',
    });
    expect(describeJobs([job('a', 'ok'), job('b', 'failed')])).toMatchObject({
      status: { label: '1 failed', tone: 'critical' },
      sentence: '1 of 2 jobs failing.',
    });
    expect(describeJobs([job('a', 'ok'), job('b', 'never')])).toMatchObject({
      status: { label: '1 of 2 OK', tone: 'neutral' },
      sentence: '1 of 2 jobs have not run yet.',
    });
  });
});

describe('describeMemory', () => {
  it('gives the memory in use of the total in decimal gigabytes, and the share in use', () => {
    expect(
      describeMemory({
        name: 'Example board',
        memory_total_bytes: 7_990_046_720,
        memory_used_bytes: 5_214_031_872,
      }),
    ).toEqual({
      usedText: '5.2 GB',
      totalText: '8.0 GB',
      percent: 65,
      shareText: '65% in use',
      deviceName: 'Example board',
    });
  });

  it('keeps the share between 0 and 100', () => {
    expect(
      describeMemory({ name: null, memory_total_bytes: 100, memory_used_bytes: 250 })?.percent,
    ).toBe(100);
  });

  it('is null when the publish has no machine', () => {
    expect(describeMemory(null)).toBeNull();
    expect(describeMemory(undefined)).toBeNull();
    expect(
      describeMemory({ name: 'Example board', memory_total_bytes: 0, memory_used_bytes: 0 }),
    ).toBeNull();
  });
});
