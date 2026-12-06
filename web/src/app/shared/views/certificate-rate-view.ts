import type { LiveActivityFile } from '../models/site-data.models';

/** Certificates a minute over the finished minutes, or null before one has finished. */
export function measureCertificateRate(latest: LiveActivityFile): number | null {
  const finished = latest.finished_minutes;
  if (finished.length === 0) {
    return null;
  }
  return finished.reduce((total, minute) => total + minute.certificates, 0) / finished.length;
}
