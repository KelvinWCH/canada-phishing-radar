import type {
  CertificateStreamStatus,
  DeviceStatus,
  JobStatus,
} from '../../shared/models/site-data.models';
import { formatCount, formatGigabytes, formatPercent } from '../../shared/formats/number-format';
import { parseUtc } from '../../shared/formats/time-format';
import type { StatusPresentation } from '../../shared/models/contract-labels.models';
import type { MemoryView } from '../models/system-status.models';
import { PAUSED_AFTER_MILLISECONDS } from '../../shared/constants/data-status-view.constants';

/** "collect-regulator-warnings" reads as "Collect regulator warnings". */
export function describeJobName(name: string): string {
  const words = name.replaceAll(/[-_]+/g, ' ').trim();
  return words.length > 0 ? `${words.charAt(0).toUpperCase()}${words.slice(1)}` : name;
}

export function describeStream(stream: CertificateStreamStatus): StatusPresentation {
  return stream.connected
    ? { label: 'Connected', tone: 'good', icon: 'pi pi-check-circle' }
    : { label: 'Disconnected', tone: 'critical', icon: 'pi pi-times-circle' };
}

/**
 * Whether the published data is on time: the pipeline publishes every 15 minutes, so data more than
 * an hour old (when the header calls the radar paused) is late.
 */
export function describeLastUpdate(publishedAt: string, now: string): StatusPresentation {
  const age = parseUtc(now).getTime() - parseUtc(publishedAt).getTime();
  return age > PAUSED_AFTER_MILLISECONDS
    ? { label: 'Late', tone: 'warning', icon: 'pi pi-exclamation-circle' }
    : { label: 'On time', tone: 'good', icon: 'pi pi-check-circle' };
}

/** The jobs in a few words: "12 of 12 OK", or how many failed, with a tone to match. */
export function describeJobs(jobs: readonly JobStatus[]): {
  readonly status: StatusPresentation;
  readonly sentence: string;
} {
  const total = jobs.length;
  const failed = jobs.filter((job) => job.state === 'failed').length;
  const healthy = jobs.filter((job) => job.state === 'ok' || job.state === 'running').length;
  if (failed > 0) {
    return {
      status: {
        label: `${formatCount(failed)} failed`,
        tone: 'critical',
        icon: 'pi pi-times-circle',
      },
      sentence: `${formatCount(failed)} of ${formatCount(total)} ${total === 1 ? 'job' : 'jobs'} failing.`,
    };
  }
  if (healthy === total) {
    return {
      status: {
        label: `${formatCount(healthy)} of ${formatCount(total)} OK`,
        tone: 'good',
        icon: 'pi pi-check-circle',
      },
      sentence: total === 1 ? 'The one job is healthy.' : `All ${formatCount(total)} jobs healthy.`,
    };
  }
  return {
    status: {
      label: `${formatCount(healthy)} of ${formatCount(total)} OK`,
      tone: 'neutral',
      icon: 'pi pi-minus-circle',
    },
    sentence: `${formatCount(total - healthy)} of ${formatCount(total)} ${total === 1 ? 'job has' : 'jobs have'} not run yet.`,
  };
}

/** Failed jobs first, then running, then the rest by name, so problems lead the list. */
export function sortJobs(jobs: readonly JobStatus[]): JobStatus[] {
  const rankByState: Readonly<Record<JobStatus['state'], number>> = {
    failed: 0,
    running: 1,
    never: 2,
    ok: 3,
  };
  return [...jobs].sort(
    (left, right) =>
      rankByState[left.state] - rankByState[right.state] || left.name.localeCompare(right.name),
  );
}

/**
 * The machine's memory for its card: "5.2 GB" in use "of 8.0 GB" (decimal gigabytes, as the machine
 * is sold), the share in use for the bar, and the machine's name; null when the publish has no
 * machine.
 */
export function describeMemory(device: DeviceStatus | null | undefined): MemoryView | null {
  if (device === null || device === undefined || device.memory_total_bytes <= 0) {
    return null;
  }
  const share = Math.min(1, Math.max(0, device.memory_used_bytes / device.memory_total_bytes));
  return {
    usedText: formatGigabytes(device.memory_used_bytes),
    totalText: formatGigabytes(device.memory_total_bytes),
    percent: Math.round(share * 100),
    shareText: `${formatPercent(share)} in use`,
    deviceName: device.name,
  };
}
