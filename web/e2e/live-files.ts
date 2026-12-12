import type { Page } from '@playwright/test';
import type { LiveActivityFile } from '../src/app/shared/models/site-data.models';

export const LIVE_FILE_ROUTE = '**/site-data/live.json';
const MILLISECONDS_PER_MINUTE = 60_000;

/** The live view reads live.json again whenever the tab is shown; this says it was. */
export async function showTab(page: Page, state: 'visible' | 'hidden' = 'visible'): Promise<void> {
  await page.evaluate((visibility) => {
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => visibility,
    });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
}

export function timestamp(milliseconds: number): string {
  return new Date(milliseconds).toISOString().replace('.000Z', 'Z');
}

/** The same file as if the watcher had stopped `minutes` minutes earlier. */
export function stoppedEarlier(file: LiveActivityFile, minutes: number): LiveActivityFile {
  const shift = (value: string): string =>
    timestamp(Date.parse(value) - minutes * MILLISECONDS_PER_MINUTE);
  return {
    ...file,
    generated_at: shift(file.generated_at),
    finished_minutes: file.finished_minutes.map((minute) => ({
      ...minute,
      minute_start: shift(minute.minute_start),
    })),
    current_minute: {
      ...file.current_minute,
      minute_start: shift(file.current_minute.minute_start),
    },
    newest_sightings: file.newest_sightings.map((sighting) => ({
      ...sighting,
      seen_at: shift(sighting.seen_at),
    })),
  };
}

export function totalOf(file: LiveActivityFile): number {
  return [...file.finished_minutes, file.current_minute].reduce(
    (total, minute) => total + minute.certificates,
    0,
  );
}
