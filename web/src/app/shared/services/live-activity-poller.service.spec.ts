import { TestBed } from '@angular/core/testing';
import type { Observable } from 'rxjs';
import { NEVER, of, throwError } from 'rxjs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { LiveActivityFile } from '../models/site-data.models';
import { buildLiveActivityFile } from '../testing/live-activity-files';
import { Clock } from './clock.service';
import { LiveActivityPoller } from './live-activity-poller.service';
import { SiteDataError, SiteDataLoader } from './site-data-loader.service';
import {
  LIVE_POLL_INTERVAL_MILLISECONDS,
  LIVE_TICK_MILLISECONDS,
} from '../constants/live-activity-poller.constants';

/** A loader whose next polls answer as told (then with the default file), counting the polls. */
class FakeLoader {
  answers: (() => Observable<LiveActivityFile | null>)[] = [];
  pollCount = 0;

  loadLiveActivity(): Observable<LiveActivityFile | null> {
    this.pollCount += 1;
    return this.answers.shift()?.() ?? of(buildLiveActivityFile());
  }
}

/** A clock that reads whatever the test last set. */
class FakeClock {
  current = '2026-12-09T05:12:00.000Z';

  now(): string {
    return this.current;
  }
}

let visibility: DocumentVisibilityState = 'visible';

function showTab(state: DocumentVisibilityState): void {
  visibility = state;
  document.dispatchEvent(new Event('visibilitychange'));
}

describe('LiveActivityPoller', () => {
  let loader: FakeLoader;
  let clock: FakeClock;
  let poller: LiveActivityPoller;

  beforeEach(() => {
    vi.useFakeTimers();
    visibility = 'visible';
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => visibility,
    });
    loader = new FakeLoader();
    clock = new FakeClock();
    TestBed.configureTestingModule({
      providers: [
        { provide: SiteDataLoader, useValue: loader },
        { provide: Clock, useValue: clock },
      ],
    });
    poller = TestBed.inject(LiveActivityPoller);
  });

  afterEach(() => {
    vi.useRealTimers();
    Reflect.deleteProperty(document, 'visibilityState');
  });

  it('reads live.json at once and every 10 seconds while watched, then stops', () => {
    const stop = poller.watch();
    expect(loader.pollCount).toBe(1);
    expect(poller.state().hasPolled).toBe(true);
    expect(poller.state().latest?.generated_at).toBe('2026-12-09T05:11:52Z');
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS * 3);
    expect(loader.pollCount).toBe(4);
    stop();
    stop();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS * 3);
    expect(loader.pollCount).toBe(4);
    expect(poller.state()).toEqual({ latest: null, previous: null, hasPolled: false });
  });

  it('does not poll while the tab is hidden, and polls at once when it is shown again', () => {
    const stop = poller.watch();
    showTab('hidden');
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS * 6);
    expect(loader.pollCount).toBe(1);
    showTab('visible');
    expect(loader.pollCount).toBe(2);
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS);
    expect(loader.pollCount).toBe(3);
    stop();
  });

  it('waits for the tab to be shown before the first poll', () => {
    visibility = 'hidden';
    const stop = poller.watch();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS * 2);
    expect(loader.pollCount).toBe(0);
    expect(poller.state().hasPolled).toBe(false);
    showTab('visible');
    expect(loader.pollCount).toBe(1);
    stop();
  });

  it('keeps the file before a rewrite as the previous one, comparing times, not text', () => {
    loader.answers.push(
      () => of(buildLiveActivityFile({ generatedAt: '2026-12-09T05:11:52Z' })),
      () => of(buildLiveActivityFile({ generatedAt: '2026-12-09T05:11:52.000Z' })),
      () => of(buildLiveActivityFile({ generatedAt: '2026-12-09T05:12:02.250Z' })),
    );
    const stop = poller.watch();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS);
    expect(poller.state().previous).toBeNull();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS);
    expect(poller.state().latest?.generated_at).toBe('2026-12-09T05:12:02.250Z');
    expect(poller.state().previous?.generated_at).toBe('2026-12-09T05:11:52Z');
    stop();
  });

  it('keeps the last file through failed and unlisted polls', () => {
    loader.answers.push(
      () => of(buildLiveActivityFile()),
      () => throwError(() => new SiteDataError('live.json', 'invalid', 'does not match')),
      () => of(null),
    );
    const stop = poller.watch();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS * 2);
    expect(loader.pollCount).toBe(3);
    expect(poller.state().latest?.generated_at).toBe('2026-12-09T05:11:52Z');
    stop();
  });

  it('counts a missing file as polled, so the view can say the stream is paused', () => {
    loader.answers.push(() => throwError(() => new SiteDataError('live.json', 'unavailable', '')));
    const stop = poller.watch();
    expect(poller.state()).toEqual({ latest: null, previous: null, hasPolled: true });
    stop();
  });

  it('runs one poll at a time', () => {
    loader.answers.push(() => NEVER);
    const stop = poller.watch();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS * 3);
    expect(loader.pollCount).toBe(1);
    stop();
  });

  it('ticks its clock each second while visible', () => {
    const stop = poller.watch();
    clock.current = '2026-12-09T05:12:01.000Z';
    vi.advanceTimersByTime(LIVE_TICK_MILLISECONDS);
    expect(poller.now()).toBe('2026-12-09T05:12:01.000Z');
    showTab('hidden');
    clock.current = '2026-12-09T05:12:30.000Z';
    vi.advanceTimersByTime(LIVE_TICK_MILLISECONDS * 5);
    expect(poller.now()).toBe('2026-12-09T05:12:01.000Z');
    showTab('visible');
    expect(poller.now()).toBe('2026-12-09T05:12:30.000Z');
    stop();
  });

  it('shares one set of timers between watchers', () => {
    const first = poller.watch();
    const second = poller.watch();
    expect(loader.pollCount).toBe(1);
    first();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS);
    expect(loader.pollCount).toBe(2);
    second();
    vi.advanceTimersByTime(LIVE_POLL_INTERVAL_MILLISECONDS);
    expect(loader.pollCount).toBe(2);
  });
});
