import { TestBed } from '@angular/core/testing';
import type { Observable } from 'rxjs';
import { of, throwError } from 'rxjs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LiveUpdates } from './live-updates.service';
import { SiteDataLoader } from './site-data-loader.service';
import { LIVE_CHECK_INTERVAL_MILLISECONDS } from '../constants/live-updates.constants';

/** A loader whose next check answers as told, counting the checks. */
class FakeLoader {
  answers: (() => Observable<boolean>)[] = [];
  checkCount = 0;

  checkForNewData(): Observable<boolean> {
    this.checkCount += 1;
    return this.answers.shift()?.() ?? of(false);
  }
}

describe('LiveUpdates', () => {
  let loader: FakeLoader;
  let live: LiveUpdates;

  beforeEach(() => {
    vi.useFakeTimers();
    loader = new FakeLoader();
    TestBed.configureTestingModule({
      providers: [{ provide: SiteDataLoader, useValue: loader }],
    });
    live = TestBed.inject(LiveUpdates);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('checks once a minute while watched, and goes up a version when new data appears', () => {
    const stop = live.watch();
    loader.answers.push(
      () => of(false),
      () => of(true),
    );
    vi.advanceTimersByTime(LIVE_CHECK_INTERVAL_MILLISECONDS);
    expect(loader.checkCount).toBe(1);
    expect(live.version()).toBe(0);
    expect(live.checkedAt()).not.toBeNull();
    vi.advanceTimersByTime(LIVE_CHECK_INTERVAL_MILLISECONDS);
    expect(live.version()).toBe(1);
    stop();
    vi.advanceTimersByTime(LIVE_CHECK_INTERVAL_MILLISECONDS * 3);
    expect(loader.checkCount).toBe(2);
  });

  it('checks as soon as the tab is shown again', () => {
    const stop = live.watch();
    document.dispatchEvent(new Event('visibilitychange'));
    expect(loader.checkCount).toBe(1);
    stop();
    document.dispatchEvent(new Event('visibilitychange'));
    expect(loader.checkCount).toBe(1);
  });

  it('shares one timer between watchers and keeps going after a failed check', () => {
    const first = live.watch();
    const second = live.watch();
    loader.answers.push(
      () => throwError(() => new Error('offline')),
      () => of(true),
    );
    vi.advanceTimersByTime(LIVE_CHECK_INTERVAL_MILLISECONDS);
    first();
    first();
    vi.advanceTimersByTime(LIVE_CHECK_INTERVAL_MILLISECONDS);
    expect(loader.checkCount).toBe(2);
    expect(live.version()).toBe(1);
    second();
  });
});
