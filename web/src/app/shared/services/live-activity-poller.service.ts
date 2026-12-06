import { DOCUMENT } from '@angular/common';
import { Injectable, inject, signal } from '@angular/core';
import type { LiveActivityFile } from '../models/site-data.models';
import { Clock } from './clock.service';
import { SiteDataLoader } from './site-data-loader.service';
import type { LivePollState } from '../models/live-activity-poller.models';
import {
  LIVE_POLL_INTERVAL_MILLISECONDS,
  LIVE_TICK_MILLISECONDS,
} from '../constants/live-activity-poller.constants';

const NOT_POLLED: LivePollState = { latest: null, previous: null, hasPolled: false };

@Injectable({ providedIn: 'root' })
export class LiveActivityPoller {
  private readonly loader = inject(SiteDataLoader);
  private readonly document = inject(DOCUMENT);
  private readonly clock = inject(Clock);
  private readonly stateSignal = signal<LivePollState>(NOT_POLLED);
  private readonly nowSignal = signal(this.clock.now());
  private watcherCount = 0;
  private pollTimer: number | null = null;
  private tickTimer: number | null = null;
  private isPolling = false;

  readonly state = this.stateSignal.asReadonly();
  readonly now = this.nowSignal.asReadonly();

  private readonly onVisibilityChange = (): void => {
    this.pause();
    this.resume();
  };

  watch(): () => void {
    this.watcherCount += 1;
    if (this.watcherCount === 1) {
      this.document.addEventListener('visibilitychange', this.onVisibilityChange);
      this.resume();
    }
    let isStopped = false;
    return () => {
      if (isStopped) {
        return;
      }
      isStopped = true;
      this.watcherCount -= 1;
      if (this.watcherCount === 0) {
        this.document.removeEventListener('visibilitychange', this.onVisibilityChange);
        this.pause();
        this.stateSignal.set(NOT_POLLED);
      }
    };
  }

  private resume(): void {
    const view = this.document.defaultView;
    if (!view || this.document.visibilityState !== 'visible') {
      return;
    }
    this.tick();
    this.poll();
    this.pollTimer = view.setInterval(() => {
      this.poll();
    }, LIVE_POLL_INTERVAL_MILLISECONDS);
    this.tickTimer = view.setInterval(() => {
      this.tick();
    }, LIVE_TICK_MILLISECONDS);
  }

  private pause(): void {
    const view = this.document.defaultView;
    if (this.pollTimer !== null) {
      view?.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.tickTimer !== null) {
      view?.clearInterval(this.tickTimer);
      this.tickTimer = null;
    }
  }

  private tick(): void {
    this.nowSignal.set(this.clock.now());
  }

  private poll(): void {
    if (this.isPolling) {
      return;
    }
    this.isPolling = true;
    this.loader.loadLiveActivity().subscribe({
      next: (file) => {
        this.record(file);
      },
      error: () => {
        this.record(null);
        this.isPolling = false;
      },
      complete: () => {
        this.isPolling = false;
      },
    });
  }

  private record(file: LiveActivityFile | null): void {
    if (this.watcherCount === 0) {
      return;
    }
    this.stateSignal.update((state) => {
      const latest = state.latest;
      if (
        file === null ||
        (latest !== null && isSameMoment(latest.generated_at, file.generated_at))
      ) {
        return state.hasPolled ? state : { ...state, hasPolled: true };
      }
      return { latest: file, previous: latest, hasPolled: true };
    });
  }
}

function isSameMoment(first: string, second: string): boolean {
  return new Date(first).getTime() === new Date(second).getTime();
}
