import { DOCUMENT } from '@angular/common';
import { Injectable, inject, signal } from '@angular/core';
import { Clock } from './clock.service';
import { SiteDataLoader } from './site-data-loader.service';
import { LIVE_CHECK_INTERVAL_MILLISECONDS } from '../constants/live-updates.constants';

@Injectable({ providedIn: 'root' })
export class LiveUpdates {
  private readonly loader = inject(SiteDataLoader);
  private readonly document = inject(DOCUMENT);
  private readonly clock = inject(Clock);
  private readonly versionSignal = signal(0);
  private readonly checkedAtSignal = signal<string | null>(null);
  private watcherCount = 0;
  private timer: number | null = null;
  private isChecking = false;

  readonly version = this.versionSignal.asReadonly();
  readonly checkedAt = this.checkedAtSignal.asReadonly();

  private readonly onVisibilityChange = (): void => {
    if (this.document.visibilityState === 'visible') {
      this.check();
    }
  };

  watch(): () => void {
    this.watcherCount += 1;
    if (this.watcherCount === 1) {
      this.start();
    }
    let isStopped = false;
    return () => {
      if (isStopped) {
        return;
      }
      isStopped = true;
      this.watcherCount -= 1;
      if (this.watcherCount === 0) {
        this.stop();
      }
    };
  }

  private start(): void {
    const view = this.document.defaultView;
    if (!view) {
      return;
    }
    this.timer = view.setInterval(() => {
      if (this.document.visibilityState === 'visible') {
        this.check();
      }
    }, LIVE_CHECK_INTERVAL_MILLISECONDS);
    this.document.addEventListener('visibilitychange', this.onVisibilityChange);
  }

  private stop(): void {
    if (this.timer !== null) {
      this.document.defaultView?.clearInterval(this.timer);
      this.timer = null;
    }
    this.document.removeEventListener('visibilitychange', this.onVisibilityChange);
  }

  private check(): void {
    if (this.isChecking) {
      return;
    }
    this.isChecking = true;
    this.loader.checkForNewData().subscribe({
      next: (hasNewData) => {
        this.checkedAtSignal.set(this.clock.now());
        if (hasNewData) {
          this.versionSignal.update((version) => version + 1);
        }
      },
      error: () => {
        this.isChecking = false;
      },
      complete: () => {
        this.isChecking = false;
      },
    });
  }
}
