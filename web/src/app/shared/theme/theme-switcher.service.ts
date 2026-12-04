import { DOCUMENT } from '@angular/common';
import { Injectable, inject, signal } from '@angular/core';
import type { ThemeMode } from '../models/theme-switcher.models';

const STORAGE_KEY = 'phishing-radar.theme';
const DARK_CLASS = 'app-dark';
const DARK_SCHEME_QUERY = '(prefers-color-scheme: dark)';
const THEME_COLORS: Readonly<Record<ThemeMode, string>> = { dark: '#0a0a0a', light: '#fafafa' };

@Injectable({ providedIn: 'root' })
export class ThemeSwitcher {
  private readonly document = inject(DOCUMENT);
  private readonly modeSignal = signal<ThemeMode>('light');

  readonly mode = this.modeSignal.asReadonly();

  constructor() {
    this.apply(this.readStoredMode());
  }

  toggle(): void {
    this.apply(this.modeSignal() === 'dark' ? 'light' : 'dark');
    this.storeMode(this.modeSignal());
  }

  private apply(mode: ThemeMode): void {
    const root = this.document.documentElement;
    root.classList.toggle(DARK_CLASS, mode === 'dark');
    this.document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute('content', THEME_COLORS[mode]);
    this.modeSignal.set(mode);
  }

  private readStoredMode(): ThemeMode {
    const view = this.document.defaultView;
    try {
      const stored = view?.localStorage.getItem(STORAGE_KEY);
      if (stored === 'light' || stored === 'dark') {
        return stored;
      }
    } catch {
      // Storage can be unavailable (private windows); fall back to the system setting.
    }
    const isDarkPreferred =
      view !== null && 'matchMedia' in view && view.matchMedia(DARK_SCHEME_QUERY).matches;
    return isDarkPreferred ? 'dark' : 'light';
  }

  private storeMode(mode: ThemeMode): void {
    try {
      this.document.defaultView?.localStorage.setItem(STORAGE_KEY, mode);
    } catch {
      // Storage can be unavailable (private windows); the theme still applies for this visit.
    }
  }
}
