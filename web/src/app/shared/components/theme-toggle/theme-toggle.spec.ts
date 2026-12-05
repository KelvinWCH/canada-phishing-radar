import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import type { ThemeMode } from '../../models/theme-switcher.models';
import { ThemeSwitcher } from '../../theme/theme-switcher.service';
import { ThemeToggle } from './theme-toggle';

class FakeThemeSwitcher {
  readonly mode = signal<ThemeMode>('light');

  toggle(): void {
    this.mode.update((mode) => (mode === 'dark' ? 'light' : 'dark'));
  }
}

describe('ThemeToggle', () => {
  it('names the theme it switches to, and flips when pressed', async () => {
    TestBed.configureTestingModule({
      providers: [{ provide: ThemeSwitcher, useClass: FakeThemeSwitcher }],
    });
    const fixture = TestBed.createComponent(ThemeToggle);
    await fixture.whenStable();
    const button = (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
      '[data-testid="theme-toggle"]',
    );
    expect(button?.getAttribute('aria-label')).toBe('Dark theme');
    expect(button?.querySelector('i')?.className).toBe('pi pi-moon');

    button?.click();
    await fixture.whenStable();
    expect(button?.getAttribute('aria-label')).toBe('Light theme');
    expect(button?.querySelector('i')?.className).toBe('pi pi-sun');
  });
});
