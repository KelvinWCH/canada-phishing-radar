import { TestBed } from '@angular/core/testing';
import { SiteDataError } from '../../services/site-data-loader.service';
import { LoadState } from './load-state';

function render(error: unknown): HTMLElement {
  const fixture = TestBed.createComponent(LoadState);
  fixture.componentRef.setInput('error', error);
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

describe('LoadState', () => {
  it('shows a busy skeleton while the data loads', () => {
    const element = render(undefined);
    const loading = element.querySelector('.loading');
    expect(loading?.getAttribute('aria-busy')).toBe('true');
    expect(loading?.getAttribute('aria-live')).toBe('polite');
    expect(loading?.textContent).toContain('Loading');
    expect(element.querySelector('[role="alert"]')).toBeNull();
  });

  it("says the data is unavailable, with the loader's own message", () => {
    const element = render(
      new SiteDataError(
        'candidates.json',
        'invalid',
        'candidates.json did not match the contract.',
      ),
    );
    const alert = element.querySelector('[data-testid="load-error"]');
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.querySelector('h2')?.textContent).toBe('Data unavailable');
    expect(alert?.querySelector('p')?.textContent).toBe(
      'candidates.json did not match the contract.',
    );
  });

  it('keeps any other error calm and general', () => {
    const element = render(new Error('socket hang up'));
    expect(element.querySelector('[data-testid="load-error"] p')?.textContent).toBe(
      'The published data could not be read. Try again shortly.',
    );
    expect(element.textContent).not.toContain('socket hang up');
  });
});
