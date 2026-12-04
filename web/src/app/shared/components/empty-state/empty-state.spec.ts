import { TestBed } from '@angular/core/testing';
import { EmptyState } from './empty-state';

function render(message: string | null): HTMLElement {
  const fixture = TestBed.createComponent(EmptyState);
  fixture.componentRef.setInput('heading', 'No candidates yet');
  fixture.componentRef.setInput('message', message);
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

describe('EmptyState', () => {
  it('shows its heading and message beside a decorative icon', () => {
    const card = render('Nothing was flagged in this window.').querySelector(
      '[data-testid="empty-state"]',
    );
    expect(card?.querySelector('h2')?.textContent).toBe('No candidates yet');
    expect(card?.querySelector('p')?.textContent).toBe('Nothing was flagged in this window.');
    expect(card?.querySelector('.icon-ring')?.getAttribute('aria-hidden')).toBe('true');
    expect(card?.querySelector('i')?.className).toBe('pi pi-search');
  });

  it('leaves the message out when there is none', () => {
    const element = render(null);
    expect(element.querySelector('h2')?.textContent).toBe('No candidates yet');
    expect(element.querySelector('p')).toBeNull();
  });
});
