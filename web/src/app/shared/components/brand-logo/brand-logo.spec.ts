import { TestBed } from '@angular/core/testing';
import { BrandLogo } from './brand-logo';

function render(brandId: string, fallback = ''): HTMLElement {
  const fixture = TestBed.createComponent(BrandLogo);
  fixture.componentRef.setInput('brandId', brandId);
  fixture.componentRef.setInput('fallback', fallback);
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

describe('BrandLogo', () => {
  it('shows a known brand its bundled logo, hidden from screen readers', () => {
    const element = render('td', 'TD');

    expect(element.querySelector('img')?.getAttribute('src')).toBe('/brand-logos/td.png');
    expect(element.getAttribute('aria-hidden')).toBe('true');
    expect(element.textContent.trim()).toBe('');
  });

  it('shows the monogram for a brand without a logo', () => {
    const element = render('unknown-brand', 'UB');

    expect(element.querySelector('img')).toBeNull();
    expect(element.textContent.trim()).toBe('UB');
  });
});
