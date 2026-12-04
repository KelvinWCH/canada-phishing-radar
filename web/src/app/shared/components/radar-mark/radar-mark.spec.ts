import { TestBed } from '@angular/core/testing';
import { RadarMark } from './radar-mark';

describe('RadarMark', () => {
  it('draws a decorative mark that screen readers and the tab order skip', () => {
    const fixture = TestBed.createComponent(RadarMark);
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    const svg = element.querySelector('svg');
    expect(svg?.getAttribute('aria-hidden')).toBe('true');
    expect(svg?.getAttribute('focusable')).toBe('false');
    expect(svg?.querySelector('.sighting')).not.toBeNull();
    expect(element.textContent.trim()).toBe('');
  });
});
