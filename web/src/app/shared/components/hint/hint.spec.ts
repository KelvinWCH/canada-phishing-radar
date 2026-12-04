import { TestBed } from '@angular/core/testing';
import { Hint } from './hint';

describe('Hint', () => {
  it('names its info button with the hint text, so screen readers read it too', () => {
    const fixture = TestBed.createComponent(Hint);
    fixture.componentRef.setInput('text', 'Counted from the certificate stream.');
    fixture.detectChanges();
    const button = (fixture.nativeElement as HTMLElement).querySelector('button');
    expect(button?.getAttribute('type')).toBe('button');
    expect(button?.getAttribute('aria-label')).toBe('Counted from the certificate stream.');
    expect(button?.querySelector('i')?.getAttribute('aria-hidden')).toBe('true');
  });
});
