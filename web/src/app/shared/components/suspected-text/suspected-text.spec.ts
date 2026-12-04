import { TestBed } from '@angular/core/testing';
import { SuspectedText } from './suspected-text';
import type { NameMarks } from '../../models/name-marks.models';

function render(value: string, marks?: NameMarks): HTMLElement {
  const fixture = TestBed.createComponent(SuspectedText);
  fixture.componentRef.setInput('value', value);
  if (marks) {
    fixture.componentRef.setInput('marks', marks);
  }
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

const MARKS: NameMarks = {
  reasons: [
    { key: 'brand_similarity', tone: 'raises', spans: [{ start: 0, end: 8 }] },
    { key: 'top_level_domain', tone: 'lowers', spans: [{ start: 8, end: 18 }] },
  ],
  changedSpans: [{ start: 4, end: 5 }],
  omissionPositions: [7],
};

describe('SuspectedText', () => {
  it('shows names defanged and never as links', () => {
    const element = render('https://login.polarpay.example/reset');
    expect(element.textContent.trim()).toBe('hxxps://login[.]polarpay[.]example/reset');
    expect(element.querySelector('a')).toBeNull();
  });

  it('highlights look-alike letters from other alphabets', () => {
    const marks = render('pаypal[.]test').querySelectorAll('mark');
    expect(marks).toHaveLength(1);
    expect(marks[0]?.textContent).toBe('а');
  });

  it('renders markup in data as text', () => {
    const element = render('<img src=x onerror=alert(1)>.example');
    expect(element.querySelector('img')).toBeNull();
    expect(element.textContent).toContain('<img');
  });

  it('keeps the name as its text when it carries marks', () => {
    const element = render('polaepay[.]example', MARKS);
    expect(element.textContent.replace(/\s/g, '')).toBe('polaepay[.]example');
  });

  it('underlines each reason part in its tone and makes it focusable', () => {
    const element = render('polaepay[.]example', MARKS);
    const parts = Array.from(element.querySelectorAll<HTMLElement>('.reason-mark'));
    expect(parts.map((part) => [part.dataset['reason'], part.dataset['tone']])).toEqual([
      ['brand_similarity', 'raises'],
      ['top_level_domain', 'lowers'],
    ]);
    expect(parts.map((part) => part.textContent.replace(/\s/g, ''))).toEqual([
      'polaepay',
      '[.]example',
    ]);
    expect(parts.every((part) => part.tabIndex === 0)).toBe(true);
  });

  it('tints the characters that differ and marks letters left out', () => {
    const element = render('polaepay[.]example', MARKS);
    expect(
      Array.from(element.querySelectorAll('.is-changed')).map((piece) => piece.textContent),
    ).toEqual(['e']);
    expect(
      Array.from(element.querySelectorAll('.has-omission-before')).map(
        (piece) => piece.textContent,
      ),
    ).toEqual(['y']);
  });

  it('sets the active reason on hover and focus, and lights every part it reads', () => {
    const fixture = TestBed.createComponent(SuspectedText);
    fixture.componentRef.setInput('value', 'polaepay[.]example');
    fixture.componentRef.setInput('marks', MARKS);
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    const brandPart = element.querySelector<HTMLElement>('[data-reason="brand_similarity"]');
    brandPart?.dispatchEvent(new Event('mouseenter'));
    fixture.detectChanges();
    expect(fixture.componentInstance.activeReason()).toBe('brand_similarity');
    expect(element.querySelector('.suspected-text')?.getAttribute('data-active-tone')).toBe(
      'raises',
    );
    expect(element.querySelectorAll('.is-lit').length).toBeGreaterThan(0);

    brandPart?.dispatchEvent(new Event('mouseleave'));
    element
      .querySelector<HTMLElement>('[data-reason="top_level_domain"]')
      ?.dispatchEvent(new Event('focus'));
    fixture.detectChanges();
    expect(fixture.componentInstance.activeReason()).toBe('top_level_domain');
    expect(
      Array.from(element.querySelectorAll('.is-lit'))
        .map((piece) => piece.textContent)
        .join(''),
    ).toBe('[.]example');
  });

  it('lights the parts of a reason set from outside', () => {
    const fixture = TestBed.createComponent(SuspectedText);
    fixture.componentRef.setInput('value', 'polaepay[.]example');
    fixture.componentRef.setInput('marks', MARKS);
    fixture.componentRef.setInput('activeReason', 'brand_similarity');
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    expect(
      Array.from(element.querySelectorAll('.is-lit'))
        .map((piece) => piece.textContent)
        .join(''),
    ).toBe('polaepay');
    expect(element.querySelector('.reason-mark.is-active')?.getAttribute('data-reason')).toBe(
      'brand_similarity',
    );
  });
});
