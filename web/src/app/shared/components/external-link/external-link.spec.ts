import { TestBed } from '@angular/core/testing';
import { ExternalLink } from './external-link';
import type { ExternalLinkAppearance, ExternalLinkKind } from '../../models/safe-link.models';
import { PROJECT_REPOSITORY_URL } from '../../constants/safe-link.constants';

const URLSCAN_RESULT = 'https://urlscan.io/result/00000000-0000-4000-8000-000000000001/';

function render(
  url: string | null,
  kind: ExternalLinkKind = 'urlscan-result',
  appearance: ExternalLinkAppearance = 'text',
  label = 'urlscan.io result',
): HTMLElement {
  const fixture = TestBed.createComponent(ExternalLink);
  fixture.componentRef.setInput('url', url);
  fixture.componentRef.setInput('kind', kind);
  fixture.componentRef.setInput('label', label);
  fixture.componentRef.setInput('appearance', appearance);
  fixture.componentRef.setInput('icon', 'pi pi-github');
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

describe('ExternalLink', () => {
  it('links an allowed https URL without referrer or opener', () => {
    const anchor = render(URLSCAN_RESULT).querySelector('a');
    expect(anchor?.getAttribute('href')).toBe(URLSCAN_RESULT);
    expect(anchor?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(anchor?.getAttribute('referrerpolicy')).toBe('no-referrer');
    expect(anchor?.getAttribute('target')).toBe('_blank');
    expect(anchor?.textContent).toContain('urlscan.io result');
  });

  it('shows anything else as plain text', () => {
    for (const url of [
      'javascript:alert(1)',
      'http://example.org/',
      'https://example.org/"onmouseover',
      'https://example.org/',
      null,
    ]) {
      const element = render(url);
      expect(element.querySelector('a')).toBeNull();
      expect(element.textContent).toContain('urlscan.io result');
    }
  });

  it("checks a regulator page against the regulators' own sites", () => {
    expect(
      render('https://www.osc.ca/en/investors/warnings/x', 'regulator-page').querySelector('a'),
    ).not.toBeNull();
    expect(
      render('https://www.osc.ca.example.org/warnings/x', 'regulator-page').querySelector('a'),
    ).toBeNull();
  });

  it('shows the source code as an icon button that screen readers name', () => {
    const anchor = render(
      PROJECT_REPOSITORY_URL,
      'project-repository',
      'icon',
      'Source code on GitHub',
    ).querySelector('a');
    expect(anchor?.getAttribute('href')).toBe(PROJECT_REPOSITORY_URL);
    expect(anchor?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(anchor?.getAttribute('aria-label')).toBe('Source code on GitHub (opens in a new tab)');
    expect(anchor?.querySelector('i')?.className).toBe('pi pi-github');
    expect(anchor?.textContent.trim()).toBe('');
  });

  it('shows nothing for an icon button whose address is not allowed', () => {
    const element = render('https://github.com/', 'project-repository', 'icon', 'Source code');
    expect(element.querySelector('a')).toBeNull();
    expect(element.textContent.trim()).toBe('');
  });

  it('shows a button with its icon and words', () => {
    const anchor = render(
      PROJECT_REPOSITORY_URL,
      'project-repository',
      'button',
      'Source code on GitHub',
    ).querySelector('a.is-button');
    expect(anchor?.querySelector('i')?.className).toBe('pi pi-github');
    expect(anchor?.textContent).toContain('Source code on GitHub');
  });
});
