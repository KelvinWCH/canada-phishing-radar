import { TestBed } from '@angular/core/testing';
import type { PageCodeFacts, PageFacts } from '../../shared/models/site-data.models';
import { PageCodeFindings } from './page-code-findings';

function buildPage(overrides: Partial<PageFacts> = {}): PageFacts {
  return {
    title: 'Sign in',
    has_login_form: true,
    destination: null,
    form_targets: [],
    code: null,
    brand_match: null,
    screenshot: 'screenshots/0000000000000001.png',
    captured_at: '2026-12-08T12:30:00Z',
    urlscan_result_url: null,
    ...overrides,
  };
}

function buildCode(overrides: Partial<PageCodeFacts> = {}): PageCodeFacts {
  return { signs: [], loaded_from: [], loaded_from_count: 0, ...overrides };
}

function render(page: PageFacts): HTMLElement {
  const fixture = TestBed.createComponent(PageCodeFindings);
  fixture.componentRef.setInput('page', page);
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

function findText(element: HTMLElement, testId: string): string | undefined {
  return element
    .querySelector(`[data-testid="${testId}"]`)
    ?.textContent.replace(/\s+/g, ' ')
    .trim();
}

function findItems(element: HTMLElement, testId: string): string[] {
  return Array.from(element.querySelectorAll(`[data-testid="${testId}"] li`), (item) =>
    item.textContent.replace(/\s+/g, ' ').trim(),
  );
}

describe('PageCodeFindings', () => {
  it('lists the signs seen with what they mean, then the ones looked for and not seen', () => {
    const element = render(
      buildPage({ code: buildCode({ signs: ['sends_to_chat_app', 'checks_for_automation'] }) }),
    );
    expect(element.querySelector('[data-testid="page-code"]')?.getAttribute('data-state')).toBe(
      'recorded',
    );
    expect(findText(element, 'page-code-seen-count')).toBe('2 of 7 seen');
    const rows = Array.from(element.querySelectorAll('[data-testid="page-code-sign"]'));
    expect(rows.map((row) => row.getAttribute('data-state'))).toEqual([
      'seen',
      'seen',
      'not_seen',
      'not_seen',
      'not_seen',
      'not_seen',
      'not_seen',
    ]);
    expect(rows[0]?.textContent.replace(/\s+/g, ' ').trim()).toMatch(
      /^Seen: Sends to a chat app Its code holds a Telegram bot/,
    );
    expect(rows[2]?.textContent.replace(/\s+/g, ' ').trim()).toBe(
      'Not seen: Asks for a card number',
    );
    expect(element.querySelector('.code-note')?.textContent).toContain(
      'none proves anything alone',
    );
  });

  it('shows where forms send and the other sites it loads files from as plain text', () => {
    const element = render(
      buildPage({
        form_targets: [
          { kind: 'other_site', display_host: 'collect[.]example[.]net' },
          { kind: 'own_site', display_host: 'polarpay-login[.]example' },
        ],
        code: buildCode({
          loaded_from: [
            { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' },
            { kind: 'other_site', display_host: 'cdn[.]example[.]net' },
          ],
          loaded_from_count: 5,
        }),
      }),
    );
    expect(findItems(element, 'form-targets')).toEqual([
      'collect[.]example[.]net Another site',
      'polarpay-login[.]example This same site',
    ]);
    expect(findItems(element, 'loaded-from')).toEqual([
      'www[.]polarpay[.]test The brand’s own site',
      'cdn[.]example[.]net',
    ]);
    expect(findText(element, 'loaded-from-more')).toBe('and 3 more');
    expect(element.querySelector('a, img, iframe, [href], [src]')).toBeNull();
  });

  it('says the HTML was not read when the capture ran out of time, and keeps the sites', () => {
    const element = render(
      buildPage({
        code: buildCode({
          signs: null,
          loaded_from: [{ kind: 'other_site', display_host: 'cdn[.]example[.]net' }],
          loaded_from_count: 1,
        }),
      }),
    );
    expect(findText(element, 'page-code-unread')).toBe(
      'Not read: the capture ran out of time before the page’s HTML.',
    );
    expect(element.querySelector('[data-testid="page-code-signs"]')).toBeNull();
    expect(findItems(element, 'loaded-from')).toEqual(['cdn[.]example[.]net']);
    expect(element.querySelector('.code-note')).toBeNull();
  });

  it('never says no other site when the capture ended before it could note any', () => {
    const element = render(buildPage({ code: buildCode({ signs: null }) }));
    expect(element.textContent).not.toContain('Loads files from');
    expect(element.querySelector('[data-testid="loaded-from-none"]')).toBeNull();
  });

  it('says no other site when it read the code and the page loaded only its own files', () => {
    const element = render(buildPage({ code: buildCode() }));
    expect(findText(element, 'loaded-from-none')).toBe('No other site');
  });

  it('leaves out the signs for an older capture that never read the code, and shows its form targets', () => {
    const element = render(
      buildPage({ form_targets: [{ kind: 'own_site', display_host: 'polarpay-login[.]example' }] }),
    );
    expect(element.querySelector('[data-testid="page-code-unread"]')).toBeNull();
    expect(element.textContent).not.toContain('Signs it looks for');
    expect(findItems(element, 'form-targets')).toEqual(['polarpay-login[.]example This same site']);
    expect(element.textContent).not.toContain('Loads files from');
  });
});
