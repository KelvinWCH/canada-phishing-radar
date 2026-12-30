import type { ComponentFixture } from '@angular/core/testing';
import { TestBed } from '@angular/core/testing';
import type { PageFacts } from '../../shared/models/site-data.models';
import { buildVisualCheck } from '../../shared/testing/candidate-records';
import { PageCapturePanel } from './page-capture-panel';
import { buildVisualCheckView } from '../../shared/views/visual-check-view';
import type { VisualCheckStatus } from '../../shared/models/visual-check-view.models';

const PAGE: PageFacts = {
  title: 'Sign in',
  has_login_form: true,
  destination: null,
  form_targets: [],
  code: null,
  brand_match: { brand_id: 'polarpay', similarity: 0.781 },
  screenshot: 'screenshots/0000000000000001.png',
  captured_at: '2026-12-08T12:30:00Z',
  urlscan_result_url: null,
};

function checkedStatus(overrides: Parameters<typeof buildVisualCheck>[0] = {}): VisualCheckStatus {
  const check = buildVisualCheckView(
    buildVisualCheck(overrides),
    new Map([
      ['polarpay', 'PolarPay'],
      ['northwind', 'Northwind Credit Union'],
    ]),
  );
  if (check === null) {
    throw new Error('expected a check');
  }
  return { kind: 'checked', check };
}

interface RenderedPanel {
  readonly fixture: ComponentFixture<PageCapturePanel>;
  readonly element: HTMLElement;
  readonly find: (testId: string) => HTMLElement | null;
}

function render(page: PageFacts | null, status: VisualCheckStatus): RenderedPanel {
  const fixture = TestBed.createComponent(PageCapturePanel);
  fixture.componentRef.setInput('page', page);
  fixture.componentRef.setInput('status', status);
  fixture.detectChanges();
  const element = fixture.nativeElement as HTMLElement;
  const find = (testId: string): HTMLElement | null =>
    element.querySelector(`[data-testid="${testId}"]`);
  return { fixture, element, find };
}

describe('PageCapturePanel', () => {
  it('shows the verdict with its similarity, what a match needed and the reference page', () => {
    const { find } = render(PAGE, checkedStatus());
    expect(find('visual-verdict')?.textContent.trim()).toBe('Looks like PolarPay');
    expect(find('visual-similarity')?.textContent.trim()).toBe('78.1%');
    expect(find('visual-needed')?.textContent.trim()).toBe(
      'A match needs 76.2% here. This page is 1.9 points over.',
    );
    expect(find('match-rules')?.querySelectorAll('li')).toHaveLength(3);
    expect(
      [...(find('match-rules')?.querySelectorAll('.rule-state') ?? [])].map((state) =>
        state.textContent.trim(),
      ),
    ).toEqual(['Passed', 'Passed', 'Passed']);
    const reference = find('reference-page');
    expect(reference?.textContent).toContain('Compared with PolarPay’s own page: Sign-in page');
    expect(reference?.querySelector('a')?.getAttribute('href')).toBe(
      'https://urlscan.io/result/00000000-0000-4000-8000-000000000101/',
    );
  });

  it('says the screenshot looks like a default page, with a row for it in the plot', () => {
    const { element, find } = render(
      { ...PAGE, brand_match: null },
      checkedStatus({
        is_match: false,
        brands: [{ brand_id: 'northwind', similarity: 0.58, reference_page: null }],
        required_similarity: 1.1,
        thresholds: {
          min_similarity: 0.75,
          min_margin_over_unbranded: 0.15,
          min_margin_over_next_brand: 0.08,
          min_default_page_similarity: 0.86,
        },
        default_page: {
          kind: 'parked',
          product_name: 'ParkLogic',
          similarity: 0.95,
          is_match: true,
        },
      }),
    );
    expect(find('visual-verdict')?.textContent.trim()).toBe(
      'Looks like a parking or for-sale page',
    );
    expect(element.querySelector('.verdict-heading i, .rule i')).toBeNull();
    expect(element.querySelector('.verdict')?.getAttribute('data-verdict')).toBe('default_page');
    expect(find('visual-similarity')?.textContent.trim()).toBe('95.0%');
    expect(find('visual-needed')?.textContent.trim()).toBe(
      'A default page needs 86% and no closer brand. This page is 9.0 points over.',
    );
    expect(
      element.querySelector('[data-testid="similarity-row"][data-kind="default_page"]'),
    ).not.toBeNull();
  });

  it('opens a mapped check on the map over the grayed screenshot, and switches to the table', () => {
    const { fixture, element, find } = render(PAGE, checkedStatus());
    expect(find('resemblance-overlay')?.querySelectorAll('.cell')).toHaveLength(40);
    expect(element.querySelector('img')?.classList.contains('is-muted')).toBe(true);
    expect(find('capture-view-map')?.getAttribute('aria-pressed')).toBe('true');

    find('capture-view-table')?.click();
    fixture.detectChanges();
    expect(find('resemblance-table')?.querySelectorAll('tbody tr')).toHaveLength(5);
    expect(element.querySelector('img')).toBeNull();

    find('capture-view-screenshot')?.click();
    fixture.detectChanges();
    expect(find('resemblance-overlay')).toBeNull();
    expect(find('resemblance-key')).toBeNull();
    expect(element.querySelector('img')?.classList.contains('is-muted')).toBe(false);
  });

  it('shows the plain screenshot for a check without a map', () => {
    const { element, find } = render(PAGE, checkedStatus({ resemblance_map: null }));
    expect(find('capture-view-map')).toBeNull();
    expect(find('resemblance-overlay')).toBeNull();
    expect(element.querySelector('img')?.classList.contains('is-muted')).toBe(false);
  });

  it('shows the matcher’s check without a picture when the screenshot is withheld', () => {
    const { element, find } = render(
      {
        ...PAGE,
        screenshot: null,
        urlscan_result_url: 'https://urlscan.io/result/00000000-0000-4000-8000-000000000001/',
      },
      checkedStatus(),
    );
    expect(element.querySelector('img')).toBeNull();
    expect(find('resemblance-overlay')).toBeNull();
    expect(find('visual-verdict')).not.toBeNull();
    expect(find('visual-check')?.querySelector('.urlscan-link a')?.textContent).toContain(
      'urlscan.io result',
    );
  });

  it('says when the matcher has not looked at the screenshot yet', () => {
    const { find } = render(PAGE, { kind: 'not_checked' });
    expect(find('visual-verdict')?.textContent.trim()).toBe('Not checked yet');
  });

  it('says so, with the urlscan.io link, when there is no sandbox capture', () => {
    const { element, find } = render(
      {
        ...PAGE,
        screenshot: null,
        urlscan_result_url: 'https://urlscan.io/result/00000000-0000-4000-8000-000000000001/',
      },
      { kind: 'no_screenshot' },
    );
    expect(find('no-capture')?.textContent).toContain('No sandbox capture');
    expect(find('no-capture-link')?.querySelector('a')?.textContent).toContain('urlscan.io result');
    expect(element.querySelector('img')).toBeNull();
    expect(find('visual-check')).toBeNull();
  });
});
