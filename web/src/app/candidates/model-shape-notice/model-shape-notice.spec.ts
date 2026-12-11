import { TestBed } from '@angular/core/testing';
import type { Observable } from 'rxjs';
import { of, throwError } from 'rxjs';
import type { ModelInsightsFile } from '../../shared/models/site-data.models';
import { SiteDataLoader } from '../../shared/services/site-data-loader.service';
import { buildModelInsightsFile } from '../../shared/testing/model-page-files';
import { ModelShapeNotice } from './model-shape-notice';

async function render(
  displayDomainName: string,
  insights: Observable<ModelInsightsFile | null>,
): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [{ provide: SiteDataLoader, useValue: { loadModelInsights: () => insights } }],
  });
  const fixture = TestBed.createComponent(ModelShapeNotice);
  fixture.componentRef.setInput('displayDomainName', displayDomainName);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

describe('ModelShapeNotice', () => {
  it('notes a name with more labels than almost any legitimate test name', async () => {
    const element = await render(
      'polarpay[.]secure[.]login[.]example[.]test',
      of(buildModelInsightsFile()),
    );
    expect(element.querySelector('[data-testid="shape-notice"]')?.textContent.trim()).toBe(
      'The model saw almost no legitimate names shaped like this: it has 5 parts between dots, and 99% of the legitimate test names have 3 or fewer.',
    );
  });

  it('shows nothing for a name of a usual shape', async () => {
    const element = await render('polarpay-login[.]example', of(buildModelInsightsFile()));
    expect(element.querySelector('[data-testid="shape-notice"]')).toBeNull();
  });

  it('shows nothing when the model insights cannot be read', async () => {
    const element = await render(
      'polarpay[.]secure[.]login[.]example[.]test',
      throwError(() => new Error('model-insights.json could not be loaded.')),
    );
    expect(element.querySelector('[data-testid="shape-notice"]')).toBeNull();
  });
});
