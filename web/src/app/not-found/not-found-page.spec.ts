import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { NotFoundPage } from './not-found-page';

describe('NotFoundPage', () => {
  it('says the page was not found and links back to the map', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    const fixture = TestBed.createComponent(NotFoundPage);
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;

    expect(element.querySelector('h1')?.textContent).toBe('Page not found');
    expect(element.querySelector('[data-testid="empty-state"]')?.textContent).toContain(
      'This address is not part of the site.',
    );
    const link = element.querySelector('a');
    expect(link?.textContent.trim()).toBe('Back to home');
    expect(link?.getAttribute('href')).toBe('/');
  });
});
