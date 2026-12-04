import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { NavList } from './nav-list';

describe('NavList', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideRouter([{ path: '**', children: [] }])] });
  });

  it('lists the three pages in reading order, then About', async () => {
    const fixture = TestBed.createComponent(NavList);
    await fixture.whenStable();
    const links = [...(fixture.nativeElement as HTMLElement).querySelectorAll('ul.nav-list a')];
    expect(links.map((link) => [link.textContent.trim(), link.getAttribute('href')])).toEqual([
      ['Home', '/'],
      ['How it works', '/how-it-works'],
      ['Model', '/model'],
      ['About', '/about'],
    ]);
  });

  it("marks the current section's link and says when a link is used", async () => {
    const fixture = TestBed.createComponent(NavList);
    let navigatedCount = 0;
    fixture.componentInstance.navigated.subscribe(() => {
      navigatedCount += 1;
    });
    await TestBed.inject(Router).navigateByUrl('/model');
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;
    const current = [...element.querySelectorAll('a[aria-current="page"]')];
    expect(current.map((link) => link.textContent.trim())).toEqual(['Model']);
    expect(current[0]?.classList).toContain('is-active');

    element.querySelector<HTMLAnchorElement>('a[href="/how-it-works"]')?.click();
    await fixture.whenStable();
    expect(navigatedCount).toBe(1);
  });
});
