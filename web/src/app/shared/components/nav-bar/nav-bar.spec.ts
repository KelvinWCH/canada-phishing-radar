import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { NavBar } from './nav-bar';

describe('NavBar', () => {
  let hasFontLoading = true;

  beforeAll(() => {
    hasFontLoading = 'fonts' in document;
    if (!hasFontLoading) {
      Object.defineProperty(document, 'fonts', {
        configurable: true,
        value: { ready: Promise.resolve() },
      });
    }
  });

  afterAll(() => {
    if (!hasFontLoading) {
      Reflect.deleteProperty(document, 'fonts');
    }
  });

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideRouter([{ path: '**', children: [] }])] });
  });

  it('shows every section in one row, in reading order', async () => {
    const fixture = TestBed.createComponent(NavBar);
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;
    expect([...element.querySelectorAll('a.link')].map((link) => link.textContent)).toEqual([
      'Home',
      'How it works',
      'Model',
    ]);
    expect(element.querySelector('.indicator')).toBeNull();
  });

  it('marks only the current section, so the home link stays exact', async () => {
    const fixture = TestBed.createComponent(NavBar);
    await TestBed.inject(Router).navigateByUrl('/model');
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;
    const current = [...element.querySelectorAll('a[aria-current="page"]')];
    expect(current.map((link) => link.getAttribute('href'))).toEqual(['/model']);
    expect(element.querySelector('a[href="/"]')?.classList).not.toContain('is-active');
  });
});
