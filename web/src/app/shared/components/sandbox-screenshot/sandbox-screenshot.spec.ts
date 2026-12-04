import { TestBed } from '@angular/core/testing';
import { SandboxScreenshot, screenshotSource } from './sandbox-screenshot';

describe('SandboxScreenshot', () => {
  it('only turns paths in our screenshots folder into image sources', () => {
    expect(screenshotSource('screenshots/0000000000000001.png', '/site-data/')).toBe(
      '/site-data/screenshots/0000000000000001.png',
    );
    expect(screenshotSource('screenshots/../manifest.json', '/site-data/')).toBeNull();
    expect(screenshotSource('https://example.org/a.png', '/site-data/')).toBeNull();
    expect(screenshotSource('screenshots/a.svg', '/site-data/')).toBeNull();
    expect(screenshotSource('screenshots/a.webp.svg', '/site-data/')).toBeNull();
    expect(screenshotSource(null, '/site-data/')).toBeNull();
  });

  it('loads screenshots from the public build’s data address, as WebP', () => {
    expect(screenshotSource('screenshots/0000000000000001.webp', 'https://data.example.org/')).toBe(
      'https://data.example.org/screenshots/0000000000000001.webp',
    );
  });

  it('shows the host the page ended on where a browser shows its address', () => {
    const fixture = TestBed.createComponent(SandboxScreenshot);
    fixture.componentRef.setInput('path', 'screenshots/0000000000000001.png');
    const element = fixture.nativeElement as HTMLElement;
    fixture.detectChanges();
    expect(element.querySelector('[data-testid="frame-host"]')?.textContent.trim()).toBe(
      'Sandbox capture',
    );

    fixture.componentRef.setInput('displayHost', 'www[.]polarpay[.]test');
    fixture.detectChanges();
    const host = element.querySelector('[data-testid="frame-host"]');
    expect(host?.textContent.trim()).toBe('www[.]polarpay[.]test');
    expect(host?.querySelector('[data-testid="suspected-text"]')).not.toBeNull();
    expect(host?.querySelector('a')).toBeNull();
  });

  it('shows a placeholder instead of an image when there is no capture', () => {
    const fixture = TestBed.createComponent(SandboxScreenshot);
    fixture.componentRef.setInput('path', 'https://example.org/a.png');
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    expect(element.querySelector('img')).toBeNull();
    expect(element.textContent).toContain('No capture');
  });

  it('grays the picture out only while an overlay asks for it', () => {
    const fixture = TestBed.createComponent(SandboxScreenshot);
    fixture.componentRef.setInput('path', 'screenshots/0000000000000001.png');
    fixture.detectChanges();
    const image = (fixture.nativeElement as HTMLElement).querySelector('img');
    expect(image?.getAttribute('src')).toBe('/site-data/screenshots/0000000000000001.png');
    expect(image?.classList.contains('is-muted')).toBe(false);
    fixture.componentRef.setInput('isMuted', true);
    fixture.detectChanges();
    expect(image?.classList.contains('is-muted')).toBe(true);
  });
});
