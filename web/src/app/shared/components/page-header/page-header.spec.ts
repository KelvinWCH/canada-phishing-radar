import { TestBed } from '@angular/core/testing';
import { PageHeader } from './page-header';

function render(kicker: string | null, subtitle: string | null): HTMLElement {
  const fixture = TestBed.createComponent(PageHeader);
  fixture.componentRef.setInput('title', 'Candidates');
  fixture.componentRef.setInput('kicker', kicker);
  fixture.componentRef.setInput('subtitle', subtitle);
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

describe('PageHeader', () => {
  it('shows the section above the title and the subtitle under it', () => {
    const element = render('Monitor', 'Every suspected lookalike, highest score first.');
    expect(element.querySelector('h1')?.textContent).toBe('Candidates');
    expect(element.querySelector('.pr-kicker')?.textContent.trim()).toBe('Monitor');
    expect(element.querySelector('.subtitle')?.textContent).toBe(
      'Every suspected lookalike, highest score first.',
    );
  });

  it('shows only the title when there is no section or subtitle', () => {
    const element = render(null, null);
    expect(element.querySelector('h1')?.textContent).toBe('Candidates');
    expect(element.querySelector('.kicker')).toBeNull();
    expect(element.querySelector('.subtitle')).toBeNull();
  });
});
