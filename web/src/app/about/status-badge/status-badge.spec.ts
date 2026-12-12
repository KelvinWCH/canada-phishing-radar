import { TestBed } from '@angular/core/testing';
import type { StatusPresentation } from '../../shared/models/contract-labels.models';
import {
  JOB_STATE_PRESENTATION,
  SOURCE_STATE_PRESENTATION,
} from '../../shared/constants/contract-labels.constants';
import { StatusBadge } from './status-badge';

function render(status: StatusPresentation): HTMLElement | null {
  const fixture = TestBed.createComponent(StatusBadge);
  fixture.componentRef.setInput('status', status);
  fixture.detectChanges();
  return (fixture.nativeElement as HTMLElement).querySelector('[data-testid="status-badge"]');
}

describe('StatusBadge', () => {
  it('shows a failed job with its label and critical tone together, and no icon', () => {
    const badge = render(JOB_STATE_PRESENTATION.failed);
    expect(badge?.textContent.trim()).toBe('Failed');
    expect(badge?.getAttribute('data-tone')).toBe('critical');
    expect(badge?.querySelector('i')).toBeNull();
  });

  it('shows a skipped source as a warning, never by color alone', () => {
    const badge = render(SOURCE_STATE_PRESENTATION.skipped);
    expect(badge?.textContent.trim()).toBe('Skipped');
    expect(badge?.getAttribute('data-tone')).toBe('warning');
  });
});
