import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { SuspectedText } from '../../shared/components/suspected-text/suspected-text';
import type { PageFacts } from '../../shared/models/site-data.models';
import { buildPageCodeFindingsView } from '../page-code-view';
import { PAGE_CODE_NOTE } from '../constants/page-code-view.constants';

/**
 * The page capture panel's section under the screenshot: which of the signs phishing kits often
 * leave our sandbox saw in the page's HTML, where its forms send, and the other sites it loaded
 * files from.
 */
@Component({
  selector: 'app-page-code-findings',
  imports: [SuspectedText],
  templateUrl: './page-code-findings.html',
  styleUrl: './page-code-findings.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PageCodeFindings {
  readonly page = input.required<PageFacts>();

  protected readonly view = computed(() => buildPageCodeFindingsView(this.page()));
  protected readonly note = PAGE_CODE_NOTE;
}
