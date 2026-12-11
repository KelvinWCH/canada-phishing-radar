import { ChangeDetectionStrategy, Component, computed, input, linkedSignal } from '@angular/core';
import { SimilarityDotPlot } from '../../shared/charts/similarity-dot-plot/similarity-dot-plot';
import { ExternalLink } from '../../shared/components/external-link/external-link';
import { ResemblanceOverlay } from '../../shared/components/resemblance-overlay/resemblance-overlay';
import { SandboxScreenshot } from '../../shared/components/sandbox-screenshot/sandbox-screenshot';
import type { PageFacts } from '../../shared/models/site-data.models';
import { formatDateTime } from '../../shared/formats/time-format';
import { PageCodeFindings } from '../page-code-findings/page-code-findings';
import { hasPageCodeFindings } from '../page-code-view';
import type { CaptureImageView } from '../models/page-capture-panel.models';
import type {
  MatchRuleState,
  VisualCheckStatus,
  VisualVerdict,
} from '../../shared/models/visual-check-view.models';
import {
  RESEMBLANCE_LEGEND,
  VISUAL_CHECK_NOTE,
} from '../../shared/constants/visual-check-view.constants';

const MATCH_RULE_PRESENTATION: Readonly<
  Record<MatchRuleState, { readonly icon: string; readonly label: string }>
> = {
  met: { icon: 'pi pi-check-circle', label: 'Passed' },
  missed: { icon: 'pi pi-times-circle', label: 'Missed' },
  not_applicable: { icon: 'pi pi-minus-circle', label: 'Nothing to compare' },
};

const VERDICT_ICONS: Readonly<Record<VisualVerdict, string>> = {
  brand: 'pi pi-clone',
  default_page: 'pi pi-file',
  none: 'pi pi-minus-circle',
};

/**
 * The candidate's sandbox capture, when its screenshot is published, beside the brand matcher's
 * look at it: whether the page looks like a brand or a default page, with its similarity and the
 * needed similarity; the closest brands and ordinary pages on one axis; the three rules a match
 * must pass; the brand's own page it was compared with (a link to its urlscan.io scan, never its
 * picture); and, for close calls, the resemblance map over the screenshot, as a picture or a table.
 */
@Component({
  selector: 'app-page-capture-panel',
  imports: [
    ExternalLink,
    PageCodeFindings,
    ResemblanceOverlay,
    SandboxScreenshot,
    SimilarityDotPlot,
  ],
  templateUrl: './page-capture-panel.html',
  styleUrl: './page-capture-panel.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PageCapturePanel {
  readonly page = input.required<PageFacts | null>();
  readonly status = input.required<VisualCheckStatus>();
  /** The brand the name imitates, to say so when the page looks closest to another one. */
  readonly brandName = input<string | null>(null);

  protected readonly check = computed(() => {
    const status = this.status();
    return status.kind === 'checked' ? status.check : null;
  });

  protected readonly brandMatchOnly = computed(() => {
    const status = this.status();
    return status.kind === 'brand_match_only' ? status : null;
  });

  protected readonly otherBrandNote = computed(() => {
    const check = this.check();
    const brandName = this.brandName();
    if (check === null || check.isMatch || brandName === null) {
      return null;
    }
    return check.closestBrandName === brandName
      ? null
      : `The name imitates ${brandName}, but the page looks most like ${check.closestBrandName}.`;
  });

  protected readonly isNotChecked = computed(() => this.status().kind === 'not_checked');
  protected readonly hasScreenshot = computed(() => (this.page()?.screenshot ?? null) !== null);
  protected readonly hasMatcherResult = computed(() => this.status().kind !== 'no_screenshot');
  protected readonly resemblanceMap = computed(() => this.check()?.resemblanceMap ?? null);

  protected readonly codeFindingsPage = computed(() => {
    const page = this.page();
    return hasPageCodeFindings(page) ? page : null;
  });

  protected readonly imageView = linkedSignal<CaptureImageView>(() =>
    this.resemblanceMap() === null ? 'screenshot' : 'map',
  );

  protected readonly imageViews: readonly {
    readonly view: CaptureImageView;
    readonly label: string;
  }[] = [
    { view: 'map', label: 'Map' },
    { view: 'screenshot', label: 'Screenshot' },
    { view: 'table', label: 'Table' },
  ];

  protected readonly rulePresentation = MATCH_RULE_PRESENTATION;
  protected readonly verdictIcons = VERDICT_ICONS;
  protected readonly legend = RESEMBLANCE_LEGEND;
  protected readonly note = VISUAL_CHECK_NOTE;
  protected readonly formatDateTime = formatDateTime;
}
