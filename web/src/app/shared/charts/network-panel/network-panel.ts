import { ChangeDetectionStrategy, Component, computed, inject, input, output } from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { RouterLink } from '@angular/router';
import type { AssessmentRecord, MatchKind, SignalKind } from '../../models/site-data.models';
import { RiskBadge } from '../../components/risk-badge/risk-badge';
import { SuspectedText } from '../../components/suspected-text/suspected-text';
import { formatCount, formatScore } from '../../formats/number-format';
import { labelUnlessRepeated } from '../../formats/reason-label';
import { formatSecondsAgo, formatTimeAgo } from '../../formats/time-format';
import { Clock } from '../../services/clock.service';
import { LiveActivityPoller } from '../../services/live-activity-poller.service';
import { formatSignalValue, splitSignalValue } from '../network-view';
import type { NetworkModel } from '../../models/network-model.models';
import type { NetworkReadout, SignalValuePart } from '../../models/network-view.models';
import {
  ASSESSMENT_DIRECTION_PRESENTATION,
  ASSESSMENT_REASON_KIND_LABELS,
  MATCH_KIND_LABELS,
  SIGNAL_KIND_ICONS,
  SIGNAL_KIND_LABELS,
  SIGNAL_KIND_MEANINGS,
} from '../../constants/contract-labels.constants';

const TOP_REASON_COUNT = 2;

/**
 * What the network graph says about its focus, in blocks that each say what they are: the focused
 * candidate (with the first reasons its assessment gives), live sighting, brand or shared signal
 * (with what a shared signal means and its value in full), what it shares and the names tied to it,
 * with links to the full records by id; or a summary of the network with its most shared signals.
 */
@Component({
  selector: 'app-network-panel',
  imports: [NgTemplateOutlet, RiskBadge, RouterLink, SuspectedText],
  host: { '[class.is-map]': 'isMap()' },
  templateUrl: './network-panel.html',
  styleUrl: './network-panel.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NetworkPanel {
  readonly network = input.required<NetworkModel>();
  readonly readout = input.required<NetworkReadout>();
  readonly assessment = input<AssessmentRecord | null>(null);
  readonly isFocusOutside = input(false);
  readonly isPinned = input(false);
  readonly isMap = input(false);
  readonly hasTieTable = input(false);
  readonly publishedAt = input<string | null>(null);
  readonly emptyHint = input('');

  readonly cleared = output();
  readonly nodeChosen = output<string>();
  readonly nodePreviewed = output<string | null>();

  private readonly clock = inject(Clock);
  private readonly poller = inject(LiveActivityPoller);
  protected readonly formatCount = formatCount;
  protected readonly formatScore = formatScore;
  protected readonly headingLevel = computed(() => (this.isMap() ? 2 : 3));

  protected readonly topReasons = computed(() =>
    (this.assessment()?.reasons ?? []).slice(0, TOP_REASON_COUNT).map((reason) => ({
      label: labelUnlessRepeated(ASSESSMENT_REASON_KIND_LABELS[reason.kind], reason.detail),
      detail: reason.detail,
      direction: ASSESSMENT_DIRECTION_PRESENTATION[reason.points_to],
    })),
  );

  protected readonly moreReasonCount = computed(() =>
    Math.max(0, (this.assessment()?.reasons.length ?? 0) - TOP_REASON_COUNT),
  );

  private readonly brandNameById = computed(
    () =>
      new Map(
        this.network().nodes.flatMap((node) =>
          node.kind === 'brand' && node.brandId !== null
            ? [[node.brandId, node.label] as const]
            : [],
        ),
      ),
  );

  private readonly findBrandName = (brandId: string): string | null =>
    this.brandNameById().get(brandId) ?? null;

  protected matchKindLabel(kind: MatchKind | null): string {
    return kind ? MATCH_KIND_LABELS[kind] : 'Lookalike';
  }

  protected sightingAgo(epochMilliseconds: number): string {
    return formatSecondsAgo(new Date(epochMilliseconds).toISOString(), this.poller.now());
  }

  protected signalKindLabel(kind: SignalKind | null): string {
    return kind ? SIGNAL_KIND_LABELS[kind] : 'Shared signal';
  }

  protected signalIcon(kind: SignalKind | null): string {
    return kind ? SIGNAL_KIND_ICONS[kind] : 'pi pi-circle';
  }

  protected signalValue(kind: SignalKind | null, value: string): string {
    return formatSignalValue(kind, value, this.findBrandName);
  }

  protected signalParts(kind: SignalKind | null, value: string): readonly SignalValuePart[] | null {
    return splitSignalValue(kind, value, this.findBrandName);
  }

  protected signalMeaning(kind: SignalKind | null): string | null {
    return kind ? SIGNAL_KIND_MEANINGS[kind] : null;
  }

  protected candidatesText(count: number): string {
    return `${formatCount(count)} domain${count === 1 ? '' : 's'}`;
  }

  protected othersText(memberCount: number): string {
    const others = Math.max(0, memberCount - 1);
    return others === 0 ? 'no other' : `${formatCount(others)} other${others === 1 ? '' : 's'}`;
  }

  protected seenAgo(epochMilliseconds: number): string {
    return formatTimeAgo(
      new Date(epochMilliseconds).toISOString(),
      this.publishedAt() ?? this.clock.now(),
    );
  }
}
