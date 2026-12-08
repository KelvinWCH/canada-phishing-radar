import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import type { SignalKind } from '../../models/site-data.models';
import { RiskBadge } from '../../components/risk-badge/risk-badge';
import { SuspectedText } from '../../components/suspected-text/suspected-text';
import { formatCount } from '../../formats/number-format';
import type { TieTable, TieTableSignal } from '../../models/tie-table.models';
import {
  SIGNAL_KIND_ICONS,
  SIGNAL_KIND_LABELS,
  SIGNAL_KIND_MEANINGS,
} from '../../constants/contract-labels.constants';

let nextTiePanelNumber = 0;

const HASH_KINDS: ReadonlySet<SignalKind> = new Set(['certificate', 'page_hash']);

/**
 * How the names around the map's selection are tied, in its details panel: the knot untangled into
 * a table with a row for every name and a column for each of the most shared signals, a dot where
 * the name shares the signal and a dash where it doesn't; names with the same signals sit together,
 * so signals that always come together show as matching columns.
 */
@Component({
  selector: 'app-tie-panel',
  imports: [RiskBadge, SuspectedText],
  templateUrl: './tie-panel.html',
  styleUrl: './tie-panel.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class TiePanel {
  readonly table = input.required<TieTable>();
  readonly selectedId = input<string | null>(null);
  readonly focusId = input<string | null>(null);

  readonly nodeChosen = output<string>();
  readonly nodePreviewed = output<string | null>();

  protected readonly headingId = `tie-panel-${(nextTiePanelNumber++).toString()}-heading`;

  private readonly isAroundName = computed(() => this.table().names.some((name) => name.isFocus));

  protected readonly title = computed(() => {
    const table = this.table();
    if (this.isAroundName()) {
      const others = Math.max(0, table.nameCount - 1);
      return `Tied to ${this.namesText(others, 'other ')}`;
    }
    return `Shared by ${this.namesText(table.nameCount)}`;
  });

  protected readonly summary = computed(() => {
    const table = this.table();
    const brands = table.brandNames;
    const imitating = brands.length === 0 ? '' : `They imitate ${joinNames(brands)}. `;
    return `${imitating}${formatCount(table.signalCount)} shared signals tie them.`;
  });

  protected readonly listedSignals = computed(() => {
    const explained = new Set<SignalKind>();
    return [...this.table().signals, ...this.table().moreSignals].map((signal) => {
      const kind = signal.signalKind;
      const isFirstOfKind = kind !== null && !explained.has(kind);
      if (kind !== null) {
        explained.add(kind);
      }
      return {
        signal,
        meaning: isFirstOfKind ? SIGNAL_KIND_MEANINGS[kind] : null,
        isHash: kind !== null && HASH_KINDS.has(kind),
      };
    });
  });

  protected readonly activeColumn = computed(() => {
    const focusId = this.focusId();
    return this.table().signals.findIndex((signal) => signal.id === focusId);
  });

  protected signalLabel(kind: SignalKind | null): string {
    return kind ? SIGNAL_KIND_LABELS[kind] : 'Shared signal';
  }

  protected signalIcon(kind: SignalKind | null): string {
    return kind ? SIGNAL_KIND_ICONS[kind] : 'pi pi-circle';
  }

  protected columnLabel(signal: TieTableSignal): string {
    return `Signal ${(signal.number ?? 0).toString()}, ${this.signalLabel(signal.signalKind)}: ${this.namesText(signal.memberCount)}`;
  }

  protected namesText(count: number, qualifier = ''): string {
    return `${formatCount(count)} ${qualifier}name${count === 1 ? '' : 's'}`;
  }
}

function joinNames(names: readonly string[]): string {
  if (names.length <= 1) {
    return names[0] ?? '';
  }
  return `${names.slice(0, -1).join(', ')} and ${names.at(-1) ?? ''}`;
}
