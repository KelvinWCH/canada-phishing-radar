import { ChangeDetectionStrategy, Component, computed, input, output, signal } from '@angular/core';
import { BrandLogo } from '../../components/brand-logo/brand-logo';
import { RiskBadge } from '../../components/risk-badge/risk-badge';
import { SuspectedText } from '../../components/suspected-text/suspected-text';
import { formatCount, formatScore } from '../../formats/number-format';
import { buildBrandIndex, searchNetwork } from '../network-view';
import type { NetworkModel, NetworkScope } from '../../models/network-model.models';

const SEARCH_RESULT_COUNT = 8;
let nextExplorerNumber = 0;

/**
 * What the map's left panel holds for exploring it: a search over names and brands, what the map
 * shows (the names with signs of phishing, or all names), the key to its marks, and every brand
 * with how many of its names are on the map.
 */
@Component({
  selector: 'app-map-explorer',
  imports: [BrandLogo, RiskBadge, SuspectedText],
  templateUrl: './map-explorer.html',
  styleUrl: './map-explorer.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class MapExplorer {
  readonly network = input.required<NetworkModel>();
  readonly scope = input.required<NetworkScope>();
  readonly selectedId = input<string | null>(null);
  readonly hasBundles = input(false);

  readonly scopeChange = output<NetworkScope>();
  readonly nodeChosen = output<string>();
  readonly nodePreviewed = output<string | null>();

  protected readonly searchId = `map-explorer-${(nextExplorerNumber++).toString()}-search`;
  protected readonly brandsHeadingId = `${this.searchId}-brands`;
  protected readonly keyHeadingId = `${this.searchId}-key`;
  protected readonly query = signal('');
  protected readonly formatCount = formatCount;
  protected readonly formatScore = formatScore;

  protected readonly searchResults = computed(() =>
    searchNetwork(this.network(), this.query(), SEARCH_RESULT_COUNT),
  );

  protected readonly brands = computed(() => buildBrandIndex(this.network()));

  protected readonly hasSightings = computed(() => this.network().sightings.length > 0);

  protected candidatesText(count: number): string {
    return `${formatCount(count)} name${count === 1 ? '' : 's'}`;
  }

  protected onQueryInput(event: Event): void {
    this.query.set(event.target instanceof HTMLInputElement ? event.target.value : '');
    const query = this.query().trim();
    this.nodePreviewed.emit(query.length > 0 ? (this.searchResults()[0]?.id ?? null) : null);
  }

  protected onSearchKeydown(event: KeyboardEvent): void {
    const first = this.searchResults()[0];
    if (event.key === 'Enter' && first !== undefined) {
      event.preventDefault();
      this.nodeChosen.emit(first.id);
    }
  }
}
