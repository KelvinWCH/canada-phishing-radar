import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  input,
  linkedSignal,
  signal,
  untracked,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Router } from '@angular/router';
import { catchError, forkJoin, of } from 'rxjs';
import { NetworkGraph } from '../shared/charts/network-graph/network-graph';
import { LoadState } from '../shared/components/load-state/load-state';
import type { LiveActivityFile } from '../shared/models/site-data.models';
import { LiveActivityPoller } from '../shared/services/live-activity-poller.service';
import { LiveUpdates } from '../shared/services/live-updates.service';
import { SiteDataLoader } from '../shared/services/site-data-loader.service';
import { MapLoading } from './map-loading/map-loading';
import {
  buildMapLiveStatus,
  findDefaultMapScope,
  mergeLiveSightings,
  parseMapFocus,
  parseMapScope,
  toScopeParam,
} from './network-page-view';
import type { NetworkScope, NetworkSighting } from '../shared/models/network-model.models';

const NO_SIGHTINGS: readonly NetworkSighting[] = [];

/**
 * The campaign network as a map that fills the window under the header (the site's home page), like
 * a street map: it drags and glides, the wheel zooms, its panels are docked beside the network, and
 * the network can fill the screen.
 */
@Component({
  selector: 'app-network-page',
  imports: [LoadState, MapLoading, NetworkGraph],
  templateUrl: './network-page.html',
  styleUrl: './network-page.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NetworkPage {
  readonly focus = input<string>();
  readonly scope = input<string>();

  private readonly loader = inject(SiteDataLoader);
  private readonly router = inject(Router);
  private readonly poller = inject(LiveActivityPoller);

  protected readonly data = rxResource({
    stream: () =>
      forkJoin({
        graph: this.loader.loadGraph().pipe(catchError(() => of(null))),
        candidates: this.loader.loadCandidates().pipe(catchError(() => of(null))),
      }),
  });

  protected readonly focusId = computed(() => parseMapFocus(this.focus()));
  private readonly defaultScope = computed(() =>
    findDefaultMapScope(this.focusId(), this.data.value()?.candidates?.candidates ?? null),
  );
  protected readonly shownScope = linkedSignal<NetworkScope>(() =>
    parseMapScope(this.scope(), this.defaultScope()),
  );
  protected readonly selectedId = signal<string | null>(null);
  protected readonly isMapOpen = signal(false);
  protected readonly isLoadingShown = computed(() => {
    if (this.data.error() !== undefined || this.isMapOpen()) {
      return false;
    }
    const value = this.data.value();
    return value?.graph !== null || value.candidates !== null;
  });

  private readonly keptSightings = linkedSignal<
    LiveActivityFile | null,
    readonly NetworkSighting[] | null
  >({
    source: () => this.poller.state().latest,
    computation: (latest, previous) => {
      const kept = previous?.value ?? null;
      return latest === null ? kept : mergeLiveSightings(kept, latest);
    },
  });

  protected readonly liveStatus = computed(() => {
    const state = this.poller.state();
    return buildMapLiveStatus(state.latest, state.hasPolled, this.poller.now());
  });

  private readonly isStreamLive = computed(() => this.liveStatus().kind === 'live');

  protected readonly sightings = computed(() =>
    this.isStreamLive() ? (this.keptSightings() ?? NO_SIGHTINGS) : NO_SIGHTINGS,
  );

  protected readonly publishedAt = computed(() => {
    const value = this.data.value();
    return value?.graph?.generated_at ?? value?.candidates?.generated_at ?? null;
  });

  constructor() {
    const live = inject(LiveUpdates);
    const destroyRef = inject(DestroyRef);
    destroyRef.onDestroy(live.watch());
    destroyRef.onDestroy(this.poller.watch());
    effect(() => {
      if (live.version() > 0) {
        untracked(() => {
          this.data.reload();
        });
      }
    });
  }

  protected onScopeChange(scope: NetworkScope): void {
    this.shownScope.set(scope);
    void this.router.navigate([], {
      queryParams: { scope: toScopeParam(scope, this.defaultScope()) },
      queryParamsHandling: 'merge',
      replaceUrl: true,
    });
  }
}
