import { inject } from '@angular/core';
import type { PageState } from '../models/page-state.models';
import { MotionPreference } from './motion-preference.service';

/** Skips a page change's transition under reduced motion, or when the page stays the same. */
export function skipNeedlessTransitions(info: {
  readonly transition: Pick<ViewTransition, 'skipTransition'>;
  readonly from: PageState;
  readonly to: PageState;
}): void {
  if (inject(MotionPreference).isReduced() || isSamePage(info.from, info.to)) {
    info.transition.skipTransition();
  }
}

/** Whether two router states show the same page: the same route with the same path parameters. */
export function isSamePage(from: PageState, to: PageState): boolean {
  const fromPage = deepestOf(from);
  const toPage = deepestOf(to);
  if (fromPage.routeConfig !== toPage.routeConfig) {
    return false;
  }
  const keys = new Set([...fromPage.paramMap.keys, ...toPage.paramMap.keys]);
  return [...keys].every((key) => fromPage.paramMap.get(key) === toPage.paramMap.get(key));
}

function deepestOf(state: PageState): PageState {
  let deepest = state;
  while (deepest.firstChild !== null) {
    deepest = deepest.firstChild;
  }
  return deepest;
}
