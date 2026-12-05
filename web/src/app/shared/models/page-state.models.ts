import type { ParamMap, Route } from '@angular/router';

/** The parts of a router state that say which page it shows (an `ActivatedRouteSnapshot` fits). */
export interface PageState {
  readonly routeConfig: Route | null;
  readonly paramMap: ParamMap;
  readonly firstChild: PageState | null;
}
