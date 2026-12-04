import type { IsActiveMatchOptions } from '@angular/router';
import type { NavItem } from '../models/nav-items.models';

export { ABOUT_NAV_ITEM, NAV_ITEMS } from '../constants/nav-items.constants';

/**
 * When a link counts as the current page: its path exactly (the home page) or as a prefix (a
 * section and its detail pages), whatever the query, so the map stays current at `/?scope=…`.
 */
export function navMatchOptions(item: NavItem): IsActiveMatchOptions {
  return {
    paths: item.isExact ? 'exact' : 'subset',
    queryParams: 'ignored',
    fragment: 'ignored',
    matrixParams: 'ignored',
  };
}
