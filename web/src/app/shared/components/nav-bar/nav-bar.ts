import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import type { NavItem } from '../../models/nav-items.models';
import { NAV_ITEMS, navMatchOptions } from '../nav-items';

/**
 * The header's navigation on wide screens: one row of links, the current page's in ink with a line
 * under it along the header's bottom edge.
 */
@Component({
  selector: 'app-nav-bar',
  imports: [RouterLink, RouterLinkActive],
  templateUrl: './nav-bar.html',
  styleUrl: './nav-bar.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NavBar {
  readonly items = input<readonly NavItem[]>(NAV_ITEMS);
  protected readonly matchOptions = navMatchOptions;
}
