import { ChangeDetectionStrategy, Component, output } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { ABOUT_NAV_ITEM, NAV_ITEMS, navMatchOptions } from '../nav-items';

/** The main navigation as a list, for the phone menu. */
@Component({
  selector: 'app-nav-list',
  imports: [RouterLink, RouterLinkActive],
  templateUrl: './nav-list.html',
  styleUrl: './nav-list.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NavList {
  readonly navigated = output();
  protected readonly items = [...NAV_ITEMS, ABOUT_NAV_ITEM];
  protected readonly matchOptions = navMatchOptions;
}
