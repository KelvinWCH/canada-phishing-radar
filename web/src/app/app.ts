import type { ElementRef } from '@angular/core';
import { ChangeDetectionStrategy, Component, signal, viewChild } from '@angular/core';
import { RouterLink, RouterOutlet } from '@angular/router';
import { Drawer } from 'primeng/drawer';
import type { DrawerPassThrough } from 'primeng/types/drawer';
import { DataStatus } from './shared/components/data-status/data-status';
import { ExternalLink } from './shared/components/external-link/external-link';
import { NavBar } from './shared/components/nav-bar/nav-bar';
import { NavList } from './shared/components/nav-list/nav-list';
import { RadarMark } from './shared/components/radar-mark/radar-mark';
import { ThemeToggle } from './shared/components/theme-toggle/theme-toggle';
import { AUTHOR_PROFILE_URL, PROJECT_REPOSITORY_URL } from './shared/constants/safe-link.constants';
import { ABOUT_NAV_ITEM } from './shared/constants/nav-items.constants';

/**
 * The application shell: a header with the three pages, the source code and who made it, and a menu
 * drawer for the pages on narrow screens.
 */
@Component({
  selector: 'app-root',
  imports: [
    RouterOutlet,
    RouterLink,
    Drawer,
    DataStatus,
    ExternalLink,
    NavBar,
    NavList,
    RadarMark,
    ThemeToggle,
  ],
  templateUrl: './app.html',
  styleUrl: './app.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class App {
  protected readonly isMenuOpen = signal(false);
  protected readonly menuDrawerAttributes: DrawerPassThrough = { root: { 'aria-label': 'Menu' } };
  protected readonly repositoryUrl = PROJECT_REPOSITORY_URL;
  protected readonly authorUrl = AUTHOR_PROFILE_URL;
  protected readonly aboutItems = [ABOUT_NAV_ITEM];
  private readonly main = viewChild.required<ElementRef<HTMLElement>>('main');

  protected skipToContent(): void {
    this.main().nativeElement.focus();
  }
}
