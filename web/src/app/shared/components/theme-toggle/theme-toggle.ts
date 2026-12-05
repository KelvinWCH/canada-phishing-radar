import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { Tooltip } from 'primeng/tooltip';
import { ThemeSwitcher } from '../../theme/theme-switcher.service';

/** A button that flips between the light and dark themes. */
@Component({
  selector: 'app-theme-toggle',
  imports: [Tooltip],
  templateUrl: './theme-toggle.html',
  styleUrl: './theme-toggle.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ThemeToggle {
  protected readonly themeSwitcher = inject(ThemeSwitcher);
  protected readonly label = computed(() =>
    this.themeSwitcher.mode() === 'dark' ? 'Light theme' : 'Dark theme',
  );
  protected readonly icon = computed(() =>
    this.themeSwitcher.mode() === 'dark' ? 'pi pi-sun' : 'pi pi-moon',
  );
}
