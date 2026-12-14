import { ChangeDetectionStrategy, Component } from '@angular/core';

/**
 * The site's own mark: "pr" in Jost at weight 600, white on a black tile. public/icon.svg is the
 * same mark for the browser tab.
 */
@Component({
  selector: 'app-radar-mark',
  templateUrl: './radar-mark.html',
  styleUrl: './radar-mark.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class RadarMark {}
