import { ChangeDetectionStrategy, Component } from '@angular/core';

/**
 * The site's own mark: a black tile (white in the dark theme) with two signal arcs and one
 * sighting.
 */
@Component({
  selector: 'app-radar-mark',
  templateUrl: './radar-mark.html',
  styleUrl: './radar-mark.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class RadarMark {}
