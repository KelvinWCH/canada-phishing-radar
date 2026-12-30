import { ChangeDetectionStrategy, Component } from '@angular/core';

@Component({
  selector: 'app-map-loading',
  templateUrl: './map-loading.html',
  styleUrl: './map-loading.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class MapLoading {}
