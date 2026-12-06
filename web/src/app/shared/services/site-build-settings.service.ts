import { DOCUMENT } from '@angular/common';
import { Injectable, inject } from '@angular/core';
import { readSiteBuildSettings } from '../formats/site-build-settings';
import type { BuildSettings } from '../models/site-build-settings.models';

@Injectable({ providedIn: 'root' })
export class SiteBuildSettings implements BuildSettings {
  private readonly settings = readSiteBuildSettings(inject(DOCUMENT));

  readonly dataUrl = this.settings.dataUrl;
  readonly contact = this.settings.contact;
  readonly buildId = this.settings.buildId;
  readonly builtAt = this.settings.builtAt;
}
