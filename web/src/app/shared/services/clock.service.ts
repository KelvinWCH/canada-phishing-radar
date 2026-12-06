import { Injectable } from '@angular/core';

@Injectable({ providedIn: 'root' })
export class Clock {
  now(): string {
    return new Date().toISOString();
  }
}
