import { describe, expect, it } from 'vitest';
import { NAV_ITEMS, navMatchOptions } from './nav-items';

describe('the site sections', () => {
  it('has three pages: the map, how it works and the model', () => {
    expect(NAV_ITEMS.map((item) => [item.path, item.label])).toEqual([
      ['/', 'Home'],
      ['/how-it-works', 'How it works'],
      ['/model', 'Model'],
    ]);
  });

  it('matches the home page exactly and a section as a prefix, whatever the query', () => {
    const [home, howItWorks] = NAV_ITEMS;
    if (home === undefined || howItWorks === undefined) {
      throw new Error('the sections lost the home page or how it works');
    }
    expect(navMatchOptions(home)).toEqual({
      paths: 'exact',
      queryParams: 'ignored',
      fragment: 'ignored',
      matrixParams: 'ignored',
    });
    expect(navMatchOptions(howItWorks).paths).toBe('subset');
  });
});
