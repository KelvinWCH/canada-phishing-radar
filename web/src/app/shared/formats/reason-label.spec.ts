import { describe, expect, it } from 'vitest';
import { labelUnlessRepeated } from './reason-label';

describe('labelUnlessRepeated', () => {
  it('drops a label its sentence already starts with, whatever the case', () => {
    expect(
      labelUnlessRepeated('No registration date', 'No registration date for example[.]com.'),
    ).toBeNull();
    expect(labelUnlessRepeated('Parked page', 'parked page at the registrar')).toBeNull();
  });

  it('keeps a label that adds to its sentence', () => {
    expect(labelUnlessRepeated('Reported by a feed', 'Listed by OpenPhish on Dec 12.')).toBe(
      'Reported by a feed',
    );
  });
});
