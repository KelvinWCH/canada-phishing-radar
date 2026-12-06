import { describe, expect, it } from 'vitest';
import {
  dataOrigin,
  parseBuildId,
  parseBuiltAt,
  parseContact,
  parseDataUrl,
  readSiteBuildSettings,
} from './site-build-settings';

describe('parseDataUrl', () => {
  it('keeps our own folder and plain https folders', () => {
    expect(parseDataUrl('/site-data/')).toBe('/site-data/');
    expect(parseDataUrl(' https://data.example.org/ ')).toBe('https://data.example.org/');
    expect(parseDataUrl('https://data.example.org/radar/')).toBe('https://data.example.org/radar/');
  });

  it('allows plain http only for the local preview servers', () => {
    expect(parseDataUrl('http://127.0.0.1:4302/')).toBe('http://127.0.0.1:4302/');
    expect(parseDataUrl('http://localhost:4302/')).toBe('http://localhost:4302/');
    expect(parseDataUrl('http://data.example.org/')).toBe('/site-data/');
  });

  it('falls back to our own folder for anything else', () => {
    for (const raw of [
      null,
      undefined,
      '',
      'site-data/',
      '/site-data',
      '//data.example.org/',
      '/../site-data/',
      'https://data.example.org',
      'https://data.example.org/manifest.json',
      'https://user:secret@data.example.org/',
      'https://data.example.org/?file=',
      'https://data.example.org/#top',
      'https://DATA.example.org/',
      'javascript:alert(1)//',
      'data:text/plain,/',
    ]) {
      expect(parseDataUrl(raw)).toBe('/site-data/');
    }
  });
});

describe('parseContact', () => {
  it('keeps one plain email address', () => {
    expect(parseContact(' corrections@example.org ')).toBe('corrections@example.org');
  });

  it('drops anything else', () => {
    for (const raw of [
      null,
      '',
      'mailto:a@example.org',
      'a@example',
      '<a@example.org>',
      'a b@x.org',
    ]) {
      expect(parseContact(raw)).toBeNull();
    }
  });
});

describe('parseBuildId', () => {
  it('keeps a short commit', () => {
    expect(parseBuildId(' 4e9fae7 ')).toBe('4e9fae7');
  });

  it('drops anything else', () => {
    for (const raw of [null, '', '4e9fae', '4e9fae7c', '4E9FAE7', 'main', '4e9fae"']) {
      expect(parseBuildId(raw)).toBeNull();
    }
  });
});

describe('parseBuiltAt', () => {
  it('keeps an ISO time in UTC to the second', () => {
    expect(parseBuiltAt('2026-12-13T18:04:05Z')).toBe('2026-12-13T18:04:05Z');
  });

  it('drops anything else', () => {
    for (const raw of [
      null,
      '',
      '2026-12-13',
      '2026-12-13T18:04:05.678Z',
      '2026-12-13T18:04:05+01:00',
      '2026-02-30T18:04:05Z',
      'yesterday',
    ]) {
      expect(parseBuiltAt(raw)).toBeNull();
    }
  });
});

describe('dataOrigin', () => {
  it('is null for our own folder and the origin otherwise', () => {
    expect(dataOrigin('/site-data/')).toBeNull();
    expect(dataOrigin('https://data.example.org/radar/')).toBe('https://data.example.org');
  });
});

describe('readSiteBuildSettings', () => {
  function documentWith(html: string): Document {
    return new DOMParser().parseFromString(`<html><head>${html}</head></html>`, 'text/html');
  }

  it('reads the meta elements a public build carries', () => {
    const document = documentWith(
      '<meta name="phishing-radar-data-url" content="https://data.example.org/">' +
        '<meta name="phishing-radar-contact" content="corrections@example.org">' +
        '<meta name="phishing-radar-build-id" content="4e9fae7">' +
        '<meta name="phishing-radar-built-at" content="2026-12-13T18:04:05Z">',
    );
    expect(readSiteBuildSettings(document)).toEqual({
      dataUrl: 'https://data.example.org/',
      contact: 'corrections@example.org',
      buildId: '4e9fae7',
      builtAt: '2026-12-13T18:04:05Z',
    });
  });

  it('uses our own folder, no contact and no stamp without them', () => {
    expect(readSiteBuildSettings(documentWith(''))).toEqual({
      dataUrl: '/site-data/',
      contact: null,
      buildId: null,
      builtAt: null,
    });
  });
});
