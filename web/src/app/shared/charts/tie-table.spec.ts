import { describe, expect, it } from 'vitest';
import type { SignalKind } from '../models/site-data.models';
import { buildGraphFile, buildNetworkFixture } from '../testing/network-records';
import { brandHubId, buildNetwork } from './network-model';
import { buildNetworkIndex } from './network-view';
import { buildTieTable, isInTieTable } from './tie-table';
import { MAX_TIE_TABLE_COLUMNS } from '../constants/tie-table.constants';

const { candidates, graph } = buildNetworkFixture();
const index = buildNetworkIndex(buildNetwork({ graph, candidates, scope: 'all' }));

function buildIndexFromSignals(
  signals: readonly {
    readonly id: string;
    readonly kind: SignalKind;
    readonly memberIds: readonly string[];
  }[],
): ReturnType<typeof buildNetworkIndex> {
  const file = buildGraphFile(
    signals.map((signal) => ({ ...signal, label: signal.id, campaignId: 'cmp-00000000000b' })),
  );
  return buildNetworkIndex(buildNetwork({ graph: file, candidates: null, scope: 'all' }));
}

function nameId(number: number): string {
  return `c${number.toString().padStart(11, '0')}`;
}

describe('buildTieTable', () => {
  it("untangles a name's knot: a column per shared signal, the most shared first, a row per name", () => {
    const table = buildTieTable(index, 'aaaaaaaaaaa1');
    expect(table?.focusId).toBe('aaaaaaaaaaa1');
    expect(table?.signals.map((signal) => [signal.id, signal.number, signal.memberCount])).toEqual([
      ['sig-ip', 1, 3],
      ['sig-cert', 2, 2],
    ]);
    expect(table?.names.map((name) => [name.id, name.shares, name.startsGroup])).toEqual([
      ['aaaaaaaaaaa1', [true, true], false],
      ['aaaaaaaaaaa2', [true, true], false],
      ['bbbbbbbbbbb1', [true, false], true],
    ]);
    expect(table?.names.map((name) => name.isFocus)).toEqual([true, false, false]);
    expect(table?.names.map((name) => name.shareCount)).toEqual([2, 2, 1]);
    expect(table).toMatchObject({ nameCount: 3, signalCount: 2, groupCount: 2 });
    expect(table?.brandNames).toEqual(['PolarPay', 'Maple Mutual']);
    expect(table?.signals[0]?.value).toBe('203[.]0[.]113[.]7');
  });

  it("builds a signal's table from the names that share it, ties broken by kind", () => {
    const table = buildTieTable(index, 'sig-cert');
    expect(table?.names.map((name) => name.id)).toEqual(['aaaaaaaaaaa1', 'aaaaaaaaaaa2']);
    expect(table?.signals.map((signal) => [signal.id, signal.isFocus])).toEqual([
      ['sig-cert', true],
      ['sig-ip', false],
    ]);
    expect(table?.groupCount).toBe(1);
  });

  it('puts a selected signal first, even among as many shared signals that would sort before it', () => {
    const pair = [nameId(1), nameId(2)];
    const certificate: SignalKind = 'certificate';
    const knot = buildIndexFromSignals([
      ...Array.from({ length: MAX_TIE_TABLE_COLUMNS + 1 }, (_, position) => ({
        id: `sig-cert-${position.toString()}`,
        kind: certificate,
        memberIds: pair,
      })),
      { id: 'sig-pattern', kind: 'registrar_pattern', memberIds: pair },
    ]);
    const table = buildTieTable(knot, 'sig-pattern');
    expect(table?.signals).toHaveLength(MAX_TIE_TABLE_COLUMNS);
    expect(table?.signals[0]).toMatchObject({ id: 'sig-pattern', number: 1, isFocus: true });
    expect(table?.signals.filter((signal) => signal.isFocus)).toHaveLength(1);
  });

  it('is null for a brand, nothing, an unknown node, or names tied by fewer than two signals', () => {
    expect(buildTieTable(index, brandHubId('polarpay'))).toBeNull();
    expect(buildTieTable(index, null)).toBeNull();
    expect(buildTieTable(index, 'ffffffffffff')).toBeNull();
    expect(buildTieTable(index, 'aaaaaaaaaaa3')).toBeNull();
    const pair = buildIndexFromSignals([
      { id: 'sig-only', kind: 'ip', memberIds: [nameId(1), nameId(2)] },
    ]);
    expect(buildTieTable(pair, nameId(1))).toBeNull();
  });

  it('has a row for every name, a column for the 7 most shared signals, and lists the rest', () => {
    const allNames = Array.from({ length: 45 }, (_, position) => nameId(position + 1));
    const kinds: readonly SignalKind[] = ['certificate', 'ip', 'page_hash', 'page_title'];
    const crowded = buildIndexFromSignals([
      { id: 'sig-all', kind: 'asn_day', memberIds: allNames },
      ...Array.from({ length: 13 }, (_, position) => ({
        id: `sig-pair-${position.toString().padStart(2, '0')}`,
        kind: kinds[position % kinds.length] ?? 'ip',
        memberIds: [nameId(1), nameId(2)],
      })),
    ]);
    const table = buildTieTable(crowded, nameId(45));
    expect(table?.names).toHaveLength(45);
    expect(table?.signals).toHaveLength(MAX_TIE_TABLE_COLUMNS);
    expect(table?.moreSignals).toHaveLength(14 - MAX_TIE_TABLE_COLUMNS);
    expect(table?.moreSignals.every((signal) => signal.number === null)).toBe(true);
    expect(table).toMatchObject({ nameCount: 45, signalCount: 14 });
    expect(table?.signals[0]?.id).toBe('sig-all');
    expect(table?.names.slice(0, 2).map((name) => name.id)).toEqual([nameId(1), nameId(2)]);
    expect(table?.names.at(-1)).toMatchObject({ id: nameId(45), isFocus: true });
    const listed = table?.moreSignals[0];
    expect(listed !== undefined && table !== null && isInTieTable(table, listed.id)).toBe(true);
  });
});

describe('isInTieTable', () => {
  it("knows the table's names and signals, and nothing else", () => {
    const table = buildTieTable(index, 'aaaaaaaaaaa1');
    expect(table).not.toBeNull();
    if (table === null) {
      return;
    }
    expect(isInTieTable(table, 'bbbbbbbbbbb1')).toBe(true);
    expect(isInTieTable(table, 'sig-cert')).toBe(true);
    expect(isInTieTable(table, brandHubId('polarpay'))).toBe(false);
    expect(isInTieTable(table, 'aaaaaaaaaaa3')).toBe(false);
  });
});
