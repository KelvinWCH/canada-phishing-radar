import type { SignalKind } from '../models/site-data.models';
import { findBrandNameIn, formatSignalValue } from './network-view';
import type { NetworkIndex } from '../models/network-view.models';
import type {
  TieTable,
  TieTableSignal,
  UngroupedName,
  TieTableName,
} from '../models/tie-table.models';
import { MAX_TIE_TABLE_COLUMNS } from '../constants/tie-table.constants';

const SIGNAL_KIND_ORDER: Readonly<Record<SignalKind, number>> = {
  certificate: 0,
  ip: 1,
  page_hash: 2,
  page_title: 3,
  asn_day: 4,
  registrar_pattern: 5,
};

/**
 * The tie table around a selected candidate or signal: for a signal, the names that share it; for a
 * candidate, itself and every name that shares one of its signals.
 */
export function buildTieTable(index: NetworkIndex, focusId: string | null): TieTable | null {
  const focus = focusId === null ? undefined : index.nodeById.get(focusId);
  if (focus === undefined || (focus.kind !== 'candidate' && focus.kind !== 'signal')) {
    return null;
  }
  const memberIds = findMemberIds(index, focus.id, focus.kind);
  const memberCountBySignalId = countSharedSignals(index, memberIds);
  const allSignals = [...memberCountBySignalId]
    .filter(([, count]) => count >= 2)
    .map(([id, count]) => ({ node: index.nodeById.get(id), count }))
    .flatMap(({ node, count }) => (node === undefined ? [] : [{ node, count }]))
    .sort(
      (a, b) =>
        b.count - a.count ||
        Number(b.node.id === focus.id) - Number(a.node.id === focus.id) ||
        kindOrder(a.node.signalKind) - kindOrder(b.node.signalKind) ||
        a.node.label.localeCompare(b.node.label),
    );
  if (allSignals.length < 2) {
    return null;
  }
  const findBrandName = findBrandNameIn(index);
  const listed: TieTableSignal[] = allSignals.map(({ node, count }, position) => ({
    id: node.id,
    number: position < MAX_TIE_TABLE_COLUMNS ? position + 1 : null,
    label: node.label,
    value: formatSignalValue(node.signalKind, node.label, findBrandName),
    signalKind: node.signalKind,
    memberCount: count,
    isFocus: node.id === focus.id,
  }));
  const signals = listed.slice(0, MAX_TIE_TABLE_COLUMNS);
  const allNames = sortNames(
    memberIds.flatMap((id) => {
      const node = index.nodeById.get(id);
      if (node === undefined) {
        return [];
      }
      const neighbours = new Set(index.neighbourIdsById.get(id) ?? []);
      const shares = signals.map((signal) => neighbours.has(signal.id));
      return [
        {
          id,
          label: node.label,
          riskLevel: node.riskLevel,
          riskScore: node.riskScore,
          shares,
          shareCount: shares.filter(Boolean).length,
          isFocus: id === focus.id,
        },
      ];
    }),
  );
  return {
    focusId: focus.id,
    names: markGroups(allNames),
    signals,
    moreSignals: listed.slice(MAX_TIE_TABLE_COLUMNS),
    nameCount: allNames.length,
    signalCount: allSignals.length,
    groupCount: new Set(allNames.map((name) => patternKey(name.shares))).size,
    brandNames: findBrandNames(index, memberIds),
  };
}

function findMemberIds(
  index: NetworkIndex,
  focusId: string,
  kind: 'candidate' | 'signal',
): string[] {
  const neighbours = index.neighbourIdsById.get(focusId) ?? [];
  if (kind === 'signal') {
    return neighbours.filter((id) => index.nodeById.get(id)?.kind === 'candidate');
  }
  const memberIds = new Set([focusId]);
  for (const signalId of neighbours) {
    if (index.nodeById.get(signalId)?.kind !== 'signal') {
      continue;
    }
    for (const memberId of index.neighbourIdsById.get(signalId) ?? []) {
      if (index.nodeById.get(memberId)?.kind === 'candidate') {
        memberIds.add(memberId);
      }
    }
  }
  return [...memberIds];
}

function countSharedSignals(
  index: NetworkIndex,
  memberIds: readonly string[],
): Map<string, number> {
  const counts = new Map<string, number>();
  for (const memberId of memberIds) {
    for (const neighbourId of index.neighbourIdsById.get(memberId) ?? []) {
      if (index.nodeById.get(neighbourId)?.kind === 'signal') {
        counts.set(neighbourId, (counts.get(neighbourId) ?? 0) + 1);
      }
    }
  }
  return counts;
}

function kindOrder(kind: SignalKind | null): number {
  return kind === null ? Number.MAX_SAFE_INTEGER : SIGNAL_KIND_ORDER[kind];
}

function sortNames(names: UngroupedName[]): UngroupedName[] {
  return names.sort(
    (a, b) =>
      comparePatterns(a.shares, b.shares) ||
      (b.riskScore ?? -1) - (a.riskScore ?? -1) ||
      a.label.localeCompare(b.label),
  );
}

function comparePatterns(first: readonly boolean[], second: readonly boolean[]): number {
  for (let column = 0; column < first.length; column += 1) {
    if (first[column] !== second[column]) {
      return first[column] === true ? -1 : 1;
    }
  }
  return 0;
}

function patternKey(shares: readonly boolean[]): string {
  return shares.map((isShared) => (isShared ? '1' : '0')).join('');
}

function markGroups(names: readonly UngroupedName[]): TieTableName[] {
  return names.map((name, row) => {
    const above = names[row - 1];
    return {
      ...name,
      startsGroup: above !== undefined && patternKey(above.shares) !== patternKey(name.shares),
    };
  });
}

function findBrandNames(index: NetworkIndex, memberIds: readonly string[]): string[] {
  const countByBrand = new Map<string, number>();
  for (const memberId of memberIds) {
    for (const neighbourId of index.neighbourIdsById.get(memberId) ?? []) {
      const neighbour = index.nodeById.get(neighbourId);
      if (neighbour?.kind === 'brand') {
        countByBrand.set(neighbour.label, (countByBrand.get(neighbour.label) ?? 0) + 1);
      }
    }
  }
  return [...countByBrand]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([name]) => name);
}

/** Whether a node is one of the table's names or signals, with a column or listed after them. */
export function isInTieTable(table: TieTable, nodeId: string): boolean {
  return (
    table.names.some((name) => name.id === nodeId) ||
    table.signals.some((signal) => signal.id === nodeId) ||
    table.moreSignals.some((signal) => signal.id === nodeId)
  );
}
