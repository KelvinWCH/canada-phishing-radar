import type { StagePoint } from '../models/graph-camera.models';
import type { RiskLevel } from '../models/site-data.models';
import type { BundleKind, FoldPlan, NetworkBundle } from '../models/network-folding.models';
import type { NetworkLink, NetworkModel, NetworkNode } from '../models/network-model.models';
import type { LitSet, NetworkIndex } from '../models/network-view.models';
import {
  FOLD_AFTER_DAYS,
  FOLD_MIN_NAMES,
  FOLD_MIN_OLDER_NAMES,
} from '../constants/network-folding.constants';
import { formatCount } from '../formats/number-format';
import { brandHubId } from './network-model';

const DAY_MILLISECONDS = 24 * 60 * 60 * 1000;
const RISK_ORDER: Readonly<Record<RiskLevel, number>> = { low: 0, medium: 1, high: 2 };
const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));
const UNFOLD_STEP = 9;
const NO_FOLDS: FoldPlan = { bundleById: new Map(), bundleIdByNodeId: new Map() };

export function planFolds(model: NetworkModel, now: number): FoldPlan {
  if (model.candidateCount < FOLD_MIN_NAMES) {
    return NO_FOLDS;
  }
  const names = model.nodes.filter((node) => node.kind === 'candidate');
  const groups = groupTiedNames(names, model.links);
  const bundles: NetworkBundle[] = [];
  const olderByBrandId = new Map<string, NetworkNode[]>();
  for (const group of groups) {
    const [first] = group.members;
    if (first === undefined) {
      continue;
    }
    if (group.members.length > 1) {
      bundles.push({
        id: `bundle:${first.id}`,
        kind: group.signalIds.length > 0 ? 'linked' : 'site',
        ...group,
      });
    } else if (
      first.brandId !== null &&
      now - first.revealAt > FOLD_AFTER_DAYS * DAY_MILLISECONDS
    ) {
      const older = olderByBrandId.get(first.brandId) ?? [];
      older.push(first);
      olderByBrandId.set(first.brandId, older);
    }
  }
  for (const [brandId, members] of olderByBrandId) {
    if (members.length >= FOLD_MIN_OLDER_NAMES) {
      bundles.push({ id: `bundle:older:${brandId}`, kind: 'older', members, signalIds: [] });
    }
  }
  return {
    bundleById: new Map(bundles.map((bundle) => [bundle.id, bundle])),
    bundleIdByNodeId: new Map(
      bundles.flatMap((bundle) =>
        [...bundle.members.map((member) => member.id), ...bundle.signalIds].map(
          (id) => [id, bundle.id] as const,
        ),
      ),
    ),
  };
}

export function foldNetwork(
  model: NetworkModel,
  plan: FoldPlan,
  openBundleId: string | null,
): NetworkModel {
  const folded = [...plan.bundleById.values()].filter((bundle) => bundle.id !== openBundleId);
  if (folded.length === 0) {
    return model;
  }
  const isDrawn = (nodeId: string): boolean => {
    const bundleId = plan.bundleIdByNodeId.get(nodeId);
    return bundleId === undefined || bundleId === openBundleId;
  };
  return {
    ...model,
    nodes: [...model.nodes.filter((node) => isDrawn(node.id)), ...folded.map(toBundleNode)],
    links: [
      ...model.links.filter((link) => isDrawn(link.candidateId)),
      ...folded.flatMap(findBundleLinks),
    ],
  };
}

export function findDrawnId(plan: FoldPlan, openBundleId: string | null, nodeId: string): string {
  const bundleId = plan.bundleIdByNodeId.get(nodeId);
  return bundleId === undefined || bundleId === openBundleId ? nodeId : bundleId;
}

export function seedPositions(
  drawn: NetworkModel,
  plan: FoldPlan,
  previous: ReadonlyMap<string, StagePoint>,
): ReadonlyMap<string, StagePoint> {
  const seeded = new Map(previous);
  for (const node of drawn.nodes) {
    if (node.kind !== 'bundle' || previous.has(node.id)) {
      continue;
    }
    const points = (plan.bundleById.get(node.id)?.members ?? []).flatMap(
      (member) => previous.get(member.id) ?? [],
    );
    if (points.length > 0) {
      seeded.set(node.id, {
        x: points.reduce((sum, point) => sum + point.x, 0) / points.length,
        y: points.reduce((sum, point) => sum + point.y, 0) / points.length,
      });
    }
  }
  const placedCountByBundleId = new Map<string, number>();
  for (const node of drawn.nodes) {
    const bundleId = plan.bundleIdByNodeId.get(node.id);
    const centre = bundleId === undefined ? undefined : previous.get(bundleId);
    if (bundleId === undefined || centre === undefined || previous.has(node.id)) {
      continue;
    }
    const placed = placedCountByBundleId.get(bundleId) ?? 0;
    placedCountByBundleId.set(bundleId, placed + 1);
    const radius = UNFOLD_STEP * Math.sqrt(placed);
    seeded.set(node.id, {
      x: centre.x + radius * Math.cos(placed * GOLDEN_ANGLE),
      y: centre.y + radius * Math.sin(placed * GOLDEN_ANGLE),
    });
  }
  return seeded;
}

export function findOpenLitSet(index: NetworkIndex, bundle: NetworkBundle): LitSet {
  const nodeIds = new Set(bundle.signalIds);
  const linkKeys = new Set<string>();
  for (const member of bundle.members) {
    nodeIds.add(member.id);
    for (const neighbourId of index.neighbourIdsById.get(member.id) ?? []) {
      nodeIds.add(neighbourId);
      linkKeys.add(`${member.id}|${neighbourId}`);
    }
  }
  return { focusId: bundle.id, nodeIds, linkKeys };
}

export function countRevealedMembers(bundle: NetworkBundle, revealTime: number): number {
  return bundle.members.filter((member) => member.revealAt <= revealTime).length;
}

export function describeBundle(kind: BundleKind, count: number): string {
  const names = `${formatCount(count)} name${count === 1 ? '' : 's'}`;
  switch (kind) {
    case 'linked':
      return `${names} linked together`;
    case 'site':
      return `${names} on one site`;
    case 'older':
      return `${names} older than a week`;
  }
}

function groupTiedNames(
  names: readonly NetworkNode[],
  links: readonly NetworkLink[],
): Pick<NetworkBundle, 'members' | 'signalIds'>[] {
  const parentById = new Map<string, string>();
  const findRoot = (id: string): string => {
    let root = id;
    for (let parent = parentById.get(root); parent !== undefined; parent = parentById.get(root)) {
      root = parent;
    }
    if (root !== id) {
      parentById.set(id, root);
    }
    return root;
  };
  const tie = (first: string, second: string): void => {
    const firstRoot = findRoot(first);
    const secondRoot = findRoot(second);
    if (firstRoot !== secondRoot) {
      parentById.set(firstRoot, secondRoot);
    }
  };
  const signalIds = new Set<string>();
  for (const link of links) {
    if (link.kind === 'signal') {
      signalIds.add(link.targetId);
      tie(link.candidateId, link.targetId);
    }
  }
  for (const name of names) {
    if (name.siteName !== null) {
      tie(name.id, `site:${name.siteName}`);
    }
  }
  const groupByRoot = new Map<string, { members: NetworkNode[]; signalIds: string[] }>();
  for (const name of names) {
    const root = findRoot(name.id);
    const group = groupByRoot.get(root) ?? { members: [], signalIds: [] };
    group.members.push(name);
    groupByRoot.set(root, group);
  }
  for (const signalId of signalIds) {
    groupByRoot.get(findRoot(signalId))?.signalIds.push(signalId);
  }
  return [...groupByRoot.values()];
}

function toBundleNode(bundle: NetworkBundle): NetworkNode {
  const isOlder = bundle.kind === 'older';
  const count = bundle.members.length;
  return {
    id: bundle.id,
    kind: 'bundle',
    label: describeBundle(bundle.kind, count),
    brandId: countBrands(bundle.members)[0] ?? null,
    campaignId: null,
    siteName: null,
    riskLevel: isOlder ? null : findHighestRisk(bundle.members),
    riskScore: isOlder ? null : Math.max(...bundle.members.map((member) => member.riskScore ?? 0)),
    signalKind: null,
    revealAt: Math.min(...bundle.members.map((member) => member.revealAt)),
    memberCount: count,
  };
}

function findBundleLinks(bundle: NetworkBundle): NetworkLink[] {
  return countBrands(bundle.members).map((brandId) => ({
    key: `${bundle.id}|${brandHubId(brandId)}`,
    candidateId: bundle.id,
    targetId: brandHubId(brandId),
    kind: 'brand',
  }));
}

function countBrands(members: readonly NetworkNode[]): string[] {
  const countByBrandId = new Map<string, number>();
  for (const member of members) {
    if (member.brandId !== null) {
      countByBrandId.set(member.brandId, (countByBrandId.get(member.brandId) ?? 0) + 1);
    }
  }
  return [...countByBrandId]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([brandId]) => brandId);
}

function findHighestRisk(members: readonly NetworkNode[]): RiskLevel | null {
  return members.reduce<RiskLevel | null>(
    (highest, member) =>
      member.riskLevel !== null &&
      (highest === null || RISK_ORDER[member.riskLevel] > RISK_ORDER[highest])
        ? member.riskLevel
        : highest,
    null,
  );
}
