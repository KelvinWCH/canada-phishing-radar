import type { NetworkNode } from './network-model.models';

export type BundleKind = 'linked' | 'site' | 'older';

export interface NetworkBundle {
  readonly id: string;
  readonly kind: BundleKind;
  readonly members: readonly NetworkNode[];
  readonly signalIds: readonly string[];
}

export interface FoldPlan {
  readonly bundleById: ReadonlyMap<string, NetworkBundle>;
  readonly bundleIdByNodeId: ReadonlyMap<string, string>;
}
