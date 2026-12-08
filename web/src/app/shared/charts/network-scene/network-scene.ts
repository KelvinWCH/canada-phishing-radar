import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import type { LitSet } from '../../models/network-view.models';
import type { SceneNode, SceneFlow, NodeState } from '../../models/network-scene.models';

/**
 * One layer of the network's drawing: links as a few paths, then the nodes, then any flow dots, all
 * under one transform.
 */
@Component({
  selector: 'app-network-scene',
  templateUrl: './network-scene.html',
  styleUrl: './network-scene.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NetworkScene {
  readonly nodes = input.required<readonly SceneNode[]>();
  readonly transform = input.required<string>();
  readonly spokes = input('');
  readonly ties = input('');
  readonly litLinks = input('');
  readonly isMarked = input(false);
  readonly lit = input<LitSet | null>(null);
  readonly arrivalIds = input<ReadonlySet<string>>(new Set());
  readonly flows = input<readonly SceneFlow[]>([]);
  readonly flowWidth = input(1);

  protected nodeState(nodeId: string): NodeState | null {
    const lit = this.lit();
    if (lit === null) {
      return null;
    }
    if (nodeId === lit.focusId) {
      return 'focus';
    }
    return lit.nodeIds.has(nodeId) ? 'lit' : null;
  }

  protected isArrival(nodeId: string): boolean {
    return this.arrivalIds().has(nodeId);
  }
}
