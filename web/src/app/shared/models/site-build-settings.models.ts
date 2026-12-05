/**
 * What one build of the site was configured with: where its data lives, whom to write to, and which
 * build it is.
 */
export interface BuildSettings {
  readonly dataUrl: string;
  readonly contact: string | null;
  readonly buildId: string | null;
  readonly builtAt: string | null;
}
