/** The machine's memory as its card shows it. */
export interface MemoryView {
  readonly usedText: string;
  readonly totalText: string;
  readonly percent: number;
  readonly shareText: string;
  readonly deviceName: string | null;
}
