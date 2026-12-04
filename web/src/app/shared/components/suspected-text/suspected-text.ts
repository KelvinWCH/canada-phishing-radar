import { ChangeDetectionStrategy, Component, computed, input, model } from '@angular/core';
import { defang } from '../../formats/defang';
import { buildMarkedRuns } from '../../formats/name-marks';
import type { MarkedPiece, NameMarks } from '../../models/name-marks.models';
import { NO_NAME_MARKS } from '../../constants/name-marks.constants';

/** A suspected domain name or URL, shown defanged as plain text. */
@Component({
  selector: 'app-suspected-text',
  templateUrl: './suspected-text.html',
  styleUrl: './suspected-text.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SuspectedText {
  readonly value = input.required<string>();
  readonly marks = input<NameMarks>(NO_NAME_MARKS);
  readonly activeReason = model<string | null>(null);

  protected readonly runs = computed(() => buildMarkedRuns(defang(this.value()), this.marks()));
  protected readonly hasNonAscii = computed(() =>
    this.runs().some((run) => run.pieces.some((piece) => piece.isNonAscii)),
  );
  protected readonly activeTone = computed(() => {
    const activeReason = this.activeReason();
    return this.marks().reasons.find((reason) => reason.key === activeReason)?.tone ?? null;
  });

  protected isLit(piece: MarkedPiece): boolean {
    const activeReason = this.activeReason();
    return activeReason !== null && piece.reasonKeys.includes(activeReason);
  }
}
