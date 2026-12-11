import type { AssessmentOutcome, RiskLevel } from '../../shared/models/site-data.models';
import type { PipelineNodeId, PipelineStepIndex } from './pipeline-diagram.models';

/** One part of a step and what it does, for the tour's "Parts". */
export interface InsideItem {
  readonly name: string;
  readonly line: string;
}

/** A step in the reader's words: its verb, icon, one line and the parts inside it. */
export interface PipelineStepCopy {
  readonly verb: string;
  readonly icon: string;
  readonly line: string;
  readonly inside: readonly InsideItem[];
}

export type ExampleFact =
  | { readonly kind: 'text'; readonly label: string; readonly text: string }
  | {
      readonly kind: 'match';
      readonly label: string;
      readonly matchLabel: string;
      readonly matchedText: string;
    }
  | {
      readonly kind: 'score';
      readonly label: string;
      readonly scoreText: string;
      readonly level: RiskLevel;
    }
  | { readonly kind: 'outcome'; readonly label: string; readonly outcome: AssessmentOutcome };

/** A count at a step: "18.6M", "certificates". */
export interface StepFigure {
  readonly valueText: string;
  readonly label: string;
}

/** A step's counts and the time they cover, so they never read as one shrinking count. */
export interface StepFigures {
  readonly windowLabel: string;
  readonly main: StepFigure;
  readonly extra: StepFigure | null;
}

/** One step of the tour: its words, its counts, and what happened to the example there. */
export interface TourStep extends PipelineStepCopy {
  readonly index: PipelineStepIndex;
  readonly figures: StepFigures;
  readonly facts: readonly ExampleFact[];
}

/** The suspected name the tour follows, by id. */
export interface TourExample {
  readonly candidateId: string;
  readonly displayDomainName: string;
  readonly brandName: string;
}

/** How often the name score is right on names it never saw, at the high cut-off. */
export interface AccuracySummary {
  readonly testedText: string;
  readonly flaggedRightInTen: number;
  readonly caughtInTen: number;
  readonly caughtText: string;
  readonly label: string;
}

/** How a public training source is named: in a sentence, in the table, and its note there. */
export interface TrainingSourceName {
  readonly prose: string;
  readonly name: string;
  readonly note: string | null;
}

/** One public source the model learned from. */
export interface TrainingSourceRow {
  readonly name: string;
  readonly note: string;
  readonly phishingText: string;
  readonly legitimateText: string;
}

/** One set of live names the model was fine-tuned on. */
export interface FineTuningRow {
  readonly name: string;
  readonly note: string;
  readonly lookalikeText: string;
  readonly otherText: string;
}

/** What the model learned from: the public sources, how they were split, and the fine-tuning. */
export interface TrainingSummary {
  readonly sourcesText: string;
  readonly fineTuningText: string | null;
  readonly sources: readonly TrainingSourceRow[];
  readonly splitText: string;
  readonly fineTuning: readonly FineTuningRow[];
}

/** Everything the How it works page shows. */
export interface HowItWorksView {
  readonly intro: string;
  readonly steps: readonly TourStep[];
  readonly captions: Readonly<Record<PipelineNodeId, string | null>>;
  readonly example: TourExample | null;
  readonly accuracy: AccuracySummary | null;
  readonly training: TrainingSummary | null;
}
