import type { MatchKind } from '../models/site-data.models';
import type {
  Alignment,
  AlignmentStep,
  OfficialName,
  NameRegion,
  NameDifferences,
} from '../models/name-differences.models';
import type { CodePointSpan } from '../models/name-span.models';
import { DIFFERENCE_MATCH_KINDS } from '../constants/name-differences.constants';

function align(name: readonly string[], official: readonly string[]): Alignment {
  const columnCount = official.length + 1;
  const costs = new Array<number>((name.length + 1) * columnCount).fill(0);
  const cost = (row: number, column: number): number => costs[row * columnCount + column] ?? 0;
  for (let row = 0; row <= name.length; row += 1) {
    for (let column = 0; column <= official.length; column += 1) {
      let value: number;
      if (row === 0 || column === 0) {
        value = row + column;
      } else {
        const swapCost = name[row - 1] === official[column - 1] ? 0 : 1;
        value = Math.min(
          cost(row - 1, column - 1) + swapCost,
          cost(row - 1, column) + 1,
          cost(row, column - 1) + 1,
        );
      }
      costs[row * columnCount + column] = value;
    }
  }
  const steps: AlignmentStep[] = [];
  let row = name.length;
  let column = official.length;
  while (row > 0 || column > 0) {
    const here = cost(row, column);
    if (row > 0 && column > 0) {
      const isSame = name[row - 1] === official[column - 1];
      if (here === cost(row - 1, column - 1) + (isSame ? 0 : 1)) {
        steps.push(isSame ? 'same' : 'swapped');
        row -= 1;
        column -= 1;
        continue;
      }
    }
    if (row > 0 && here === cost(row - 1, column) + 1) {
      steps.push('added');
      row -= 1;
    } else {
      steps.push('left_out');
      column -= 1;
    }
  }
  return { editCount: cost(name.length, official.length), steps: steps.reverse() };
}

function maxEditCount(officialLabelLength: number): number {
  return Math.max(2, Math.ceil(officialLabelLength * 0.4));
}

function splitOfficialName(domainName: string): OfficialName | null {
  const normalized = domainName.trim().toLowerCase().replace(/\.$/, '');
  const dotIndex = normalized.indexOf('.');
  const label = dotIndex === -1 ? normalized : normalized.slice(0, dotIndex);
  if (label === '') {
    return null;
  }
  return {
    domainName,
    label: Array.from(label),
    ending: dotIndex === -1 ? '' : normalized.slice(dotIndex + 1),
  };
}

function findRegions(name: readonly string[], matchedText: string): NameRegion[] {
  const regions: NameRegion[] = [];
  const matched = Array.from(matchedText.toLowerCase());
  if (matched.length > 0 && !matched.includes('.')) {
    for (let start = 0; start + matched.length <= name.length; start += 1) {
      if (matched.every((character, offset) => name[start + offset] === character)) {
        regions.push({ start, characters: matched });
        break;
      }
    }
  }
  let labelStart = 0;
  for (let index = 0; index <= name.length; index += 1) {
    if (index === name.length || name[index] === '.') {
      if (index > labelStart) {
        regions.push({ start: labelStart, characters: name.slice(labelStart, index) });
      }
      labelStart = index + 1;
    }
  }
  return regions;
}

function readSteps(
  region: NameRegion,
  steps: readonly AlignmentStep[],
): Pick<NameDifferences, 'changedSpans' | 'omissionPositions'> {
  const changedSpans: CodePointSpan[] = [];
  const omissionPositions: number[] = [];
  let position = region.start;
  for (const step of steps) {
    if (step === 'left_out') {
      if (omissionPositions.at(-1) !== position) {
        omissionPositions.push(position);
      }
      continue;
    }
    if (step !== 'same') {
      const last = changedSpans.at(-1);
      if (last?.end === position) {
        changedSpans[changedSpans.length - 1] = { start: last.start, end: position + 1 };
      } else {
        changedSpans.push({ start: position, end: position + 1 });
      }
    }
    position += 1;
  }
  return { changedSpans, omissionPositions };
}

/**
 * How a lookalike's readable name differs from the closest of the brand's official domain names, or
 * null when the match kind isn't a small edit, no official name is close enough, or nothing
 * differs.
 */
export function findNameDifferences(input: {
  readonly readableName: string;
  readonly matchedText: string;
  readonly matchKind: MatchKind;
  readonly officialDomainNames: readonly string[];
}): NameDifferences | null {
  if (!DIFFERENCE_MATCH_KINDS.includes(input.matchKind)) {
    return null;
  }
  const name = Array.from(input.readableName.toLowerCase());
  const regions = findRegions(name, input.matchedText);
  let best: { region: NameRegion; official: OfficialName; alignment: Alignment } | null = null;
  for (const domainName of input.officialDomainNames) {
    const official = splitOfficialName(domainName);
    if (official === null) {
      continue;
    }
    for (const region of regions) {
      const alignment = align(region.characters, official.label);
      if (best === null || alignment.editCount < best.alignment.editCount) {
        best = { region, official, alignment };
      }
    }
  }
  if (best === null || best.alignment.editCount > maxEditCount(best.official.label.length)) {
    return null;
  }
  const { changedSpans, omissionPositions } = readSteps(best.region, best.alignment.steps);
  const differences = {
    officialDomainName: best.official.domainName,
    changedSpans: [...changedSpans],
    omissionPositions,
  };
  if (input.matchKind === 'tld_swap') {
    const regionEnd = best.region.start + best.region.characters.length;
    const endingStart = name[regionEnd] === '.' ? regionEnd + 1 : regionEnd;
    const ending = name.slice(endingStart).join('');
    if (ending !== '' && ending !== best.official.ending) {
      differences.changedSpans.push({ start: endingStart, end: name.length });
    }
  }
  const hasDifferences =
    differences.changedSpans.length > 0 || differences.omissionPositions.length > 0;
  return hasDifferences ? differences : null;
}
