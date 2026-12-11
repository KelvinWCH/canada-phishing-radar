import { defang } from '../../shared/formats/defang';
import { formatExactCount } from '../../shared/formats/number-format';

const WWW_LABEL = 'www';

function splitLabels(displayDomainName: string): string[] {
  return defang(displayDomainName)
    .split('[.]')
    .filter((label) => label.length > 0);
}

function hasLeadingWww(labels: readonly string[]): boolean {
  return labels.length > 2 && labels[0]?.toLowerCase() === WWW_LABEL;
}

/**
 * The labels of a domain name as the model counts them, on its defanged display text: a leading
 * "www" is left out when more than two labels remain with it, as the model's features leave it out.
 */
export function countLabels(displayDomainName: string): number {
  const labels = splitLabels(displayDomainName);
  return hasLeadingWww(labels) ? labels.length - 1 : labels.length;
}

/**
 * The notice for a name with more labels than the limit, or null when it has no more, or when there
 * is no limit (the model hasn't been described).
 */
export function describeShape(
  displayDomainName: string,
  labelCountLimit: number | null,
): string | null {
  if (labelCountLimit === null) {
    return null;
  }
  const labelCount = countLabels(displayDomainName);
  if (labelCount <= labelCountLimit) {
    return null;
  }
  const wwwText = hasLeadingWww(splitLabels(displayDomainName)) ? ' not counting the www' : '';
  return `The model saw almost no legitimate names shaped like this: it has ${formatExactCount(labelCount)} parts between dots${wwwText}, and 99% of the legitimate test names have ${formatExactCount(labelCountLimit)} or fewer.`;
}
