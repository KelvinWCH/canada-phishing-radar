import type { CandidateRecord } from '../models/site-data.models';
import { buildCandidateRecord } from '../testing/candidate-records';
import { countRegistrableDomainNames, groupByRegistrableDomainName } from './candidate-groups';

function host(
  candidateId: string,
  name: string,
  registrable: string | null,
  score: number,
): CandidateRecord {
  return buildCandidateRecord({
    candidate_id: candidateId,
    display_domain_name: name,
    registrable_domain_name: registrable,
    risk_score: score,
  });
}

const BARE = host('aaaaaaaaaaaa', 'polarpay-help[.]example', 'polarpay-help[.]example', 0.6);
const LOGIN = host(
  'bbbbbbbbbbbb',
  'login[.]polarpay-help[.]example',
  'polarpay-help[.]example',
  0.9,
);
const WWW = host('cccccccccccc', 'www[.]polarpay-help[.]example', 'polarpay-help[.]example', 0.6);
const OTHER = host('dddddddddddd', 'lumen-secure[.]test', 'lumen-secure[.]test', 0.7);

describe('groupByRegistrableDomainName', () => {
  it('puts the host names of one registrable domain name in one group', () => {
    const groups = groupByRegistrableDomainName([BARE, OTHER, LOGIN, WWW]);

    expect(groups.map((group) => group.key)).toEqual([
      'polarpay-help[.]example',
      'lumen-secure[.]test',
    ]);
    expect(groups[1]).toEqual({ key: 'lumen-secure[.]test', lead: OTHER, others: [] });
  });

  it('leads with the highest score and lists the rest highest first, ties by id', () => {
    const [group] = groupByRegistrableDomainName([WWW, BARE, LOGIN]);

    expect(group?.lead).toBe(LOGIN);
    expect(group?.others).toEqual([BARE, WWW]);
  });

  it('keeps a candidate without a registrable domain name in a group of its own', () => {
    const first = host('eeeeeeeeeeee', 'polarpay-a[.]example', null, 0.5);
    const second = buildCandidateRecord({ candidate_id: 'ffffffffffff' });

    const groups = groupByRegistrableDomainName([first, second]);

    expect(groups.map((group) => group.key)).toEqual(['eeeeeeeeeeee', 'ffffffffffff']);
    expect(groups.every((group) => group.others.length === 0)).toBe(true);
  });

  it('gives no groups for no candidates', () => {
    expect(groupByRegistrableDomainName([])).toEqual([]);
  });
});

describe('countRegistrableDomainNames', () => {
  it('counts each registrable domain name once', () => {
    expect(countRegistrableDomainNames([BARE, LOGIN, WWW, OTHER])).toBe(2);
    expect(countRegistrableDomainNames([])).toBe(0);
  });

  it('counts a candidate without one by itself', () => {
    const lone = host('eeeeeeeeeeee', 'polarpay-a[.]example', null, 0.5);
    expect(countRegistrableDomainNames([BARE, lone])).toBe(2);
  });
});
