import { countLabels, describeShape } from './model-shape-notice-view';

describe('countLabels', () => {
  it('counts the labels of a defanged or plain name', () => {
    expect(countLabels('secure[.]login[.]polarpay-account[.]test')).toBe(4);
    expect(countLabels('polarpay[.]test')).toBe(2);
    expect(countLabels('verify.polarpay.example')).toBe(3);
  });

  it('leaves out a leading www before two or more labels, as the model does', () => {
    expect(countLabels('www[.]a[.]b[.]example[.]test')).toBe(4);
    expect(countLabels('WWW.polarpay.example')).toBe(2);
    expect(countLabels('www[.]test')).toBe(2);
    expect(countLabels('login[.]www[.]polarpay[.]test')).toBe(4);
  });
});

describe('describeShape', () => {
  it('speaks up only for a name with more labels than the limit', () => {
    expect(describeShape('a[.]b[.]c[.]d[.]e[.]test', 4)).toBe(
      'The model saw almost no legitimate names shaped like this: it has 6 parts between dots, and 99% of the legitimate test names have 4 or fewer.',
    );
    expect(describeShape('a[.]b[.]c[.]test', 4)).toBe(null);
  });

  it('counts a www name as the model does, and says the www is left out', () => {
    expect(describeShape('www[.]a[.]b[.]example[.]test', 3)).toBe(
      'The model saw almost no legitimate names shaped like this: it has 4 parts between dots not counting the www, and 99% of the legitimate test names have 3 or fewer.',
    );
    expect(describeShape('www[.]a[.]example[.]test', 3)).toBe(null);
  });

  it('says nothing without a limit', () => {
    expect(describeShape('a[.]b[.]c[.]d[.]e[.]test', null)).toBe(null);
  });
});
