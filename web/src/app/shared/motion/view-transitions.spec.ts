import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import type { Route } from '@angular/router';
import { convertToParamMap } from '@angular/router';
import { describe, expect, it, vi } from 'vitest';
import type { PageState } from '../models/page-state.models';
import { MotionPreference } from './motion-preference.service';
import { isSamePage, skipNeedlessTransitions } from './view-transitions';

const MAP_ROUTE: Route = { path: '' };
const CANDIDATE_ROUTE: Route = { path: 'candidates/:id' };
const LIST_ROUTE: Route = { path: 'candidates' };

function stateOf(route: Route, params: Record<string, string> = {}): PageState {
  return {
    routeConfig: null,
    paramMap: convertToParamMap({}),
    firstChild: { routeConfig: route, paramMap: convertToParamMap(params), firstChild: null },
  };
}

function countSkips(
  isReduced: boolean,
  from: PageState = stateOf(LIST_ROUTE),
  to: PageState = stateOf(MAP_ROUTE),
): number {
  TestBed.resetTestingModule();
  TestBed.configureTestingModule({
    providers: [{ provide: MotionPreference, useValue: { isReduced: signal(isReduced) } }],
  });
  const skipTransition = vi.fn();
  TestBed.runInInjectionContext(() => {
    skipNeedlessTransitions({ transition: { skipTransition }, from, to });
  });
  return skipTransition.mock.calls.length;
}

describe('skipNeedlessTransitions', () => {
  it('runs a change of page, and skips it under reduced motion', () => {
    expect(countSkips(false)).toBe(0);
    expect(countSkips(true)).toBe(1);
  });

  it('skips a change that keeps the page, such as a filter or the map’s focused name', () => {
    expect(countSkips(false, stateOf(MAP_ROUTE), stateOf(MAP_ROUTE))).toBe(1);
  });
});

describe('isSamePage', () => {
  it('is the same page for the same route and path parameters, whatever the query', () => {
    expect(isSamePage(stateOf(LIST_ROUTE), stateOf(LIST_ROUTE))).toBe(true);
    expect(
      isSamePage(
        stateOf(CANDIDATE_ROUTE, { id: 'aaaaaaaaaaaa' }),
        stateOf(CANDIDATE_ROUTE, { id: 'aaaaaaaaaaaa' }),
      ),
    ).toBe(true);
  });

  it('is another page for another route, or another candidate on the same route', () => {
    expect(isSamePage(stateOf(LIST_ROUTE), stateOf(CANDIDATE_ROUTE, { id: 'a' }))).toBe(false);
    expect(
      isSamePage(
        stateOf(CANDIDATE_ROUTE, { id: 'aaaaaaaaaaaa' }),
        stateOf(CANDIDATE_ROUTE, { id: 'bbbbbbbbbbbb' }),
      ),
    ).toBe(false);
  });
});
