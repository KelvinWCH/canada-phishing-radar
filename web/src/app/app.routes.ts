import { inject } from '@angular/core';
import type { Routes } from '@angular/router';
import { Router } from '@angular/router';

const SITE_NAME = 'Phishing Radar';

const RETIRED_PATHS = [
  'overview',
  'candidates',
  'brands',
  'brands/:id',
  'campaigns',
  'campaigns/:id',
];

export const routes: Routes = [
  {
    path: '',
    pathMatch: 'full',
    title: `Home · ${SITE_NAME}`,
    loadComponent: () => import('./network/network-page').then((m) => m.NetworkPage),
  },
  {
    path: 'candidates/:id',
    title: `Candidate · ${SITE_NAME}`,
    loadComponent: () =>
      import('./candidates/candidate-detail-page/candidate-detail-page').then(
        (m) => m.CandidateDetailPage,
      ),
  },
  {
    path: 'network',
    redirectTo: ({ queryParams }) =>
      inject(Router).createUrlTree(['/'], { queryParams: { ...queryParams } }),
  },
  ...RETIRED_PATHS.map((path) => ({ path, pathMatch: 'full' as const, redirectTo: '/' })),
  {
    path: 'how-it-works',
    title: `How it works · ${SITE_NAME}`,
    loadComponent: () => import('./how-it-works/how-it-works-page').then((m) => m.HowItWorksPage),
  },
  {
    path: 'model',
    title: `Model · ${SITE_NAME}`,
    loadComponent: () => import('./model/model-page').then((m) => m.ModelPage),
  },
  {
    path: 'system',
    pathMatch: 'full',
    redirectTo: '/about',
  },
  {
    path: 'about',
    title: `About · ${SITE_NAME}`,
    loadComponent: () => import('./about/about-page').then((m) => m.AboutPage),
  },
  {
    path: '**',
    title: `Not found · ${SITE_NAME}`,
    loadComponent: () => import('./not-found/not-found-page').then((m) => m.NotFoundPage),
  },
];
