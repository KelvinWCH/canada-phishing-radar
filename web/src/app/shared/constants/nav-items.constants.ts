import type { NavItem } from '../models/nav-items.models';

export const NAV_ITEMS: readonly NavItem[] = [
  { path: '/', label: 'Home', icon: 'pi pi-home', isExact: true },
  { path: '/how-it-works', label: 'How it works', icon: 'pi pi-share-alt', isExact: false },
  { path: '/model', label: 'Model', icon: 'pi pi-chart-scatter', isExact: false },
];

export const ABOUT_NAV_ITEM: NavItem = {
  path: '/about',
  label: 'About',
  icon: 'pi pi-info-circle',
  isExact: false,
};
