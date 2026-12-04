import { definePreset } from '@primeuix/themes';
import Aura from '@primeuix/themes/aura';

const GRAY_RAMP = {
  0: '#ffffff',
  50: '#fafafa',
  100: '#f0f0f0',
  200: '#e5e5e5',
  300: '#cccccc',
  400: '#a3a3a3',
  500: '#7a7a7a',
  600: '#5e5e5e',
  700: '#404040',
  800: '#262626',
  900: '#111111',
  950: '#000000',
} as const;

const CHARCOAL_RAMP = {
  0: '#ffffff',
  50: '#f2f2f2',
  100: '#d1d1d1',
  200: '#a6a6a6',
  300: '#7a7a7a',
  400: '#5e5e5e',
  500: '#404040',
  600: '#333333',
  700: '#2a2a2a',
  800: '#1c1c1c',
  900: '#141414',
  950: '#0a0a0a',
} as const;

const ACCENT_RAMP = {
  50: GRAY_RAMP[50],
  100: GRAY_RAMP[100],
  200: GRAY_RAMP[200],
  300: GRAY_RAMP[300],
  400: GRAY_RAMP[400],
  500: GRAY_RAMP[500],
  600: GRAY_RAMP[600],
  700: GRAY_RAMP[700],
  800: GRAY_RAMP[800],
  900: GRAY_RAMP[900],
  950: GRAY_RAMP[950],
} as const;

export const RadarPreset = definePreset(Aura, {
  primitive: {
    borderRadius: {
      none: '0',
      xs: '4px',
      sm: '8px',
      md: '12px',
      lg: '16px',
      xl: '20px',
    },
  },
  semantic: {
    primary: ACCENT_RAMP,
    focusRing: {
      width: '2px',
      style: 'solid',
      color: '{primary.color}',
      offset: '2px',
    },
    colorScheme: {
      light: {
        surface: GRAY_RAMP,
        primary: {
          color: '{primary.900}',
          contrastColor: '#ffffff',
          hoverColor: '{primary.950}',
          activeColor: '{primary.950}',
        },
        highlight: {
          background: '{primary.100}',
          focusBackground: '{primary.200}',
          color: '{primary.900}',
          focusColor: '{primary.950}',
        },
        text: {
          color: '#111111',
          hoverColor: '#000000',
          mutedColor: '#5e5e5e',
          hoverMutedColor: '#404040',
        },
      },
      dark: {
        surface: CHARCOAL_RAMP,
        primary: {
          color: '#f2f2f2',
          contrastColor: '#0a0a0a',
          hoverColor: '#ffffff',
          activeColor: '#ffffff',
        },
        highlight: {
          background: 'rgba(255, 255, 255, 0.1)',
          focusBackground: 'rgba(255, 255, 255, 0.16)',
          color: '#f2f2f2',
          focusColor: '#ffffff',
        },
        text: {
          color: '#f2f2f2',
          hoverColor: '#ffffff',
          mutedColor: '#a6a6a6',
          hoverMutedColor: '#d1d1d1',
        },
      },
    },
  },
});
