const FADE_IN_MILLISECONDS = 280;

const EASE_OUT = 'cubic-bezier(0.22, 1, 0.36, 1)';

/**
 * Fades an element in from a few pixels lower, for something a reader's own action just changed,
 * such as the words of the step they opened.
 */
export function fadeIn(
  element: HTMLElement | undefined,
  options: { readonly risePx?: number; readonly durationMs?: number } = {},
): Animation | null {
  if (element === undefined || typeof element.animate !== 'function') {
    return null;
  }
  const rise = options.risePx ?? 4;
  return element.animate(
    [
      { opacity: 0, translate: `0 ${rise.toString()}px` },
      { opacity: 1, translate: '0 0' },
    ],
    { duration: options.durationMs ?? FADE_IN_MILLISECONDS, easing: EASE_OUT },
  );
}
