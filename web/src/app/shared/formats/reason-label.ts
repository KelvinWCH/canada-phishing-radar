/**
 * A reason's short label, or null when its sentence already starts with it ("No registration
 * date" before "No registration date for …"), so the page doesn't say it twice.
 */
export function labelUnlessRepeated(label: string, detail: string): string | null {
  return detail.trim().toLowerCase().startsWith(label.toLowerCase()) ? null : label;
}
