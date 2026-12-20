/**
 * Directional View Transitions wrapper with progressive enhancement and
 * reduced-motion compliance (zero inline styles).
 */
export function transitionView(direction, updateDomFn) {
  if (typeof window === "undefined" || typeof document === "undefined") {
    updateDomFn();
    return;
  }
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced || typeof document.startViewTransition !== "function") {
    updateDomFn();
    return;
  }
  const dirType = direction === "prev" ? "backwards" : "forwards";
  const swallowAborts = (transition) => {
    transition?.updateCallbackDone?.catch(() => {});
    transition?.ready?.catch(() => {});
    transition?.finished?.catch(() => {});
  };
  try {
    swallowAborts(
      document.startViewTransition({
        update: updateDomFn,
        types: ["exhibit", dirType],
      }),
    );
  } catch {
    // Fallback for engines supporting startViewTransition(cb) without options object.
    try {
      swallowAborts(document.startViewTransition(updateDomFn));
    } catch {
      updateDomFn();
    }
  }
}
