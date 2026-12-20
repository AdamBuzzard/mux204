try {
  const saved = localStorage.getItem("color-scheme");
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.content = saved === "dark" ? "dark" : "light";
  }
} catch {}
