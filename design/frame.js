"use strict";
const q = new URLSearchParams(location.search);
const page = (q.get("p") || "reach").replace(/[^a-z-]/g, "");
const h = Math.min(Math.max(Number(q.get("h")) || 844, 400), 6000);
for (const theme of ["light", "dark"]) {
  const f = document.getElementById(theme);
  f.height = String(h);
  f.src = `${page}.html?theme=${theme}&still`;
}
