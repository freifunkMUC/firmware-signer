// Optional helper: a copy button next to every element with data-copy. Pages work without it.
"use strict";
if (navigator.clipboard) {
  for (const el of document.querySelectorAll("[data-copy]")) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn-sm btn-outline-secondary mt-2";
    b.textContent = "Copy";
    b.setAttribute("aria-live", "polite");
    b.addEventListener("click", () => {
      navigator.clipboard.writeText(el.dataset.copy).then(
        () => { b.textContent = "Copied"; },
        () => { b.textContent = "Copy failed"; });
    });
    el.after(b);
  }
}

// The program exits when idle. After that another program could answer here: leave nothing to click.
setTimeout(() => {
  document.body.textContent = "This page is too old. Close this tab and look into your terminal.";
}, 14 * 60 * 1000);
