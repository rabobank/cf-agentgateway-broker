(() => {
  const windows = Array.from(document.querySelectorAll("time[data-window-end]"), (element) => ({
    element,
    end: Date.parse(element.dateTime),
  }));

  function updateWindows() {
    const now = Date.now();
    for (const { element, end } of windows) {
      if (!Number.isFinite(end)) continue;
      const remaining = end - now;
      let label;
      if (remaining <= 0) {
        label = "Window ended";
      } else if (remaining < 60_000) {
        label = "Less than a minute";
      } else {
        const [size, unit] = remaining >= 86_400_000 ? [86_400_000, "day"]
          : remaining >= 3_600_000 ? [3_600_000, "hour"] : [60_000, "minute"];
        const count = Math.floor(remaining / size);
        label = `${count} ${unit}${count === 1 ? "" : "s"} remaining`;
      }
      if (element.textContent !== label) element.textContent = label;
    }
  }

  if (windows.length) {
    updateWindows();
    setInterval(updateWindows, 1000);
  }

  // Use the browser top layer so popovers are not clipped by the sticky table.
  for (const trigger of document.querySelectorAll(".tooltip-trigger")) {
    const tip = document.getElementById(trigger.getAttribute("aria-describedby"));
    if (!tip || typeof tip.showPopover !== "function") continue;
    let active = false;
    function move() {
      if (!active) return;
      const anchor = trigger.getBoundingClientRect();
      const region = trigger.closest(".table-scroll").getBoundingClientRect();
      if (anchor.bottom <= region.top || anchor.top >= region.bottom ||
          anchor.right <= region.left || anchor.left >= region.right ||
          anchor.bottom <= 0 || anchor.top >= innerHeight) {
        hide();
        return;
      }
      const { width, height } = tip.getBoundingClientRect();
      const left = Math.max(8, Math.min(anchor.left, innerWidth - width - 8));
      const top = anchor.bottom + height + 6 <= innerHeight - 8
        ? anchor.bottom + 6 : Math.max(8, anchor.top - height - 6);
      tip.style.left = `${left}px`;
      tip.style.top = `${top}px`;
    }
    function show() {
      if (active) return;
      tip.showPopover();
      active = true;
      window.addEventListener("scroll", move, true);
      window.addEventListener("resize", move);
      document.addEventListener("keydown", onKeydown, true);
      move();
    }
    function hide() {
      if (!active) return;
      active = false;
      tip.hidePopover();
      window.removeEventListener("scroll", move, true);
      window.removeEventListener("resize", move);
      document.removeEventListener("keydown", onKeydown, true);
    }
    function onKeydown(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        hide();
      }
    }
    function hideUnlessHovered() {
      setTimeout(() => {
        if (!trigger.matches(":hover, :focus") && !tip.matches(":hover")) hide();
      }, 120);
    }
    trigger.addEventListener("pointerenter", show);
    trigger.addEventListener("pointerleave", hideUnlessHovered);
    tip.addEventListener("pointerleave", hideUnlessHovered);
    trigger.addEventListener("focus", show);
    trigger.addEventListener("blur", hide);
    trigger.addEventListener("click", show);
  }
})();
