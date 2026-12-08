// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

/* ThrowBeam — throwbeam.com
 * Zero external dependencies · zero cookies · zero tracking
 */

(() => {
  "use strict";

  // 1. Mobile navigation toggle
  const navToggle = document.querySelector(".nav-toggle");
  const primaryNav = document.getElementById("primary-nav");

  if (navToggle && primaryNav) {
    const closeNav = () => {
      primaryNav.classList.remove("is-open");
      navToggle.setAttribute("aria-expanded", "false");
    };

    navToggle.addEventListener("click", () => {
      const isOpen = primaryNav.classList.toggle("is-open");
      navToggle.setAttribute("aria-expanded", String(isOpen));
    });

    primaryNav.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", closeNav);
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && primaryNav.classList.contains("is-open")) {
        closeNav();
        navToggle.focus();
      }
    });
  }

  // 2. Interactive screenshot switcher (accessible WAI-ARIA tablist)
  const tablist = document.querySelector('[role="tablist"]');
  if (tablist) {
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));

    const activateTab = (nextTab, focusTab) => {
      tabs.forEach((tab) => {
        const isSelected = tab === nextTab;
        tab.setAttribute("aria-selected", String(isSelected));
        tab.setAttribute("tabindex", isSelected ? "0" : "-1");
        tab.classList.toggle("is-active", isSelected);

        const panelId = tab.getAttribute("aria-controls");
        const panel = panelId ? document.getElementById(panelId) : null;
        if (panel) {
          panel.hidden = !isSelected;
        }
      });

      if (focusTab) {
        nextTab.focus();
      }
    };

    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => activateTab(tab, false));

      tab.addEventListener("keydown", (event) => {
        let targetIndex = null;
        if (event.key === "ArrowRight") {
          targetIndex = (index + 1) % tabs.length;
        } else if (event.key === "ArrowLeft") {
          targetIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (event.key === "Home") {
          targetIndex = 0;
        } else if (event.key === "End") {
          targetIndex = tabs.length - 1;
        }

        if (targetIndex !== null) {
          event.preventDefault();
          activateTab(tabs[targetIndex], true);
        }
      });
    });
  }

  // 3. Copy-to-clipboard buttons for install commands
  const copyText = async (text) => {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }

    const helper = document.createElement("textarea");
    helper.value = text;
    helper.setAttribute("readonly", "");
    helper.style.position = "fixed";
    helper.style.opacity = "0";
    document.body.appendChild(helper);
    helper.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(helper);
    if (!ok) {
      throw new Error("Copy command failed");
    }
  };

  document.querySelectorAll(".copy-btn[data-copy-target]").forEach((button) => {
    let resetTimer = null;

    button.addEventListener("click", async () => {
      const targetId = button.getAttribute("data-copy-target");
      const codeEl = targetId ? document.getElementById(targetId) : null;
      if (!codeEl) return;

      const labelEl = button.querySelector("span") || button;
      const text = (codeEl.textContent || "").trim();

      try {
        await copyText(text);
        labelEl.textContent = "Copied";
        button.classList.add("is-copied");
      } catch {
        labelEl.textContent = "Copy failed";
      }

      if (resetTimer) {
        window.clearTimeout(resetTimer);
      }
      resetTimer = window.setTimeout(() => {
        labelEl.textContent = "Copy";
        button.classList.remove("is-copied");
      }, 2000);
    });
  });

  // 4. Keep the silent demo video looping reliably across reloads and tab switches
  const demoVideo = document.querySelector(".demo-video");
  if (demoVideo) {
    demoVideo.muted = true;
    demoVideo.defaultMuted = true;
    demoVideo.loop = true;
    demoVideo.controls = false;
    demoVideo.playsInline = true;

    const ensurePlaying = () => {
      if (document.hidden || (!demoVideo.paused && !demoVideo.ended)) return;
      demoVideo.muted = true;
      const playPromise = demoVideo.play();
      if (playPromise && typeof playPromise.catch === "function") {
        playPromise.catch(() => {});
      }
    };

    ensurePlaying();
    demoVideo.addEventListener("loadeddata", ensurePlaying);
    demoVideo.addEventListener("canplay", ensurePlaying);
    window.addEventListener("pageshow", ensurePlaying);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        ensurePlaying();
      }
    });

    if ("IntersectionObserver" in window) {
      const observer = new IntersectionObserver(
        (entries) => {
          if (entries.some((entry) => entry.isIntersecting)) {
            ensurePlaying();
          }
        },
        { threshold: 0.1 }
      );
      observer.observe(demoVideo);
    }
  }
})();
