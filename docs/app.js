(() => {
  "use strict";

  const REPO_API = "https://api.github.com/repos/tosolini/ahsinspector/releases/latest";

  /* ------------------------------------------------------------------------
     Interactive Hero Health Cockpit Preview (Static .ahs vs SNMP Live)
     ------------------------------------------------------------------------ */
  const COCKPIT_DATA = {
    static: {
      counts: {
        Critical: 2,
        Caution: 3,
        Repaired: 5,
        Informational: 14,
      },
      faults: [
        {
          severity: "Critical",
          text: "Power Supply 2 input lost (Bay 2)",
          source: "IML · .ahs snapshot",
        },
        {
          severity: "Critical",
          text: "Smart Array P408i-a cache battery degraded",
          source: "IML · .ahs snapshot",
        },
        {
          severity: "Caution",
          text: "PROC 1 DIMM 6 correctable ECC threshold",
          source: "IML · .ahs snapshot",
        },
        {
          severity: "Repaired",
          text: "Fan 4 redundancy restored",
          source: "IML · .ahs snapshot",
        },
        {
          severity: "Informational",
          text: "iLO 5 firmware snapshot (v2.96)",
          source: "Redfish JSON",
        },
      ],
    },
    snmp: {
      counts: {
        Critical: 1,
        Caution: 3,
        Repaired: 6,
        Informational: 16,
      },
      faults: [
        {
          severity: "Repaired",
          text: "Power Supply 2 input restored (Bay 2)",
          source: "CPQHLTH · SNMP Live",
          transition: { label: "Fail → OK", kind: "fixed" },
        },
        {
          severity: "Critical",
          text: "Smart Array P408i-a cache battery degraded",
          source: "CPQIDA · SNMP Live",
        },
        {
          severity: "Caution",
          text: "Drive Bay 5 predictive failure (new tail event)",
          source: "IML tail · SNMP Live",
          transition: { label: "OK → Fail", kind: "warn" },
        },
        {
          severity: "Informational",
          text: "iLO 5 firmware updated: 2.96 → 2.99",
          source: "CPQHOST · SNMP Live",
          transition: { label: "Updated", kind: "new" },
        },
      ],
    },
  };

  let cockpitMode = "static";
  let activeSeverity = null;

  const segmented = document.querySelector(".segmented");
  const modeButtons = Array.from(document.querySelectorAll("[data-cockpit-mode]"));
  const kpiButtons = Array.from(document.querySelectorAll("[data-kpi-filter]"));
  const faultList = document.getElementById("fault-list");
  const filterLabel = document.getElementById("fault-filter-label");
  const resetFilterBtn = document.getElementById("fault-filter-reset");

  function renderCockpit() {
    const dataset = COCKPIT_DATA[cockpitMode];
    if (segmented) segmented.setAttribute("data-mode", cockpitMode);

    for (const btn of modeButtons) {
      const active = btn.getAttribute("data-cockpit-mode") === cockpitMode;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    }

    for (const sev of Object.keys(dataset.counts)) {
      const el = document.querySelector(`[data-kpi-count="${sev}"]`);
      if (el) el.textContent = String(dataset.counts[sev]);
    }

    for (const btn of kpiButtons) {
      const isMatch = btn.getAttribute("data-kpi-filter") === activeSeverity;
      btn.classList.toggle("is-active", isMatch);
      btn.setAttribute("aria-pressed", String(isMatch));
    }

    if (filterLabel) {
      filterLabel.textContent = activeSeverity
        ? `Filtered: ${activeSeverity}`
        : cockpitMode === "snmp"
          ? "All SNMP Live deltas"
          : "All sample events";
    }
    if (resetFilterBtn) resetFilterBtn.hidden = !activeSeverity;

    if (!faultList) return;
    const filtered = activeSeverity
      ? dataset.faults.filter((f) => f.severity === activeSeverity)
      : dataset.faults;

    faultList.classList.add("is-updating");
    window.setTimeout(() => {
      faultList.innerHTML = "";
      if (filtered.length === 0) {
        const li = document.createElement("li");
        li.className = "fault-item";
        li.textContent = `No ${activeSeverity} items in this sample slice.`;
        faultList.appendChild(li);
      } else {
        for (const item of filtered) {
          const li = document.createElement("li");
          li.className = "fault-item";

          const main = document.createElement("div");
          main.className = "fault-main";

          const badge = document.createElement("span");
          badge.className = `sev-badge sev-${item.severity}`;
          badge.textContent = item.severity;
          main.appendChild(badge);

          const text = document.createElement("span");
          text.className = "fault-text";
          text.textContent = item.text;
          main.appendChild(text);

          if (item.transition) {
            const tr = document.createElement("span");
            tr.className = `transition-pill transition-${item.transition.kind}`;
            tr.textContent = item.transition.label;
            main.appendChild(tr);
          }

          const src = document.createElement("span");
          src.className = "fault-source";
          src.textContent = item.source;

          li.appendChild(main);
          li.appendChild(src);
          faultList.appendChild(li);
        }
      }
      faultList.classList.remove("is-updating");
    }, 90);
  }

  for (const btn of modeButtons) {
    btn.addEventListener("click", () => {
      const next = btn.getAttribute("data-cockpit-mode");
      if (next && next !== cockpitMode) {
        cockpitMode = next;
        renderCockpit();
      }
    });
  }

  for (const btn of kpiButtons) {
    btn.addEventListener("click", () => {
      const sev = btn.getAttribute("data-kpi-filter");
      activeSeverity = activeSeverity === sev ? null : sev;
      renderCockpit();
    });
  }

  if (resetFilterBtn) {
    resetFilterBtn.addEventListener("click", () => {
      activeSeverity = null;
      renderCockpit();
    });
  }

  renderCockpit();

  /* ------------------------------------------------------------------------
     Front / Rear Rack Elevation Switcher
     ------------------------------------------------------------------------ */
  const elevImg = document.getElementById("elevation-img");
  const elevButtons = Array.from(document.querySelectorAll("[data-elev-side]"));

  for (const btn of elevButtons) {
    btn.addEventListener("click", () => {
      const side = btn.getAttribute("data-elev-side");
      if (!elevImg || (side !== "front" && side !== "rear")) return;
      const isFront = side === "front";
      for (const b of elevButtons) {
        const active = b === btn;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-pressed", String(active));
      }
      elevImg.classList.add("is-swapping");
      window.setTimeout(() => {
        elevImg.src = isFront
          ? "assets/dl380-gen10-front.webp"
          : "assets/dl380-gen10-rear.webp";
        elevImg.alt = isFront
          ? "HPE ProLiant DL380 Gen10 front rack elevation"
          : "HPE ProLiant DL380 Gen10 rear rack elevation";
        elevImg.classList.remove("is-swapping");
      }, 90);
    });
  }

  /* ------------------------------------------------------------------------
     Download Platform Tabs + Sliding Indicator + Keyboard Navigation
     ------------------------------------------------------------------------ */
  const tabButtons = Array.from(document.querySelectorAll("[data-platform-tab]"));
  const tabPanels = Array.from(document.querySelectorAll("[data-platform-panel]"));
  const tabIndicator = document.querySelector("[data-tab-indicator]");

  function selectPlatform(platformId, focusTab = false) {
    const idx = tabButtons.findIndex((b) => b.getAttribute("data-platform-tab") === platformId);
    if (idx === -1) return;

    if (tabIndicator) {
      tabIndicator.style.transform = `translateX(${idx * 100}%)`;
    }

    tabButtons.forEach((btn, i) => {
      const active = i === idx;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
      btn.setAttribute("tabindex", active ? "0" : "-1");
      if (active && focusTab) btn.focus();
    });

    tabPanels.forEach((panel) => {
      const match = panel.getAttribute("data-platform-panel") === platformId;
      panel.classList.toggle("is-active", match);
      panel.hidden = !match;
    });
  }

  tabButtons.forEach((btn, idx) => {
    btn.addEventListener("click", () => {
      selectPlatform(btn.getAttribute("data-platform-tab"));
    });

    btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const dir = e.key === "ArrowRight" ? 1 : -1;
        const nextIdx = (idx + dir + tabButtons.length) % tabButtons.length;
        selectPlatform(tabButtons[nextIdx].getAttribute("data-platform-tab"), true);
      } else if (e.key === "Home") {
        e.preventDefault();
        selectPlatform(tabButtons[0].getAttribute("data-platform-tab"), true);
      } else if (e.key === "End") {
        e.preventDefault();
        selectPlatform(tabButtons[tabButtons.length - 1].getAttribute("data-platform-tab"), true);
      }
    });
  });

  // Subtle OS indicator dot without hiding Docker as default
  (function markDetectedOs() {
    const ua = (navigator.userAgent || "").toLowerCase();
    let detected = null;
    if (ua.includes("mac os")) detected = "macos";
    else if (ua.includes("windows")) detected = "windows";
    else if (ua.includes("linux")) detected = "linux";
    if (!detected) return;
    const btn = document.querySelector(`[data-platform-tab="${detected}"]`);
    if (btn && !btn.querySelector(".detected-dot")) {
      const dot = document.createElement("span");
      dot.className = "detected-dot";
      dot.title = "Detected operating system";
      dot.setAttribute("aria-hidden", "true");
      btn.appendChild(dot);
    }
  })();

  /* ------------------------------------------------------------------------
     Copy Buttons
     ------------------------------------------------------------------------ */
  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy");
      const target = id ? document.getElementById(id) : null;
      if (!target) return;

      const text = target.textContent || "";
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(target);
        const sel = window.getSelection();
        if (sel) {
          sel.removeAllRanges();
          sel.addRange(range);
          document.execCommand("copy");
          sel.removeAllRanges();
        }
      }

      const orig = btn.textContent;
      btn.textContent = "Copied";
      btn.classList.add("is-copied");
      window.setTimeout(() => {
        btn.textContent = orig;
        btn.classList.remove("is-copied");
      }, 1800);
    });
  });

  /* ------------------------------------------------------------------------
     Mobile Navigation Drawer
     ------------------------------------------------------------------------ */
  const menuToggle = document.querySelector(".menu-toggle");
  const mobileNav = document.getElementById("mobile-nav");
  if (menuToggle && mobileNav) {
    menuToggle.addEventListener("click", () => {
      const expanded = menuToggle.getAttribute("aria-expanded") === "true";
      menuToggle.setAttribute("aria-expanded", String(!expanded));
      mobileNav.hidden = expanded;
    });
    mobileNav.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => {
        menuToggle.setAttribute("aria-expanded", "false");
        mobileNav.hidden = true;
      });
    });
  }

  /* ------------------------------------------------------------------------
     Progressive Enhancement: Resolve direct installer links from GitHub API
     Fails silently to /releases/latest when offline or rate-limited
     ------------------------------------------------------------------------ */
  function formatMb(bytes) {
    if (!bytes || typeof bytes !== "number") return "";
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  async function hydrateLatestRelease() {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 5000);
    try {
      const res = await fetch(REPO_API, {
        headers: { Accept: "application/vnd.github+json" },
        signal: controller.signal,
      });
      if (!res.ok) return;
      const release = await res.json();
      const tag = release.tag_name;
      const assets = Array.isArray(release.assets) ? release.assets : [];

      if (tag) {
        document.querySelectorAll("[data-release-version]").forEach((el) => {
          el.textContent = tag;
        });
      }

      const matchers = {
        dmg: (n) => n.endsWith(".dmg"),
        msi: (n) => n.endsWith(".msi"),
        exe: (n) => n.endsWith(".exe"),
        appimage: (n) => n.endsWith(".appimage"),
        deb: (n) => n.endsWith(".deb"),
        rpm: (n) => n.endsWith(".rpm"),
      };

      let foundCount = 0;
      for (const [key, test] of Object.entries(matchers)) {
        const asset = assets.find((a) => typeof a.name === "string" && test(a.name.toLowerCase()));
        if (!asset || !asset.browser_download_url) continue;
        foundCount += 1;
        document.querySelectorAll(`[data-asset-link="${key}"]`).forEach((el) => {
          el.setAttribute("href", asset.browser_download_url);
          el.setAttribute("title", `${asset.name} (${formatMb(asset.size)})`);
        });
        const meta = document.querySelector(`[data-asset-meta="${key}"]`);
        if (meta) {
          const sizeStr = formatMb(asset.size);
          meta.textContent = `${asset.name}${sizeStr ? ` · ${sizeStr}` : ""}`;
        }
      }

      const status = document.getElementById("release-status");
      if (status && tag) {
        const prefix = foundCount > 0
          ? "Direct installer links resolved for release "
          : "Latest release is ";
        const middle = foundCount > 0
          ? ". View checksums and notes on "
          : ". Browse all assets on ";

        const strong = document.createElement("strong");
        strong.textContent = tag;

        const safeUrl =
          typeof release.html_url === "string" &&
          release.html_url.startsWith("https://github.com/")
            ? release.html_url
            : "https://github.com/tosolini/ahsinspector/releases/latest";

        const link = document.createElement("a");
        link.href = safeUrl;
        link.target = "_blank";
        link.rel = "noreferrer";
        link.textContent = "GitHub Releases";

        status.replaceChildren(
          document.createTextNode(prefix),
          strong,
          document.createTextNode(middle),
          link,
          document.createTextNode(".")
        );
      }
    } catch {
      // Offline / blocked / rate-limited: leave static /releases/latest links intact
    } finally {
      window.clearTimeout(timer);
    }
  }

  hydrateLatestRelease();
})();
