/* MVM (Mortier VPN Mesh) v0.16.16 — Navigation, OS/CPU Auto-Detection Downloader, Pricing Calculator, Doc Helpers, Contact Quote Summary & Pulse Analytics */
(function () {
  "use strict";

  const lang = (document.documentElement.lang || "fr").toLowerCase();
  const isEn = lang.startsWith("en");

  // -- 1. Formatting Helpers --
  function fmtNum(n, dec) {
    const s = Number(n).toFixed(dec);
    return isEn ? s : s.replace(".", ",");
  }

  function fmtEur(n) {
    const v = Number(n).toFixed(2);
    return isEn ? "€" + v : v.replace(".", ",") + " €";
  }

  const PLAN_META = {
    perso: {
      fr: "Personnel",
      en: "Personal",
      rate: 0,
      minFloor: 0
    },
    core: {
      fr: "MVM Core",
      en: "MVM Core",
      rate: 3.5,
      minFloor: 29
    },
    workplace: {
      fr: "MVM Workplace",
      en: "MVM Workplace",
      rate: 7.5,
      minFloor: 59
    },
    zerotrust: {
      fr: "MVM Zero-Trust",
      en: "MVM Zero-Trust",
      rate: 12.0,
      minFloor: 140
    }
  };

  const OPT_META = {
    "ext-support": {
      fr: "Support Distant & Console GUI",
      en: "Remote Support & GUI Console",
      price: 2.5,
      ram: 16.0
    },
    "ext-identity-fleet": {
      fr: "Identité SSO, MDM & Gestion de Parc",
      en: "SSO Identity, MDM & Fleet Management",
      price: 2.5,
      ram: 5.0
    },
    "ext-shield-siem": {
      fr: "Bouclier Zero-Trust, Quarantaine & SIEM",
      en: "Zero-Trust Shield, Quarantine & SIEM",
      price: 3.0,
      ram: 2.0
    },
    "ext-collab": {
      fr: "Messagerie & Visio P2P",
      en: "P2P Messaging & Video",
      price: 2.0,
      ram: 18.0
    },
    "infra-egress": {
      fr: "Passerelle Egress DNSSEC & Filtrage SNI",
      en: "DNSSEC Egress Gateway & SNI Filtering",
      price: 25.0,
      ram: 0.0
    },
    "infra-si-souverain": {
      fr: "Option SI Souverain sur site",
      en: "On-Premise Sovereign IT Suite",
      price: 0,
      ram: 0.0
    }
  };

  // Shared deterministic pricing calculator used on Home and Contact pages
  function evaluateQuote(cfg) {
    const plan = PLAN_META[cfg.plan] ? cfg.plan : "workplace";
    const meta = PLAN_META[plan];
    const yearly = cfg.billing === "yearly";
    const factor = yearly ? 0.85 : 1.0;
    const maxNodes = plan === "perso" ? 10 : 5000;
    const nodes = Math.max(1, Math.min(maxNodes, parseInt(cfg.nodes, 10) || (plan === "perso" ? 5 : 25)));
    const rawUserCount = cfg.users !== undefined ? cfg.users : cfg.collabUsers;
    const users = Math.max(1, Math.min(5000, parseInt(rawUserCount, 10) || nodes));

    const incSupport = plan === "workplace" || plan === "zerotrust";
    const incIdentity = plan === "workplace" || plan === "zerotrust";
    const incShield = plan === "zerotrust";
    const incOneEgress = plan === "zerotrust";

    const optSupport = plan === "perso" ? false : (incSupport || Boolean(cfg.support));
    const optIdentity = plan === "perso" ? false : (incIdentity || Boolean(cfg.identity));
    const optShield = plan === "perso" ? false : (incShield || Boolean(cfg.shield));
    const optCollab = plan === "perso" ? false : Boolean(cfg.collab);
    const collabUsers = optCollab ? users : 0;

    let optEgress = false;
    let totalGateways = 0;
    let extraGateways = 0;
    if (plan === "zerotrust") {
      optEgress = true;
      extraGateways = Math.max(0, Math.min(20, parseInt(cfg.extraGateways, 10) || 0));
      totalGateways = 1 + extraGateways;
    } else if (plan !== "perso" && Boolean(cfg.egress)) {
      optEgress = true;
      extraGateways = Math.max(1, Math.min(20, parseInt(cfg.gateways, 10) || 1));
      totalGateways = extraGateways;
    }

    const optSiSouverain = plan === "perso" ? false : Boolean(cfg.siSouverain);

    const lines = [];
    let rawSubtotal = 0;

    if (plan === "perso") {
      lines.push({
        label: isEn
          ? "Personal tier (" + nodes + (nodes > 1 ? " devices" : " device") + ", non-commercial)"
          : "Usage Personnel (" + nodes + (nodes > 1 ? " postes" : " poste") + ", non commercial)",
        amount: 0,
        text: fmtEur(0)
      });
    } else {
      const baseAmt = nodes * meta.rate;
      rawSubtotal += baseAmt;
      lines.push({
        label: (isEn ? meta.en : meta.fr) + " (" + nodes + " x " + fmtEur(meta.rate) + ")",
        amount: baseAmt,
        text: fmtEur(baseAmt)
      });

      if (optSupport && !incSupport) {
        const amt = nodes * 2.5;
        rawSubtotal += amt;
        lines.push({
          label: (isEn ? "Remote Support & GUI" : "Support Distant & Console GUI") + " (" + nodes + " x " + fmtEur(2.5) + ")",
          amount: amt,
          text: "+" + fmtEur(amt)
        });
      }
      if (optIdentity && !incIdentity) {
        const amt = nodes * 2.5;
        rawSubtotal += amt;
        lines.push({
          label: (isEn ? "SSO, MDM & Fleet" : "Identité SSO, MDM & Parc") + " (" + nodes + " x " + fmtEur(2.5) + ")",
          amount: amt,
          text: "+" + fmtEur(amt)
        });
      }
      if (optShield && !incShield) {
        const amt = nodes * 3.0;
        rawSubtotal += amt;
        lines.push({
          label: (isEn ? "Zero-Trust Shield & SIEM" : "Bouclier Zero-Trust & SIEM") + " (" + nodes + " x " + fmtEur(3.0) + ")",
          amount: amt,
          text: "+" + fmtEur(amt)
        });
      }
      if (optCollab && collabUsers > 0) {
        const amt = collabUsers * 2.0;
        rawSubtotal += amt;
        lines.push({
          label: (isEn ? "P2P Messaging & Video" : "Messagerie & Visio P2P") + " (" + collabUsers + " x " + fmtEur(2.0) + ")",
          amount: amt,
          text: "+" + fmtEur(amt)
        });
      }
      if (incOneEgress) {
        lines.push({
          label: isEn ? "DNSSEC Egress Gateway (1 included)" : "Passerelle Egress DNSSEC (1 incluse)",
          amount: 0,
          text: isEn ? "Included" : "Incluse"
        });
      }
      if (extraGateways > 0) {
        const amt = extraGateways * 25.0;
        rawSubtotal += amt;
        const gwLbl = incOneEgress
          ? (isEn ? "Extra Egress Gateways" : "Passerelles Egress suppl.")
          : (isEn ? "DNSSEC Egress Gateways" : "Passerelles Egress DNSSEC");
        lines.push({
          label: gwLbl + " (" + extraGateways + " x " + fmtEur(25.0) + ")",
          amount: amt,
          text: "+" + fmtEur(amt)
        });
      }
      if (rawSubtotal < meta.minFloor) {
        const diff = meta.minFloor - rawSubtotal;
        lines.push({
          label: isEn
            ? "Monthly minimum adjustment (" + fmtEur(meta.minFloor) + ")"
            : "Ajustement minimum mensuel (" + fmtEur(meta.minFloor) + ")",
          amount: diff,
          text: "+" + fmtEur(diff)
        });
        rawSubtotal = meta.minFloor;
      }
      if (yearly) {
        const discount = rawSubtotal * 0.15;
        lines.push({
          label: isEn ? "Annual commitment (-15%)" : "Remise facturation annuelle (-15 %)",
          amount: -discount,
          text: "-" + fmtEur(discount)
        });
      }
      if (optSiSouverain) {
        const uSuffix = " (" + users + (isEn ? (users > 1 ? " users)" : " user)") : (users > 1 ? " utilisateurs)" : " utilisateur)"));
        lines.push({
          label: (isEn ? "+ Sovereign IT deployment" : "+ Déploiement SI Souverain") + uSuffix,
          amount: 0,
          text: isEn ? "Custom quote" : "Sur devis"
        });
      }
    }

    const monthlyHT = plan === "perso" ? 0 : rawSubtotal * factor;
    const annualHT = monthlyHT * 12;
    const perNodeHT = nodes > 0 ? monthlyHT / nodes : 0;

    let ram = 8.2;
    if (optSupport) ram += 16.0;
    if (optIdentity) ram += 5.0;
    if (optShield) ram += 2.0;
    if (optCollab) ram += 18.0;

    const activeOptCodes = [];
    if (optSupport) activeOptCodes.push("ext-support");
    if (optIdentity) activeOptCodes.push("ext-identity-fleet");
    if (optShield) activeOptCodes.push("ext-shield-siem");
    if (optCollab) activeOptCodes.push("ext-collab");
    if (optEgress && totalGateways > 0) activeOptCodes.push("infra-egress");
    if (optSiSouverain) activeOptCodes.push("infra-si-souverain");

    return {
      plan: plan,
      planLabel: isEn ? meta.en : meta.fr,
      billing: yearly ? "yearly" : "monthly",
      yearly: yearly,
      nodes: nodes,
      users: users,
      optSupport: optSupport,
      optIdentity: optIdentity,
      optShield: optShield,
      optCollab: optCollab,
      collabUsers: collabUsers,
      optEgress: optEgress,
      totalGateways: totalGateways,
      extraGateways: extraGateways,
      optSiSouverain: optSiSouverain,
      activeOptCodes: activeOptCodes,
      lines: lines,
      monthlyHT: monthlyHT,
      annualHT: annualHT,
      perNodeHT: perNodeHT,
      ram: ram
    };
  }

  // -- 2. Mobile Navigation Drawer --
  const navToggle = document.querySelector(".nav-toggle");
  const navLinks = document.querySelector(".nav-links");
  if (navToggle && navLinks) {
    navToggle.addEventListener("click", function () {
      const open = navLinks.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    navLinks.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        navLinks.classList.remove("open");
        navToggle.setAttribute("aria-expanded", "false");
      });
    });
  }

  // -- 3. Sovereign Cookie-Free Analytics (/api/pulse) --
  function getSessionId() {
    try {
      let sid = sessionStorage.getItem("mvm_sid");
      if (!sid) {
        const bytes = new Uint8Array(8);
        if (window.crypto && window.crypto.getRandomValues) {
          window.crypto.getRandomValues(bytes);
        } else {
          for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
        }
        sid = Array.from(bytes, function (b) { return b.toString(16).padStart(2, "0"); }).join("");
        sessionStorage.setItem("mvm_sid", sid);
      }
      return sid;
    } catch (_) {
      return "";
    }
  }

  const isGithubPages = /\.github\.io$/i.test(window.location.hostname || "");
  const siteBase = (function () {
    if (!isGithubPages) return "";
    const segs = (window.location.pathname || "/").split("/").filter(Boolean);
    if (segs.length === 0) return "";
    if (segs[0] === "en" || segs[0] === "doc" || segs[0] === "contact") return "";
    return "/" + segs[0];
  })();

  function trackPulse(event, target) {
    if (isGithubPages) return;
    try {
      const payload = JSON.stringify({
        event: event,
        path: window.location.pathname || "/",
        session_id: getSessionId(),
        target: target ? String(target).slice(0, 200) : "",
        referrer: event === "page_view" ? (document.referrer || "") : ""
      });
      if (navigator.sendBeacon) {
        const blob = new Blob([payload], { type: "application/json" });
        if (navigator.sendBeacon("/api/pulse", blob)) return;
      }
      if (window.fetch) {
        window.fetch("/api/pulse", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: payload,
          keepalive: true
        }).catch(function () {});
      }
    } catch (_) {}
  }

  trackPulse("page_view", "");

  document.addEventListener("click", function (e) {
    const link = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!link) return;
    if (link.closest(".lang-switch")) {
      trackPulse("lang_switch", (link.textContent || "").trim());
      return;
    }
    const href = link.getAttribute("href") || "";
    if (
      href.indexOf("/downloads/") !== -1 ||
      href.indexOf("/releases/latest/download/") !== -1 ||
      href.indexOf("/install.sh") !== -1 ||
      href.indexOf("#installation") !== -1 ||
      href.indexOf("#telecharger") !== -1 ||
      href.indexOf("#download") !== -1 ||
      link.hasAttribute("data-dl")
    ) {
      trackPulse("download_click", link.getAttribute("data-dl") || href);
    } else if (
      href.indexOf("mailto:") === 0 ||
      href === "/contact" ||
      href === "/en/contact" ||
      href.indexOf("/contact?") === 0 ||
      href.indexOf("/en/contact?") === 0 ||
      href.indexOf("/contact#") === 0 ||
      href.indexOf("/en/contact#") === 0
    ) {
      trackPulse("cta_contact", href);
    }
  });

  // -- 4. Copy-to-Clipboard Buttons ([data-copy]) --
  function copyToClipboard(text, btn, doneLabel) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () {
      if (!btn) return;
      const prev = btn.textContent;
      btn.textContent = doneLabel || (isEn ? "Copied" : "Copié");
      setTimeout(function () { btn.textContent = prev; }, 1500);
    }).catch(function () {});
  }

  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const target = document.getElementById(btn.getAttribute("data-copy"));
      if (target) copyToClipboard(target.textContent.trim(), btn);
      if (btn.hasAttribute("data-dl")) {
        trackPulse("download_click", btn.getAttribute("data-dl"));
      }
    });
  });

  // -- 5. Interactive Pricing Calculator (Page 1: / and /en/) --
  const calcRoot = document.querySelector("[data-mvm-calculator]");
  if (calcRoot) {
    const state = {
      plan: "workplace",
      billing: "monthly",
      nodes: 25,
      savedProNodes: 25,
      users: 25,
      usersTouched: false,
      support: false,
      identity: false,
      shield: false,
      collab: false,
      collabUsers: 25,
      collabTouched: false,
      egress: false,
      gateways: 1,
      extraGateways: 0,
      siSouverain: false
    };

    const nodesRange = document.getElementById("calc-nodes-range");
    const nodesInput = document.getElementById("calc-nodes-input");
    const nodesHint = document.getElementById("calc-nodes-hint");
    const nodesUnit = document.getElementById("calc-nodes-unit");
    const usersBlock = document.getElementById("calc-users-block");
    const usersRange = document.getElementById("calc-users-range");
    const usersInput = document.getElementById("calc-users-input");
    const usersHint = document.getElementById("calc-users-hint");
    const gatewaysBlock = document.getElementById("calc-gateways-block");
    const gatewaysTitle = document.getElementById("calc-gateways-title");
    const gatewaysHint = document.getElementById("calc-gateways-hint");
    const gatewaysRange = document.getElementById("calc-gateways-range");
    const gatewaysInput = document.getElementById("calc-gateways-input");
    const gatewaysUnit = document.getElementById("calc-gateways-unit");
    const collabWrap = document.getElementById("calc-collab-wrap");
    const collabInput = document.getElementById("calc-collab-users");
    const egressWrap = document.getElementById("calc-egress-wrap");
    const egressLabel = document.getElementById("calc-egress-qty-lbl");
    const egressInput = document.getElementById("calc-egress-count");

    const optAlert = document.getElementById("calc-opt-alert");
    const optAlertText = document.getElementById("calc-opt-alert-text");
    const optAlertBtn = document.getElementById("calc-opt-apply");

    const sumPlan = document.getElementById("calc-sum-plan");
    const sumNodes = document.getElementById("calc-sum-nodes");
    const sumLines = document.getElementById("calc-lines");
    const sumTotal = document.getElementById("calc-total-val");
    const sumSub = document.getElementById("calc-sub-val");
    const sumRam = document.getElementById("calc-ram-val");
    const sumCta = document.getElementById("calc-cta");

    let simPulseTimer = null;
    function scheduleSimPulse() {
      if (simPulseTimer) clearTimeout(simPulseTimer);
      simPulseTimer = setTimeout(function () {
        const usage = state.plan === "perso" ? "perso" : "pro";
        const n = state.nodes;
        let bucket = "pro_2_10";
        if (usage === "perso" && n <= 10) bucket = "perso_free";
        else if (n <= 10) bucket = "pro_2_10";
        else if (n <= 50) bucket = "pro_11_50";
        else if (n <= 250) bucket = "pro_51_250";
        else bucket = "enterprise_250_plus";
        trackPulse("simulator_change", usage + ":" + bucket);
      }, 650);
    }

    let suggestedPack = null;

    function findCheaperPack(currentQuote) {
      if (state.plan !== "core" && state.plan !== "workplace") return null;

      let bestPlan = null;
      let bestQuote = currentQuote;

      if (state.plan === "core") {
        const wpCandidate = evaluateQuote({
          plan: "workplace",
          billing: state.billing,
          nodes: state.nodes,
          shield: state.shield,
          collab: state.collab,
          collabUsers: state.collabUsers,
          egress: state.egress,
          gateways: state.gateways,
          siSouverain: state.siSouverain
        });
        if (wpCandidate.monthlyHT < bestQuote.monthlyHT - 0.01) {
          bestPlan = "workplace";
          bestQuote = wpCandidate;
        }
      }

      const desiredGw = state.plan === "zerotrust"
        ? 1 + state.extraGateways
        : (state.egress ? state.gateways : 0);
      const ztCandidate = evaluateQuote({
        plan: "zerotrust",
        billing: state.billing,
        nodes: state.nodes,
        collab: state.collab,
        collabUsers: state.collabUsers,
        extraGateways: Math.max(0, desiredGw - 1),
        siSouverain: state.siSouverain
      });
      if (ztCandidate.monthlyHT < bestQuote.monthlyHT - 0.01) {
        bestPlan = "zerotrust";
        bestQuote = ztCandidate;
      }

      return bestPlan ? { plan: bestPlan, quote: bestQuote } : null;
    }

    function setSwitchUI(optId, checked, locked, badgeText, rowDisabled) {
      const input = calcRoot.querySelector('input.switch-input[data-opt="' + optId + '"]');
      const row = calcRoot.querySelector('.opt-row[data-opt-row="' + optId + '"]');
      const priceEl = calcRoot.querySelector('[data-opt-price="' + optId + '"]');
      if (input) {
        input.checked = Boolean(checked);
        input.disabled = Boolean(locked || rowDisabled);
        input.setAttribute("aria-checked", checked ? "true" : "false");
      }
      if (row) {
        row.classList.toggle("is-disabled", Boolean(rowDisabled));
      }
      if (priceEl && badgeText) {
        priceEl.innerHTML = badgeText;
      }
    }

    function renderCalculator() {
      const isPerso = state.plan === "perso";
      const isWorkplace = state.plan === "workplace";
      const isZeroTrust = state.plan === "zerotrust";

      // Segmented buttons active states
      calcRoot.querySelectorAll("[data-calc-plan]").forEach(function (btn) {
        const active = btn.getAttribute("data-calc-plan") === state.plan;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
      });
      calcRoot.querySelectorAll("[data-calc-billing]").forEach(function (btn) {
        const active = btn.getAttribute("data-calc-billing") === state.billing;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
      });

      // Volume slider & input bounds (machines & solution users)
      const maxNodes = isPerso ? 10 : 500;
      if (state.nodes > maxNodes) state.nodes = maxNodes;
      if (state.nodes < 1) state.nodes = 1;
      if (!state.usersTouched && !state.collabTouched) {
        state.users = state.nodes;
      }
      if (state.users < 1) state.users = 1;
      if (state.users > 500) state.users = 500;
      state.collabUsers = state.users;

      if (nodesRange) {
        nodesRange.max = String(maxNodes);
        nodesRange.value = String(state.nodes);
      }
      if (nodesInput) {
        nodesInput.max = String(maxNodes);
        nodesInput.value = String(state.nodes);
      }
      if (nodesUnit) {
        nodesUnit.textContent = isPerso ? (isEn ? "devices" : "appareils") : "machines";
      }
      if (nodesHint) {
        nodesHint.textContent = isPerso
          ? (isEn ? "Up to 10 personal devices (free)" : "Jusqu'à 10 appareils personnels (gratuit)")
          : (isEn ? "Base plan & per-machine options" : "Socle & options facturées à la machine");
      }

      // Strictly show Users selector ONLY when a per-user option (ext-collab or infra-si-souverain) is active
      const showUsersSelector = !isPerso && (state.collab || state.siSouverain);
      if (usersBlock) {
        usersBlock.hidden = !showUsersSelector;
      }
      if (usersRange) {
        usersRange.value = String(state.users);
      }
      if (usersInput) {
        usersInput.value = String(state.users);
      }
      if (usersHint && showUsersSelector) {
        if (state.collab && state.siSouverain) {
          usersHint.innerHTML = '<span class="badge badge-accent">' +
            (isEn ? "+€2.00 / user + Sovereign IT" : "+2,00 € HT / util. + SI Souverain") +
            "</span>";
        } else if (state.collab) {
          usersHint.innerHTML = '<span class="badge badge-accent">' +
            (isEn ? "+€2.00 / user" : "+2,00 € HT / utilisateur") +
            "</span>";
        } else {
          usersHint.innerHTML = '<span class="badge badge-accent">' +
            (isEn ? "Sovereign IT sizing" : "Dimensionnement SI Souverain") +
            "</span>";
        }
      }

      // Strictly show Gateways selector in Step 2 ONLY when Egress gateway option is toggled ON (Core / Workplace)
      const showGatewaysSelector = !isPerso && !isZeroTrust && state.egress;
      if (gatewaysBlock) {
        gatewaysBlock.hidden = !showGatewaysSelector;
      }
      if (showGatewaysSelector) {
        if (isZeroTrust) {
          if (gatewaysTitle) gatewaysTitle.textContent = isEn ? "Extra Egress gateways (1 included)" : "Passerelles Egress supplémentaires (1 incluse)";
          if (gatewaysHint) gatewaysHint.innerHTML = '<span class="badge badge-accent">' + (isEn ? "+€25 / extra gateway" : "+25 € HT / passerelle suppl.") + "</span>";
          if (gatewaysRange) {
            gatewaysRange.min = "0";
            gatewaysRange.max = "20";
            gatewaysRange.value = String(state.extraGateways);
          }
          if (gatewaysInput) {
            gatewaysInput.min = "0";
            gatewaysInput.max = "20";
            gatewaysInput.value = String(state.extraGateways);
          }
          if (gatewaysUnit) gatewaysUnit.textContent = isEn ? "extra" : "suppl.";
        } else {
          if (gatewaysTitle) gatewaysTitle.textContent = isEn ? "Number of Egress gateways" : "Nombre de passerelles Egress";
          if (gatewaysHint) gatewaysHint.innerHTML = '<span class="badge badge-accent">' + (isEn ? "+€25 / gateway" : "+25 € HT / passerelle") + "</span>";
          if (gatewaysRange) {
            gatewaysRange.min = "1";
            gatewaysRange.max = "20";
            gatewaysRange.value = String(state.gateways);
          }
          if (gatewaysInput) {
            gatewaysInput.min = "1";
            gatewaysInput.max = "20";
            gatewaysInput.value = String(state.gateways);
          }
          if (gatewaysUnit) gatewaysUnit.textContent = isEn ? "gateways" : "passerelles";
        }
      }

      const incBadge = '<span class="badge badge-accent">' + (isEn ? "Included" : "Inclus") + "</span>";
      const proOnly = '<span class="cell-opt">' + (isEn ? "Pro plans" : "Offres Pro") + "</span>";

      // 1. ext-support
      if (isPerso) {
        setSwitchUI("ext-support", false, true, proOnly, true);
      } else if (isWorkplace || isZeroTrust) {
        setSwitchUI("ext-support", true, true, incBadge, false);
      } else {
        setSwitchUI("ext-support", state.support, false, isEn ? "+€2.50 / endpoint" : "+2,50 € HT / poste", false);
      }

      // 2. ext-identity-fleet
      if (isPerso) {
        setSwitchUI("ext-identity-fleet", false, true, proOnly, true);
      } else if (isWorkplace || isZeroTrust) {
        setSwitchUI("ext-identity-fleet", true, true, incBadge, false);
      } else {
        setSwitchUI("ext-identity-fleet", state.identity, false, isEn ? "+€2.50 / endpoint" : "+2,50 € HT / poste", false);
      }

      // 3. ext-shield-siem
      if (isPerso) {
        setSwitchUI("ext-shield-siem", false, true, proOnly, true);
      } else if (isZeroTrust) {
        setSwitchUI("ext-shield-siem", true, true, incBadge, false);
      } else {
        setSwitchUI("ext-shield-siem", state.shield, false, isEn ? "+€3.00 / endpoint" : "+3,00 € HT / poste", false);
      }

      // 4. ext-collab (quantity selector shown cleanly in #calc-users-block ONLY when active)
      if (isPerso) {
        setSwitchUI("ext-collab", false, true, proOnly, true);
      } else {
        setSwitchUI("ext-collab", state.collab, false, isEn ? "+€2.00 / user" : "+2,00 € HT / utilisateur", false);
      }
      if (collabWrap) collabWrap.hidden = true;

      // 5. infra-egress (quantity selector shown cleanly in #calc-gateways-block ONLY when active on Core/Workplace)
      if (isPerso) {
        setSwitchUI("ext-egress-placeholder", false, true, proOnly, true);
        setSwitchUI("infra-egress", false, true, proOnly, true);
        if (egressWrap) egressWrap.hidden = true;
      } else if (isZeroTrust) {
        const oneIncBadge = '<span class="badge badge-accent">' + (isEn ? "1 included" : "1 incluse") + "</span>";
        setSwitchUI("infra-egress", true, true, oneIncBadge, false);
        if (egressWrap) egressWrap.hidden = false;
        if (egressLabel) egressLabel.textContent = isEn ? "Extra (+€25):" : "Suppl. (+25 €) :";
        if (egressInput) {
          egressInput.min = "0";
          egressInput.max = "20";
          egressInput.value = String(state.extraGateways);
        }
      } else {
        setSwitchUI("infra-egress", state.egress, false, isEn ? "+€25 / gateway" : "+25 € HT / passerelle", false);
        if (egressWrap) egressWrap.hidden = true;
      }

      // 6. infra-si-souverain
      if (isPerso) {
        setSwitchUI("infra-si-souverain", false, true, proOnly, true);
      } else {
        setSwitchUI("infra-si-souverain", state.siSouverain, false, isEn ? "Custom quote" : "Sur devis", false);
      }

      const quote = evaluateQuote(state);

      // Benevolent pack optimizer
      suggestedPack = findCheaperPack(quote);
      if (optAlert && optAlertText) {
        if (suggestedPack) {
          const targetName = isEn ? PLAN_META[suggestedPack.plan].en : PLAN_META[suggestedPack.plan].fr;
          optAlertText.textContent = isEn
            ? "The " + targetName + " plan is more cost-effective for this selection (" + fmtEur(suggestedPack.quote.monthlyHT) + "/mo)."
            : "Le pack " + targetName + " revient moins cher pour cette sélection (" + fmtEur(suggestedPack.quote.monthlyHT) + " HT/mois).";
          optAlert.hidden = false;
        } else {
          optAlert.hidden = true;
        }
      }

      // Render Summary Card (show users or gateways ONLY when their respective option is active)
      if (sumPlan) sumPlan.textContent = quote.planLabel;
      if (sumNodes) {
        if (isPerso) {
          sumNodes.textContent = quote.nodes + (isEn
            ? (quote.nodes > 1 ? " devices" : " device")
            : (quote.nodes > 1 ? " appareils" : " appareil"));
        } else {
          const parts = [quote.nodes + " " + (quote.nodes > 1 ? "machines" : "machine")];
          if (showUsersSelector) {
            parts.push(quote.users + " " + (isEn
              ? (quote.users > 1 ? "users" : "user")
              : (quote.users > 1 ? "utilisateurs" : "utilisateur")));
          }
          if (quote.optEgress && quote.totalGateways > 0 && (!isZeroTrust || state.extraGateways > 0)) {
            parts.push(quote.totalGateways + " " + (isEn
              ? (quote.totalGateways > 1 ? "gateways" : "gateway")
              : (quote.totalGateways > 1 ? "passerelles" : "passerelle")));
          }
          sumNodes.textContent = parts.join(" · ");
        }
      }

      if (sumLines) {
        sumLines.innerHTML = "";
        quote.lines.forEach(function (line) {
          const row = document.createElement("div");
          row.className = "calc-line";
          const lSpan = document.createElement("span");
          lSpan.textContent = line.label;
          const rSpan = document.createElement("span");
          rSpan.className = "calc-line-val";
          rSpan.textContent = line.text;
          row.appendChild(lSpan);
          row.appendChild(rSpan);
          sumLines.appendChild(row);
        });
      }

      if (sumTotal) {
        if (isPerso) {
          sumTotal.innerHTML = fmtEur(0) + " <span>" + (isEn ? "/ month" : "/ mois") + "</span>";
        } else {
          const prefix = quote.nodes > 250 ? "~" : "";
          sumTotal.innerHTML = prefix + fmtEur(quote.monthlyHT) + " <span>" + (isEn ? "excl. VAT / mo" : "HT / mois") + "</span>";
        }
      }

      if (sumSub) {
        if (isPerso) {
          sumSub.textContent = isEn
            ? "Up to 10 personal devices · non-commercial use only"
            : "Jusqu'à 10 appareils personnels · hors usage commercial";
        } else {
          const avgTxt = fmtEur(quote.perNodeHT) + (isEn ? " / endpoint / mo" : " HT / poste / mois");
          if (quote.yearly) {
            sumSub.textContent = (isEn ? "Billed annually: " : "Total annuel HT (-15 %) : ") +
              fmtEur(quote.annualHT) + (isEn ? " excl. VAT / yr · " : " / an · ") + avgTxt;
          } else {
            const annualWith15 = quote.monthlyHT * 12 * 0.85;
            sumSub.textContent = avgTxt + (isEn
              ? " · or " + fmtEur(annualWith15) + "/yr (-15% annual)"
              : " · ou " + fmtEur(annualWith15) + " HT/an (-15 %)");
          }
        }
      }

      if (sumRam) {
        const unit = isEn ? " MiB" : " Mio";
        sumRam.textContent = (isEn ? "Estimated endpoint RAM footprint: ~" : "Empreinte RAM estimée par poste : ~") +
          fmtNum(quote.ram, 1) + unit;
      }

      if (sumCta) {
        const baseContact = siteBase + (isEn ? "/en/contact" : "/contact");
        const params = new URLSearchParams();
        params.set("plan", quote.plan);
        params.set("billing", quote.billing);
        params.set("nodes", String(quote.nodes));
        if (showUsersSelector) {
          params.set("users", String(quote.users));
        }
        if (quote.activeOptCodes.length > 0) {
          params.set("opts", quote.activeOptCodes.join(","));
        }
        if (quote.plan === "zerotrust" && quote.extraGateways > 0) {
          params.set("gw", String(quote.extraGateways));
        } else if (quote.plan !== "zerotrust" && quote.optEgress && quote.totalGateways > 0) {
          params.set("gw", String(quote.totalGateways));
        }
        sumCta.setAttribute("href", baseContact + "?" + params.toString());
      }
    }

    function applyPlanSelection(newPlan) {
      if (!PLAN_META[newPlan]) return;
      const prevPlan = state.plan;
      if (prevPlan !== "perso" && newPlan === "perso") {
        state.savedProNodes = state.nodes;
        state.nodes = Math.min(state.nodes, 10);
      } else if (prevPlan === "perso" && newPlan !== "perso") {
        state.nodes = state.savedProNodes || 25;
      }
      if (newPlan === "zerotrust" && prevPlan !== "zerotrust") {
        if (state.egress && state.gateways > 1) {
          state.extraGateways = state.gateways - 1;
        } else {
          state.extraGateways = 0;
        }
      } else if (prevPlan === "zerotrust" && newPlan !== "zerotrust" && newPlan !== "perso") {
        if (state.extraGateways > 0) {
          state.egress = true;
          state.gateways = state.extraGateways + 1;
        }
      }
      state.plan = newPlan;
      renderCalculator();
      scheduleSimPulse();
    }

    calcRoot.querySelectorAll("[data-calc-plan]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        applyPlanSelection(btn.getAttribute("data-calc-plan"));
      });
    });

    document.querySelectorAll("[data-select-plan]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        applyPlanSelection(btn.getAttribute("data-select-plan"));
      });
    });

    calcRoot.querySelectorAll("[data-calc-billing]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.billing = btn.getAttribute("data-calc-billing") === "yearly" ? "yearly" : "monthly";
        renderCalculator();
        scheduleSimPulse();
      });
    });

    if (nodesRange) {
      nodesRange.addEventListener("input", function () {
        state.nodes = parseInt(nodesRange.value, 10) || 1;
        if (state.plan !== "perso") state.savedProNodes = state.nodes;
        if (!state.usersTouched && !state.collabTouched) {
          state.users = state.nodes;
          state.collabUsers = state.nodes;
        }
        renderCalculator();
        scheduleSimPulse();
      });
    }

    if (nodesInput) {
      nodesInput.addEventListener("input", function () {
        const maxN = state.plan === "perso" ? 10 : 500;
        const raw = parseInt(nodesInput.value, 10);
        if (!Number.isFinite(raw)) return;
        state.nodes = Math.max(1, Math.min(maxN, raw));
        if (state.plan !== "perso") state.savedProNodes = state.nodes;
        if (!state.usersTouched && !state.collabTouched) {
          state.users = state.nodes;
          state.collabUsers = state.nodes;
        }
        if (nodesRange) nodesRange.value = String(state.nodes);
        renderCalculator();
        scheduleSimPulse();
      });
      nodesInput.addEventListener("blur", function () {
        renderCalculator();
      });
    }

    if (usersRange) {
      usersRange.addEventListener("input", function () {
        state.users = Math.max(1, Math.min(500, parseInt(usersRange.value, 10) || 1));
        state.collabUsers = state.users;
        state.usersTouched = true;
        state.collabTouched = true;
        renderCalculator();
        scheduleSimPulse();
      });
    }

    if (usersInput) {
      usersInput.addEventListener("input", function () {
        const raw = parseInt(usersInput.value, 10);
        if (!Number.isFinite(raw)) return;
        state.users = Math.max(1, Math.min(500, raw));
        state.collabUsers = state.users;
        state.usersTouched = true;
        state.collabTouched = true;
        if (usersRange) usersRange.value = String(state.users);
        renderCalculator();
        scheduleSimPulse();
      });
      usersInput.addEventListener("blur", function () {
        renderCalculator();
      });
    }

    calcRoot.querySelectorAll("input.switch-input[data-opt]").forEach(function (inp) {
      inp.addEventListener("change", function () {
        const opt = inp.getAttribute("data-opt");
        const on = inp.checked;
        if (opt === "ext-support") state.support = on;
        else if (opt === "ext-identity-fleet") state.identity = on;
        else if (opt === "ext-shield-siem") state.shield = on;
        else if (opt === "ext-collab") {
          state.collab = on;
          if (on && !state.usersTouched && !state.collabTouched) {
            state.users = state.nodes;
            state.collabUsers = state.nodes;
          }
        } else if (opt === "infra-egress") {
          state.egress = on;
          if (on && state.gateways < 1) state.gateways = 1;
        } else if (opt === "infra-si-souverain") {
          state.siSouverain = on;
        }
        trackPulse("plugin_toggle", opt);
        renderCalculator();
        scheduleSimPulse();
      });
    });

    if (collabInput) {
      collabInput.addEventListener("input", function () {
        const raw = parseInt(collabInput.value, 10);
        if (!Number.isFinite(raw)) return;
        state.usersTouched = true;
        state.collabTouched = true;
        state.users = Math.max(1, Math.min(500, raw));
        state.collabUsers = state.users;
        renderCalculator();
        scheduleSimPulse();
      });
    }

    function applyGatewayValue(raw) {
      if (!Number.isFinite(raw)) return;
      if (state.plan === "zerotrust") {
        state.extraGateways = Math.max(0, Math.min(20, raw));
      } else {
        state.gateways = Math.max(1, Math.min(20, raw));
      }
      renderCalculator();
      scheduleSimPulse();
    }

    if (egressInput) {
      egressInput.addEventListener("input", function () {
        applyGatewayValue(parseInt(egressInput.value, 10));
      });
    }

    if (gatewaysRange) {
      gatewaysRange.addEventListener("input", function () {
        applyGatewayValue(parseInt(gatewaysRange.value, 10));
      });
    }

    if (gatewaysInput) {
      gatewaysInput.addEventListener("input", function () {
        applyGatewayValue(parseInt(gatewaysInput.value, 10));
      });
      gatewaysInput.addEventListener("blur", function () {
        renderCalculator();
      });
    }

    if (optAlertBtn) {
      optAlertBtn.addEventListener("click", function () {
        if (suggestedPack && suggestedPack.plan) {
          applyPlanSelection(suggestedPack.plan);
        }
      });
    }

    renderCalculator();
  }

  // -- 6. Documentation TOC + Smart OS/CPU Auto-Detection Downloader (latest.json + GitHub Pages Fallback) --
  const docSidebarLinks = document.querySelectorAll('.doc-sidebar a[href^="#"]');
  if (docSidebarLinks.length > 0 && "IntersectionObserver" in window) {
    const mapById = {};
    docSidebarLinks.forEach(function (a) {
      const id = (a.getAttribute("href") || "").slice(1);
      if (id) mapById[id] = a;
    });
    const observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting && mapById[entry.target.id]) {
          docSidebarLinks.forEach(function (a) { a.classList.remove("active"); });
          mapById[entry.target.id].classList.add("active");
        }
      });
    }, { rootMargin: "-15% 0px -72% 0px" });
    Object.keys(mapById).forEach(function (id) {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    });
  }

  // Reliable download mirror when /downloads/latest.json is unavailable (e.g. static *.github.io before/alongside GitHub Releases: https://github.com/cyrillemortier/vpn-mesh/releases/latest/download/)
  const MIRROR_DOWNLOAD_BASE = "https://vpn.mortier.live/downloads/";
  const FALLBACK_MANIFEST = {
    version: "v0.16.7",
    assets: {
      "windows-setup": {
        filename: "rust-mesh-v0.16.0-windows-x86_64-setup.exe",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-windows-x86_64-setup.exe",
        size: 11181179,
        sha256: "af5accd36b57873ba03ed62a2370d0bad74ab355dddafdb41fa0d590058cfcb1"
      },
      "windows-zip": {
        filename: "rust-mesh-v0.16.0-windows-x86_64.zip",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-windows-x86_64.zip",
        size: 18204224,
        sha256: "dde710d4b8e0134826d8672767b3e37d555cc844b8f7c496bc9ef9de0b565c7e"
      },
      "macos-dmg": {
        filename: "rust-mesh-v0.16.0-macos-universal.dmg",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-macos-universal.dmg",
        size: 32020480,
        sha256: "8ec5a8972da0af915597e5c597cfbb08d2749a5f12ae70100444e24b39d60d51"
      },
      "android-apk": {
        filename: "rust-mesh-v0.16.0-android.apk",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-android.apk",
        size: 25443300,
        sha256: "6a9b5d343b4c214897821f4864cc241eb9f946dd677fe36cddd23b1be17a6b94"
      },
      "linux-amd64-deb": {
        filename: "rust-mesh-v0.16.0-linux-amd64.deb",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-amd64.deb",
        size: 8672106,
        sha256: "3f1881bf64ddd128aae04adba028d9c8e9e43f52ffac1bb7326423d9293d37d5"
      },
      "linux-amd64-rpm": {
        filename: "rust-mesh-v0.16.0-linux-amd64.rpm",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-amd64.rpm",
        size: 8945078,
        sha256: "a01e2e746eed70e084239ab34845f8be324544bfbdb0a665e6f22fd5200c12b0"
      },
      "linux-amd64-arch": {
        filename: "rust-mesh-v0.16.0-linux-amd64.pkg.tar.zst",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-amd64.pkg.tar.zst",
        size: 8167232,
        sha256: "102d9db1c95bbb4682c26eaa38a845110aeae52420ac65eb272c7dea1642e9de"
      },
      "linux-x86_64-tar": {
        filename: "rust-mesh-v0.16.0-linux-x86_64.tar.gz",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-x86_64.tar.gz",
        size: 9889446,
        sha256: "6798e2929d982c64352920f0138707557f1a2f823b8f0ba1444cdc951e15e8bb"
      },
      "linux-arm64-deb": {
        filename: "rust-mesh-v0.16.0-linux-arm64.deb",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-arm64.deb",
        size: 8188308,
        sha256: "6dd13b90129c376914958b48e0383093784e55d345650c24cde75d7853eaba77"
      },
      "linux-arm64-rpm": {
        filename: "rust-mesh-v0.16.0-linux-arm64.rpm",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-arm64.rpm",
        size: 8273871,
        sha256: "287ee6227c01b5cc2281c191243aa373b5ec433c29726c27f143a163f641fda7"
      },
      "linux-arm64-arch": {
        filename: "rust-mesh-v0.16.0-linux-arm64.pkg.tar.zst",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-arm64.pkg.tar.zst",
        size: 7636508,
        sha256: "d42a9e35f9390a5c0408393f1d0a5aecde6a84b6f331a6a7c6408765fb6007b4"
      },
      "linux-arm64-tar": {
        filename: "rust-mesh-v0.16.0-linux-arm64.tar.gz",
        url: MIRROR_DOWNLOAD_BASE + "rust-mesh-v0.16.0-linux-arm64.tar.gz",
        size: 7797918,
        sha256: "47544d4a4238419e116e58cc688753cd4bb3b96a2fe8c6dafc803e05e4a27900"
      }
    }
  };

  const DETECTED_LABELS = {
    "windows": "Windows 64-bit",
    "macos": "macOS Universal",
    "linux-x86_64": "Linux x86_64",
    "linux-arm64": "Linux ARM64",
    "android": "Android ARM64"
  };

  function detectClientEnvSync() {
    const ua = String(navigator.userAgent || "");
    const plat = String(navigator.platform || "");
    const combined = ua + " " + plat;

    let distro = "tar";
    let distroKnown = false;
    if (/fedora|red\s*hat|rhel|centos|rocky|alma|suse|opensuse/i.test(ua)) {
      distro = "rpm";
      distroKnown = true;
    } else if (/\b(arch\s*linux|manjaro|endeavouros|cachyos)\b/i.test(ua) || (/\barch\b/i.test(ua) && !/aarch64/i.test(ua))) {
      distro = "arch";
      distroKnown = true;
    } else if (/ubuntu|debian|mint|pop!_os|kali|raspbian/i.test(ua)) {
      distro = "deb";
      distroKnown = true;
    }

    if (/android/i.test(combined)) {
      return { tab: "android", arch: "arm64", distro: distro, distroKnown: distroKnown };
    }
    if (/win/i.test(plat) || /windows/i.test(ua)) {
      return { tab: "windows", arch: "x86_64", distro: distro, distroKnown: distroKnown };
    }
    if (/mac/i.test(plat) || /macintosh|mac os x|iphone|ipad|ipod/i.test(ua)) {
      return { tab: "macos", arch: "universal", distro: distro, distroKnown: distroKnown };
    }
    const isArm = /aarch64|arm64|armv8/i.test(combined);
    return {
      tab: isArm ? "linux-arm64" : "linux-x86_64",
      arch: isArm ? "arm64" : "amd64",
      distro: distro,
      distroKnown: distroKnown
    };
  }

  const downloadWidgets = document.querySelectorAll("[data-mvm-downloader]");
  const assetLinks = document.querySelectorAll("[data-asset]");
  const heroDlLinks = document.querySelectorAll("[data-hero-dl]");
  if (downloadWidgets.length > 0 || assetLinks.length > 0 || heroDlLinks.length > 0) {
    let manifest = FALLBACK_MANIFEST;
    let usingRemoteFallback = true;
    const detected = detectClientEnvSync();
    let detectedTab = detected.tab;
    let activeDownloadTab = detected.tab;
    let userPickedDownloadTab = false;
    let currentArch = detected.arch === "arm64" ? "arm64" : "amd64";

    function linuxAssetForPkg(isArm, pkg) {
      if (pkg === "rpm") {
        return {
          key: isArm ? "linux-arm64-rpm" : "linux-amd64-rpm",
          ext: ".rpm"
        };
      }
      if (pkg === "deb") {
        return {
          key: isArm ? "linux-arm64-deb" : "linux-amd64-deb",
          ext: ".deb"
        };
      }
      if (pkg === "arch") {
        return {
          key: isArm ? "linux-arm64-arch" : "linux-amd64-arch",
          ext: ".pkg.tar.zst"
        };
      }
      return {
        key: isArm ? "linux-arm64-tar" : "linux-x86_64-tar",
        ext: ".tar.gz"
      };
    }

    function recommendedAssetForTab(tab) {
      if (tab === "windows") {
        return {
          key: "windows-setup",
          label: isEn ? "Download for Windows 10/11 (.exe)" : "Télécharger pour Windows 10/11 (.exe)"
        };
      }
      if (tab === "macos") {
        return {
          key: "macos-dmg",
          label: isEn ? "Download for macOS (.dmg)" : "Télécharger pour macOS (.dmg)"
        };
      }
      if (tab === "android") {
        return {
          key: "android-apk",
          label: isEn ? "Download for Android (.apk)" : "Télécharger pour Android (.apk)"
        };
      }
      const isArm = tab === "linux-arm64";
      const archText = isArm ? "Linux ARM64" : "Linux x86_64";
      const chosen = linuxAssetForPkg(isArm, detected.distroKnown ? detected.distro : "tar");
      return {
        key: chosen.key,
        label: (isEn ? "Download for " : "Télécharger pour ") + archText + " (" + chosen.ext + ")"
      };
    }

    function formatBytes(bytes) {
      if (!bytes) return "";
      if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(0) + (isEn ? " KB" : " Ko");
      const mb = (bytes / (1024 * 1024)).toFixed(1);
      return isEn ? mb + " MB" : mb.replace(".", ",") + " Mo";
    }

    function resolveAssetUrl(info) {
      if (!info) return "#";
      if (usingRemoteFallback || isGithubPages) {
        if (info.filename) return MIRROR_DOWNLOAD_BASE + info.filename;
        if (info.url && info.url.indexOf("/downloads/") === 0) {
          return "https://vpn.mortier.live" + info.url;
        }
      }
      return info.url || (info.filename ? "/downloads/" + info.filename : "#");
    }

    function renderDetectedBadge() {
      const sysName = DETECTED_LABELS[detectedTab] || "Linux x86_64";
      const prefix = isEn ? "Detected system: " : "Système détecté : ";
      document.querySelectorAll("[data-detected-system]").forEach(function (el) {
        el.textContent = prefix + sysName;
      });
    }

    function applyDistroHighlight() {
      downloadWidgets.forEach(function (widget) {
        widget.querySelectorAll("[data-distro-pkg]").forEach(function (btn) {
          const pkg = btn.getAttribute("data-distro-pkg");
          const isPrimary = pkg === detected.distro;
          btn.classList.toggle("btn-primary", isPrimary);
          btn.classList.toggle("btn-outline", !isPrimary);
        });
      });
    }

    function syncArchButtons() {
      document.querySelectorAll("[data-arch]").forEach(function (b) {
        b.classList.toggle("active", b.getAttribute("data-arch") === currentArch);
      });
    }

    function setDownloadTab(tab, fromUser) {
      if (!DETECTED_LABELS[tab]) return;
      activeDownloadTab = tab;
      if (fromUser) userPickedDownloadTab = true;
      if (tab === "linux-arm64") {
        currentArch = "arm64";
        syncArchButtons();
      } else if (tab === "linux-x86_64") {
        currentArch = "amd64";
        syncArchButtons();
      }
      downloadWidgets.forEach(function (widget) {
        widget.querySelectorAll("[data-dl-tab]").forEach(function (btn) {
          const active = btn.getAttribute("data-dl-tab") === tab;
          btn.classList.toggle("active", active);
          btn.setAttribute("aria-selected", active ? "true" : "false");
        });
        widget.querySelectorAll("[data-dl-panel]").forEach(function (panel) {
          panel.hidden = panel.getAttribute("data-dl-panel") !== tab;
        });
      });
      applyManifest();
    }

    function applyManifest() {
      if (!manifest || !manifest.assets) return;
      const linuxKeys = {
        "linux-deb": currentArch === "arm64" ? "linux-arm64-deb" : "linux-amd64-deb",
        "linux-rpm": currentArch === "arm64" ? "linux-arm64-rpm" : "linux-amd64-rpm",
        "linux-arch": currentArch === "arm64" ? "linux-arm64-arch" : "linux-amd64-arch",
        "linux-tar": currentArch === "arm64" ? "linux-arm64-tar" : "linux-x86_64-tar"
      };

      document.querySelectorAll("[data-asset]").forEach(function (link) {
        const slot = link.getAttribute("data-asset");
        const key = linuxKeys[slot] || slot;
        const info = manifest.assets[key];
        if (!info) return;
        link.setAttribute("href", resolveAssetUrl(info));
      });

      const allSlots = Object.keys(manifest.assets).concat(Object.keys(linuxKeys));
      allSlots.forEach(function (slot) {
        const key = linuxKeys[slot] || slot;
        const info = manifest.assets[key];
        if (!info) return;

        document.querySelectorAll('[data-size="' + slot + '"]').forEach(function (sizeEl) {
          if (info.size) {
            const fmt = formatBytes(info.size);
            sizeEl.textContent = sizeEl.hasAttribute("data-size-parens") ? "(" + fmt + ")" : fmt;
          }
        });

        document.querySelectorAll('[data-filename="' + slot + '"]').forEach(function (fnEl) {
          if (info.filename) fnEl.textContent = info.filename;
        });

        document.querySelectorAll('[data-sha="' + slot + '"]').forEach(function (shaBtn) {
          if (info.sha256) {
            shaBtn.title = "SHA-256: " + info.sha256;
            shaBtn.onclick = function (e) {
              e.preventDefault();
              copyToClipboard(info.sha256, shaBtn, isEn ? "SHA-256 copied" : "SHA-256 copié");
            };
          }
        });
      });

      const sumsHref = (usingRemoteFallback || isGithubPages)
        ? MIRROR_DOWNLOAD_BASE + "SHA256SUMS"
        : "/downloads/SHA256SUMS";
      document.querySelectorAll('[data-dl="sha256sums"]').forEach(function (sumsLink) {
        sumsLink.setAttribute("href", sumsHref);
      });

      // Update Hero direct 1-click OS-auto-detected download button
      const rec = recommendedAssetForTab(activeDownloadTab);
      const recInfo = manifest.assets[rec.key];
      if (recInfo) {
        const recUrl = resolveAssetUrl(recInfo);
        const recSize = recInfo.size ? "(" + formatBytes(recInfo.size) + ")" : "";
        heroDlLinks.forEach(function (heroBtn) {
          heroBtn.setAttribute("href", recUrl);
          heroBtn.setAttribute("data-dl", "hero-" + rec.key);
          const lblEl = heroBtn.querySelector("[data-hero-dl-label]");
          const szEl = heroBtn.querySelector("[data-hero-dl-size]");
          if (lblEl) lblEl.textContent = rec.label;
          if (szEl) szEl.textContent = recSize;
        });
      }

      // Update Linux primary direct download buttons in #telecharger
      ["linux-x86_64", "linux-arm64"].forEach(function (lTab) {
        const lRec = recommendedAssetForTab(lTab);
        const lInfo = manifest.assets[lRec.key];
        if (!lInfo) return;
        const lUrl = resolveAssetUrl(lInfo);
        const lSize = lInfo.size ? "(" + formatBytes(lInfo.size) + ")" : "";
        document.querySelectorAll('[data-linux-primary="' + lTab + '"]').forEach(function (btn) {
          btn.setAttribute("href", lUrl);
          btn.setAttribute("data-dl", lRec.key);
          const lblEl = btn.querySelector("[data-linux-primary-label]");
          const szEl = btn.querySelector("[data-linux-primary-size]");
          if (lblEl) lblEl.textContent = lRec.label;
          if (szEl) szEl.textContent = lSize;
        });
        document.querySelectorAll('[data-linux-sha="' + lTab + '"]').forEach(function (shaBtn) {
          if (lInfo.sha256) {
            shaBtn.title = "SHA-256: " + lInfo.sha256;
            shaBtn.onclick = function (e) {
              e.preventDefault();
              copyToClipboard(lInfo.sha256, shaBtn, isEn ? "SHA-256 copied" : "SHA-256 copié");
            };
          }
        });
      });
    }

    downloadWidgets.forEach(function (widget) {
      widget.querySelectorAll("[data-dl-tab]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          const targetTab = btn.getAttribute("data-dl-tab");
          setDownloadTab(targetTab, true);
        });
      });
    });

    document.querySelectorAll("[data-pick-dl-tab]").forEach(function (link) {
      link.addEventListener("click", function () {
        const targetTab = link.getAttribute("data-pick-dl-tab");
        if (targetTab) setDownloadTab(targetTab, true);
      });
    });

    document.querySelectorAll("[data-arch]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        currentArch = btn.getAttribute("data-arch") || "amd64";
        syncArchButtons();
        applyManifest();
      });
    });

    // Synchronous initial paint from UA/platform + fallback manifest
    renderDetectedBadge();
    applyDistroHighlight();
    syncArchButtons();
    setDownloadTab(activeDownloadTab, false);

    // Asynchronous refinement via User-Agent Client Hints (Chrome/Edge/Android)
    if (
      navigator.userAgentData &&
      typeof navigator.userAgentData.getHighEntropyValues === "function"
    ) {
      navigator.userAgentData
        .getHighEntropyValues(["platform", "architecture", "bitness"])
        .then(function (hints) {
          if (!hints) return;
          const p = String(hints.platform || "").toLowerCase();
          const a = String(hints.architecture || "").toLowerCase();
          let refinedTab = null;
          if (p === "android") {
            refinedTab = "android";
          } else if (p === "windows") {
            refinedTab = "windows";
          } else if (p === "macos") {
            refinedTab = "macos";
          } else if (p === "linux" || p === "chrome os") {
            refinedTab = a.indexOf("arm") !== -1 ? "linux-arm64" : "linux-x86_64";
          }
          if (refinedTab && refinedTab !== detectedTab) {
            detectedTab = refinedTab;
            renderDetectedBadge();
            if (!userPickedDownloadTab) {
              setDownloadTab(refinedTab, false);
            }
          }
        })
        .catch(function () {});
    }

    // Dynamic /downloads/latest.json fetch (falls back cleanly to MIRROR_DOWNLOAD_BASE on GitHub Pages)
    if (window.fetch && !isGithubPages) {
      window.fetch("/downloads/latest.json", { cache: "no-cache" })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (data) {
          if (data && data.assets && Object.keys(data.assets).length > 0) {
            manifest = data;
            usingRemoteFallback = false;
            applyManifest();
          }
        })
        .catch(function () {});
    }
  }

  // -- 7. Contact Page Quote Summary & Mailto Generator (/contact & /en/contact) --
  const contactRoot = document.querySelector("[data-mvm-contact]");
  if (contactRoot) {
    const params = new URLSearchParams(window.location.search || "");
    const bannerEl = document.getElementById("quote-summary-banner");
    const bannerTitle = document.getElementById("quote-summary-title");
    const bannerDetails = document.getElementById("quote-summary-details");
    const bannerCopyBtn = document.getElementById("copy-quote-btn");

    const topicCards = contactRoot.querySelectorAll("[data-contact-topic]");
    const nameInput = document.getElementById("c-name");
    const orgInput = document.getElementById("c-org");
    const emailInput = document.getElementById("c-email");
    const nodesField = document.getElementById("c-nodes");
    const condDimsWrap = document.getElementById("c-conditional-dims");
    const usersFieldWrap = document.getElementById("c-users-field");
    const usersField = document.getElementById("c-users");
    const gwFieldWrap = document.getElementById("c-gw-field");
    const gwFieldLabel = document.getElementById("c-gw-label");
    const gwField = document.getElementById("c-gw");
    const notesField = document.getElementById("c-notes");
    const previewField = document.getElementById("c-preview");
    const mailtoLink = document.getElementById("c-mailto");
    const copyMsgBtn = document.getElementById("c-copy-msg");

    let activeTopic = "trial";
    let quoteSummaryText = "";
    let parsedQuote = null;
    let baseSimCfg = null;

    if (params.has("plan")) {
      const rawPlan = params.get("plan") || "workplace";
      const rawBilling = params.get("billing") === "yearly" ? "yearly" : "monthly";
      const rawNodes = parseInt(params.get("nodes") || "25", 10) || 25;
      const optSet = new Set(
        (params.get("opts") || "")
          .split(",")
          .map(function (s) { return s.trim(); })
          .filter(Boolean)
      );
      const rawUsers = parseInt(params.get("users") || String(rawNodes), 10) || rawNodes;
      const rawGw = parseInt(params.get("gw") || (rawPlan === "zerotrust" ? "0" : "1"), 10) || 0;

      baseSimCfg = {
        plan: rawPlan,
        billing: rawBilling,
        support: optSet.has("ext-support"),
        identity: optSet.has("ext-identity-fleet"),
        shield: optSet.has("ext-shield-siem"),
        collab: optSet.has("ext-collab"),
        egress: optSet.has("infra-egress"),
        gateways: Math.max(1, rawGw || 1),
        extraGateways: rawPlan === "zerotrust" ? Math.max(0, rawGw) : 0,
        siSouverain: optSet.has("infra-si-souverain")
      };

      if (nodesField) nodesField.value = String(rawNodes);
      if (usersField) usersField.value = String(rawUsers);
      if (gwField) {
        if (rawPlan === "zerotrust") {
          gwField.min = "0";
          gwField.value = String(baseSimCfg.extraGateways);
          if (gwFieldLabel) {
            gwFieldLabel.textContent = isEn
              ? "Extra Egress gateways (1 included)"
              : "Passerelles Egress supplémentaires (1 incluse)";
          }
        } else {
          gwField.min = "1";
          gwField.value = String(baseSimCfg.gateways);
        }
      }

      if (baseSimCfg.siSouverain || rawNodes > 250) {
        activeTopic = "quote";
      } else {
        activeTopic = "trial";
      }
    }

    const TOPIC_TITLES = {
      trial: isEn ? "14-day business trial" : "Essai professionnel 14 jours",
      quote: isEn ? "Custom quote / Sovereign IT / > 250 machines" : "Devis sur mesure / Option SI Souverain / Flotte > 250 machines",
      tech: isEn ? "Technical & Security inquiry" : "Questions techniques & Sécurité"
    };

    function refreshContactOutput() {
      topicCards.forEach(function (btn) {
        const on = btn.getAttribute("data-contact-topic") === activeTopic;
        btn.classList.toggle("active", on);
        btn.setAttribute("aria-pressed", on ? "true" : "false");
      });

      // Strictly show Users or Gateways fields ONLY when the corresponding option is active
      const hasUserOpt = baseSimCfg
        ? (baseSimCfg.plan !== "perso" && (baseSimCfg.collab || baseSimCfg.siSouverain))
        : false;
      const hasGwOpt = baseSimCfg
        ? (baseSimCfg.plan !== "perso" && (baseSimCfg.plan === "zerotrust" ? baseSimCfg.extraGateways > 0 || params.has("gw") : baseSimCfg.egress))
        : false;

      if (usersFieldWrap) usersFieldWrap.hidden = !hasUserOpt;
      if (gwFieldWrap) gwFieldWrap.hidden = !hasGwOpt;
      if (condDimsWrap) condDimsWrap.hidden = !(hasUserOpt || hasGwOpt);

      const topicTitle = TOPIC_TITLES[activeTopic] || TOPIC_TITLES.trial;
      const nameVal = nameInput && nameInput.value.trim() ? nameInput.value.trim() : "";
      const orgVal = orgInput && orgInput.value.trim() ? orgInput.value.trim() : "";
      const emailVal = emailInput && emailInput.value.trim() ? emailInput.value.trim() : "";
      const nodesNum = Math.max(1, parseInt(nodesField && nodesField.value ? nodesField.value : "25", 10) || 25);
      const usersNum = Math.max(1, parseInt(usersField && usersField.value ? usersField.value : String(nodesNum), 10) || nodesNum);
      const gwNum = Math.max(0, parseInt(gwField && gwField.value ? gwField.value : "1", 10) || 0);
      const notesVal = notesField && notesField.value.trim() ? notesField.value.trim() : "";

      if (baseSimCfg) {
        parsedQuote = evaluateQuote({
          plan: baseSimCfg.plan,
          billing: baseSimCfg.billing,
          nodes: nodesNum,
          users: usersNum,
          collabUsers: usersNum,
          support: baseSimCfg.support,
          identity: baseSimCfg.identity,
          shield: baseSimCfg.shield,
          collab: baseSimCfg.collab,
          egress: baseSimCfg.egress,
          gateways: hasGwOpt ? Math.max(1, gwNum) : baseSimCfg.gateways,
          extraGateways: baseSimCfg.plan === "zerotrust" ? (hasGwOpt ? gwNum : baseSimCfg.extraGateways) : 0,
          siSouverain: baseSimCfg.siSouverain
        });

        const billingLabel = parsedQuote.yearly
          ? (isEn ? "Annual (-15%)" : "Annuelle (-15 %)")
          : (isEn ? "Monthly" : "Mensuelle");

        const optLabels = parsedQuote.activeOptCodes.map(function (code) {
          const m = OPT_META[code];
          if (!m) return code;
          let lbl = isEn ? m.en : m.fr;
          if (code === "ext-collab") lbl += " (" + parsedQuote.users + (isEn ? " users)" : " util.)");
          if (code === "infra-egress") lbl += " (" + parsedQuote.totalGateways + (isEn ? " GW)" : " pass.)");
          if (code === "infra-si-souverain") lbl += " (" + parsedQuote.users + (isEn ? " users)" : " util.)");
          return lbl;
        });

        const estLabel = parsedQuote.plan === "perso"
          ? fmtEur(0) + (isEn ? "/mo" : "/mois")
          : (parsedQuote.nodes > 250 ? "~" : "") + fmtEur(parsedQuote.monthlyHT) + (isEn ? " excl. VAT / month" : " HT / mois") +
            (parsedQuote.yearly ? " (" + fmtEur(parsedQuote.annualHT) + (isEn ? " excl. VAT / yr)" : " HT / an)") : "") +
            (parsedQuote.optSiSouverain ? (isEn ? " + Sovereign IT (quote)" : " + SI Souverain (sur devis)") : "");

        const summaryLines = isEn
          ? [
              "Simulated MVM Configuration (v0.16.7):",
              "- Plan: " + parsedQuote.planLabel,
              "- Number of machines: " + parsedQuote.nodes
            ]
          : [
              "Configuration MVM simulée (v0.16.7) :",
              "- Formule : " + parsedQuote.planLabel,
              "- Nombre de machines : " + parsedQuote.nodes
            ];
        if (hasUserOpt) {
          summaryLines.push((isEn ? "- Number of users: " : "- Nombre d'utilisateurs : ") + parsedQuote.users);
        }
        if (hasGwOpt) {
          summaryLines.push((isEn ? "- Egress gateways: " : "- Passerelles Egress : ") + parsedQuote.totalGateways);
        }
        summaryLines.push((isEn ? "- Billing: " : "- Facturation : ") + billingLabel);
        summaryLines.push(
          (isEn ? "- Active modules/options: " : "- Options actives : ") +
          (optLabels.length ? optLabels.join(", ") : (isEn ? "Base mvm-core only" : "Socle mvm-core seul"))
        );
        summaryLines.push((isEn ? "- Estimated budget: " : "- Estimation : ") + estLabel);
        quoteSummaryText = summaryLines.join("\n");

        if (bannerEl && bannerTitle && bannerDetails) {
          const sizeParts = [
            parsedQuote.plan === "perso"
              ? parsedQuote.nodes + (isEn ? " devices" : " appareils")
              : parsedQuote.nodes + " machines"
          ];
          if (hasUserOpt) {
            sizeParts.push(parsedQuote.users + (isEn ? " users" : " utilisateurs"));
          }
          if (hasGwOpt) {
            sizeParts.push(parsedQuote.totalGateways + (isEn ? " GW" : " passerelle(s)"));
          }
          bannerTitle.textContent = parsedQuote.planLabel + " · " + sizeParts.join(" · ") + " · " + estLabel;
          bannerDetails.textContent = (isEn ? "Billing: " : "Facturation : ") + billingLabel + " · " +
            (isEn ? "Options: " : "Options : ") + (optLabels.length ? optLabels.join(", ") : (isEn ? "Base mvm-core" : "Socle mvm-core"));
          bannerEl.hidden = false;
        }
      }

      const subjectParts = [nodesNum + " machines"];
      if (hasUserOpt) subjectParts.push(usersNum + (isEn ? " users" : " utilisateurs"));
      if (hasGwOpt && parsedQuote) subjectParts.push(parsedQuote.totalGateways + (isEn ? " GW" : " pass."));
      const fleetSummary = subjectParts.join(" · ");
      const subject = "[MVM] " + topicTitle +
        (parsedQuote ? " — " + parsedQuote.planLabel : "") +
        " (" + fleetSummary + ")";

      const bodyLines = [];
      bodyLines.push(isEn ? "Hello," : "Bonjour,");
      bodyLines.push("");
      bodyLines.push((isEn ? "Request: " : "Objet : ") + topicTitle);
      if (orgVal || nameVal) {
        bodyLines.push((isEn ? "Contact: " : "Contact : ") + [nameVal, orgVal].filter(Boolean).join(" — "));
      }
      if (emailVal) {
        bodyLines.push("E-mail : " + emailVal);
      }
      if (!parsedQuote) {
        bodyLines.push((isEn ? "Target fleet: " : "Parc cible : ") + nodesNum + " machines");
      }
      if (quoteSummaryText) {
        bodyLines.push("");
        bodyLines.push(quoteSummaryText);
      }
      if (notesVal) {
        bodyLines.push("");
        bodyLines.push(isEn ? "Context / Requirements:" : "Contexte / Précisions :");
        bodyLines.push(notesVal);
      }

      const fullBody = bodyLines.join("\n");
      if (previewField) previewField.value = fullBody;
      if (mailtoLink) {
        mailtoLink.setAttribute(
          "href",
          "mailto:contact@mortier.live?subject=" + encodeURIComponent(subject) + "&body=" + encodeURIComponent(fullBody)
        );
      }
    }

    topicCards.forEach(function (btn) {
      btn.addEventListener("click", function () {
        activeTopic = btn.getAttribute("data-contact-topic") || "trial";
        refreshContactOutput();
      });
    });

    [nameInput, orgInput, emailInput, nodesField, usersField, gwField, notesField].forEach(function (inp) {
      if (inp) inp.addEventListener("input", refreshContactOutput);
    });

    if (bannerCopyBtn) {
      bannerCopyBtn.addEventListener("click", function () {
        if (quoteSummaryText) copyToClipboard(quoteSummaryText, bannerCopyBtn);
      });
    }

    if (copyMsgBtn) {
      copyMsgBtn.addEventListener("click", function () {
        if (previewField) copyToClipboard(previewField.value, copyMsgBtn);
      });
    }

    refreshContactOutput();
  }
})();
