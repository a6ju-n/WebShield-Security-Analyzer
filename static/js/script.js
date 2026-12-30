(function () {
  "use strict";

  const showPassword = document.getElementById("showPassword");
  if (showPassword) {
    const password = document.getElementById("password");
    const confirmation = document.getElementById("confirm_password");
    showPassword.addEventListener("change", function () {
      password.type = showPassword.checked ? "text" : "password";
      if (confirmation) confirmation.type = password.type;
    });
    if (confirmation) {
      function validateMatch() {
        const mismatch = confirmation.value && confirmation.value !== password.value;
        confirmation.setCustomValidity(mismatch ? "Passwords do not match." : "");
      }
      password.addEventListener("input", validateMatch);
      confirmation.addEventListener("input", validateMatch);
    }
  }

  // Confirm before destructive forms
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.getAttribute("data-confirm"))) e.preventDefault();
    });
  });

  // Scan form: client-side validation + loading overlay
  var scanForm = document.getElementById("scanForm");
  if (scanForm) {
    var urlInput = document.getElementById("url");
    var errBox = document.getElementById("urlError");
    var consent = document.getElementById("consent");

    function showError(msg) { errBox.textContent = msg; errBox.hidden = false; }

    scanForm.addEventListener("submit", function (e) {
      errBox.hidden = true;
      var value = urlInput.value.trim();
      if (!value) { e.preventDefault(); return showError("Please enter a website URL."); }
      if (/\s/.test(value)) { e.preventDefault(); return showError("URL must not contain spaces."); }
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) && !/^https?:\/\//i.test(value)) {
        e.preventDefault(); return showError("Only http:// and https:// URLs are supported.");
      }
      if (!consent.checked) {
        e.preventDefault(); return showError("Please confirm you have permission to scan this website.");
      }
      document.getElementById("overlay").hidden = false;
      document.getElementById("scanBtn").disabled = true;
    });
  }

  // Quick phishing check (calls Flask route /api/phishing-check)
  var phishBtn = document.getElementById("phishBtn");
  if (phishBtn) {
    var phishInput = document.getElementById("phishUrl");
    var phishOut = document.getElementById("phishResult");

    function esc(s) {
      return String(s).replace(/[&<>"']/g, function (c) {
        return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
      });
    }

    function renderResult(d, url) {
      const flags = d.indicators.filter(i => i.status !== "pass");
      const hasModel = Number.isFinite(d.model_score);
      // Use the server decision before rounding. Older servers only send classification.
      const flagged = hasModel && (d.model_flagged ?? (d.classification === "Potential phishing"));
      const caution = !flagged && (d.level !== "Low" || d.domain_policy === "block");
      let host = d.hostname;
      if (!host) {
        try { host = new URL(url.includes("://") ? url : "http://" + url).hostname; }
        catch (_) { host = ""; }
      }
      const title = flagged ? "Potential phishing" : caution ? "Review this link" :
                    hasModel ? "Lower model risk" : "No strong rule warnings";
      const guidance = flagged ? "Avoid entering passwords or payment details. Open the service directly from a trusted bookmark." :
                       caution ? "Check the destination carefully before entering any personal information." :
                       "This text check cannot confirm that the website is safe.";
      const tone = flagged ? "alert" : caution ? "caution" : "neutral";
      let html = '<div class="verdict ' + tone + '"><strong>' + title + '</strong>';
      if (hasModel) {
        html += '<span>Model score <b>' + d.model_score.toFixed(2) + '/100</b></span>';
      }
      html += '</div>';
      if (hasModel) {
        html += '<progress max="100" value="' + d.model_score + '" aria-label="Model risk score"></progress>';
      }
      html += '<p class="advice">' + guidance + '</p>';
      if (host) html += '<p class="destination">Destination host <bdi>' + esc(host) + '</bdi></p>';
      if (d.domain_policy) html += '<p>Local policy: ' + esc(d.domain_policy) + '</p>';
      if (hasModel) {
        html += '<p class="hint">Experimental ' + esc(d.model_version) + ' &middot; ' +
          esc(d.processing_ms) + ' ms &middot; Risk score, not a probability</p>';
      } else {
        html += '<p class="hint">' + (d.fallback ? "Model unavailable. " : "") + 'Rule-based check only.</p>';
      }
      html += '<details class="rule-evidence"' + (caution || !hasModel ? ' open' : '') + '><summary>' +
              (hasModel ? "How this result was calculated" : "Rule details") + '</summary>';
      if (hasModel && Number.isFinite(d.threshold)) {
        html += '<p>The model flags scores at or above ' + (d.threshold * 100).toFixed(2) +
                '/100. The separate rules below do not change the model score.</p>';
      }
      if (hasModel && !flagged && caution) html += '<p>The model score is below the cutoff. Review the separate warnings above and below.</p>';
      if (flags.length) {
        html += '<ul>' + flags.map(i => '<li><strong>' + esc(i.name) + ':</strong> ' + esc(i.detail) + '</li>').join("") + '</ul>';
      } else {
        html += '<p>No individual rule matched.' + (flagged ? ' The model still flagged the URL pattern.' : '') + '</p>';
      }
      phishOut.innerHTML = html + '</details>';
    }

    function runCheck() {
      const url = phishInput.value.trim();
      phishOut.hidden = false;
      phishOut.innerHTML = '<span class="spinner" aria-hidden="true"></span> Checking URL text&hellip;';
      const feedback = document.getElementById("feedbackUrl");
      if (feedback) feedback.value = url.split(/[?#]/)[0].replace(/^(https?:\/\/)?[^/]*@/i, "$1");
      phishBtn.disabled = true;
      fetch("/api/phishing-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url })
      })
        .then(async function (response) {
          const data = await response.json();
          if (phishInput.value.trim() !== url) return;
          if (!response.ok) { phishOut.textContent = data.error || "Unable to check this URL."; return; }
          renderResult(data, url);
        })
        .catch(function () { phishOut.textContent = "Unable to check this URL. Please try again."; })
        .finally(function () { phishBtn.disabled = false; });
    }

    phishInput.addEventListener("input", function () { phishOut.hidden = true; });
    phishBtn.addEventListener("click", runCheck);
    phishInput.addEventListener("keydown", function (e) { if (e.key === "Enter") phishBtn.click(); });
  }

  // Report page: animate the score gauge
  var gauge = document.querySelector(".gauge[data-score]");
  if (gauge) {
    var target = parseInt(gauge.getAttribute("data-score"), 10);
    var label = gauge.querySelector("span");
    var start = null;
    function step(ts) {
      if (start === null) start = ts;
      var p = Math.min((ts - start) / 800, 1);
      var v = Math.round(target * p);
      gauge.style.setProperty("--score", v);
      label.textContent = v;
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }
})();
