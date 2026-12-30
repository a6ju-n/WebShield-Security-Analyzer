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

    function runCheck() {
      var url = phishInput.value.trim();
      phishOut.hidden = false;
      phishOut.textContent = "Analysing…";
      phishBtn.disabled = true;
      fetch("/api/phishing-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url })
      })
        .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
        .then(function (res) {
          if (!res.ok) { phishOut.innerHTML = '<span class="field-error">' + esc(res.data.error) + "</span>"; return; }
          var d = res.data;
          var flagged = d.indicators.filter(function (i) { return i.status !== "pass"; });
          var html = '<strong>Risk: </strong><span class="badge ' + d.level.toLowerCase() + '">' + esc(d.level) +
                     "</span> <span class=\"muted\">indicator score " + d.score + "/100</span>";
          if (flagged.length) {
            html += "<ul>" + flagged.map(function (i) {
              return "<li><strong>" + esc(i.name) + ":</strong> " + esc(i.detail) + "</li>";
            }).join("") + "</ul>";
          } else {
            html += '<p class="muted">No suspicious indicators found.</p>';
          }
          phishOut.innerHTML = html + '<p class="hint">A low score does not guarantee that a link is safe.</p>';
        })
        .catch(function () { phishOut.innerHTML = '<span class="field-error">Request failed.</span>'; })
        .finally(function () { phishBtn.disabled = false; });
    }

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
