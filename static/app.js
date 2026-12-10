/* =========================================================
   CryptoAir Unified Frontend (All 4 Modules; Government 5 pages + single-page Authentication System kept from v38)
   ========================================================= */

const CITIES = ["Cairo", "Dubai", "London", "Paris", "Istanbul", "New York", "Riyadh", "Rome"];
const VIEWS = ["viewAuth", "viewFlights", "viewGov", "viewCitizen", "viewGate", "viewGateTicket", "viewSteps", "viewAdmin"];

const ROLE_MENU = {
  guest: [
    { id: "flights", view: "viewFlights", label: "✈️ Flights" },
  ],
  passenger: [
    { id: "flights", view: "viewFlights", label: "✈️ Flights & My Trips" },
    { id: "gate", view: "viewGate", label: "🛂 Airport e-Gate" },
    { id: "steps", view: "viewSteps", label: "🪜 Steps" },
  ],
  government: [
    { id: "govDashboard", view: "viewGov", govPage: "govDashboard", label: "📊 Dashboard" },
    { id: "govIssue", view: "viewGov", govPage: "govIssue", label: "🛂 Issue passport" },
    { id: "govRegistry", view: "viewGov", govPage: "govRegistry", label: "📜 Registry" },
    { id: "govVerify", view: "viewGov", govPage: "govVerify", label: "🔍 Verify passport" },
    { id: "govKeys", view: "viewGov", govPage: "govKeys", label: "🔑 Signing keys" },
  ],
  officer: [
    { id: "admin", view: "viewAdmin", label: "🛡️ Airport Inspector" },
  ],
  admin: [
    { id: "flights", view: "viewFlights", label: "✈️ Flights" },
    {
      id: "govGroup",
      view: "viewGov",
      label: "🏛️ Government (5)",
      children: [
        { govPage: "govDashboard", label: "📊 Dashboard" },
        { govPage: "govIssue", label: "🛂 Issue passport" },
        { govPage: "govRegistry", label: "📜 Registry" },
        { govPage: "govVerify", label: "🔍 Verify passport" },
        { govPage: "govKeys", label: "🔑 Signing keys" },
      ],
    },
    {
      id: "citizenSingle",
      view: "viewCitizen",
      label: "🔐 Authentication System",
    },
    { id: "gate", view: "viewGate", label: "🛂 e-Gate" },
    { id: "steps", view: "viewSteps", label: "🪜 Steps" },
    { id: "admin", view: "viewAdmin", label: "🛡️ Admin Inspector" },
  ],
};

const THREAT_EXPLANATIONS = {
  BRUTE_FORCE_LOGIN: {
    why: "More than 10 consecutive failed login attempts were detected on this account. Automated credential-stuffing or brute-force password guessing attacks generate rapid repeated failures.",
    action: "Attempt was logged in SQLite, flagged as CRITICAL, and security officers were alerted.",
  },
  EXCESSIVE_GATE_ATTEMPTS: {
    why: "This passport attempted to cross the e-Gate more than 10 times. Repeated rapid probing indicates an attacker trying to bypass border controls.",
    action: "Gate activity was flagged as CRITICAL and recorded in the audit log.",
  },
  REUSED_KEY_REPLAY: {
    why: "This passport's cryptographic key/session was already consumed in a previous valid gate crossing. Reusing a consumed key/session is the signature of a Replay Attack.",
    action: "The e-Gate locked access immediately and blocked the replayed session.",
  },
  REVOKED_PASSPORT: {
    why: "This passport was officially revoked in the Government Registry. Presenting a revoked document at border control is a high-risk security violation.",
    action: "Access was denied immediately and border officers were alerted.",
  },
  FORGED_RSA_SIGNATURE: {
    why: "The passport has no valid Government RSA-PSS-SHA256 signature in the official registry or its fields were tampered with.",
    action: "Verification was aborted and the gate remained locked.",
  },
  IMPOSTOR_SCHNORR_FAIL: {
    why: "The Schnorr ZKP equation (g^s ≡ t·y^c mod p) failed, meaning the holder does not possess the matching secret key x.",
    action: "Access was denied and the border officer was notified.",
  },
  FAKE_AIRPORT_TERMINAL: {
    why: "The ElGamal digital signature on the challenge failed verification against the trusted airport public key.",
    action: "Citizen client aborted the handshake.",
  },
  EXPIRED_PASSPORT: {
    why: "The passport expiry date is in the past, violating border security policy.",
    action: "The e-Gate denied entry and directed the passenger to a border officer.",
  },
};

const state = {
  user: null,
  activeView: "viewFlights",
  govOpen: false,
  govPage: "govDashboard",
  records: [],
  alerts: [],
  passports: [],
  bookings: [],
  selectedRecordId: null,
  lastBooking: null,
  pollTimer: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(val) {
  return String(val ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function showToast(msg, isError = false) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.toggle("toast-error", isError);
  t.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => t.classList.add("hidden"), 3200);
}

async function apiRequest(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await res.json();
  if (!res.ok) {
    const err = new Error(data.error || "Request failed");
    err.payload = data;
    throw err;
  }
  return data;
}

// ---------- LEFT SIDEBAR NAVIGATION & RBAC ----------
function renderNav() {
  const role = state.user ? state.user.role : "guest";
  const items = ROLE_MENU[role] || ROLE_MENU.guest;

  $("sidebarNav").innerHTML = items
    .map((item, idx) => {
      if (item.children) {
        const isGroupOpen = state.govOpen;
        const subHtml = isGroupOpen
          ? `<div class="snav-sublist">` +
            item.children
              .map((sub) => {
                const subActive = state.govPage === sub.govPage;
                return `<button class="snav-subitem ${subActive ? "active" : ""}" data-gov-page="${sub.govPage}" type="button">${sub.label}</button>`;
              })
              .join("") +
            `</div>`
          : "";
        return `
          <div>
            <button class="snav-item ${isGroupOpen ? "group-open" : ""}" data-idx="${idx}" type="button">
              <span>${item.label}</span>
              <span>${isGroupOpen ? "▾" : "▸"}</span>
            </button>
            ${subHtml}
          </div>
        `;
      }

      const isActive = item.govPage
        ? state.activeView === "viewGov" && state.govPage === item.govPage
        : state.activeView === item.view;
      return `<button class="snav-item ${isActive ? "active" : ""}" data-idx="${idx}" type="button"><span>${item.label}</span></button>`;
    })
    .join("");

  document.querySelectorAll("#sidebarNav .snav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = items[parseInt(btn.dataset.idx, 10)];
      if (item.children) {
        state.govOpen = !state.govOpen;
        if (state.govOpen) {
          switchView("viewGov");
          switchGovSubPage(state.govPage || "govDashboard");
        } else {
          renderNav();
        }
      } else if (item.govPage) {
        switchView("viewGov");
        switchGovSubPage(item.govPage);
      } else {
        switchView(item.view);
      }
    });
  });

  document.querySelectorAll("#sidebarNav .snav-subitem").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.dataset.govPage) {
        switchGovSubPage(btn.dataset.govPage);
      }
    });
  });

  const isLoggedIn = Boolean(state.user);
  $("guestActions").classList.toggle("hidden", isLoggedIn);
  $("userActions").classList.toggle("hidden", !isLoggedIn);

  const canSeeAlerts = isLoggedIn && (role === "admin" || role === "officer");
  $("notifWrapper").classList.toggle("hidden", !canSeeAlerts);

  const showFooter = isLoggedIn && (role === "admin" || role === "government" || role === "officer");
  $("sidebarServiceFooter").classList.toggle("hidden", !showFooter);

  if (isLoggedIn) {
    $("currentUserName").textContent = state.user.full_name;
    const pill = $("currentUserRolePill");
    pill.textContent = role.toUpperCase();
    pill.className = `pill ${role === "admin" || role === "officer" ? "pill-coral" : "pill-aqua"}`;
  }
}

function switchView(viewId) {
  state.activeView = viewId;
  if (viewId === "viewAuth") {
    $("appShell").classList.add("hidden");
    $("viewAuth").classList.remove("hidden");
    return;
  }

  $("viewAuth").classList.add("hidden");
  $("appShell").classList.remove("hidden");
  ["viewFlights", "viewGov", "viewCitizen", "viewGate", "viewGateTicket", "viewSteps", "viewAdmin"].forEach((v) =>
    $(v).classList.toggle("hidden", v !== viewId)
  );
  renderNav();
  window.scrollTo(0, 0);
  const mainPane = document.querySelector(".app-main");
  if (mainPane) mainPane.scrollTop = 0;

  if (viewId === "viewFlights") loadMyTrips();
  if (viewId === "viewGov") loadGovData();
  if (viewId === "viewCitizen") initSingleCitizenView();
  if (viewId === "viewSteps") loadStepsView();
  if (viewId === "viewAdmin") {
    loadAirportKeys();
    loadLogsFromDB();
    loadAlertsFromDB();
  }
}

function openAuth(mode = "login") {
  switchView("viewAuth");
  const isReg = mode === "register";
  $("authTabLogin").classList.toggle("active", !isReg);
  $("authTabRegister").classList.toggle("active", isReg);
  $("loginForm").classList.toggle("hidden", isReg);
  $("registerForm").classList.toggle("hidden", !isReg);
  $("loginSecurityAlert").classList.add("hidden");
}

function onAuthenticated(user) {
  state.user = user;
  if (user.role === "admin" || user.role === "officer") {
    loadAlertsFromDB();
    startAutoSync();
  } else {
    stopAutoSync();
  }

  if (user.role === "government") {
    switchView("viewGov");
    switchGovSubPage("govDashboard");
  } else if (user.role === "officer" || user.role === "admin") {
    switchView("viewAdmin");
  } else {
    switchView("viewFlights");
  }
}

function signOut() {
  stopAutoSync();
  state.user = null;
  state.selectedRecordId = null;
  $("notifDropdown").classList.add("hidden");
  $("alertModal").classList.add("hidden");
  $("loginForm").reset();
  $("registerForm").reset();
  $("myTripsSection").classList.add("hidden");
  $("bookingConfirmCard").classList.add("hidden");
  showToast("Signed out.");
  switchView("viewFlights");
}

function startAutoSync() {
  stopAutoSync();
  state.pollTimer = setInterval(() => {
    if (state.user && (state.user.role === "admin" || state.user.role === "officer")) {
      loadAlertsFromDB();
      if (state.activeView === "viewAdmin") loadLogsFromDB();
    }
  }, 4000);
}
function stopAutoSync() {
  if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
}

// ---------- AUTH EVENTS ----------
$("brandLogo").addEventListener("click", () => {
  if (!state.user) switchView("viewFlights");
  else switchView((ROLE_MENU[state.user.role] || ROLE_MENU.guest)[0].view);
});
$("btnBackToPortal").addEventListener("click", () => switchView("viewFlights"));
$("btnNavSignIn").addEventListener("click", () => openAuth("login"));
$("btnNavSignUp").addEventListener("click", () => openAuth("register"));
$("btnSignOut").addEventListener("click", signOut);
$("authTabLogin").addEventListener("click", () => openAuth("login"));
$("authTabRegister").addEventListener("click", () => openAuth("register"));

document.querySelectorAll(".pw-toggle").forEach((btn) => {
  btn.addEventListener("click", () => {
    const inp = $(btn.dataset.target);
    const hidden = inp.type === "password";
    inp.type = hidden ? "text" : "password";
    btn.textContent = hidden ? "Hide" : "Show";
  });
});

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("errLoginEmail").textContent = "";
  $("errLoginPassword").textContent = "";
  const email = $("loginEmail").value.trim();
  const password = $("loginPassword").value;
  if (!email.includes("@")) { $("errLoginEmail").textContent = "Enter a valid email."; return; }
  if (password.length < 4) { $("errLoginPassword").textContent = "Enter your password."; return; }

  try {
    const data = await apiRequest("/api/login", { method: "POST", body: JSON.stringify({ email, password }) });
    showToast(`Welcome, ${data.user.full_name} (${data.user.role.toUpperCase()})!`);
    onAuthenticated(data.user);
  } catch (err) {
    $("errLoginPassword").textContent = err.message;
    if (err.payload && err.payload.security_alert) {
      $("loginSecurityAlert").textContent = "🚨 " + err.payload.security_alert;
      $("loginSecurityAlert").classList.remove("hidden");
      showToast("SECURITY ALERT: Too many failed login attempts (>10)!", true);
    } else {
      showToast(err.message, true);
    }
  }
});

$("registerForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  ["errRegName", "errRegNationality", "errRegEmail", "errRegPassport", "errRegPassword", "errRegConfirm"]
    .forEach((k) => ($(k).textContent = ""));

  const full_name = $("regName").value.trim();
  const nationality = $("regNationality").value.trim() || "Egyptian";
  const email = $("regEmail").value.trim();
  const passport_number = $("regPassport").value.trim().toUpperCase();
  const password = $("regPassword").value;
  const confirm = $("regConfirm").value;

  let ok = true;
  if (full_name.length < 3) { $("errRegName").textContent = "Min 3 characters."; ok = false; }
  if (!email.includes("@")) { $("errRegEmail").textContent = "Invalid email."; ok = false; }
  if (password.length < 6) { $("errRegPassword").textContent = "Min 6 characters."; ok = false; }
  if (password !== confirm) { $("errRegConfirm").textContent = "Passwords do not match."; ok = false; }
  if (!ok) return;

  try {
    const data = await apiRequest("/api/register", {
      method: "POST",
      body: JSON.stringify({ full_name, nationality, email, passport_number, password }),
    });
    showToast("Welcome to CryptoAir! Account created.");
    onAuthenticated(data.user);
  } catch (err) {
    $("errRegEmail").textContent = err.message;
    showToast(err.message, true);
  }
});

// ---------- MEMBER 4: FLIGHTS & BOOKINGS ----------
function initFlightControls() {
  const fromSel = $("searchFrom");
  const toSel = $("searchTo");
  fromSel.innerHTML = CITIES.map((c) => `<option ${c === "Cairo" ? "selected" : ""}>${c}</option>`).join("");
  toSel.innerHTML = CITIES.map((c) => `<option ${c === "London" ? "selected" : ""}>${c}</option>`).join("");
  $("searchDate").value = new Date(Date.now() + 864e5 * 7).toISOString().slice(0, 10);

  const popular = ["Dubai", "London", "Paris", "Istanbul", "New York", "Rome"];
  $("destGrid").innerHTML = popular
    .map((c) => `<button class="dest-tile" data-to="${c}" type="button"><span>Direct from Cairo</span><strong>${c}</strong></button>`)
    .join("");
  document.querySelectorAll(".dest-tile").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("searchFrom").value = "Cairo";
      $("searchTo").value = btn.dataset.to;
      runFlightSearch();
    });
  });
}

function generateFlights(from, to) {
  const seed = [...(from + to)].reduce((a, c) => a + c.charCodeAt(0), 0);
  const base = 110 + (seed % 240);
  return [
    ["06:15", "09:05", 1],
    ["11:40", "14:50", 1.25],
    ["16:30", "19:20", 0.9],
    ["21:10", "00:15", 1.4],
  ].map((t, i) => ({
    flight_id: "CP " + (100 + ((seed + i * 37) % 890)),
    dep_time: t[0],
    arr_time: t[1],
    price: Math.round((base * t[2]) / 5) * 5,
    dur: `${2 + ((seed + i) % 5)}h ${(i * 15) % 60}m`,
  }));
}

function runFlightSearch() {
  const from_city = $("searchFrom").value;
  const to_city = $("searchTo").value;
  const depart_date = $("searchDate").value;
  const pax = parseInt($("searchPax").value, 10) || 1;
  if (from_city === to_city) { showToast("Choose two different cities.", true); return; }

  const flights = generateFlights(from_city, to_city);
  $("flightResultsTitle").textContent = `${from_city} → ${to_city} (${depart_date})`;
  $("flightResultsList").innerHTML = flights
    .map(
      (f, i) => `<div class="flight-row">
        <div><div class="flight-time">${f.dep_time}</div><span class="muted-text">${from_city}</span></div>
        <div class="flight-mid">${f.dur}<br><strong>${f.flight_id}</strong></div>
        <div><div class="flight-time">${f.arr_time}</div><span class="muted-text">${to_city}</span></div>
        <div>
          <div class="flight-price">$${f.price * pax}</div>
          <button class="btn btn-coral btn-sm book-flight-btn" data-idx="${i}" type="button">Book Flight</button>
        </div>
      </div>`
    )
    .join("");
  $("flightResultsSection").classList.remove("hidden");

  document.querySelectorAll(".book-flight-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!state.user) {
        showToast("Please Sign In or Create Account to book a flight.", true);
        openAuth("login");
        return;
      }
      const f = flights[parseInt(btn.dataset.idx, 10)];
      try {
        const res = await apiRequest("/api/bookings", {
          method: "POST",
          body: JSON.stringify({
            user_email: state.user.email,
            passenger_name: state.user.full_name,
            from_city, to_city,
            flight_id: f.flight_id,
            depart_date, dep_time: f.dep_time, arr_time: f.arr_time,
            pax, total_price: f.price * pax,
          }),
        });
        state.lastBooking = res.booking;
        renderBookingConfirm(res.booking);
        loadMyTrips();
        showToast(`Flight ${f.flight_id} booked! Ref: ${res.booking.ref}`);
      } catch (err) {
        showToast(err.message, true);
      }
    });
  });
}

function renderBookingConfirm(b) {
  $("boardingPassBox").innerHTML = `
    <div><span class="b-label">PASSENGER</span><strong>${b.passenger_name}</strong></div>
    <div><span class="b-label">ROUTE</span><strong>${b.from_city} → ${b.to_city}</strong></div>
    <div><span class="b-label">FLIGHT</span><strong>${b.flight_id}</strong></div>
    <div><span class="b-label">DATE &amp; TIME</span><strong>${b.depart_date} • ${b.dep_time}</strong></div>
    <div><span class="b-label">BOOKING REF</span><strong>${b.ref}</strong></div>
    <div><span class="b-label">TOTAL PAID</span><strong>$${b.total_price} (${b.pax} pax)</strong></div>
  `;
  $("bookingConfirmCard").classList.remove("hidden");
  $("bookingConfirmCard").scrollIntoView({ behavior: "smooth", block: "center" });
}

$("flightSearchForm").addEventListener("submit", (e) => { e.preventDefault(); runFlightSearch(); });
$("btnGoToGateFromBooking").addEventListener("click", () => {
  switchView("viewGate");
  autoFillGateForm();
});

async function loadMyTrips() {
  if (!state.user) { $("myTripsSection").classList.add("hidden"); return; }
  try {
    const url = state.user.role === "admin" ? "/api/bookings" : `/api/bookings?email=${encodeURIComponent(state.user.email)}`;
    const data = await apiRequest(url);
    state.bookings = data.bookings || [];
    $("myTripsSection").classList.remove("hidden");
    if (state.bookings.length === 0) {
      $("myTripsList").innerHTML = '<div class="empty-box">No flights booked yet. Search above to book one!</div>';
      return;
    }
    $("myTripsList").innerHTML = state.bookings
      .map(
        (b) => `<div class="flight-row">
          <div><div class="flight-time">${b.from_city} → ${b.to_city}</div><span class="muted-text">${b.depart_date} • ${b.dep_time} (${b.passenger_name})</span></div>
          <div class="flight-mid"><strong>${b.flight_id}</strong></div>
          <div><span class="b-label">REF</span><strong>${b.ref}</strong></div>
          <div class="flight-price">$${b.total_price}</div>
        </div>`
      )
      .join("");
  } catch (err) {
    console.error(err);
  }
}

// ---------- GOVERNMENT AUTHORITY ----------
const GOV_PAGES = ["govDashboard", "govIssue", "govRegistry", "govVerify", "govKeys"];
function switchGovSubPage(pageId) {
  state.govPage = pageId;
  GOV_PAGES.forEach((p) => $(p)?.classList.toggle("hidden", p !== pageId));
  renderNav();
  if (pageId === "govRegistry") renderGovRegistry();
  if (pageId === "govDashboard") renderGovRecent();
  if (pageId === "govKeys") loadGovKeys();
}
window.switchGovSubPage = switchGovSubPage;

function renderGovRegistry() {
  const tbody = $("govRegistryBody") || document.querySelector("#govRegistry tbody");
  if (!tbody) return;

  const q = ($("govRegistrySearch")?.value || "").trim().toLowerCase();
  const rows = (state.passports || []).filter((p) => {
    if (!q) return true;
    return (
      String(p.passport_number || "").toLowerCase().includes(q) ||
      String(p.full_name || "").toLowerCase().includes(q) ||
      String(p.user_email || "").toLowerCase().includes(q) ||
      String(p.nationality || "").toLowerCase().includes(q)
    );
  });

  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-td">No passports in registry yet.</td></tr>';
    return;
  }

  tbody.innerHTML = rows
    .map((p, idx) => {
      const active = p.status !== "Revoked";
      const pillCls = active ? "pill-aqua" : "pill-coral";
      const holderSub = p.user_email ? ` <span class="mono-muted">(${escapeHtml(p.user_email)})</span>` : "";
      return `<tr data-reg-idx="${idx}" data-pnum="${escapeHtml(p.passport_number)}">
        <td><strong>${escapeHtml(p.passport_number)}</strong></td>
        <td>${escapeHtml(p.full_name)}${holderSub}</td>
        <td>${escapeHtml(p.nationality)}</td>
        <td>${escapeHtml(p.issue_date || "--")}</td>
        <td>${escapeHtml(p.expiry_date || "--")}</td>
        <td><span class="pill ${pillCls}">${escapeHtml(p.status || "Active")}</span></td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll("tr[data-reg-idx]").forEach((tr) => {
    tr.addEventListener("click", () => {
      const item = rows[parseInt(tr.dataset.regIdx, 10)];
      if (item) selectGovPassport(item.passport_number);
    });
    if (tr.dataset.pnum === state.govSelected) tr.classList.add("row-selected");
  });
}

async function loadGovData() {
  try {
    const [kData, pData] = await Promise.all([apiRequest("/api/gov/keys"), apiRequest("/api/gov/passports")]);
    state.passports = pData.passports || [];
    if ($("mGovTotal")) $("mGovTotal").textContent = state.passports.length;
    if ($("mGovActive")) $("mGovActive").textContent = state.passports.filter((r) => r.status !== "Revoked").length;
    if ($("mGovRevoked")) $("mGovRevoked").textContent = state.passports.filter((r) => r.status === "Revoked").length;
    if ($("sidebarFooterMeta") && kData.active_key_id) {
      $("sidebarFooterMeta").textContent = `RSA Key: ${kData.active_key_id}`;
    }
    renderGovRegistry();
    renderGovRecent();
    renderGovKeys(kData);
  } catch {
    // ignore
  }
}

$("govRegistrySearch")?.addEventListener("input", renderGovRegistry);

async function syncGovKeyFromEmail(forceOverwrite = false) {
  const email = ($("govUserEmail")?.value || "").trim();
  if (!email.includes("@")) return;
  try {
    const data = await apiRequest(`/api/citizen/passport?email=${encodeURIComponent(email)}`);
    const y = data.schnorr?.y;
    if (y && String(y) !== "Infinity" && $("govHolderKey")) {
      if (forceOverwrite || !$("govHolderKey").value.trim()) {
        $("govHolderKey").value = String(y);
      }
    }
  } catch {
    // ignore if citizen has no synced key yet
  }
}

$("govUserEmail")?.addEventListener("input", () => syncGovKeyFromEmail(false));
$("govUserEmail")?.addEventListener("change", () => syncGovKeyFromEmail(true));

$("govIssueForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = e.submitter || $("govIssueForm").querySelector("button[type='submit']");

  const payload = {
    full_name: $("govFullName")?.value.trim() || "",
    issuer_id: $("govIssuerId")?.value.trim() || "",
    nationality: $("govNationality")?.value.trim() || "",
    issue_date: $("govIssueDate")?.value || "",
    passport_number: $("govPassportNum")?.value.trim() || "",
    expiry_date: $("govExpiryDate")?.value || "",
    dob: $("govDob")?.value || "",
    user_email: $("govUserEmail")?.value.trim() || "",
    holder_public_key: $("govHolderKey")?.value.trim() || "",
    use_synced_key: Boolean($("govTempKeyCheck")?.checked),
    actor_email: state.user?.email || "",
    actor_role: state.user?.role || "",
  };

  const missing = [];
  if (!payload.full_name) missing.push("Full name");
  if (!payload.nationality) missing.push("Nationality");
  if (!payload.passport_number) missing.push("Passport number");
  if (!payload.issue_date) missing.push("Issue date");
  if (!payload.expiry_date) missing.push("Expiry date");
  if (missing.length) {
    showToast(`Please fill in: ${missing.join(", ")}`, true);
    return;
  }
  if (payload.expiry_date <= payload.issue_date) {
    showToast("Expiry date must be after the issue date.", true);
    return;
  }

  if (submitBtn) submitBtn.disabled = true;
  try {
    if (payload.user_email && !payload.holder_public_key && payload.use_synced_key) {
      await syncGovKeyFromEmail(false);
      payload.holder_public_key = $("govHolderKey")?.value.trim() || "";
    }
    const res = await apiRequest("/api/gov/issue", {
      method: "POST",
      body: JSON.stringify(payload),
    });

    state.lastIssued = res.passport || null;
    if (res.passport?.holder_public_key && $("govHolderKey")) {
      $("govHolderKey").value = String(res.passport.holder_public_key);
    }
    if (state.lastIssued) {
      $("govIssuedSummary").innerHTML = passSummaryHtml(state.lastIssued);
      $("govIssuedResultCard").classList.remove("hidden");
      $("govIssuedResultCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
    showToast(`Passport issued: ${res.passport?.passport_number || payload.passport_number}`);
    await loadGovData();
  } catch (err) {
    showToast(err.message, true);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
});

function downloadTextFile(filename, text, mime = "application/json") {
  const blob = new Blob([text], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

// ---------- GOVERNMENT: shared helpers ----------
function downloadPassportFile(p) {
  if (!p || !p.envelope) {
    showToast("No passport file available to download.", true);
    return;
  }
  downloadTextFile(`passport-${p.passport_number}.json`, JSON.stringify(p.envelope, null, 2));
}

function passCell(label, value) {
  return `<div><span class="b-label">${escapeHtml(label)}</span><strong>${escapeHtml(value || "--")}</strong></div>`;
}

function passSummaryHtml(p) {
  return [
    passCell("PASSPORT NO.", p.passport_number),
    passCell("HOLDER", p.full_name),
    passCell("NATIONALITY", p.nationality),
    passCell("DATE OF BIRTH", p.date_of_birth),
    passCell("ISSUED", p.issue_date),
    passCell("EXPIRES", p.expiry_date),
    passCell("STATUS", p.status || "Active"),
    passCell("SIGNING KEY", p.key_id),
    passCell("LINKED ACCOUNT", p.user_email || "None"),
  ].join("");
}

// ---------- GOVERNMENT: dashboard recent activity ----------
function renderGovRecent() {
  const tbody = $("govRecentBody");
  if (!tbody) return;
  const events = [];
  (state.passports || []).forEach((p) => {
    events.push({ time: p.issued_at || "", action: "Issued", p });
    if (p.status === "Revoked" && p.revoked_at) events.push({ time: p.revoked_at, action: "Revoked", p });
  });
  events.sort((a, b) => String(b.time).localeCompare(String(a.time)));
  const rows = events.slice(0, 8);
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="empty-td">No activity yet.</td></tr>';
    return;
  }
  tbody.innerHTML = rows
    .map(
      (e) => `<tr>
        <td>${escapeHtml(e.time || "--")}</td>
        <td><span class="pill ${e.action === "Revoked" ? "pill-coral" : "pill-aqua"}">${e.action}</span></td>
        <td><strong>${escapeHtml(e.p.passport_number)}</strong></td>
        <td>${escapeHtml(e.p.full_name)}</td>
      </tr>`
    )
    .join("");
}

// ---------- GOVERNMENT: registry (select / download / revoke) ----------
function selectGovPassport(pnum) {
  state.govSelected = pnum;
  const p = (state.passports || []).find((x) => x.passport_number === pnum);
  const panel = $("govManagePanel");
  if (!panel) return;
  document.querySelectorAll("#govRegistryBody tr[data-pnum]").forEach((tr) =>
    tr.classList.toggle("row-selected", tr.dataset.pnum === pnum)
  );
  if (!p) {
    panel.classList.add("hidden");
    return;
  }
  panel.classList.remove("hidden");
  $("govManageCard").innerHTML = passSummaryHtml(p);
  const revoked = p.status === "Revoked";
  $("govRevokeControls").classList.toggle("hidden", revoked);
  const note = $("govRevokedNote");
  note.classList.toggle("hidden", !revoked);
  note.textContent = revoked ? `This passport was revoked${p.revoked_at ? " on " + p.revoked_at : ""}.` : "";
  $("govConfirmRevoke").checked = false;
  $("btnGovRevoke").disabled = true;
}

$("govConfirmRevoke")?.addEventListener("change", (e) => {
  $("btnGovRevoke").disabled = !e.target.checked;
});

$("btnGovRevoke")?.addEventListener("click", async () => {
  const pnum = state.govSelected;
  if (!pnum) return;
  const btn = $("btnGovRevoke");
  btn.disabled = true;
  try {
    await apiRequest("/api/gov/revoke", { method: "POST", body: JSON.stringify({ passport_number: pnum }) });
    showToast(`Passport ${pnum} revoked.`);
    await loadGovData();
    selectGovPassport(pnum);
  } catch (err) {
    showToast(err.message, true);
    btn.disabled = !$("govConfirmRevoke").checked;
  }
});

$("btnManageDownloadPassport")?.addEventListener("click", () =>
  downloadPassportFile((state.passports || []).find((x) => x.passport_number === state.govSelected))
);
$("btnDownloadIssuedPassport")?.addEventListener("click", () => downloadPassportFile(state.lastIssued));

// ---------- GOVERNMENT: verify a passport file ----------
function parsePassportText(text) {
  const t = String(text || "").trim();
  if (!t) throw new Error("Upload a passport file or paste its contents first.");
  try {
    return JSON.parse(t);
  } catch {
    /* fall through: file may wrap the JSON (e.g. .html) */
  }
  const i = t.indexOf("{");
  const j = t.lastIndexOf("}");
  if (i >= 0 && j > i) {
    try {
      return JSON.parse(t.slice(i, j + 1));
    } catch {
      /* fall through */
    }
  }
  throw new Error("This is not a valid passport file.");
}

$("govVerifyFileInput")?.addEventListener("change", async (e) => {
  const f = e.target.files && e.target.files[0];
  if (!f) return;
  try {
    $("govVerifyTextarea").value = await f.text();
    showToast(`Loaded ${f.name}`);
  } catch {
    showToast("Could not read that file.", true);
  }
  e.target.value = "";
});

$("btnGovVerify")?.addEventListener("click", async () => {
  const btn = $("btnGovVerify");
  let envelope;
  try {
    envelope = parsePassportText($("govVerifyTextarea").value);
  } catch (err) {
    showToast(err.message, true);
    return;
  }
  btn.disabled = true;
  try {
    const res = await apiRequest("/api/gov/verify", { method: "POST", body: JSON.stringify({ envelope }) });
    $("govVerifyOutput").classList.remove("hidden");
    const verdict = $("govVerifyVerdict");
    verdict.className = `gate-result-banner ${res.all_ok ? "banner-pass" : "banner-fail"}`;
    verdict.textContent = res.all_ok ? "✅ Passport is genuine and valid" : "❌ Passport failed verification";
    $("govVerifyChecklist").innerHTML = (res.checks || [])
      .map(
        (c) => `<div class="insp-row"><span><strong>${escapeHtml(c.name)}:</strong> ${escapeHtml(c.desc)}</span><span class="pill ${c.ok ? "pill-aqua" : "pill-coral"}">${c.ok ? "PASS" : "FAIL"}</span></div>`
      )
      .join("");
  } catch (err) {
    showToast(err.message || "Verification failed.", true);
  } finally {
    btn.disabled = false;
  }
});

// ---------- GOVERNMENT: signing keys (list / download .pem / rotate) ----------
function renderGovKeys(k) {
  if (!k) return;
  state.govKeys = k;
  const keys = k.keys || [];
  const sum = $("govKeyDropdownSummary");
  if (sum) {
    sum.textContent = `Active key ${k.active_key_id || "—"} · ${k.strength || "RSA"} · ${keys.length} key${keys.length === 1 ? "" : "s"} on record`;
  }
  const list = $("govKeyDropdownList");
  if (list) {
    list.innerHTML = keys.length
      ? keys
          .map((x) => {
            const active = x.status === "Active";
            const bits = [`Created ${x.created || "--"}`];
            if (x.retired) bits.push(`Retired ${x.retired}`);
            bits.push(`${x.passports_signed || 0} passport${x.passports_signed === 1 ? "" : "s"} signed`);
            return `<div class="key-row">
              <div><strong class="mono-muted" style="color:var(--light)">${escapeHtml(x.key_id)}</strong>
              <span class="pill ${active ? "pill-aqua" : "pill-coral"}">${escapeHtml(x.status)}</span></div>
              <div class="muted-text">${escapeHtml(bits.join(" · "))}</div>
            </div>`;
          })
          .join("")
      : '<div class="muted-text">No keys on record yet.</div>';
  }
  const sel = $("govDownloadKeySelect");
  if (sel) {
    const prev = sel.value;
    sel.innerHTML = keys
      .map((x) => `<option value="${escapeHtml(x.key_id)}">${escapeHtml(x.key_id)} — ${escapeHtml(x.status)}</option>`)
      .join("");
    sel.value = keys.some((x) => x.key_id === prev) ? prev : k.active_key_id || (keys[0] && keys[0].key_id) || "";
  }
  if ($("sidebarFooterMeta") && k.active_key_id) {
    $("sidebarFooterMeta").textContent = `RSA Key: ${k.active_key_id}`;
  }
}

async function loadGovKeys() {
  try {
    renderGovKeys(await apiRequest("/api/gov/keys"));
  } catch (err) {
    showToast(`Could not load signing keys: ${err.message}`, true);
  }
}

$("btnDownloadPemKey")?.addEventListener("click", () => {
  const id = $("govDownloadKeySelect")?.value;
  const key = ((state.govKeys && state.govKeys.keys) || []).find((x) => x.key_id === id);
  if (!key || !key.public_pem) {
    showToast("Select a key to download first.", true);
    return;
  }
  downloadTextFile(`verification-key-${key.key_id}.pem`, key.public_pem, "application/x-pem-file");
});

$("govConfirmRotate")?.addEventListener("change", (e) => {
  $("btnGovRotateKey").disabled = !e.target.checked;
});

$("btnGovRotateKey")?.addEventListener("click", async () => {
  const btn = $("btnGovRotateKey");
  btn.disabled = true;
  try {
    const k = await apiRequest("/api/gov/rotate", { method: "POST", body: "{}" });
    renderGovKeys(k);
    $("govConfirmRotate").checked = false;
    showToast(`New signing key is active: ${k.active_key_id}`);
  } catch (err) {
    showToast(err.message || "Could not rotate the key.", true);
    btn.disabled = !$("govConfirmRotate").checked;
  }
});

// ---------- SINGLE UNIFIED CITIZEN ZKP CONTROLLER ----------
const cpRaw = {
  publicKey: "",
  commitment: "",
  challenge: "",
  response: "",
};

function cpShort(val) {
  const s = String(val || "");
  if (!s || s === "--") return "--";
  if (s.length <= 16) return s;
  return `${s.slice(0, 6)}...${s.slice(-6)}`;
}

function cpLog(text, cls = "log-info") {
  const box = $("citizenProtocolLog");
  if (!box) return;
  const div = document.createElement("div");
  div.className = cls;
  div.textContent = text;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function cpResolveEmail() {
  const raw = ($("citizenNameInput")?.value || "").trim().toLowerCase();
  if (!raw) return "";
  if (raw.includes("@")) return raw;
  const first = raw.split(/\s+/)[0];
  const map = {
    nadia: "nadia@mail.com",
    omar: "omar@mail.com",
    karim: "karim@mail.com",
    salma: "salma@mail.com",
    mona: "gov@egate.gov",
    tarek: "officer@egate.gov",
    reman: "reman@egate.gov",
    admin: "admin@egate.gov",
  };
  return map[first] || "";
}

async function initSingleCitizenView() {
  try {
    const email = cpResolveEmail();
    const qs = email ? `?email=${encodeURIComponent(email)}` : "";
    const data = await apiRequest(`/api/citizen/passport${qs}`);
    const y = data.schnorr?.y;
    if (y && String(y) !== "Infinity") {
      cpRaw.publicKey = String(y);
      if ($("citizenPubKeyDisplay")) $("citizenPubKeyDisplay").textContent = cpShort(y);
    }
  } catch {
    // keep current display
  }
}

async function onCitizenGenerateKeys() {
  const btn = $("btnCitizenGenKeys");
  if (btn) btn.disabled = true;
  try {
    const email = cpResolveEmail();
    const data = await apiRequest("/api/citizen/keypair", {
      method: "POST",
      body: JSON.stringify({ email }),
    });
    const pub = String(data.public_key);
    cpRaw.publicKey = pub;
    if ($("citizenPubKeyDisplay")) $("citizenPubKeyDisplay").textContent = cpShort(pub);

    const banner = $("citizenStatusBanner");
    if (banner) banner.classList.remove("granted", "denied");
    if ($("citizenAuthTitle")) $("citizenAuthTitle").textContent = "Keys Generated";
    if ($("citizenAuthSub")) {
      $("citizenAuthSub").textContent =
        "Public key synced automatically to SQLite for Government pass issuance and Airport verification.";
    }

    cpLog("[01] Generated Schnorr keypair (x, y).", "log-info");
    cpLog(`[02] Public key: ${cpShort(pub)}`, "log-info");
    cpLog("[03] Private key remains hidden.", "log-info");
    showToast("Schnorr keypair generated and synced.");
  } catch (err) {
    cpLog(`[ERROR] ${err.message}`, "log-warn");
    showToast(err.message, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function onCitizenRunAuth(impostor) {
  const authBtn = $("btnCitizenAuth");
  const atkBtn = $("btnCitizenImpostor");
  if (authBtn) authBtn.disabled = true;
  if (atkBtn) atkBtn.disabled = true;

  try {
    const email = cpResolveEmail();
    const data = await apiRequest("/api/citizen/prove", {
      method: "POST",
      body: JSON.stringify({ email, impostor }),
    });

    const pub = String(data.public_y);
    const t = String(data.commitment_t);
    const c = String(data.challenge_c);
    const s = String(data.response_s);

    cpRaw.publicKey = pub;
    cpRaw.commitment = t;
    cpRaw.challenge = c;
    cpRaw.response = s;

    if ($("citizenPubKeyDisplay")) $("citizenPubKeyDisplay").textContent = cpShort(pub);
    if ($("citizenCommitmentDisplay")) $("citizenCommitmentDisplay").textContent = cpShort(t);
    if ($("citizenChallengeDisplay")) $("citizenChallengeDisplay").textContent = cpShort(c);
    if ($("citizenResponseDisplay")) $("citizenResponseDisplay").textContent = cpShort(s);

    cpLog("[SYSTEM] Starting authentication.", "log-dim");
    if (impostor) {
      cpLog("[WARNING] Simulating incorrect private key.", "log-warn");
    }
    cpLog(`[01] Commitment: ${cpShort(t)}`, "log-info");
    cpLog(`[02] Challenge: ${cpShort(c)}`, "log-info");
    cpLog(`[03] Response: ${cpShort(s)}`, "log-info");

    const banner = $("citizenStatusBanner");
    if (data.valid) {
      if (banner) {
        banner.classList.remove("denied");
        banner.classList.add("granted");
      }
      if ($("citizenAuthTitle")) $("citizenAuthTitle").textContent = "ACCESS GRANTED";
      if ($("citizenAuthSub")) $("citizenAuthSub").textContent = "Zero-Knowledge Proof verified successfully.";
      cpLog("[04] Verification successful.", "log-ok");
      cpLog("[SUCCESS] Identity authenticated.", "log-ok");
    } else {
      if (banner) {
        banner.classList.remove("granted");
        banner.classList.add("denied");
      }
      if ($("citizenAuthTitle")) $("citizenAuthTitle").textContent = "ACCESS DENIED";
      if ($("citizenAuthSub")) $("citizenAuthSub").textContent = "Invalid proof. Private key ownership not verified.";
      cpLog("[04] Verification failed.", "log-warn");
      cpLog("[SECURITY] Unauthorized access rejected.", "log-warn");
    }
  } catch (err) {
    cpLog(`[ERROR] ${err.message}`, "log-warn");
    showToast(err.message, true);
  } finally {
    if (authBtn) authBtn.disabled = false;
    if (atkBtn) atkBtn.disabled = false;
  }
}

$("btnCitizenGenKeys")?.addEventListener("click", onCitizenGenerateKeys);
$("btnCitizenAuth")?.addEventListener("click", () => onCitizenRunAuth(false));
$("btnCitizenImpostor")?.addEventListener("click", () => onCitizenRunAuth(true));

document.querySelectorAll(".cp-btn-view").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.dataset.cpTarget;
    const val = cpRaw[key];
    if (!val) return;
    const titles = {
      publicKey: "Public Key (y)",
      commitment: "Commitment (t)",
      challenge: "Challenge (c)",
      response: "Response (s)",
    };
    if ($("citizenDialogTitle")) $("citizenDialogTitle").textContent = titles[key] || "Full Value";
    if ($("citizenDialogDigits")) $("citizenDialogDigits").textContent = `${val.length} digits`;
    if ($("citizenDialogBody")) $("citizenDialogBody").textContent = val;
    $("citizenValueDialog")?.showModal();
  });
});

$("btnCloseCitizenDialog")?.addEventListener("click", () => $("citizenValueDialog")?.close());
$("btnCopyCitizenDialog")?.addEventListener("click", async () => {
  const txt = $("citizenDialogBody")?.textContent || "";
  if (!txt) return;
  try {
    await navigator.clipboard.writeText(txt);
    showToast("Copied full value.");
  } catch {
    showToast("Copy failed.", true);
  }
});


// ---------- MEMBER 3: AIRPORT e-GATE ----------
async function autoFillGateForm() {
  if (!state.user) return;
  const setVal = (id, v) => {
    const el = $(id);
    if (!el) return;
    el.value = v ?? "";
    el.dispatchEvent(new Event("input", { bubbles: true }));
  };

  // 1) Passport details: prefer the Government-issued record, fall back to the logged-in profile.
  let gov = null;
  let acct = state.user;
  try {
    const data = await apiRequest(`/api/citizen/passport?email=${encodeURIComponent(state.user.email)}`);
    gov = data.passport || null;
    acct = { ...state.user, ...(data.user || {}) };
  } catch (err) {}

  setVal("inputFullName", (gov && gov.full_name) || acct.full_name || "");
  setVal("inputNationality", (gov && gov.nationality) || acct.nationality || "Egyptian");
  setVal("inputPassportNum", (gov && gov.passport_number) || acct.passport_number || "");
  setVal("inputExpiry", (gov && gov.expiry_date) || acct.expiry_date || "");

  // 2) Flight details: use the latest booking (load bookings first if they were never loaded).
  if (!state.lastBooking && (!state.bookings || state.bookings.length === 0)) {
    try { await loadMyTrips(); } catch (err) {}
  }
  const b = state.lastBooking || (state.bookings || [])[0];
  setVal("inputFlight", b ? b.flight_id : "MS 777");
  setVal("inputDestination", b ? b.to_city : "London (LHR)");

  document.querySelectorAll("#passportForm .field-error").forEach((e) => (e.textContent = ""));
  showToast("Form filled with your passport and trip details.");
}

$("btnAutoFillGate").addEventListener("click", autoFillGateForm);

$("btnClearForm").addEventListener("click", () => {
  $("passportForm").reset();
  document.querySelectorAll(".field-error").forEach((e) => (e.textContent = ""));
  $("gateIdleState").classList.remove("hidden");
  $("gateResultState").classList.add("hidden");
  $("gateLamp").textContent = "STANDBY";
  $("gateLamp").className = "gate-lamp lamp-idle";
});

$("passportForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const b = state.lastBooking || state.bookings[0];
  const passenger = {
    name: $("inputFullName").value.trim(),
    nationality: $("inputNationality").value.trim(),
    passport_number: $("inputPassportNum").value.trim().toUpperCase(),
    expiry_date: $("inputExpiry").value.trim(),
    flight: $("inputFlight").value.trim().toUpperCase(),
    origin: b ? b.from_city : "Cairo (CAI)",
    destination: $("inputDestination").value.trim(),
    departure_date: b ? b.depart_date : new Date().toISOString().slice(0, 10),
    booking_ref: b ? b.ref : "",
  };
  if (passenger.name.length < 3 || passenger.passport_number.length < 5 || !passenger.expiry_date) {
    showToast("Please fill in your passport name, number, and expiry date.", true);
    return;
  }

  $("gateIdleState").classList.add("hidden");
  $("gateResultState").classList.add("hidden");
  $("gateLoadingState").classList.remove("hidden");
  $("gateLamp").textContent = "VERIFYING...";
  $("loadingStepText").textContent = "1/3 Verifying passport authenticity & expiry...";

  setTimeout(() => { $("loadingStepText").textContent = "2/3 Authenticating airport gate terminal..."; }, 260);
  setTimeout(() => { $("loadingStepText").textContent = "3/3 Confirming passenger identity..."; }, 520);
  setTimeout(async () => {
    try {
      const data = await apiRequest("/api/verify", { method: "POST", body: JSON.stringify(passenger) });
      renderGateResult(data.record, data.alerts || []);
      showToast(data.record.granted ? "OK — Boarding Pass Issued!" : "Access Denied.", !data.record.granted);
      if (state.user && (state.user.role === "admin" || state.user.role === "officer")) {
        loadAlertsFromDB();
        loadLogsFromDB();
      }
    } catch (err) {
      $("gateLoadingState").classList.add("hidden");
      $("gateIdleState").classList.remove("hidden");
      showToast(err.message, true);
    }
  }, 800);
});

let lastGateBoardingPass = null;

function generateQrSvg(text, size = 104) {
  let hash = 2166136261;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const cells = 15;
  const cellSize = Math.floor(size / cells);
  let rects = "";
  const isFinder = (r, c) =>
    (r < 5 && c < 5) || (r < 5 && c >= cells - 5) || (r >= cells - 5 && c < 5);
  for (let r = 0; r < cells; r++) {
    for (let c = 0; c < cells; c++) {
      let dark = false;
      if (isFinder(r, c)) {
        const lr = r < 5 ? r : r - (cells - 5);
        const lc = c < 5 ? c : c - (cells - 5);
        dark = lr === 0 || lr === 4 || lc === 0 || lc === 4 || (lr === 2 && lc === 2);
      } else {
        const v = Math.imul(hash ^ (r * 31 + c * 17), 2654435761) >>> 0;
        dark = (v & 1) === 1;
      }
      if (dark) {
        rects += `<rect x="${c * cellSize}" y="${r * cellSize}" width="${cellSize}" height="${cellSize}" fill="#181B22"/>`;
      }
    }
  }
  const dim = cells * cellSize;
  return `<svg width="${dim}" height="${dim}" viewBox="0 0 ${dim} ${dim}" xmlns="http://www.w3.org/2000/svg">${rects}</svg>`;
}

function openBoardingPassTicket(bp) {
  if (!bp) return;
  lastGateBoardingPass = bp;
  $("ticketPassengerName").textContent = bp.passenger_name;
  $("tFieldName").textContent = bp.passenger_name;
  $("tFieldPassport").textContent = bp.passport_number;
  $("tFieldFlight").textContent = bp.flight_number;
  $("tFieldRoute").textContent = `${bp.origin} → ${bp.destination}`;
  $("tFieldDate").textContent = bp.departure_date;
  $("tFieldBooking").textContent = bp.booking_ref;
  $("tFieldBpId").textContent = bp.boarding_pass_id;
  $("ticketStatusBadge").textContent = bp.clearance_status || "APPROVED";
  $("ticketElgamalPill").textContent = "Digital Signature: VERIFIED";
  $("tFieldSig").textContent = "VERIFIED";
  $("tQrCaption").textContent = `Pass ${bp.boarding_pass_id} • ${bp.flight_number}`;
  $("tQrCodeBox").innerHTML = generateQrSvg(bp.qr_payload, 112);
  switchView("viewGateTicket");
}

function renderGateResult(record, alerts = []) {
  $("gateIdleState").classList.add("hidden");
  $("gateLoadingState").classList.add("hidden");
  $("gateResultState").classList.remove("hidden");

  $("gateLamp").textContent = record.granted ? "OK" : "REJECTED";
  $("gateLamp").className = `gate-lamp ${record.granted ? "lamp-open" : "lamp-locked"}`;
  $("gateResultBanner").textContent = record.granted
    ? "✅ OK — BOARDING PASS ISSUED"
    : "🚫 REJECTED";
  $("gateResultBanner").className = `gate-result-banner ${record.granted ? "banner-pass" : "banner-fail"}`;

  if (record.granted && record.boarding_pass) {
    $("gateRejectedCard").classList.add("hidden");
    $("gateInlineTicketHint").classList.remove("hidden");
    openBoardingPassTicket(record.boarding_pass);
  } else {
    lastGateBoardingPass = null;
    $("gateInlineTicketHint").classList.add("hidden");
    $("gateRejectedCard").classList.remove("hidden");
  }
}

$("btnOpenTicketView").addEventListener("click", () => {
  if (lastGateBoardingPass) openBoardingPassTicket(lastGateBoardingPass);
});
$("btnBackToGateForm").addEventListener("click", () => switchView("viewGate"));
function svgToPngBase64(svg, size = 360) {
  return new Promise((resolve) => {
    const img = new Image();
    const url = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml" }));
    img.onload = () => {
      const c = document.createElement("canvas");
      c.width = c.height = size;
      const ctx = c.getContext("2d");
      ctx.fillStyle = "#fff";
      ctx.fillRect(0, 0, size, size);
      ctx.imageSmoothingEnabled = false;
      ctx.drawImage(img, 0, 0, size, size);
      URL.revokeObjectURL(url);
      resolve(c.toDataURL("image/png").split(",")[1] || "");
    };
    img.onerror = () => { URL.revokeObjectURL(url); resolve(""); };
    img.src = url;
  });
}

$("btnDownloadTicketDoc")?.addEventListener("click", async () => {
  const bp = lastGateBoardingPass;
  if (!bp) { showToast("No boarding pass to download.", true); return; }
  try {
    const qr_png = await svgToPngBase64(generateQrSvg(bp.qr_payload || bp.boarding_pass_id, 120));
    const res = await fetch("/api/ticket/docx", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ boarding_pass: bp, qr_png }),
    });
    if (!res.ok) throw new Error("Server could not build the ticket.");
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${bp.boarding_pass_id}.docx`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  } catch (err) {
    showToast(err.message || "Download failed.", true);
  }
});

// ---------- MEMBER 3: ADMIN INSPECTOR & NOTIFICATIONS ----------
async function loadAirportKeys() {
  try {
    const k = await apiRequest("/api/keys");
    $("adminTerminalInput").value = k.terminal_id;
    $("adminKeyBox").textContent = `P (Safe Prime) = ${k.p}\nG (Generator)  = ${k.g}\nY (Public Key) = ${k.y}`;
  } catch (err) {}
}

async function loadLogsFromDB() {
  try {
    const data = await apiRequest("/api/logs");
    state.records = data.logs || [];
    renderAuditTable();
    const cur = state.selectedRecordId ? state.records.find((r) => r.id === state.selectedRecordId) || null : null;
    renderInspector(cur);
  } catch (err) {}
}

async function loadAlertsFromDB() {
  try {
    const data = await apiRequest("/api/alerts");
    state.alerts = data.alerts || [];
    renderNotifications();
  } catch (err) {}
}

function renderAuditTable() {
  if (state.records.length === 0) {
    $("adminAuditBody").innerHTML = '<tr><td colspan="6" class="empty-td">No verifications recorded yet.</td></tr>';
    return;
  }
  $("adminAuditBody").innerHTML = state.records
    .map(
      (r) => `<tr class="audit-row" data-id="${r.id}">
        <td>${r.time}</td>
        <td><strong>${r.passenger.name}</strong></td>
        <td>${r.passenger.passport_number}</td>
        <td><span class="pill ${r.granted ? "pill-aqua" : "pill-coral"}">${r.granted ? "ACCEPTED" : "REJECTED"}</span></td>
        <td>${r.reasonSummary}</td>
        <td><button class="btn btn-outline-aqua btn-sm" type="button">Inspect</button></td>
      </tr>`
    )
    .join("");

  document.querySelectorAll(".audit-row").forEach((row) => {
    row.addEventListener("click", () => {
      const rec = state.records.find((x) => x.id === row.dataset.id);
      if (rec) {
        state.selectedRecordId = rec.id;
        renderInspector(rec);
        $("inspectorBody").scrollIntoView({ behavior: "smooth", block: "center" });
      }
    });
  });
}

function renderInspector(record) {
  if (!record) {
    $("inspectorEmpty").classList.remove("hidden");
    $("inspectorBody").classList.add("hidden");
    $("inspectorVerdictPill").textContent = "NO DATA";
    $("inspectorVerdictPill").className = "pill pill-muted";
    return;
  }
  $("inspectorEmpty").classList.add("hidden");
  $("inspectorBody").classList.remove("hidden");
  $("inspectorSubtitle").textContent = `Inspecting ${record.passenger.name} (${record.time})`;
  $("inspectorVerdictPill").textContent = record.granted ? "ACCESS GRANTED" : "ACCESS DENIED";
  $("inspectorVerdictPill").className = `pill ${record.granted ? "pill-aqua" : "pill-coral"}`;
  $("inspectorReasonBox").className = `reason-box ${record.granted ? "reason-pass" : "reason-fail"}`;
  $("inspectorReasonBox").innerHTML = `<strong>${record.granted ? "✅ Why Accepted:" : "🚫 Why Rejected:"}</strong>${record.reasonDetail}`;
  $("inspectorMeta").innerHTML = `
    <div class="meta-tile"><span>Passenger</span><strong>${record.passenger.name}</strong></div>
    <div class="meta-tile"><span>Passport #</span><strong>${record.passenger.passport_number}</strong></div>
    <div class="meta-tile"><span>Session ID</span><strong>${record.sessionId.slice(0, 12)}</strong></div>
  `;
  $("inspectorChecks").innerHTML = record.checks
    .map((c) => `<div class="insp-row"><span><strong>${c.label}:</strong> ${c.detail}</span><span class="pill ${c.ok ? "pill-aqua" : "pill-coral"}">${c.ok ? "PASS" : "FAIL"}</span></div>`)
    .join("");
  const m = record.math;
  $("inspectorMathBox").textContent =
    `--- ELGAMAL TERMINAL SIGNATURE  ---\n` +
    `Signature R        = ${m.sigR}\nSignature S        = ${m.sigS}\n` +
    `LHS: G^H(m) mod P  = ${m.egLhs}\nRHS: Y^R*R^S mod P = ${m.egRhs}\n\n` +
    `--- SCHNORR HOLDER PROOF ---\n` +
    `Group (p, q, g)    = (${m.schnorrP}, ${m.schnorrQ}, ${m.schnorrG}) | Holder y = ${m.holderY}\n` +
    `Commitment t       = ${m.commitT} | Challenge c = ${m.challengeC} | Response s = ${m.responseS}\n` +
    `LHS: g^s mod p     = ${m.zkpLhs} | RHS: t*y^c mod p = ${m.zkpRhs}`;
}

function renderNotifications() {
  const count = state.alerts.length;
  if (count === 0) {
    $("notifBadge").classList.add("hidden");
    $("btnNotifBell").classList.remove("has-alerts");
    $("notifList").innerHTML = '<div class="notif-empty">No security alerts.</div>';
    return;
  }
  $("notifBadge").textContent = count > 99 ? "99+" : String(count);
  $("notifBadge").classList.remove("hidden");
  $("btnNotifBell").classList.add("has-alerts");
  $("notifList").innerHTML = state.alerts
    .map(
      (a) => `<div class="notif-item">
        <div class="notif-item-top">
          <span class="notif-item-title">🚨 ${a.alert_type.replaceAll("_", " ")}</span>
          <span class="pill pill-coral">${a.severity}</span>
        </div>
        <div class="notif-item-msg">${a.message}</div>
        <div class="notif-item-footer">
          <span>${a.target} • ${a.time}</span>
          <button class="btn btn-outline-aqua btn-sm alert-details-btn" data-id="${a.id}" type="button">Details</button>
        </div>
      </div>`
    )
    .join("");
  document.querySelectorAll(".alert-details-btn").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const found = state.alerts.find((x) => x.id === btn.dataset.id);
      if (found) openAlertModal(found);
    });
  });
}

function openAlertModal(a) {
  const info = THREAT_EXPLANATIONS[a.alert_type] || {
    why: "Anomalous authentication or cryptographic behavior violated the security policy.",
    action: "Blocked and logged for officer review.",
  };
  $("modalSeverityPill").textContent = a.severity;
  $("modalTitle").textContent = a.alert_type.replaceAll("_", " ");
  $("modalTarget").textContent = a.target;
  $("modalTime").textContent = a.time;
  $("modalMessage").textContent = a.message;
  $("modalWhyAttack").textContent = info.why;
  $("modalActionTaken").textContent = info.action;
  $("notifDropdown").classList.add("hidden");
  $("alertModal").classList.remove("hidden");
}

$("btnNotifBell").addEventListener("click", (e) => { e.stopPropagation(); $("notifDropdown").classList.toggle("hidden"); });
document.addEventListener("click", (e) => { if (!$("notifWrapper").contains(e.target)) $("notifDropdown").classList.add("hidden"); });
$("btnCloseModal").addEventListener("click", () => $("alertModal").classList.add("hidden"));
$("btnModalOk").addEventListener("click", () => $("alertModal").classList.add("hidden"));
$("alertModal").addEventListener("click", (e) => { if (e.target === $("alertModal")) $("alertModal").classList.add("hidden"); });

$("btnClearAlerts").addEventListener("click", async () => {
  await apiRequest("/api/alerts", { method: "DELETE" });
  state.alerts = [];
  renderNotifications();
  showToast("Security alerts cleared.");
});

$("btnClearAudit").addEventListener("click", async () => {
  await apiRequest("/api/logs", { method: "DELETE" });
  state.records = [];
  state.selectedRecordId = null;
  renderAuditTable();
  renderInspector(null);
  showToast("Audit log cleared.");
});

$("btnAdminRegenKeys").addEventListener("click", async () => {
  const k = await apiRequest("/api/keys/regenerate", { method: "POST" });
  $("adminKeyBox").textContent = `P (Safe Prime) = ${k.p}\nG (Generator)  = ${k.g}\nY (Public Key) = ${k.y}`;
  showToast("Regenerated Airport ElGamal keys!");
});

$("adminTerminalInput").addEventListener("change", async (e) => {
  const tid = e.target.value.trim() || "CAI-INTL-GATE-07";
  await apiRequest("/api/terminal", { method: "POST", body: JSON.stringify({ terminal_id: tid }) });
  showToast(`Terminal ID updated to ${tid}`);
});



// ---------- STEPS PAGE: pick a person -> see every cryptographic step with numbers ----------
const stepsState = { email: null, people: null };

async function loadStepsView() {
  const box = $("stepsPeople");
  if (!box) return;
  try {
    if (!stepsState.people) {
      const data = await apiRequest("/api/edu/people");
      stepsState.people = data.people || [];
    }
    if (!stepsState.email && stepsState.people.length) {
      // Prefer the logged-in passenger, otherwise Adham, otherwise the first person.
      const mine = state.user && stepsState.people.find((p) => p.email === state.user.email);
      const adham = stepsState.people.find((p) => p.email === "adham@mail.com");
      stepsState.email = (mine || adham || stepsState.people[0]).email;
    }
    box.innerHTML = stepsState.people
      .map(
        (p) => `<button type="button" class="steps-person ${p.email === stepsState.email ? "active" : ""}" data-email="${escapeHtml(p.email)}">
          <strong>${escapeHtml(p.full_name)}</strong><span>${escapeHtml(p.passport_number)}</span></button>`
      )
      .join("");
    await renderStepsReport();
  } catch (err) {
    console.error("steps:", err); showToast("Failed to load steps.", true);
  }
}

async function renderStepsReport() {
  const out = $("stepsReport");
  if (!out || !stepsState.email) return;
  try {
    const rep = await apiRequest(
      `/api/edu/steps?email=${encodeURIComponent(stepsState.email)}`
    );
    const badge = { ok: "✔ Passed", fail: "✖ Failed", skipped: "— Not reached" };
    out.innerHTML =
      `<div class="steps-summary ${rep.approved ? "ok" : "fail"}">
         <strong>${escapeHtml(rep.person.full_name)}</strong> &middot; passport ${escapeHtml(rep.person.passport_number)} &middot;
         ${rep.approved ? "APPROVED TO BOARD" : "BOARDING DENIED"}
       </div>` +
      (rep.approved ? "" : `<div class="card steps-why"><strong>Why is this person not valid?</strong><p>${escapeHtml(rep.why_invalid || "")}</p></div>`) +
      rep.stages
        .map(
          (st) => `<div class="card steps-card steps-${st.status}">
            <div class="steps-head">
              <div class="exp-num">${st.number}</div>
              <div class="steps-title"><h3>${escapeHtml(st.title)}</h3><span class="steps-actor">Actor: ${escapeHtml(st.actor)}</span></div>
              <span class="steps-badge steps-badge-${st.status}">${badge[st.status] || ""}</span>
            </div>
            <p class="steps-msg">${escapeHtml(st.message)}</p>
            ${st.params.length ? `<div class="steps-table-wrap"><table class="steps-table"><tbody>${st.params
              .map((p) => `<tr><th>${escapeHtml(p.label)}</th><td>${escapeHtml(String(p.value))}</td></tr>`)
              .join("")}</tbody></table></div>` : ""}
            ${st.equations.length ? `<div class="steps-eq">${st.equations.map((e) => `<div>${escapeHtml(e)}</div>`).join("")}</div>` : ""}
          </div>`
        )
        .join("");
  } catch (err) {
    out.innerHTML = '<div class="empty-box">Could not load the steps for this person.</div>';
  }
}

if ($("stepsPeople")) {
  $("stepsPeople").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".steps-person");
    if (!btn) return;
    stepsState.email = btn.dataset.email;
    loadStepsView();
  });
}

// ---------- BOOT ----------
initFlightControls();
switchView("viewFlights");
