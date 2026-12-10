(function () {
    const nameInput = document.getElementById("citizenName");
    const generateBtn = document.getElementById("generateBtn");
    const authBtn = document.getElementById("authBtn");
    const attackBtn = document.getElementById("attackBtn");

    const publicKeyEl = document.getElementById("publicKey");
    const commitmentEl = document.getElementById("commitment");
    const challengeEl = document.getElementById("challenge");
    const responseEl = document.getElementById("response");

    const resultCard = document.getElementById("resultCard");
    const resultEl = document.getElementById("result");
    const resultMessageEl = document.getElementById("resultMessage");
    const logsEl = document.getElementById("logs");

    const modal = document.getElementById("valueModal");
    const modalTitle = document.getElementById("modalTitle");
    const digitCount = document.getElementById("digitCount");
    const fullValue = document.getElementById("fullValue");
    const closeModal = document.getElementById("closeModal");
    const copyBtn = document.getElementById("copyBtn");

    const rawValues = {
        publicKey: "",
        commitment: "",
        challenge: "",
        response: "",
    };

    function formatShort(val) {
        const s = String(val || "");
        if (!s || s === "--") return "--";
        if (s.length <= 16) return s;
        return `${s.slice(0, 6)}...${s.slice(-6)}`;
    }

    function appendLog(text, level = "info") {
        const p = document.createElement("p");
        p.className = `log-${level}`;
        p.textContent = text;
        logsEl.appendChild(p);
        logsEl.scrollTop = logsEl.scrollHeight;
    }

    function resolveEmailFromName() {
        const raw = (nameInput.value || "").trim().toLowerCase();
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

    async function generateKeys() {
        generateBtn.disabled = true;
        try {
            const email = resolveEmailFromName();
            const res = await fetch("/api/citizen/keypair", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email }),
            });
            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.error || "Failed to generate keys.");
            }
            const pubStr = String(data.public_key);
            rawValues.publicKey = pubStr;
            publicKeyEl.textContent = formatShort(pubStr);

            resultCard.classList.remove("granted", "denied");
            resultEl.textContent = "Keys Ready";
            resultMessageEl.textContent =
                "Public key synced automatically for Government pass issuance and Airport verification.";

            appendLog("[01] Generated Schnorr keypair (x, y).", "info");
            appendLog(`[02] Public key: ${formatShort(pubStr)}`, "info");
            appendLog("[03] Private key remains hidden.", "info");
        } catch (err) {
            appendLog(`[ERROR] ${err.message}`, "warn");
        } finally {
            generateBtn.disabled = false;
        }
    }

    async function runAuth(impostor) {
        authBtn.disabled = true;
        attackBtn.disabled = true;
        try {
            const email = resolveEmailFromName();
            const res = await fetch("/api/citizen/prove", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email, impostor }),
            });
            const data = await res.json();
            if (!res.ok) {
                throw new Error(data.error || "Authentication request failed.");
            }

            const pubStr = String(data.public_y);
            const tStr = String(data.commitment_t);
            const cStr = String(data.challenge_c);
            const sStr = String(data.response_s);

            rawValues.publicKey = pubStr;
            rawValues.commitment = tStr;
            rawValues.challenge = cStr;
            rawValues.response = sStr;

            publicKeyEl.textContent = formatShort(pubStr);
            commitmentEl.textContent = formatShort(tStr);
            challengeEl.textContent = formatShort(cStr);
            responseEl.textContent = formatShort(sStr);

            appendLog("[SYSTEM] Starting authentication.", "sys");
            if (impostor) {
                appendLog("[WARNING] Simulating incorrect private key.", "warn");
            }
            appendLog(`[01] Commitment: ${formatShort(tStr)}`, "info");
            appendLog(`[02] Challenge: ${formatShort(cStr)}`, "info");
            appendLog(`[03] Response: ${formatShort(sStr)}`, "info");

            if (data.valid) {
                resultCard.classList.remove("denied");
                resultCard.classList.add("granted");
                resultEl.textContent = "ACCESS GRANTED";
                resultMessageEl.textContent = "Zero-Knowledge Proof verified successfully.";
                appendLog("[04] Verification successful.", "ok");
                appendLog("[SUCCESS] Identity authenticated.", "ok");
            } else {
                resultCard.classList.remove("granted");
                resultCard.classList.add("denied");
                resultEl.textContent = "ACCESS DENIED";
                resultMessageEl.textContent = "Invalid proof. Private key ownership not verified.";
                appendLog("[04] Verification failed.", "warn");
                appendLog("[SECURITY] Unauthorized access rejected.", "warn");
            }
        } catch (err) {
            appendLog(`[ERROR] ${err.message}`, "warn");
        } finally {
            authBtn.disabled = false;
            attackBtn.disabled = false;
        }
    }

    document.querySelectorAll(".view-button").forEach((btn) => {
        btn.addEventListener("click", () => {
            const key = btn.dataset.target;
            const val = rawValues[key];
            if (!val) return;
            const labels = {
                publicKey: "Public Key (y)",
                commitment: "Commitment (t)",
                challenge: "Challenge (c)",
                response: "Response (s)",
            };
            modalTitle.textContent = labels[key] || "Full Cryptographic Value";
            digitCount.textContent = `${val.length} digits`;
            fullValue.textContent = val;
            modal.showModal();
        });
    });

    closeModal.addEventListener("click", () => modal.close());

    copyBtn.addEventListener("click", async () => {
        const text = fullValue.textContent || "";
        if (!text) return;
        try {
            await navigator.clipboard.writeText(text);
            copyBtn.textContent = "Copied!";
            setTimeout(() => {
                copyBtn.textContent = "Copy Full Value";
            }, 1200);
        } catch {
            // fallback ignored
        }
    });

    generateBtn.addEventListener("click", generateKeys);
    authBtn.addEventListener("click", () => runAuth(false));
    attackBtn.addEventListener("click", () => runAuth(true));
})();