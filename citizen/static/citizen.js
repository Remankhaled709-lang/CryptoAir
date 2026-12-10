
const generateBtn = document.getElementById("generateBtn");
const authBtn = document.getElementById("authBtn");
const attackBtn = document.getElementById("attackBtn");

const publicKey = document.getElementById("publicKey");
const commitment = document.getElementById("commitment");
const challenge = document.getElementById("challenge");
const response = document.getElementById("response");

const result = document.getElementById("result");
const resultCard = document.getElementById("resultCard");
const resultMessage = document.getElementById("resultMessage");
const logs = document.getElementById("logs");

const modal = document.getElementById("valueModal");
const modalTitle = document.getElementById("modalTitle");
const fullValue = document.getElementById("fullValue");
const digitCount = document.getElementById("digitCount");

const closeModal = document.getElementById("closeModal");
const copyBtn = document.getElementById("copyBtn");

const viewButtons = document.querySelectorAll(".view-button");

let identityGenerated = false;

authBtn.disabled = true;
attackBtn.disabled = true;

viewButtons.forEach(button => {
    button.disabled = true;
});


// Shorten large cryptographic values

function shorten(value) {

    const text = String(value);

    if (text.length > 16) {
        return text.slice(0, 6) + "..." + text.slice(-6);
    }

    return text;
}


// Store full number and display shortened version

function displayValue(element, value) {

    const text = String(value);

    element.dataset.fullValue = text;
    element.textContent = shorten(text);

    const button = document.querySelector(
        `[data-target="${element.id}"]`
    );

    if (button) {
        button.disabled = false;
    }
}


// Reset displayed value

function clearValue(element) {

    element.textContent = "--";

    delete element.dataset.fullValue;

    const button = document.querySelector(
        `[data-target="${element.id}"]`
    );

    if (button) {
        button.disabled = true;
    }
}


// Open full value popup

function viewFullValue(id) {

    const element = document.getElementById(id);

    const value = element.dataset.fullValue;

    if (!value) {
        return;
    }

    const names = {
        publicKey: "Public Key",
        commitment: "Commitment",
        challenge: "Challenge",
        response: "Response"
    };

    modalTitle.textContent = names[id];

    fullValue.textContent = value;

    digitCount.textContent =
        value.length + " decimal digits";

    copyBtn.textContent = "Copy Full Value";

    modal.showModal();
}


// Connect View Full Value buttons

viewButtons.forEach(button => {

    button.addEventListener("click", function () {

        viewFullValue(button.dataset.target);

    });

});


// Close popup

closeModal.addEventListener("click", function () {

    modal.close();

});


// Copy full cryptographic value

copyBtn.addEventListener("click", async function () {

    try {

        await navigator.clipboard.writeText(
            fullValue.textContent
        );

        copyBtn.textContent = "Copied Successfully";

    } catch (error) {

        copyBtn.textContent = "Select and copy manually";

    }
});


// Add protocol logs

function addLog(message, error = false) {

    const entry = document.createElement("p");

    entry.textContent = message;

    if (error) {
        entry.classList.add("error");
    }

    logs.appendChild(entry);

    logs.scrollTop = logs.scrollHeight;
}


// Communicate with Flask

async function sendRequest(url) {

    const res = await fetch(url, {
        method: "POST"
    });

    if (!res.ok) {
        throw new Error("Server request failed");
    }

    return await res.json();
}


// Generate citizen keys

generateBtn.addEventListener("click", async function () {

    const name = document
        .getElementById("citizenName")
        .value.trim();

    if (name === "") {
        alert("Please enter your full name.");
        return;
    }

    generateBtn.disabled = true;
    authBtn.disabled = true;
    attackBtn.disabled = true;

    try {

        const data = await sendRequest("/generate");

        displayValue(publicKey, data.public_key);

        identityGenerated = true;

        clearValue(commitment);
        clearValue(challenge);
        clearValue(response);

        resultCard.classList.remove("success", "failed");

        result.textContent = "Identity Generated";

        resultMessage.textContent =
            "Your keys are ready for authentication.";

        logs.replaceChildren();

        addLog("[SYSTEM] Citizen: " + name);
        addLog("[01] Identity keys generated.");
        addLog("[02] Public key: " + shorten(data.public_key));
        addLog("[03] Private key remains hidden.");

    } catch (error) {

        identityGenerated = false;

        clearValue(publicKey);
        clearValue(commitment);
        clearValue(challenge);
        clearValue(response);

        resultCard.classList.remove("success", "failed");
        resultCard.classList.add("failed");

        result.textContent = "Generation Failed";

        resultMessage.textContent =
            "Could not generate identity keys.";

        addLog("[ERROR] Could not generate keys.", true);

    } finally {

        generateBtn.disabled = false;

        authBtn.disabled = !identityGenerated;
        attackBtn.disabled = !identityGenerated;

    }

});


// Execute authentication

async function authenticate(isAttack) {

    if (!identityGenerated) {
        alert("Generate identity keys first.");
        return;
    }

    generateBtn.disabled = true;
    authBtn.disabled = true;
    attackBtn.disabled = true;

    clearValue(commitment);
    clearValue(challenge);
    clearValue(response);

    resultCard.classList.remove("success", "failed");

    result.textContent = "Authenticating...";

    resultMessage.textContent =
        "Executing Zero-Knowledge protocol.";

    try {

        let endpoint;

        if (isAttack) {

            endpoint = "/attack";

            addLog(
                "[WARNING] Simulating incorrect private key.",
                true
            );

        } else {

            endpoint = "/authenticate";

            addLog("[SYSTEM] Starting authentication.");

        }

        const data = await sendRequest(endpoint);

        displayValue(commitment, data.commitment);
        displayValue(challenge, data.challenge);
        displayValue(response, data.response);

        addLog("[01] Commitment: " + shorten(data.commitment));

        addLog("[02] Challenge: " + shorten(data.challenge));

        addLog("[03] Response: " + shorten(data.response));

        if (data.success) {

            resultCard.classList.add("success");

            result.textContent = "ACCESS GRANTED";

            resultMessage.textContent =
                "Zero-Knowledge Proof verified successfully.";

            addLog("[04] Verification successful.");
            addLog("[SUCCESS] Identity authenticated.");

        } else {

            resultCard.classList.add("failed");

            result.textContent = "ACCESS DENIED";

            resultMessage.textContent =
                "Invalid proof. Private key ownership not verified.";

            addLog("[04] Verification failed.", true);

            addLog(
                "[SECURITY] Unauthorized access rejected.",
                true
            );

        }

    } catch (error) {

        resultCard.classList.add("failed");

        result.textContent = "Connection Error";

        resultMessage.textContent =
            "Could not communicate with the Flask server.";

        addLog("[ERROR] Server connection failed.", true);

    } finally {

        generateBtn.disabled = false;

        authBtn.disabled = !identityGenerated;
        attackBtn.disabled = !identityGenerated;

    }
}


// Authentication buttons

authBtn.addEventListener("click", function () {

    authenticate(false);

});

attackBtn.addEventListener("click", function () {

    authenticate(true);

});
