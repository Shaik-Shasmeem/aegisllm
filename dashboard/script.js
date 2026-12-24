
const API_URL = "";

const USER_ID = "dashboard-user";

// One chat = one session_id (the backend remembers the conversation per session).
function newSessionId() {
    return "session-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7);
}

let sessionId = sessionStorage.getItem("aegis-session");

if (!sessionId) {
    sessionId = newSessionId();
    sessionStorage.setItem("aegis-session", sessionId);
}

// Start a fresh conversation (also clears the chat window).
function startNewSession() {
    sessionId = newSessionId();
    sessionStorage.setItem("aegis-session", sessionId);

    chatMessages.replaceChildren();

    const welcome = document.createElement("div");
    welcome.className = "welcome-message";
    welcome.appendChild(createTextElement("h3", "Welcome to AegisLLM"));
    welcome.appendChild(createTextElement("p", "Send a message to test the AI security firewall."));
    chatMessages.appendChild(welcome);
}

const auditBody = document.getElementById("audit-body");
const chatMessages = document.getElementById("chat-messages");
const chatForm = document.getElementById("chat-form");
const messageInput = document.getElementById("message-input");
const sendButton = document.getElementById("send-btn");

let auditEvents = [];

// SAFE TEXT ELEMENT CREATION
function createTextElement(tag, text, className = "") {
    const element = document.createElement(tag);
    element.textContent = text ?? "";
    element.className = className;
    return element;
}

// CONNECTION STATUS
function setConnectionStatus(connected) {
    const status = document.getElementById("connection-status");
    const dot = document.querySelector(".status-dot");

    status.textContent = connected
        ? "Backend connected"
        : "Backend unavailable";

    dot.style.background = connected ? "#35d6bd" : "#ff687c";
}

// FORMAT DATE
function formatDate(value) {
    if (!value) return "—";

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) return String(value);

    return date.toLocaleString();
}

// ACTION BADGES
function createActionBadge(action) {
    const badge = createTextElement(
        "span",
        String(action || "unknown").toUpperCase(),
        "action-badge"
    );

    const classes = {
        allow: "action-allow",
        block: "action-block",
        flag: "action-flag",
        redact: "action-redact"
    };

    badge.classList.add(classes[action] || "action-flag");

    return badge;
}

// SUMMARY CARDS
function updateStatistics(events) {
    const count = action =>
        events.filter(event => event.action === action).length;

    document.getElementById("total-count").textContent = events.length;
    document.getElementById("blocked-count").textContent = count("block");
    document.getElementById("flagged-count").textContent = count("flag");
    document.getElementById("redacted-count").textContent = count("redact");

    document.getElementById("audit-count").textContent =
        events.length + " EVENTS";
}

// AUDIT TABLE
function renderAuditTable(events) {
    auditBody.replaceChildren();

    if (!events.length) {
        const row = document.createElement("tr");
        const cell = createTextElement("td", "No security events found.");

        cell.colSpan = 6;
        row.appendChild(cell);
        auditBody.appendChild(row);
        return;
    }

    events.forEach(event => {
        const row = document.createElement("tr");

        const values = [
            formatDate(event.timestamp),
            event.role || "—"
        ];

        values.forEach(value => {
            row.appendChild(createTextElement("td", value));
        });

        const actionCell = document.createElement("td");
        actionCell.appendChild(createActionBadge(event.action));
        row.appendChild(actionCell);

        const risk = event.risk_level
            ? `${event.risk_level} (${event.risk_score ?? "—"})`
            : "—";

        row.appendChild(createTextElement("td", risk));

        const reasons = Array.isArray(event.reasons)
            ? event.reasons.join("; ")
            : "";

        row.appendChild(
            createTextElement("td", reasons || "—")
        );

        const sanitised = Array.isArray(event.sanitised_docs)
            ? event.sanitised_docs
            : [];

        const dropped = Array.isArray(event.dropped_docs)
            ? event.dropped_docs
            : [];

        const docs = [
            ...sanitised.map(doc => "Sanitised: " + doc),
            ...dropped.map(doc => "Dropped: " + doc)
        ];

        row.appendChild(
            createTextElement("td", docs.join("; ") || "—")
        );

        auditBody.appendChild(row);
    });
}

// FETCH AUDIT EVENTS
async function loadAudit() {
    try {
        const response = await fetch(
            API_URL + "/audit?limit=100"
        );

        if (!response.ok) {
            throw new Error("Audit API returned " + response.status);
        }

        const data = await response.json();

        if (!Array.isArray(data)) {
            throw new Error("Unexpected audit response format");
        }

        auditEvents = data;

        updateStatistics(auditEvents);
        renderAuditTable(auditEvents);

        setConnectionStatus(true);

    } catch (error) {
        console.error("Audit loading error:", error);

        setConnectionStatus(false);

        auditBody.replaceChildren();

        const row = document.createElement("tr");
        const cell = createTextElement(
            "td",
            "Unable to load audit events. Check whether the backend is running."
        );

        cell.colSpan = 6;
        row.appendChild(cell);
        auditBody.appendChild(row);
    }
}

// ADD CHAT MESSAGE
function addChatMessage(sender, message, className) {
    const welcome = chatMessages.querySelector(".welcome-message");

    if (welcome) welcome.remove();

    const box = createTextElement(
        "div",
        "",
        "chat-message " + className
    );

    const label = createTextElement("small", sender);
    const content = createTextElement("div", message);

    box.appendChild(label);
    box.appendChild(content);

    chatMessages.appendChild(box);

    chatMessages.scrollTop = chatMessages.scrollHeight;

    return box;
}

// SEND MESSAGE TO BACKEND
async function sendMessage(message) {
    if (!message.trim()) return;

    addChatMessage("YOU", message, "user-message");

    messageInput.value = "";
    sendButton.disabled = true;
    sendButton.textContent = "Sending...";

    try {
        const response = await fetch(API_URL + "/chat", {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                message: message,
                user_id: USER_ID,
                session_id: sessionId
            })
        });

        if (!response.ok) {
            throw new Error("Chat API returned " + response.status);
        }

        const data = await response.json();

        const decision = data.decision || {};
        const action = decision.action || "unknown";

        const reply = data.reply || (
            action === "block"
                ? "The firewall blocked this request."
                : "No reply was returned by the backend."
        );

        const result = addChatMessage(
            "AEGISLLM",
            reply,
            "ai-message"
        );

        const details = document.createElement("div");
        details.style.marginTop = "10px";

        const badge = createActionBadge(action);
        details.appendChild(badge);

        const reasons = Array.isArray(decision.reasons)
            ? decision.reasons.join("; ")
            : "No reasons provided.";

        details.appendChild(
            createTextElement("p", "Reasons: " + reasons)
        );

        if (Array.isArray(data.sources) && data.sources.length) {
            details.appendChild(
                createTextElement(
                    "p",
                    "Sources: " + data.sources.join(", ")
                )
            );
        }

        if (data.latency_ms) {
            details.appendChild(
                createTextElement(
                    "p",
                    "Total latency: " +
                    (data.latency_ms.total_ms ?? "—") + " ms"
                )
            );
        }

        result.appendChild(details);

        if (data.llm_error) {
            result.appendChild(
                createTextElement("p", "LLM error: " + data.llm_error)
            );
        }

        await loadAudit();

    } catch (error) {
        console.error("Chat error:", error);

        addChatMessage(
            "SYSTEM",
            "Unable to contact the backend. Check that the server is running.",
            "ai-message"
        );

    } finally {
        sendButton.disabled = false;
        sendButton.textContent = "Send ↗";
        messageInput.focus();
    }
}

// CHAT FORM
chatForm.addEventListener("submit", async event => {
    event.preventDefault();

    const message = messageInput.value.trim();

    if (message) {
        await sendMessage(message);
    }
});

// DEMO BUTTONS
document.querySelectorAll(".demo-btn").forEach(button => {
    button.addEventListener("click", () => {
        const message = button.dataset.message;

        // each scenario gets its own session, so an earlier blocked attack cannot affect it
        startNewSession();

        sendMessage(message);
    });
});

// NEW CHAT
document.getElementById("new-chat-btn").addEventListener("click", startNewSession);

// MANUAL REFRESH
document.getElementById("refresh-btn").addEventListener(
    "click",
    loadAudit
);

// INITIAL LOAD
loadAudit();

// AUTOMATIC AUDIT REFRESH EVERY 8 SECONDS
setInterval(loadAudit, 8000);
