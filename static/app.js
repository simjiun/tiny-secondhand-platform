(function () {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const message = form.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  const chatPanel = document.querySelector("[data-chat-room]");
  if (!chatPanel) {
    return;
  }

  const list = document.getElementById("message-list");
  const form = document.getElementById("chat-form");
  if (!list || !form) {
    return;
  }

  const seen = new Set();
  list.querySelectorAll("[data-message-id]").forEach((node) => {
    seen.add(Number(node.getAttribute("data-message-id")));
  });

  function newestId() {
    let last = 0;
    seen.forEach((id) => {
      if (id > last) last = id;
    });
    return last;
  }

  function appendMessage(message) {
    if (!message || seen.has(message.id)) {
      return;
    }
    seen.add(message.id);

    const article = document.createElement("article");
    article.className = message.mine ? "message mine" : "message";
    article.setAttribute("data-message-id", String(message.id));

    const meta = document.createElement("div");
    meta.className = "message-meta";
    meta.textContent = `@${message.sender} · ${message.created_at}`;

    const body = document.createElement("div");
    body.className = "message-body";
    body.textContent = message.content;

    article.append(meta, body);
    list.append(article);
    list.scrollTop = list.scrollHeight;
  }

  function stream() {
    const room = chatPanel.getAttribute("data-chat-room");
    const params = new URLSearchParams({ room, last_id: String(newestId()) });
    if (room === "direct") {
      params.set("peer_id", chatPanel.getAttribute("data-peer-id") || "");
    }
    const events = new EventSource(`/events?${params.toString()}`);
    events.addEventListener("message", (event) => {
      appendMessage(JSON.parse(event.data));
    });
    events.onerror = () => {
      events.close();
      window.setTimeout(stream, 1500);
    };
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = form.querySelector('input[name="content"]');
    if (!input || !input.value.trim()) {
      return;
    }
    const body = new URLSearchParams();
    body.set("csrf_token", csrfToken);
    body.set("content", input.value);
    const response = await window.fetch(form.getAttribute("action"), {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-CSRF-Token": csrfToken,
      },
      body,
    });
    if (response.ok) {
      input.value = "";
      input.focus();
    }
  });

  list.scrollTop = list.scrollHeight;
  stream();
})();
