(function () {
  const dot = document.getElementById("status-dot");
  const text = document.getElementById("status-text");

  fetch("http://127.0.0.1:7878/", { method: "GET" })
    .then((r) => {
      if (r.ok) {
        dot.classList.add("online");
        text.textContent = "Local app running on 127.0.0.1:7878";
      } else {
        text.textContent = "Open Stalker Search to get a code";
      }
    })
    .catch(() => {
      text.textContent = "Open Stalker Search to get a code";
    });
})();

document.getElementById("pair").addEventListener("submit", async event => {
  event.preventDefault();
  const code = document.getElementById("code");
  try {
    await browser.storage.local.set({ pairingKey: code.value });
  } catch {
    document.getElementById("paired").textContent = "Could not save. Try pairing in a regular Firefox window.";
    return;
  }
  code.value = "";
  document.getElementById("paired").textContent = "Code saved. Start a new scan.";
});
