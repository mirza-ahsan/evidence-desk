(() => {
  const table = document.getElementById("audit-table");
  const dialog = document.getElementById("audit-dialog");
  const details = document.getElementById("audit-details");
  let trigger;

  table.addEventListener("click", (event) => {
    const row = event.target.closest("[data-audit-row]");
    if (!row) return;
    trigger = row.querySelector("button");
    details.replaceChildren(row.querySelector("template").content.cloneNode(true));
    dialog.showModal();
  });

  dialog.addEventListener("close", () => {
    details.replaceChildren();
    trigger?.focus();
  });
})();
