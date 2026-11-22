(() => {
  const trigger = document.getElementById("new-case");
  const dialog = document.getElementById("new-case-dialog");
  if (typeof dialog.showModal !== "function") {
    if (dialog.hasAttribute("data-reopen")) dialog.setAttribute("open", "");
    return;
  }

  function openForm() {
    dialog.showModal();
    dialog.querySelector("#case-title").focus();
  }

  trigger.setAttribute("aria-haspopup", "dialog");
  trigger.addEventListener("click", (event) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    openForm();
  });
  dialog.addEventListener("close", () => trigger.focus());

  if (dialog.hasAttribute("data-reopen")) openForm();
})();
