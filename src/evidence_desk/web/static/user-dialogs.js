const switchingDialogs = new WeakSet();

document.querySelectorAll("[data-user-dialog]").forEach((trigger) => {
  const dialog = document.getElementById(trigger.dataset.userDialog);
  const parent = trigger.closest("dialog");
  if (!dialog) return;

  trigger.addEventListener("click", () => {
    if (parent?.open) {
      switchingDialogs.add(parent);
      parent.close();
    }
    dialog.showModal();
  });

  dialog.addEventListener("close", () => {
    if (switchingDialogs.delete(dialog)) return;
    if (parent && !parent.open) parent.showModal();
    trigger.focus();
  });

  if (dialog.hasAttribute("data-open-on-load")) dialog.showModal();
});
