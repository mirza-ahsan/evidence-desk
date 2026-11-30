"use strict";

for (const button of document.querySelectorAll("[data-password-toggle]")) {
  const fieldId = button.getAttribute("data-password-toggle");
  const input = fieldId ? document.getElementById(fieldId) : null;
  if (!input) continue;

  button.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    button.setAttribute("aria-pressed", String(show));
    button.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });
}
