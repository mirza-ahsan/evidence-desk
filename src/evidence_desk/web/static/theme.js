(() => {
  const root = document.documentElement;
  const key = "evidence-desk-theme";
  const cookieName = "ed_theme";
  const isTheme = (value) => value === "light" || value === "dark";
  let buttons = [];
  let preference = root.dataset.theme || "light";

  function readPreference() {
    const cookie = document.cookie.split(";").map((entry) => entry.trim())
      .find((entry) => entry.startsWith(cookieName + "="));
    const value = cookie?.slice(cookieName.length + 1);
    if (isTheme(value)) return value;
    try {
      const saved = localStorage.getItem(key);
      if (isTheme(saved)) return saved;
    } catch {
      // Keep the rendered theme when storage is unavailable.
    }
    return preference;
  }

  function applyTheme(theme) {
    preference = theme;
    root.dataset.theme = theme;
    for (const button of buttons) {
      button.setAttribute("aria-pressed", String(button.dataset.setTheme === theme));
    }
  }

  function saveTheme(theme) {
    const secure = location.protocol === "https:" ? "; Secure" : "";
    document.cookie = cookieName + "=" + theme + "; Path=/; Max-Age=31536000; SameSite=Lax" + secure;
    try {
      localStorage.setItem(key, theme);
    } catch {
      // The cookie can preserve the preference without local storage.
    }
  }

  function restoreTheme() {
    applyTheme(readPreference());
  }

  restoreTheme();
  window.addEventListener("pageshow", restoreTheme);
  window.addEventListener("storage", (event) => {
    if (event.key === key) restoreTheme();
  });

  document.addEventListener("DOMContentLoaded", () => {
    const picker = document.querySelector(".theme-picker");
    if (!picker) return;
    buttons = picker.querySelectorAll("[data-set-theme]");
    restoreTheme();
    picker.hidden = false;
    for (const button of buttons) {
      button.addEventListener("click", () => {
        const theme = button.dataset.setTheme;
        if (!isTheme(theme)) return;
        applyTheme(theme);
        saveTheme(theme);
      });
    }
  });
})();
