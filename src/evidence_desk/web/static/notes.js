(() => {
  const field = document.getElementById("note-body");
  const count = document.querySelector("[data-note-count]");
  if (!field || !count) return;
  const limit = field.maxLength;

  function update() {
    count.textContent = `${field.value.length.toLocaleString("en-US")} of ${limit.toLocaleString("en-US")} used.`;
  }

  count.hidden = false;
  field.addEventListener("input", update);
  update();
})();
