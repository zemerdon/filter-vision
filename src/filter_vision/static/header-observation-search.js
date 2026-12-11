(() => {
  const input = document.getElementById("header-observation-search");
  const table = document.getElementById("header-observation-table");
  if (!input || !table) return;
  const rows = Array.from(table.querySelectorAll("tbody tr"));
  input.addEventListener("input", () => {
    const query = input.value.trim().toLowerCase();
    for (const row of rows) row.hidden = !row.textContent.toLowerCase().includes(query);
  });
})();
