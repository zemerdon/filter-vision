"use strict";
// Progressive enhancement: one select-all per independent strategy.
// Without JavaScript, the server still honours select_all=yes.
// Every submitted token is validated against this browser's live analysis.
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form[data-coverage-plan]").forEach(form => {
    // HTML form-associated controls live in the table, outside this form node.
    const elements = [...form.elements];
    const boxes = elements.filter(el => el.name === "selected");
    const master = elements.find(el => el.name === "select_all");
    const status = document.querySelector(
      '[data-coverage-count="' + form.id + '"]');
    if (!master || !boxes.length) return;
    const update = () => {
      const count = boxes.filter(box => box.checked).length;
      master.checked = count === boxes.length;
      master.indeterminate = count > 0 && count < boxes.length;
      if (status) status.textContent =
        count + " selected of " + boxes.length + " new rules";
    };
    master.addEventListener("change", () => {
      boxes.forEach(box => { box.checked = master.checked; });
      update();
    });
    boxes.forEach(box => box.addEventListener("change", update));
    form.addEventListener("submit", () => {
      // Prevent select-all overriding a partial manual selection.
      if (!boxes.every(box => box.checked)) master.checked = false;
    });
    update();
  });
  // All saved rules use a separate selection group and common action toolbar.
  document.querySelectorAll("form[data-rule-list]").forEach(form => {
    const controls = [...form.elements];
    const boxes = controls.filter(el => el.name === "selected");
    const master = controls.find(el => el.name === "select_all");
    const status = document.querySelector('[data-rule-count="' + form.id + '"]');
    const deleteButton = document.querySelector('[data-rule-delete="' + form.id + '"]');
    const deleteNote = document.querySelector('[data-rule-delete-note="' + form.id + '"]');
    const disabledOnly = controls.find(el => el.name === "disabled_only");
    const disabledSelector = document.querySelector('[data-select-disabled="' + form.id + '"]');
    const actions = controls.filter(el => el.name === "operation" && el.value !== "delete");
    const initiallyDisabled = new Map(actions.map(el => [el, el.disabled]));
    if (!master || !boxes.length) return;
    const update = () => {
      const checked = boxes.filter(el => el.checked);
      const selected = checked.length;
      if (disabledOnly && checked.some(el => el.dataset?.inactive !== "yes" || el.dataset?.deletable !== "yes")) disabledOnly.value = "";
      const importedCount = checked.filter(el => !el.dataset ||
        el.dataset.deletable !== "yes").length;
      master.checked = selected === boxes.length;
      master.indeterminate = selected > 0 && selected < boxes.length;
      if (status) status.textContent = selected + " of " + boxes.length + " rules selected";
      actions.forEach(el => { el.disabled = initiallyDisabled.get(el) || selected === 0 || selected > 64; });
      if (deleteButton) deleteButton.disabled = selected === 0 ||
        selected > 64 || importedCount > 0;
      if (deleteNote) {
        if (selected > 64) {
          deleteNote.textContent = "Select no more than 64 rules for any bulk action.";
        } else if (importedCount) {
          deleteNote.textContent = importedCount + " selected rule(s) are original imported " +
            "signatures and cannot be erased. Use Disable selected to stop their filtering. " +
            "Deselect original rules to delete custom rules.";
        } else if (selected) {
          deleteNote.textContent = selected + " custom rule(s) selected for permanent removal. " +
            "Active approvals will be revoked by protected control before rule deletion.";
        } else {
          deleteNote.textContent = "Select custom rules to delete, including active ones. " +
            "The original 22 imported signatures remain recoverable.";
        }
      }
    };
    master.addEventListener("change", () => {
      boxes.forEach(box => { box.checked = master.checked; });
      update();
    });
    boxes.forEach(box => box.addEventListener("change", update));
    form.addEventListener("submit", () => {
      // Submit explicit displayed IDs, never re-expand against newly created rules.
      master.checked = false;
    });
    if (disabledSelector) {
      const eligible = boxes.filter(el => el.dataset?.inactive === "yes" && el.dataset?.deletable === "yes");
      disabledSelector.disabled = disabledSelector.disabled || !eligible.length;
      disabledSelector.addEventListener("click", () => {
        const batch = new Set(eligible.slice(0,64));
        boxes.forEach(el => { el.checked = batch.has(el); });
        if (disabledOnly) disabledOnly.value = "yes";
        update();
        if (eligible.length > 64 && deleteNote)
          deleteNote.textContent = "First 64 of " + eligible.length + " disabled custom rules selected. Remove this batch, then select the next batch.";
      });
    }
    update();
  });
});
