// Confirm before forms that carry data-confirm. A form that writes to a SIEM also carries data-write; one that needs the
// name typed (tenant-wide switches, provisioning) carries data-confirm-word. Without <dialog>, fall back to confirm().
(function () {
  const dialog = document.createElement("dialog");
  dialog.className = "confirm";
  dialog.setAttribute("aria-labelledby", "confirm-title");
  dialog.innerHTML =
    '<form method="dialog" class="in">' +
    '<span class="chip fit-gap" data-part="chip" hidden>Writes to a live SIEM</span>' +
    '<h2 id="confirm-title" data-part="title"></h2>' +
    '<p class="msg" data-part="msg"></p>' +
    '<div data-part="word" hidden><label for="confirm-word"></label><input id="confirm-word" autocomplete="off"></div>' +
    '<div class="btns"><button value="cancel" class="ghost">Cancel</button><button value="ok" data-part="ok">Continue</button></div>' +
    "</form>";
  document.addEventListener("DOMContentLoaded", () => document.body.appendChild(dialog));
  const part = (name) => dialog.querySelector(`[data-part="${name}"]`);
  const input = () => dialog.querySelector("#confirm-word");

  document.addEventListener("submit", (event) => {
    const form = event.target;
    const message = form.dataset.confirm;
    if (!message || form.dataset.confirmed === "1") return;
    event.preventDefault();
    if (typeof dialog.showModal !== "function") {
      if (window.confirm(message)) { form.dataset.confirmed = "1"; form.requestSubmit(event.submitter); }
      return;
    }
    const write = form.hasAttribute("data-write");
    const word = form.dataset.confirmWord || "";
    part("chip").hidden = !write;
    part("title").textContent = form.dataset.confirmTitle || (write ? "Write to the SIEM?" : "Are you sure?");
    part("msg").textContent = message;
    part("word").hidden = !word;
    part("ok").textContent = form.dataset.confirmOk || (write ? "Write" : "Continue");
    part("ok").className = write ? "write" : (form.dataset.confirmDanger !== undefined ? "danger" : "");
    if (word) {
      dialog.querySelector("label").innerHTML = "";
      dialog.querySelector("label").append("Type ", Object.assign(document.createElement("strong"), { textContent: word }),
                                           " to confirm");
      input().value = "";
      part("ok").disabled = true;
      input().oninput = () => { part("ok").disabled = input().value.trim() !== word; };
    } else {
      part("ok").disabled = false;
    }
    dialog.onclose = () => {
      if (dialog.returnValue === "ok") { form.dataset.confirmed = "1"; form.requestSubmit(event.submitter); }
    };
    dialog.showModal();
    (word ? input() : part("ok")).focus();
  });
})();

// Copy the text of the element named by data-copy (agent instructions).
document.addEventListener("click", async (event) => {
  const id = event.target.dataset && event.target.dataset.copy;
  if (!id) return;
  const el = document.getElementById(id);
  try {
    await navigator.clipboard.writeText(el.value || el.textContent);
    event.target.textContent = "Copied";
  } catch (e) {
    el.select();
  }
});

// Add-SIEM form: show only the chosen SIEM's fields (hidden ones are disabled, so they are neither required nor sent).
(function () {
  const select = document.getElementById("siem_type");
  if (!select) return;
  const sync = () => document.querySelectorAll("fieldset[data-siem]").forEach((fs) => {
    const on = fs.dataset.siem === select.value;
    fs.hidden = !on;
    fs.querySelectorAll("input, select").forEach((el) => { el.disabled = !on; });
  });
  select.addEventListener("change", sync);
  sync();
})();

// Selects that submit their form on change (tenant picker, alert settings).
document.querySelectorAll("select[data-autosubmit]").forEach((sel) => {
  sel.addEventListener("change", () => sel.form.requestSubmit());
});

// Rule sentence: the "who" and "target" kinds choose which suggestions the free-text value offers.
(function () {
  document.querySelectorAll("select[data-suggest]").forEach((sel) => {
    const input = document.getElementById(sel.dataset.suggest);
    const sync = () => {
      const list = document.getElementById(`${input.id}-${sel.value}`);
      input.setAttribute("list", list ? list.id : "");
      input.placeholder = sel.selectedOptions[0] ? sel.selectedOptions[0].dataset.hint || "" : "";
    };
    sel.addEventListener("change", sync);
    sync();
  });
})();

// Filter a list in place: an input with data-filter="<selector of rows>" hides rows whose data-search misses the text;
// an optional checkbox with data-filter-active="<same selector>" keeps only rows with data-active="1".
(function () {
  document.querySelectorAll("input[data-filter]").forEach((box) => {
    const sel = box.dataset.filter;
    const active = document.querySelector(`input[data-filter-active="${sel}"]`);
    const none = document.getElementById(box.dataset.empty || "no-match");
    const apply = () => {
      const q = box.value.trim().toLowerCase();
      let shown = 0;
      document.querySelectorAll(sel).forEach((row) => {
        const ok = (!q || (row.dataset.search || "").includes(q)) && (!active || !active.checked || row.dataset.active === "1");
        row.hidden = !ok;
        if (ok) shown++;
      });
      if (none) none.hidden = shown > 0;
    };
    box.addEventListener("input", apply);
    if (active) active.addEventListener("change", apply);
  });
})();

// Menu: collapse to icons and back; the choice is kept in this browser.
(function () {
  const toggle = document.querySelector("[data-menu-toggle]");
  if (!toggle) return;
  const root = document.documentElement;
  const sync = () => {
    const collapsed = root.dataset.menu === "collapsed";
    toggle.setAttribute("aria-label", collapsed ? "Expand menu" : "Collapse menu");
    toggle.title = toggle.getAttribute("aria-label");
    toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
  };
  toggle.addEventListener("click", () => {
    if (root.dataset.menu === "collapsed") delete root.dataset.menu; else root.dataset.menu = "collapsed";
    try { localStorage.setItem("mb-menu", root.dataset.menu || "open"); } catch (e) { /* private mode */ }
    sync();
  });
  sync();
})();

// Customer switcher: opens under the customer crumb, on click or Ctrl/Cmd+K. Typing filters; Enter opens the first match.
(function () {
  const dialog = document.getElementById("switcher");
  const button = document.querySelector("[data-switcher]");
  if (!dialog || !button || typeof dialog.showModal !== "function") return;
  const find = dialog.querySelector("input");
  const open = () => {
    const box = button.getBoundingClientRect();
    dialog.style.left = `${Math.max(12, box.left)}px`;
    dialog.style.top = `${box.bottom + 6}px`;
    find.value = "";
    find.dispatchEvent(new Event("input"));
    dialog.showModal();
    find.focus();
  };
  button.addEventListener("click", open);
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "k") {
      event.preventDefault();
      if (dialog.open) dialog.close(); else open();
    }
  });
  dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });   // outside the panel
  find.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    const first = [...dialog.querySelectorAll(".opt")].find((o) => !o.hidden);
    if (first) { event.preventDefault(); window.location = first.href; }
  });
})();

// Dialogs opened by a button: <button data-open="id">; a click on the backdrop closes them.
document.addEventListener("click", (event) => {
  const opener = event.target.closest("[data-open]");
  if (opener) {
    const target = document.getElementById(opener.dataset.open);
    if (target && typeof target.showModal === "function") { event.preventDefault(); target.showModal(); }
    return;
  }
  if (event.target.matches("dialog.sheet")) event.target.close();
});
