(function () {
  var btn = document.getElementById("menuBtn");
  var menu = document.getElementById("mobileMenu");
  if (!btn || !menu) return;

  btn.addEventListener("click", function () {
    var open = menu.classList.toggle("is-open");
    btn.setAttribute("aria-expanded", open ? "true" : "false");
    btn.textContent = open ? "Close" : "Menu";
  });

  menu.querySelectorAll("a").forEach(function (link) {
    link.addEventListener("click", function () {
      menu.classList.remove("is-open");
      btn.setAttribute("aria-expanded", "false");
      btn.textContent = "Menu";
    });
  });
})();

(function () {
  var item = document.querySelector(".nav-links .has-dropdown");
  var toggle = document.getElementById("servicesToggle");
  if (!item || !toggle) return;
  var pinned = false;

  var dismissed = false;
  function visible() {
    if (dismissed) return false;
    return pinned || item.matches(":hover") || item.contains(document.activeElement);
  }
  function sync() {
    item.classList.toggle("is-dismissed", dismissed);
    toggle.setAttribute("aria-expanded", visible() ? "true" : "false");
  }
  function close(refocus) {
    pinned = false;
    item.classList.remove("is-open");
    dismissed = true;
    if (refocus) toggle.focus();
    sync();
  }

  toggle.addEventListener("click", function (e) {
    e.preventDefault();
    if (dismissed) { dismissed = false; pinned = true; }
    else pinned = !pinned;
    item.classList.toggle("is-open", pinned);
    sync();
  });
  item.addEventListener("mouseenter", sync);
  item.addEventListener("mouseleave", function () { dismissed = false; sync(); });
  item.addEventListener("focusin", sync);
  item.addEventListener("focusout", function () {
    setTimeout(function () {
      if (!item.contains(document.activeElement)) {
        pinned = false;
        item.classList.remove("is-open");
        dismissed = false;
      }
      sync();
    }, 0);
  });
  document.addEventListener("click", function (e) {
    if (!item.contains(e.target)) {
      pinned = false;
      item.classList.remove("is-open");
      dismissed = item.matches(":hover") || item.contains(document.activeElement);
      sync();
    }
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && visible()) close(item.contains(document.activeElement));
  });
})();
